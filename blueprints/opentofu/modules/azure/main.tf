# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-027 / REQ-028 / REQ-116: Hardened Azure VMs + deny-by-default NSG + attached encrypted stateful managed disks.

locals {
  stateful_nodes = { for k, v in var.nodes : k => v if v.stateful }
  ssh_ports      = sort(distinct([for _, v in var.nodes : v.ssh_port]))
  ubuntu_offers = {
    noble    = "ubuntu-24_04-lts"
    resolute = "ubuntu-26_04-lts"
  }
  common_tags = {
    Client      = var.client
    Environment = var.environment
    ManagedBy   = "ops-11x"
  }
}

resource "azurerm_network_security_group" "ops_nodes" {
  name                = "${var.client}-${var.environment}-nsg"
  location            = var.location
  resource_group_name = var.resource_group_name
  tags                = local.common_tags

  dynamic "security_rule" {
    for_each = { for idx, port in local.ssh_ports : tostring(port) => idx }
    content {
      name                       = "AllowAdminSsh-${security_rule.key}"
      priority                   = 100 + security_rule.value
      direction                  = "Inbound"
      access                     = "Allow"
      protocol                   = "Tcp"
      source_port_range          = "*"
      destination_port_range     = security_rule.key
      source_address_prefix      = var.admin_cidr
      destination_address_prefix = "*"
    }
  }

  security_rule {
    name                       = "AllowHttpsProxy"
    priority                   = 200
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "443"
    source_address_prefix      = var.https_ingress_cidr
    destination_address_prefix = "*"
  }

  security_rule {
    name                       = "AllowVnetInbound"
    priority                   = 3900
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "VirtualNetwork"
    destination_address_prefix = "VirtualNetwork"
  }

  security_rule {
    name                       = "AllowAzureLoadBalancerInbound"
    priority                   = 3910
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "AzureLoadBalancer"
    destination_address_prefix = "*"
  }

  security_rule {
    name                       = "DenyAllInbound"
    priority                   = 4096
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }
}

resource "azurerm_network_interface" "node" {
  for_each            = var.nodes
  name                = "${var.client}-${var.environment}-${each.key}-nic"
  location            = var.location
  resource_group_name = var.resource_group_name
  tags                = merge(local.common_tags, { Name = "${var.client}-${var.environment}-${each.key}-nic" })

  ip_configuration {
    name                          = "private"
    subnet_id                     = var.private_subnet_id
    private_ip_address_allocation = "Dynamic"
  }
}

resource "azurerm_network_interface_security_group_association" "node_nsg" {
  for_each                  = var.nodes
  network_interface_id      = azurerm_network_interface.node[each.key].id
  network_security_group_id = azurerm_network_security_group.ops_nodes.id
}

resource "azurerm_linux_virtual_machine" "node" {
  for_each                        = var.nodes
  name                            = "${var.client}-${var.environment}-${each.key}"
  resource_group_name             = var.resource_group_name
  location                        = var.location
  size                            = each.value.spec.cpu >= 8 ? "Standard_D8s_v5" : (each.value.spec.cpu >= 4 ? "Standard_D4s_v5" : "Standard_B2s")
  admin_username                  = each.value.ssh_user
  disable_password_authentication = true
  network_interface_ids           = [azurerm_network_interface.node[each.key].id]
  custom_data = base64encode(templatefile("${path.module}/cloud-init-deb822-myapt.yaml.tftpl", {
    ubuntu_codename     = var.ubuntu_codename
    ppa_key_fingerprint = var.ppa_key_fingerprint
  }))

  admin_ssh_key {
    username   = each.value.ssh_user
    public_key = var.ssh_public_key
  }

  os_disk {
    caching              = "ReadWrite"
    storage_account_type = "Premium_LRS"
    disk_size_gb         = each.value.spec.disk_gb
  }

  source_image_reference {
    publisher = "Canonical"
    offer     = local.ubuntu_offers[var.ubuntu_codename]
    sku       = "server"
    version   = var.ubuntu_image_version
  }

  tags = merge(local.common_tags, { Name = "${var.client}-${var.environment}-${each.key}" })
}

resource "azurerm_managed_disk" "stateful_data" {
  for_each                      = local.stateful_nodes
  name                          = "${var.client}-${var.environment}-${each.key}-data"
  location                      = var.location
  resource_group_name           = var.resource_group_name
  storage_account_type          = "Premium_LRS"
  create_option                 = "Empty"
  disk_size_gb                  = each.value.spec.disk_gb
  public_network_access_enabled = false

  lifecycle {
    prevent_destroy = true
  }

  tags = merge(local.common_tags, { Name = "${var.client}-${var.environment}-${each.key}-data" })
}

resource "azurerm_virtual_machine_data_disk_attachment" "stateful_data" {
  for_each           = local.stateful_nodes
  managed_disk_id    = azurerm_managed_disk.stateful_data[each.key].id
  virtual_machine_id = azurerm_linux_virtual_machine.node[each.key].id
  lun                = 0
  caching            = "ReadWrite"
}

module "inventory" {
  source        = "../inventory_output"
  client        = var.client
  environment   = var.environment
  provider_name = "azure"
  nodes = {
    for k, v in var.nodes : k => {
      address  = v.address != "" ? v.address : azurerm_network_interface.node[k].private_ip_address
      ssh_user = v.ssh_user
      ssh_port = v.ssh_port
      stateful = v.stateful
      roles    = v.roles
    }
  }
}
