# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-027 / REQ-028: Hardened Azure VMs + deny-by-default NSG + encrypted stateful managed disks.

locals {
  stateful_nodes = { for k, v in var.nodes : k => v if v.stateful }
}

resource "azurerm_network_security_group" "ops_nodes" {
  name                = "${var.client}-${var.environment}-nsg"
  location            = var.location
  resource_group_name = var.resource_group_name

  security_rule {
    name                       = "AllowAdminSsh"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "22"
    source_address_prefix      = var.admin_cidr
    destination_address_prefix = "*"
  }

  security_rule {
    name                       = "AllowHttpsProxy"
    priority                   = 110
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "443"
    source_address_prefix      = var.https_ingress_cidr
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
  size                            = each.value.spec.cpu >= 8 ? "Standard_D4s_v5" : "Standard_B2s"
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
    offer     = "ubuntu-24_04-lts"
    sku       = "server"
    version   = var.ubuntu_image_version
  }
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
