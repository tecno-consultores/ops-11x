# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-030 / REQ-116: Offline OpenTofu >= 1.8 mock_provider test suite for Azure ($0 offline).

mock_provider "azurerm" {
  mock_resource "azurerm_network_interface" {
    defaults = {
      id = "/subscriptions/12345678-1234-9876-4563-123456789012/resourceGroups/rg-acme-prod/providers/Microsoft.Network/networkInterfaces/acme-azure-production-app-prod-01-nic"
    }
  }
  mock_resource "azurerm_network_security_group" {
    defaults = {
      id = "/subscriptions/12345678-1234-9876-4563-123456789012/resourceGroups/rg-acme-prod/providers/Microsoft.Network/networkSecurityGroups/acme-azure-production-nsg"
    }
  }
  mock_resource "azurerm_linux_virtual_machine" {
    defaults = {
      id = "/subscriptions/12345678-1234-9876-4563-123456789012/resourceGroups/rg-acme-prod/providers/Microsoft.Compute/virtualMachines/acme-azure-production-app-prod-01"
    }
  }
  mock_resource "azurerm_managed_disk" {
    defaults = {
      id = "/subscriptions/12345678-1234-9876-4563-123456789012/resourceGroups/rg-acme-prod/providers/Microsoft.Compute/disks/acme-azure-production-app-prod-01-data"
    }
  }
}

run "azure_unified_inventory_ssh_only_and_disk_attachment" {
  command = plan

  module {
    source = "../modules/azure"
  }

  variables {
    client              = "acme-azure"
    environment         = "production"
    location            = "eastus2"
    resource_group_name = "rg-acme-prod"
    private_subnet_id   = "/subscriptions/12345678-1234-9876-4563-123456789012/resourceGroups/rg-acme-prod/providers/Microsoft.Network/virtualNetworks/vnet/subnets/private"
    admin_cidr          = "10.0.0.0/24"
    ssh_public_key      = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops-11x@test"
    nodes = {
      "app-prod-01" = {
        address  = "10.50.0.10"
        ssh_user = "azureuser"
        ssh_port = 2222
        stateful = true
        roles    = ["target_host", "traefik", "postgres17"]
        spec     = { cpu = 8, ram_mb = 16384, disk_gb = 120, vlan = 30 }
      }
    }
  }

  assert {
    condition     = strcontains(output.hosts_inventory_ini, "[ops11x_targets:children]")
    error_message = "Azure module must emit [ops11x_targets:children] neutral inventory."
  }

  assert {
    condition     = azurerm_linux_virtual_machine.node["app-prod-01"].size == "Standard_D8s_v5"
    error_message = "Azure 8-vCPU node must map to Standard_D8s_v5."
  }

  assert {
    condition     = azurerm_linux_virtual_machine.node["app-prod-01"].disable_password_authentication == true
    error_message = "Azure VM must disable password authentication (SSH keys only)."
  }

  assert {
    condition     = azurerm_managed_disk.stateful_data["app-prod-01"].public_network_access_enabled == false
    error_message = "Stateful Azure managed disk must disable public network access."
  }

  assert {
    condition     = azurerm_virtual_machine_data_disk_attachment.stateful_data["app-prod-01"].lun == 0
    error_message = "Stateful Azure managed disk must attach to the Azure VM."
  }

  assert {
    condition     = strcontains(base64decode(azurerm_linux_virtual_machine.node["app-prod-01"].custom_data), "sinfallas-stuff.sources") && !strcontains(base64decode(azurerm_linux_virtual_machine.node["app-prod-01"].custom_data), "write_files:") && strcontains(base64decode(azurerm_linux_virtual_machine.node["app-prod-01"].custom_data), "myapt midocker ops-11x-target-host")
    error_message = "Azure cloud-init must write sinfallas-stuff.sources inside runcmd after fetching keyring."
  }

  assert {
    condition     = azurerm_linux_virtual_machine.node["app-prod-01"].source_image_reference[0].offer == "ubuntu-24_04-lts"
    error_message = "Azure default noble codename must map to ubuntu-24_04-lts offer."
  }

  assert {
    condition     = azurerm_linux_virtual_machine.node["app-prod-01"].tags["ManagedBy"] == "ops-11x"
    error_message = "Azure VM must carry ManagedBy=ops-11x tag."
  }
}

run "azure_maps_resolute_codename_to_ubuntu_26_04_offer" {
  command = plan

  module {
    source = "../modules/azure"
  }

  variables {
    client               = "acme-azure"
    environment          = "production"
    location             = "eastus2"
    resource_group_name  = "rg-acme-prod"
    private_subnet_id    = "/subscriptions/12345678-1234-9876-4563-123456789012/resourceGroups/rg-acme-prod/providers/Microsoft.Network/virtualNetworks/vnet/subnets/private"
    admin_cidr           = "10.0.0.0/24"
    ssh_public_key       = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops-11x@test"
    ubuntu_codename      = "resolute"
    ubuntu_image_version = "26.04.202604010"
    nodes = {
      "app-prod-01" = {
        address  = "10.50.0.10"
        ssh_user = "azureuser"
        ssh_port = 2222
        stateful = false
        roles    = ["target_host"]
        spec     = { cpu = 2, ram_mb = 4096, disk_gb = 40, vlan = 30 }
      }
    }
  }

  assert {
    condition     = azurerm_linux_virtual_machine.node["app-prod-01"].source_image_reference[0].offer == "ubuntu-26_04-lts"
    error_message = "Azure resolute codename must map to ubuntu-26_04-lts offer."
  }
}

run "azure_rejects_public_ipv6_admin_cidr" {
  command = plan

  module {
    source = "../modules/azure"
  }

  variables {
    client              = "acme-azure"
    environment         = "production"
    location            = "eastus2"
    resource_group_name = "rg-acme-prod"
    private_subnet_id   = "/subscriptions/12345678-1234-9876-4563-123456789012/resourceGroups/rg-acme-prod/providers/Microsoft.Network/virtualNetworks/vnet/subnets/private"
    admin_cidr          = "::/0"
    ssh_public_key      = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops-11x@test"
    nodes = {
      "app-prod-01" = {
        address  = "10.50.0.10"
        ssh_user = "azureuser"
        ssh_port = 2222
        stateful = false
        roles    = ["target_host"]
        spec     = { cpu = 2, ram_mb = 4096, disk_gb = 40, vlan = 30 }
      }
    }
  }

  expect_failures = [var.admin_cidr]
}

run "azure_rejects_invalid_ubuntu_codename" {
  command = plan

  module {
    source = "../modules/azure"
  }

  variables {
    client              = "acme-azure"
    environment         = "production"
    location            = "eastus2"
    resource_group_name = "rg-acme-prod"
    private_subnet_id   = "/subscriptions/12345678-1234-9876-4563-123456789012/resourceGroups/rg-acme-prod/providers/Microsoft.Network/virtualNetworks/vnet/subnets/private"
    admin_cidr          = "10.0.0.0/24"
    ssh_public_key      = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops-11x@test"
    ubuntu_codename     = "jammy"
    nodes = {
      "app-prod-01" = {
        address  = "10.50.0.10"
        ssh_user = "azureuser"
        ssh_port = 2222
        stateful = false
        roles    = ["target_host"]
        spec     = { cpu = 2, ram_mb = 4096, disk_gb = 40, vlan = 30 }
      }
    }
  }

  expect_failures = [var.ubuntu_codename]
}

run "azure_rejects_invalid_ppa_key_fingerprint" {
  command = plan

  module {
    source = "../modules/azure"
  }

  variables {
    client              = "acme-azure"
    environment         = "production"
    location            = "eastus2"
    resource_group_name = "rg-acme-prod"
    private_subnet_id   = "/subscriptions/12345678-1234-9876-4563-123456789012/resourceGroups/rg-acme-prod/providers/Microsoft.Network/virtualNetworks/vnet/subnets/private"
    admin_cidr          = "10.0.0.0/24"
    ssh_public_key      = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops-11x@test"
    ppa_key_fingerprint = "invalid-fingerprint"
    nodes = {
      "app-prod-01" = {
        address  = "10.50.0.10"
        ssh_user = "azureuser"
        ssh_port = 2222
        stateful = false
        roles    = ["target_host"]
        spec     = { cpu = 2, ram_mb = 4096, disk_gb = 40, vlan = 30 }
      }
    }
  }

  expect_failures = [var.ppa_key_fingerprint]
}
