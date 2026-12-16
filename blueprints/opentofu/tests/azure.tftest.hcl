# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-030: Offline OpenTofu >= 1.8 mock_provider test suite for Azure ($0 offline).

mock_provider "azurerm" {}

run "azure_unified_inventory_and_ssh_only" {
  command = plan

  module {
    source = "../modules/azure"
  }

  variables {
    client              = "acme-azure"
    environment         = "production"
    location            = "eastus2"
    resource_group_name = "rg-acme-prod"
    private_subnet_id   = "/subscriptions/0000/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet/subnets/private"
    admin_cidr          = "10.0.0.0/24"
    ssh_public_key      = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOPS11XMOCKKEY ops-11x@test"
    nodes = {
      "app-prod-01" = {
        address  = "10.50.0.10"
        ssh_user = "azureuser"
        ssh_port = 22
        stateful = true
        roles    = ["target_host", "traefik", "postgres17"]
        spec     = { cpu = 4, ram_mb = 8192, disk_gb = 120, vlan = 30 }
      }
    }
  }

  assert {
    condition     = strcontains(output.ansible_inventory_ini, "[ops11x_targets:children]")
    error_message = "Azure module must emit [ops11x_targets:children] for site.yml parity."
  }

  assert {
    condition     = azurerm_linux_virtual_machine.node["app-prod-01"].disable_password_authentication == true
    error_message = "Azure VM must disable password authentication (SSH keys only)."
  }

  assert {
    condition     = azurerm_managed_disk.stateful_data["app-prod-01"].public_network_access_enabled == false
    error_message = "Stateful Azure managed disk must disable public network access."
  }
}
