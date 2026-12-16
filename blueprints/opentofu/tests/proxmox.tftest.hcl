# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-030: Offline OpenTofu >= 1.8 mock_provider test suite for Proxmox VE ($0 offline).

mock_provider "proxmox" {}

run "proxmox_unified_inventory_and_cloud_init" {
  command = plan

  module {
    source = "../modules/proxmox"
  }

  variables {
    client          = "acme-lab"
    environment     = "production"
    proxmox_node    = "pve-01"
    template_vm_id  = 9000
    ssh_public_keys = ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOPS11XMOCKKEY ops-11x@test"]
    nodes = {
      "ops-ctrl-01" = {
        address  = "10.20.0.10"
        ssh_user = "ops-admin"
        ssh_port = 22
        stateful = false
        roles    = ["runner", "semaphore"]
        spec     = { cpu = 4, ram_mb = 8192, disk_gb = 80, vlan = 20 }
      }
      "app-prod-01" = {
        address  = "10.30.0.10"
        ssh_user = "ops-admin"
        ssh_port = 22
        stateful = true
        roles    = ["target_host", "traefik", "postgres17"]
        spec     = { cpu = 8, ram_mb = 16384, disk_gb = 200, vlan = 30 }
      }
    }
  }

  assert {
    condition     = strcontains(output.ansible_inventory_ini, "[target_host]")
    error_message = "Proxmox module must emit [target_host] Ansible group."
  }

  assert {
    condition     = strcontains(output.ansible_inventory_ini, "[ops11x_targets:children]")
    error_message = "Proxmox module must emit [ops11x_targets:children] for site.yml parity."
  }

  assert {
    condition     = strcontains(output.ansible_hosts_json, "\"provider\":\"proxmox\"")
    error_message = "Proxmox module must emit unified ansible_hosts_json."
  }

  assert {
    condition     = proxmox_virtual_environment_vm.stateful["app-prod-01"].network_device[0].vlan_id == 30
    error_message = "Stateful Proxmox VM must isolate traffic on declared VLAN 30."
  }
}
