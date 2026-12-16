# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-030: Offline OpenTofu >= 1.8 test suite for ssh_existing adapter ($0 offline).

run "ssh_existing_unified_inventory" {
  command = plan

  module {
    source = "../modules/ssh_existing"
  }

  variables {
    client      = "acme-baremetal"
    environment = "production"
    nodes = {
      "app-prod-01" = {
        address  = "10.60.0.10"
        ssh_user = "ops-admin"
        ssh_port = 22
        stateful = true
        roles    = ["target_host", "traefik", "zot"]
      }
    }
  }

  assert {
    condition     = strcontains(output.ansible_inventory_ini, "[zot]")
    error_message = "ssh_existing module must emit [zot] Ansible group."
  }
}
