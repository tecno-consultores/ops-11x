# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-028, REQ-082, REQ-116: Native OpenTofu contract test for modules/inventory_output.

run "generates_deterministic_ini_and_json_inventory" {
  command = plan

  variables {
    client        = "acme-corp"
    environment   = "production"
    provider_name = "aws"
    nodes = {
      "prod-01" = {
        address  = "10.10.0.10"
        ssh_user = "ops"
        ssh_port = 2222
        stateful = true
        roles    = ["target_host", "traefik", "postgres17"]
      }
      "prod-02" = {
        address  = "10.10.0.11"
        ssh_user = "ops"
        ssh_port = 2222
        stateful = false
        roles    = ["target_host"]
      }
    }
  }

  assert {
    condition     = strcontains(output.hosts_inventory_ini, "[ops11x_targets:children]\ntarget_host")
    error_message = "Expected [ops11x_targets:children] section when target_host role is present."
  }

  assert {
    condition     = strcontains(output.hosts_inventory_ini, "prod-01 host=10.10.0.10 ssh_user=ops ssh_port=2222")
    error_message = "Expected prod-01 INI line with neutral host/ssh_user/ssh_port keys."
  }

  assert {
    condition     = jsondecode(output.hosts_json).client == "acme-corp" && jsondecode(output.hosts_json).schema_version == "2.0.0"
    error_message = "Expected client slug acme-corp and schema_version 2.0.0 in JSON output."
  }

  assert {
    condition     = jsondecode(output.hosts_json).groups.postgres17["prod-01"].ops_stateful == true
    error_message = "Expected prod-01 to preserve ops_stateful=true in postgres17 group."
  }
}
