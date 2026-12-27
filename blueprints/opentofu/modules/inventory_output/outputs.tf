# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-028 / REQ-116: Neutral host-group inventory contract across AWS, Azure, and ssh_existing (ADR-0002).

locals {
  all_roles = sort(distinct(flatten([
    for _, node in var.nodes : node.roles
  ])))

  grouped_hosts = {
    for role in local.all_roles : role => {
      for name, node in var.nodes : name => {
        host         = node.address
        ssh_user     = node.ssh_user
        ssh_port     = node.ssh_port
        ops_stateful = node.stateful
        ops_provider = var.provider_name
      }
      if contains(node.roles, role)
    }
  }

  ini_sections = concat(
    [
      for role in local.all_roles : join("\n", concat(
        ["[${role}]"],
        [
          for name, cfg in local.grouped_hosts[role] :
          "${name} host=${cfg.host} ssh_user=${cfg.ssh_user} ssh_port=${cfg.ssh_port}"
        ]
      ))
    ],
    contains(local.all_roles, "target_host") ? ["[ops11x_targets:children]\ntarget_host"] : []
  )
}

output "hosts_inventory_ini" {
  description = "Deterministic INI host-group inventory for ops-11x SSH/HostGrid operations."
  value       = join("\n\n", local.ini_sections)
}

output "hosts_json" {
  description = "Structured JSON host-group inventory identical across all supported providers."
  value = jsonencode({
    schema_version = "2.0.0"
    client         = var.client
    environment    = var.environment
    provider       = var.provider_name
    groups         = local.grouped_hosts
  })
}
