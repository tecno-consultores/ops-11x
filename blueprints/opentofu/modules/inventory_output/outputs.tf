# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-028: Identical Ansible inventory output across all 4 providers (zero playbook changes).

locals {
  all_roles = sort(distinct(flatten([
    for _, node in var.nodes : node.roles
  ])))

  grouped_hosts = {
    for role in local.all_roles : role => {
      for name, node in var.nodes : name => {
        ansible_host = node.address
        ansible_user = node.ssh_user
        ansible_port = node.ssh_port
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
          "${name} ansible_host=${cfg.ansible_host} ansible_user=${cfg.ansible_user} ansible_port=${cfg.ansible_port}"
        ]
      ))
    ],
    contains(local.all_roles, "target_host") ? ["[ops11x_targets:children]\ntarget_host"] : []
  )
}

output "ansible_inventory_ini" {
  description = "Deterministic INI inventory consumable directly by Semaphore / Ansible."
  value       = join("\n\n", local.ini_sections)
}

output "ansible_hosts_json" {
  description = "Structured JSON host-group inventory identical across all providers."
  value = jsonencode({
    schema_version = "1.0.0"
    client         = var.client
    environment    = var.environment
    provider       = var.provider_name
    groups         = local.grouped_hosts
  })
}
