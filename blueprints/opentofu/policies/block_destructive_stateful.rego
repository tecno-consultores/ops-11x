# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-029 / OPS-BACKUP-BEFORE-MUTATE-01: Rego v1 policy blocking destruction of stateful databases and volumes.

package ops11x.opentofu.blast_radius

import rego.v1

always_stateful_types := {
  "aws_db_instance",
  "aws_rds_cluster",
  "aws_ebs_volume",
  "azurerm_postgresql_flexible_server",
  "azurerm_managed_disk",
  "docker_volume",
}

deny contains msg if {
  some rc in input.resource_changes
  rc.type in always_stateful_types
  "delete" in rc.change.actions
  msg := sprintf("OPS-BACKUP-BEFORE-MUTATE-01: Destructive action on stateful resource %s blocked", [rc.address])
}

deny contains msg if {
  some rc in input.resource_changes
  rc.type == "proxmox_virtual_environment_vm"
  "delete" in rc.change.actions
  regex.match("(?i)(stateful|postgres|mysql|keydb|db|data)", rc.address)
  msg := sprintf("OPS-BACKUP-BEFORE-MUTATE-01: Destructive action on stateful Proxmox VM %s blocked", [rc.address])
}
