# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-029 / REQ-116 / OPS-BACKUP-BEFORE-MUTATE-01: Rego v1 policy blocking destruction of stateful databases and volumes.

package ops11x.opentofu.blast_radius

import rego.v1

always_stateful_types := {
  "aws_db_instance",
  "aws_rds_cluster",
  "aws_rds_cluster_instance",
  "aws_ebs_volume",
  "aws_efs_file_system",
  "azurerm_postgresql_flexible_server",
  "azurerm_mysql_flexible_server",
  "azurerm_mssql_database",
  "azurerm_managed_disk",
  "azurerm_storage_account",
  "docker_volume",
}

deny contains msg if {
  some rc in input.resource_changes
  rc.type in always_stateful_types
  "delete" in rc.change.actions
  msg := sprintf("OPS-BACKUP-BEFORE-MUTATE-01: Destructive action on stateful resource %s blocked", [rc.address])
}
