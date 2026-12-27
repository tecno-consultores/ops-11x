# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-028 / REQ-116: Unified ssh_existing host inventory outputs (ADR-0002 neutral contract).

output "hosts_inventory_ini" {
  description = "Deterministic INI host-group inventory for ops-11x SSH/HostGrid operations."
  value       = module.inventory.hosts_inventory_ini
}

output "hosts_json" {
  description = "Structured JSON host-group inventory identical across AWS, Azure, and ssh_existing."
  value       = module.inventory.hosts_json
}
