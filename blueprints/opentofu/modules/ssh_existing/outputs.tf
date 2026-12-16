# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-028: Unified ssh_existing inventory outputs.

output "ansible_inventory_ini" {
  value = module.inventory.ansible_inventory_ini
}

output "ansible_hosts_json" {
  value = module.inventory.ansible_hosts_json
}
