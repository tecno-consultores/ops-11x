# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-028: Pass-through inventory adapter producing identical output to Proxmox/AWS/Azure.

module "inventory" {
  source        = "../inventory_output"
  client        = var.client
  environment   = var.environment
  provider_name = "ssh_existing"
  nodes         = var.nodes
}
