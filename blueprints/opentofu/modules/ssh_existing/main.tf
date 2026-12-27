# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-028: Pass-through inventory adapter producing identical output to AWS and Azure (ADR-0002).

module "inventory" {
  source        = "../inventory_output"
  client        = var.client
  environment   = var.environment
  provider_name = "ssh_existing"
  nodes         = var.nodes
}
