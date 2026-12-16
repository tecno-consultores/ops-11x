# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-027: Azure provider module (SSH key-only, deny-all NSG, encrypted managed disks).

terraform {
  required_version = ">= 1.8.0"

  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.15"
    }
  }
}
