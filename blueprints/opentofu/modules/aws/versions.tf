# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-027: AWS provider module (IMDSv2, encrypted EBS, private datastore security groups).

terraform {
  required_version = ">= 1.8.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.80"
    }
  }
}
