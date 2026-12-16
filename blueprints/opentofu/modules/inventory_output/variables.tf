# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-028: Unified logical node map consumed across Proxmox, AWS, Azure, and ssh_existing.

variable "client" {
  type        = string
  description = "Lowercase client slug identifier matching client-topology.yaml."
}

variable "environment" {
  type        = string
  description = "Deployment environment (development, staging, production, lab)."
}

variable "provider_name" {
  type        = string
  description = "Active infrastructure provider identifier."
}

variable "nodes" {
  type = map(object({
    address  = string
    ssh_user = string
    ssh_port = number
    stateful = bool
    roles    = list(string)
  }))
  description = "Normalized map of provisioned or existing nodes."
}
