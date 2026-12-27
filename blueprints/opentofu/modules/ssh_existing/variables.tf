# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-027 / REQ-116: ssh_existing input contract.

variable "client" {
  type        = string
  description = "Lowercase client slug identifier matching client-topology.yaml."
}

variable "environment" {
  type        = string
  description = "Deployment environment (development, staging, production, lab)."
}

variable "nodes" {
  type = map(object({
    address  = string
    ssh_user = string
    ssh_port = number
    stateful = bool
    roles    = list(string)
  }))
  description = "Normalized map of pre-existing bare-metal or Proxmox nodes."
}
