# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-027: ssh_existing input contract.

variable "client" {
  type = string
}

variable "environment" {
  type = string
}

variable "nodes" {
  type = map(object({
    address  = string
    ssh_user = string
    ssh_port = number
    stateful = bool
    roles    = list(string)
  }))
}
