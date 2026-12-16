# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-027: AWS module input contract (zero static AWS access keys).

variable "client" {
  type = string
}

variable "environment" {
  type = string
}

variable "vpc_id" {
  type = string
}

variable "private_subnet_id" {
  type = string
}

variable "ami_id" {
  type = string
}

variable "ssh_key_name" {
  type = string
}

variable "admin_cidr" {
  type        = string
  description = "Restricted bastion/VPN CIDR allowed for SSH administration (never 0.0.0.0/0)."
}

variable "https_ingress_cidrs" {
  type        = list(string)
  default     = ["10.0.0.0/8"]
  description = "Allowed HTTPS ingress CIDRs (e.g. corporate VPN, Cloudflare edge, or ALB subnet)."
}

variable "egress_cidrs" {
  type        = list(string)
  default     = ["10.0.0.0/8"]
  description = "Explicit outbound CIDR ranges allowed for package/registry egress."
}

variable "nodes" {
  type = map(object({
    address  = optional(string, "")
    ssh_user = string
    ssh_port = number
    stateful = bool
    roles    = list(string)
    spec = object({
      cpu     = number
      ram_mb  = number
      disk_gb = number
      vlan    = optional(number, 10)
    })
  }))
}
