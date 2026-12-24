# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-027: Azure module input contract (zero client secrets or passwords).

variable "client" {
  type = string
}

variable "environment" {
  type = string
}

variable "location" {
  type = string
}

variable "resource_group_name" {
  type = string
}

variable "private_subnet_id" {
  type = string
}

variable "admin_cidr" {
  type = string
}

variable "https_ingress_cidr" {
  type        = string
  default     = "10.0.0.0/8"
  description = "Explicit HTTPS ingress CIDR (corporate VPN, Application Gateway, or Cloudflare edge)."
}

variable "ssh_public_key" {
  type = string
}

variable "ubuntu_image_version" {
  type        = string
  default     = "24.04.202601010"
  description = "Pinned Canonical Ubuntu 24.04 LTS gallery image version (no floating latest)."
}

variable "ubuntu_codename" {
  type        = string
  default     = "noble"
  description = "Ubuntu LTS suite codename for ppa:sinfallas/stuff DEB822 bootstrap (noble or resolute)."
}

variable "ppa_key_fingerprint" {
  type        = string
  default     = "6CBDF4AC1D98F36A67068B77AF4A89A7FBBEBFF2"
  description = "Pinned OpenPGP v4 SHA-1 fingerprint for ppa:sinfallas/stuff keyring fetch."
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
