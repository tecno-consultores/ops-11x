# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-027 / REQ-116: Azure module input contract (zero client secrets or passwords).

variable "client" {
  type        = string
  description = "Lowercase client slug identifier matching client-topology.yaml."
}

variable "environment" {
  type        = string
  description = "Deployment environment (development, staging, production, lab)."
}

variable "location" {
  type        = string
  description = "Azure region for resource deployment (e.g. eastus2)."
}

variable "resource_group_name" {
  type        = string
  description = "Pre-existing Azure Resource Group name."
}

variable "private_subnet_id" {
  type        = string
  description = "Private Azure VNet subnet resource ID."
}

variable "admin_cidr" {
  type        = string
  description = "Restricted bastion/VPN CIDR allowed for SSH administration (never 0.0.0.0/0)."

  validation {
    condition     = can(cidrhost(var.admin_cidr, 0)) && !contains(["0.0.0.0/0", "::/0"], lower(trimspace(var.admin_cidr))) && !endswith(trimspace(var.admin_cidr), "/0")
    error_message = "OPS-ZERO-EXPOSURE-01: admin_cidr must be a valid non-/0 CIDR (0.0.0.0/0 and ::/0 are forbidden)."
  }
}

variable "https_ingress_cidr" {
  type        = string
  default     = "10.0.0.0/8"
  description = "Explicit HTTPS ingress CIDR (corporate VPN, Application Gateway, or Cloudflare edge)."
}

variable "ssh_public_key" {
  type        = string
  description = "Ed25519 SSH public key injected into Azure VM admin_username."
}

variable "ubuntu_image_version" {
  type        = string
  default     = "24.04.202601010"
  description = "Pinned Canonical Ubuntu LTS gallery image version (no floating latest)."
}

variable "ubuntu_codename" {
  type        = string
  default     = "noble"
  description = "Ubuntu LTS suite codename for Azure image offer mapping and ppa:sinfallas/stuff DEB822 bootstrap (noble or resolute)."

  validation {
    condition     = contains(["noble", "resolute"], var.ubuntu_codename)
    error_message = "ubuntu_codename must be one of: noble, resolute."
  }
}

variable "ppa_key_fingerprint" {
  type        = string
  default     = "6CBDF4AC1D98F36A67068B77AF4A89A7FBBEBFF2"
  description = "Pinned OpenPGP v4 SHA-1 fingerprint for ppa:sinfallas/stuff keyring fetch."

  validation {
    condition     = can(regex("^[A-Fa-f0-9]{40}$", var.ppa_key_fingerprint))
    error_message = "ppa_key_fingerprint must be a 40-character hexadecimal OpenPGP v4 fingerprint."
  }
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
  description = "Normalized map of Azure workload nodes."
}
