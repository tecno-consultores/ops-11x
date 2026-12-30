# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-027 / REQ-116: AWS module input contract (zero static AWS access keys).

variable "client" {
  type        = string
  description = "Lowercase client slug identifier matching client-topology.yaml."
}

variable "environment" {
  type        = string
  description = "Deployment environment (development, staging, production, lab)."
}

variable "vpc_id" {
  type        = string
  description = "Target AWS VPC ID hosting the private workload subnets."
}

variable "private_subnet_id" {
  type        = string
  description = "Private AWS subnet ID for EC2 node placement (zero public IPs)."
}

variable "ami_id" {
  type        = string
  description = "Pinned Ubuntu LTS AMI ID."
}

variable "ssh_key_name" {
  type        = string
  description = "AWS EC2 key pair name for break-glass SSH access."
}

variable "admin_cidr" {
  type        = string
  description = "Restricted bastion/VPN CIDR allowed for SSH administration (never 0.0.0.0/0)."

  validation {
    condition     = can(cidrhost(var.admin_cidr, 0)) && !contains(["0.0.0.0/0", "::/0"], lower(trimspace(var.admin_cidr))) && !endswith(trimspace(var.admin_cidr), "/0")
    error_message = "OPS-ZERO-EXPOSURE-01: admin_cidr must be a valid non-/0 CIDR (0.0.0.0/0 and ::/0 are forbidden)."
  }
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

variable "dns_egress_cidrs" {
  type        = list(string)
  default     = ["10.0.0.0/8"]
  description = "Explicit VPC resolver CIDRs allowed for outbound DNS (UDP/TCP 53)."
}

variable "ntp_egress_cidrs" {
  type        = list(string)
  default     = ["169.254.169.123/32"]
  description = "Explicit NTP server CIDRs allowed for outbound time sync (AWS Time Sync Service default)."
}

variable "ubuntu_codename" {
  type        = string
  default     = "noble"
  description = "Ubuntu LTS suite codename for ppa:sinfallas/stuff DEB822 bootstrap (noble or resolute)."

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
  description = "Normalized map of AWS workload nodes."
}
