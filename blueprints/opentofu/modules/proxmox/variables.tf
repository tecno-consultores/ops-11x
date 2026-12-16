# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-027: Proxmox VE module input contract (zero cleartext credentials).

variable "client" {
  type = string
}

variable "environment" {
  type = string
}

variable "proxmox_node" {
  type        = string
  description = "Target Proxmox VE hypervisor node name."
}

variable "template_vm_id" {
  type        = number
  description = "Hardened Ubuntu LTS / Debian Stable cloud-init template VM ID."
}

variable "datastore_id" {
  type        = string
  default     = "local-lvm"
  description = "Proxmox storage pool for VM disks."
}

variable "bridge_name" {
  type        = string
  default     = "vmbr0"
  description = "Proxmox virtual network bridge."
}

variable "ssh_public_keys" {
  type        = list(string)
  description = "Authorized SSH public keys injected via cloud-init (never private keys)."
}

variable "nodes" {
  type = map(object({
    address  = string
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
