# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-027 / REQ-028: Proxmox VE VM provisioning with cloud-init, VLAN isolation, and prevent_destroy on stateful nodes.

locals {
  stateless_nodes = { for k, v in var.nodes : k => v if !v.stateful }
  stateful_nodes  = { for k, v in var.nodes : k => v if v.stateful }
}

resource "proxmox_virtual_environment_vm" "stateless" {
  for_each  = local.stateless_nodes
  name      = "${var.client}-${var.environment}-${each.key}"
  node_name = var.proxmox_node

  clone {
    vm_id = var.template_vm_id
  }

  cpu {
    cores = each.value.spec.cpu
    type  = "x86-64-v2-AES"
  }

  memory {
    dedicated = each.value.spec.ram_mb
  }

  disk {
    datastore_id = var.datastore_id
    interface    = "scsi0"
    size         = each.value.spec.disk_gb
    discard      = "on"
  }

  network_device {
    bridge  = var.bridge_name
    vlan_id = each.value.spec.vlan
  }

  initialization {
    ip_config {
      ipv4 {
        address = "${each.value.address}/24"
      }
    }
    user_account {
      username = each.value.ssh_user
      keys     = var.ssh_public_keys
    }
  }
}

resource "proxmox_virtual_environment_vm" "stateful" {
  for_each  = local.stateful_nodes
  name      = "${var.client}-${var.environment}-${each.key}"
  node_name = var.proxmox_node

  clone {
    vm_id = var.template_vm_id
  }

  cpu {
    cores = each.value.spec.cpu
    type  = "x86-64-v2-AES"
  }

  memory {
    dedicated = each.value.spec.ram_mb
  }

  disk {
    datastore_id = var.datastore_id
    interface    = "scsi0"
    size         = each.value.spec.disk_gb
    discard      = "on"
  }

  network_device {
    bridge  = var.bridge_name
    vlan_id = each.value.spec.vlan
  }

  initialization {
    ip_config {
      ipv4 {
        address = "${each.value.address}/24"
      }
    }
    user_account {
      username = each.value.ssh_user
      keys     = var.ssh_public_keys
    }
  }

  lifecycle {
    prevent_destroy = true
  }
}

module "inventory" {
  source        = "../inventory_output"
  client        = var.client
  environment   = var.environment
  provider_name = "proxmox"
  nodes = {
    for k, v in var.nodes : k => {
      address  = v.address
      ssh_user = v.ssh_user
      ssh_port = v.ssh_port
      stateful = v.stateful
      roles    = v.roles
    }
  }
}
