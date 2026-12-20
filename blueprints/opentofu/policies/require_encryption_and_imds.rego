# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-029: Rego v1 policy enforcing IMDSv2, encrypted disks/volumes, private disks, and SSH key-only auth.

package ops11x.opentofu.hardening

import rego.v1

deny contains msg if {
  some rc in input.resource_changes
  rc.type == "aws_instance"
  not aws_has_imdsv2(rc.change.after)
  msg := sprintf("OPS-HARDEN-IMDS: AWS instance %s must enforce IMDSv2 (http_tokens = required)", [rc.address])
}

aws_has_imdsv2(after) if {
  some meta in after.metadata_options
  meta.http_tokens == "required"
}

deny contains msg if {
  some rc in input.resource_changes
  rc.type == "aws_instance"
  not aws_root_volume_encrypted(rc.change.after)
  msg := sprintf("OPS-HARDEN-ENC: AWS instance %s root_block_device must set encrypted = true", [rc.address])
}

aws_root_volume_encrypted(after) if {
  count(after.root_block_device) > 0
  every block in after.root_block_device {
    object.get(block, "encrypted", false) == true
  }
}

deny contains msg if {
  some rc in input.resource_changes
  rc.type == "aws_ebs_volume"
  object.get(rc.change.after, "encrypted", false) != true
  msg := sprintf("OPS-HARDEN-ENC: AWS EBS volume %s must set encrypted = true", [rc.address])
}

deny contains msg if {
  some rc in input.resource_changes
  rc.type == "azurerm_linux_virtual_machine"
  object.get(rc.change.after, "disable_password_authentication", false) != true
  msg := sprintf("OPS-HARDEN-SSH: Azure VM %s must set disable_password_authentication = true", [rc.address])
}

deny contains msg if {
  some rc in input.resource_changes
  rc.type == "azurerm_managed_disk"
  object.get(rc.change.after, "public_network_access_enabled", true) != false
  msg := sprintf("OPS-HARDEN-DISK: Azure managed disk %s must disable public network access", [rc.address])
}
