# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-027 / REQ-028: Hardened AWS EC2 + encrypted EBS + deny-by-default SG (OPS-ZERO-EXPOSURE-01).

locals {
  stateful_nodes = { for k, v in var.nodes : k => v if v.stateful }
}

resource "aws_security_group" "ops_nodes" {
  name        = "${var.client}-${var.environment}-ops-nodes"
  description = "OPS-ZERO-EXPOSURE-01 deny-by-default node security group (zero public DB ports)"
  vpc_id      = var.vpc_id

  ingress {
    description = "SSH strictly from restricted admin/deploy CIDR"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.admin_cidr]
  }

  ingress {
    description = "HTTPS reverse proxy ingress from explicit edge/VPC CIDRs"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = var.https_ingress_cidrs
  }

  egress {
    description = "Controlled outbound traffic to explicit registry/VPC CIDRs"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = var.egress_cidrs
  }
}

resource "aws_instance" "node" {
  for_each                    = var.nodes
  ami                         = var.ami_id
  instance_type               = each.value.spec.cpu >= 8 ? "t3.xlarge" : "t3.medium"
  subnet_id                   = var.private_subnet_id
  vpc_security_group_ids      = [aws_security_group.ops_nodes.id]
  key_name                    = var.ssh_key_name
  associate_public_ip_address = false
  user_data = templatefile("${path.module}/cloud-init-deb822-myapt.yaml.tftpl", {
    ubuntu_codename     = var.ubuntu_codename
    ppa_key_fingerprint = var.ppa_key_fingerprint
  })

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = each.value.spec.disk_gb
    encrypted             = true
    delete_on_termination = !each.value.stateful
  }

  tags = {
    Name        = "${var.client}-${var.environment}-${each.key}"
    Environment = var.environment
    ManagedBy   = "ops-11x"
  }
}

resource "aws_ebs_volume" "stateful_data" {
  for_each          = local.stateful_nodes
  availability_zone = aws_instance.node[each.key].availability_zone
  size              = each.value.spec.disk_gb
  type              = "gp3"
  encrypted         = true

  lifecycle {
    prevent_destroy = true
  }

  tags = {
    Name      = "${var.client}-${var.environment}-${each.key}-data"
    ManagedBy = "ops-11x"
  }
}

module "inventory" {
  source        = "../inventory_output"
  client        = var.client
  environment   = var.environment
  provider_name = "aws"
  nodes = {
    for k, v in var.nodes : k => {
      address  = v.address != "" ? v.address : aws_instance.node[k].private_ip
      ssh_user = v.ssh_user
      ssh_port = v.ssh_port
      stateful = v.stateful
      roles    = v.roles
    }
  }
}
