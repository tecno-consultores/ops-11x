# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-030: Offline OpenTofu >= 1.8 mock_provider test suite for AWS ($0 offline).

mock_provider "aws" {}

run "aws_unified_inventory_and_imdsv2" {
  command = plan

  module {
    source = "../modules/aws"
  }

  variables {
    client            = "acme-aws"
    environment       = "production"
    vpc_id            = "vpc-0123456789abcdef0"
    private_subnet_id = "subnet-0123456789abcdef0"
    ami_id            = "ami-0123456789abcdef0"
    ssh_key_name      = "ops-11x-admin"
    admin_cidr        = "10.0.0.0/24"
    nodes = {
      "app-prod-01" = {
        address  = "10.40.0.10"
        ssh_user = "ubuntu"
        ssh_port = 22
        stateful = true
        roles    = ["target_host", "traefik", "postgres17"]
        spec     = { cpu = 4, ram_mb = 8192, disk_gb = 120, vlan = 30 }
      }
    }
  }

  assert {
    condition     = strcontains(output.ansible_inventory_ini, "[ops11x_targets:children]")
    error_message = "AWS module must emit [ops11x_targets:children] for site.yml parity."
  }

  assert {
    condition     = aws_instance.node["app-prod-01"].metadata_options[0].http_tokens == "required"
    error_message = "AWS instance must enforce IMDSv2 (http_tokens = required)."
  }

  assert {
    condition     = aws_ebs_volume.stateful_data["app-prod-01"].encrypted == true
    error_message = "Stateful AWS EBS volume must enforce encrypted = true."
  }

  assert {
    condition     = strcontains(aws_instance.node["app-prod-01"].user_data, "sinfallas-stuff.sources") && strcontains(aws_instance.node["app-prod-01"].user_data, "myapt midocker ops-11x-target-host") && !strcontains(aws_instance.node["app-prod-01"].user_data, "software-properties-common")
    error_message = "AWS cloud-init must use native DEB822 ppa:sinfallas/stuff bootstrap without software-properties-common."
  }
}
