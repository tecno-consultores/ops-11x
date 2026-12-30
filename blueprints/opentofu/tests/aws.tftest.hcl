# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-030 / REQ-116: Offline OpenTofu >= 1.8 mock_provider test suite for AWS ($0 offline).

mock_provider "aws" {}

run "aws_unified_inventory_imdsv2_and_volume_attachment" {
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
        ssh_port = 2222
        stateful = true
        roles    = ["target_host", "traefik", "postgres17"]
        spec     = { cpu = 8, ram_mb = 16384, disk_gb = 120, vlan = 30 }
      }
    }
  }

  assert {
    condition     = strcontains(output.hosts_inventory_ini, "[ops11x_targets:children]")
    error_message = "AWS module must emit [ops11x_targets:children] neutral inventory."
  }

  assert {
    condition     = aws_instance.node["app-prod-01"].instance_type == "t3.2xlarge"
    error_message = "AWS 8-vCPU node must map to t3.2xlarge."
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
    condition     = aws_volume_attachment.stateful_data["app-prod-01"].device_name == "/dev/xvdf"
    error_message = "Stateful AWS EBS volume must attach to the EC2 instance."
  }

  assert {
    condition     = strcontains(aws_instance.node["app-prod-01"].user_data, "sinfallas-stuff.sources") && !strcontains(aws_instance.node["app-prod-01"].user_data, "write_files:") && strcontains(aws_instance.node["app-prod-01"].user_data, "myapt midocker ops-11x-target-host")
    error_message = "AWS cloud-init must write sinfallas-stuff.sources inside runcmd after fetching keyring."
  }
}

run "aws_rejects_public_admin_cidr" {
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
    admin_cidr        = "0.0.0.0/0"
    nodes = {
      "app-prod-01" = {
        address  = "10.40.0.10"
        ssh_user = "ubuntu"
        ssh_port = 2222
        stateful = false
        roles    = ["target_host"]
        spec     = { cpu = 2, ram_mb = 4096, disk_gb = 40, vlan = 30 }
      }
    }
  }

  expect_failures = [var.admin_cidr]
}

run "aws_rejects_invalid_ubuntu_codename" {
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
    ubuntu_codename   = "jammy"
    nodes = {
      "app-prod-01" = {
        address  = "10.40.0.10"
        ssh_user = "ubuntu"
        ssh_port = 2222
        stateful = false
        roles    = ["target_host"]
        spec     = { cpu = 2, ram_mb = 4096, disk_gb = 40, vlan = 30 }
      }
    }
  }

  expect_failures = [var.ubuntu_codename]
}

run "aws_rejects_invalid_ppa_key_fingerprint" {
  command = plan

  module {
    source = "../modules/aws"
  }

  variables {
    client              = "acme-aws"
    environment         = "production"
    vpc_id              = "vpc-0123456789abcdef0"
    private_subnet_id   = "subnet-0123456789abcdef0"
    ami_id              = "ami-0123456789abcdef0"
    ssh_key_name        = "ops-11x-admin"
    admin_cidr          = "10.0.0.0/24"
    ppa_key_fingerprint = "invalid-fingerprint"
    nodes = {
      "app-prod-01" = {
        address  = "10.40.0.10"
        ssh_user = "ubuntu"
        ssh_port = 2222
        stateful = false
        roles    = ["target_host"]
        spec     = { cpu = 2, ram_mb = 4096, disk_gb = 40, vlan = 30 }
      }
    }
  }

  expect_failures = [var.ppa_key_fingerprint]
}
