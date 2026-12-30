<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# `opentofu/` — Cloud-Only IaC Modules, Backends & OPA Policies (`ADR-0002`, `REQ-027`–`REQ-030`, `REQ-116`)

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](README.es.md)

`blueprints/opentofu/` provides hardened OpenTofu `>= 1.8.0` modules for public cloud (`aws`, `azure`) and `ssh_existing` inventories, paired with native Rego v1 Conftest policies and offline `mock_provider` tests. On-premise Proxmox VE provisioning delegates exclusively to `@sinfallas/mcp-proxmox-rest` per [ADR-0002](../../docs/adr/0002-simplified-hybrid-stack-no-ansible-cloud-tofu.md).

## Modules & State Backends

- `modules/aws/` — Private EC2 instances (IMDSv2 required, encrypted GP3 root & attached stateful EBS volumes with `prevent_destroy`), deny-by-default Security Group, and ordered DEB822 `ppa:sinfallas/stuff` `cloud-init`.
- `modules/azure/` — Private Azure Linux VMs (SSH-only, `noble`/`resolute` Canonical offer mapping, attached private encrypted managed disks with `prevent_destroy`), deny-by-default NSG, resource tags, and ordered DEB822 `cloud-init`.
- `modules/ssh_existing/` & `modules/inventory_output/` — Neutral `hosts_inventory_ini` and `hosts_json` (`2.0.0`) adapters for bare-metal or pre-provisioned Linux nodes.
- `backend-gitlab.tf.template`, `backend-s3.tf.template`, `backend-azurerm.tf.template` — Remote state backend templates (zero hardcoded credentials).

## Policies & Offline Verification

- `policies/no_public_datastores.rego` — Denies public datastore ports (`-1`/`all` or explicit DB ports) and publicly accessible AWS RDS / Azure Flexible Server resources.
- `policies/require_encryption_and_imds.rego` & `policies/block_destructive_stateful.rego` — Enforces encryption, IMDSv2, and blocks accidental stateful database/disk destruction.
- Run `make qa-tofu` inside `sinfallas/base-ops-11x` to verify `tofu fmt`, `tflint`, offline `tofu test`, and `conftest test`.
