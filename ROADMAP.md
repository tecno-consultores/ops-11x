<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🗺️ Living Roadmap — `ops-11x`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](ROADMAP.es.md)

**Policy:** Living Roadmap Pattern A (mechanically verified by `verify_roadmap_consistency.py`).

## 📊 Milestones Summary

| Milestone | Name | Specification / Blueprint | Status | Progress |
| :--- | :--- | :--- | :---: | :---: |
| **Milestone 2** | `v0.2.0` — Unified OpenTofu (`Proxmox`/`AWS`/`Azure`), `Zot` & DR Drill | [ops-11x-blueprint.md](docs/architecture/ops-11x-blueprint.md) | ⏳ Pending | 0% |
| **Milestone 3** | `v0.4.0–v1.0.0` — Cloud-Native Layer, Fleet Sync & `v1.0.0` Freeze | [ops-11x-blueprint.md](docs/architecture/ops-11x-blueprint.md) | ⏳ Pending | 0% |

---

## ⏳ Milestone 2: `v0.2.0` — Unified OpenTofu (`Proxmox`/`AWS`/`Azure`), `Zot` & DR Drill

- [ ] Implement unified OpenTofu modules (`Proxmox bpg/proxmox` + `cloud-init`, `AWS`, `Azure`) with GitLab Managed Terraform State and offline `tofu test` (`mock_provider`).
- [ ] Implement `analyze_plan_blast_radius` (`engine/analyze_plan.py` + MCP tool) blocking accidental database/volume destruction.
- [ ] Implement Ansible role for `Zot` lightweight OCI registry (`Profile B`, air-gapped environments).
- [ ] Implement `bootstrap_or_merge_ops`, `verify_dr_backup_restore` (automated ephemeral Docker DB restore drill), and `audit_live_drift` (opt-in read-only SARIF 2.1.0).
- [ ] Add Launchpad PPA / static APT / GitLab Package Registry publishing workflow for reproducible `.deb` artifacts.

## ⏳ Milestone 3: `v0.4.0–v1.0.0` — Cloud-Native Layer, Fleet Sync & `v1.0.0` Freeze

- [ ] Implement optional Layer 2 `k8s-helm/` blueprints (`kubeconform`, `helm unittest`, Pod Security `restricted`, ArgoCD/Flux GitOps).
- [ ] Register `sinfallas/base-ops-11x` in `qa-11x-fleet-sync` with `@sha256:` pinned digest rotation.
- [ ] Publish bilingual integration guide and freeze `v1.0.0` schemas and MCP tool contracts (`<= 8` RO tools).
