<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🗺️ Living Roadmap — `ops-11x`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](ROADMAP.es.md)

**Policy:** Living Roadmap Pattern A (mechanically verified by `verify_roadmap_consistency.py`).

## 📊 Milestones Summary

| Milestone | Name | Specification / Blueprint | Status | Progress |
| :--- | :--- | :--- | :---: | :---: |
| **Milestone 0** | Foundation, QA-11X Enterprise Governance & `v0.1.0` Spec | [v010-secure-deploy-and-bootstrap.spec.md](docs/specs/features/v010-secure-deploy-and-bootstrap.spec.md) | 🚧 In Progress | 80% |
| **Milestone 1** | `v0.1.0` — Secure Deploy Core, `.deb`, Ansible, GitLab CD & Base MCP | [v010-secure-deploy-and-bootstrap.spec.md](docs/specs/features/v010-secure-deploy-and-bootstrap.spec.md) | ⏳ Pending | 0% |
| **Milestone 2** | `v0.2.0` — Unified OpenTofu (`Proxmox`/`AWS`/`Azure`), `Zot` & DR Drill | [ops-11x-blueprint.md](docs/architecture/ops-11x-blueprint.md) | ⏳ Pending | 0% |
| **Milestone 3** | `v0.4.0–v1.0.0` — Cloud-Native Layer, Fleet Sync & `v1.0.0` Freeze | [ops-11x-blueprint.md](docs/architecture/ops-11x-blueprint.md) | ⏳ Pending | 0% |

---

## 🚧 Milestone 0: Foundation, QA-11X Enterprise Governance & `v0.1.0` Spec

- [x] Initialize QA-11X Enterprise governance (`.qa-11x.json` v3, `AGENTS.md` with 5 constitutional laws, `.gitignore`, `.agents/boundaries.json`, `architecture/ops-11x.calm.json`, `ADR-0001`, `.github/CODEOWNERS`).
- [x] Author 1:1 bilingual repository documentation (`README`, `ROADMAP`, `CHANGELOG`, `TESTING`, `SECURITY`, `CONTRIBUTING`, `CODE_OF_CONDUCT`).
- [x] Vendor self-contained ratified architecture blueprint (`docs/architecture/ops-11x-blueprint.{md,es.md}`).
- [x] Author Milestone 1 EARS specification (`docs/specs/features/v010-secure-deploy-and-bootstrap.spec.md`, `REQ-001`..`REQ-024`, `Status: DRAFT`).
- [ ] Human review and approval of Milestone 1 EARS specification (`DRAFT` → `APPROVED`).

## ⏳ Milestone 1: `v0.1.0` — Secure Deploy Core, `.deb`, Ansible, GitLab CD & Base MCP

- [ ] Hydrate Rule Zero Docker QA harness (`Makefile`, `docker-compose.qa.yml`, `lefthook.yml`, `.agents/scripts/`, `scripts/`, `docker/base-ops-11x/`).
- [ ] Publish versioned schemas (`schemas/client-topology.schema.json` `"1.0"`, `schemas/ops-deploy-verdict.schema.json` `"1.0.0"`).
- [ ] Build reproducible offline Docker `.deb` packages (`ops-11x-deploy-gate`, `ops-11x-target-host`, `ops-11x-runner-host`) for Ubuntu LTS & Debian Stable with ShellCheck + BATS suites.
- [ ] Implement Ansible/Semaphore roles (`cis_hardening`, `docker_hardened`, `traefik_proxy`, `nginx_proxy`, `restic_backup`, `gitlab_registry`) and hardened `compose-prod/` templates.
- [ ] Implement 3-layer GitLab CD templates (`Profile A` GitLab Registry, `Profile C` BuildKit/`zstd`, `when: manual` → Semaphore API / SSH forced-command, opt-in QA-11X verdict bridge).
- [ ] Implement pure Python 3.15 stdlib `engine/` (`_yaml_lite`, `inspect_topology`, `audit_hardening` SARIF 2.1.0 + `SEC-06`, `deploy_gate`, `runbook_gen`) at `CC <= 5`, `mypy --strict`, `>= 95%` coverage.
- [ ] Implement TypeScript MCP server `@sinfallas/mcp-ops-11x` exposing 4 strictly RO/plan/gate tools (`inspect_infra_topology`, `audit_infra_hardening`, `evaluate_deploy_gate`, `generate_release_runbook`) with `InMemoryTransport` and `QA-CLI-TTY-01` tests.
- [ ] Build offline trimodal lab (`tests/lab/` Virgin/Nominal/Degraded) and validate `qa-11x-hub` dogfooding `ssh_existing` topology & runbook.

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
