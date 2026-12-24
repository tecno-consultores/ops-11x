<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 0002. Simplified Hybrid Delivery Stack: Cloud-Only OpenTofu, No Ansible/Semaphore, Hardened `.deb` Roles, Dual-Forge CD & `verify-deploy`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](0002-simplified-hybrid-stack-no-ansible-cloud-tofu.es.md)

- **Date:** 2026-12-24
- **Status:** Accepted
- **Deciders:** Tecno Consultores (Wave 3 Architecture Ratification `SPEC-V200-SIMPLIFIED-HYBRID-STACK`)

## Context

`ops-11x` `v1.x` bundled OpenTofu for Proxmox (`bpg/proxmox`), Ansible/Semaphore playbooks and 10+ roles, and GitLab-only CD blueprints. In practice, operating both on-premise Proxmox VE/PBS clusters and public cloud (AWS/Azure) with AI coding agents + human operators revealed three sources of operational friction:

1. **No official Proxmox OpenTofu provider:** `bpg/proxmox` required SSH/root workarounds and diverged from our REST-only `PVEAPIToken` governance in `@sinfallas/mcp-proxmox-rest`.
2. **Duplicate Linux configuration layer:** Maintaining Ansible/Semaphore roles alongside versioned `.deb` packages (`ppa:sinfallas/stuff`: `myapt`, `midocker`, `ops-11x-target-host`, `ops-11x-runner-host`) inflated `sinfallas/base-ops-11x` (`ansible-core`, `ansible-lint`, collections, 510-line `uv.lock`) and added an extra control-plane service (Semaphore) that small and mid-size clients rarely needed.
3. **Single-forge CD and missing closed-loop verification:** Client repositories also target GitHub Actions and external GitLab instances without an internal `ops-11x-templates` mirror, and operators needed a deterministic read-only post-deploy verifier (`ops-11x verify-deploy`) to close the loop after SSH forced-command rollout.

## Alternatives Considered

1. **Keep Ansible/Semaphore and `bpg/proxmox` alongside `.deb` packages:** Rejected. Doubles maintenance burden, preserves CVE/image bloat in `sinfallas/base-ops-11x`, and splits Proxmox governance across two incompatible surfaces.
2. **Create new `.deb` packages (`ops-11x-hardening`, `ops-11x-github-runner`) or embed SSH/`tofu apply` inside `@sinfallas/mcp-ops-11x`:** Rejected. Creating additional Launchpad recipes violates package minimalism; embedding live SSH or `tofu apply` inside `@sinfallas/mcp-ops-11x` violates `OPS-DEPLOY-GATE-01` and `OPS-RULE-ZERO`.
3. **Simplified Hybrid Stack (`v2.0.0`, Chosen):** Strict separation of concerns across cloud IaC, Proxmox REST MCP, versioned `.deb` host roles, dual-forge CD, and read-only verification.

## Decision

1. **Hybrid Provisioning Boundary (`REQ-095`):**
   - Retain OpenTofu strictly for public clouds with official providers (`aws`, `azure`, plus `ssh_existing`, `inventory_output`, and OPA Rego policies) paired with native **DEB822 `cloud-init`** (`ppa:sinfallas/stuff` via `/etc/apt/sources.list.d/sinfallas-stuff.sources`, zero `software-properties-common`, zero `gnupg`) installing `myapt`, `midocker`, and `ops-11x-target-host`.
   - Remove `blueprints/opentofu/modules/proxmox/` (`bpg/proxmox`). Proxmox VE guest provisioning and PBS backup verification belong exclusively to **`@sinfallas/mcp-proxmox-rest` (`v2.2.0`)**.
2. **Remove Ansible & Semaphore (`REQ-096`):**
   - Retire `blueprints/ansible-semaphore/` and `blueprints/gitlab-cd-components/deploy-semaphore-manual.yml`.
   - Remove `ansible-core`, `ansible-lint`, `community.general`, and `community.docker` from `docker/base-ops-11x/Dockerfile`, `pyproject.toml`, `uv.lock`, and `fleet-manifest-entry.json` (reducing embedded binaries from 15 to 13).
3. **Expand Strictly the 2 Existing `.deb` Packages (`REQ-097`, `REQ-098`, `REQ-104`):**
   - `ops-11x-target-host` (`2.0.0-1`, preserving `Conflicts: gitlab-runner` and `ops-11x-deploy-gate`): absorbs CIS SSH (`10-ops-11x-cis.conf`) and sysctl (`99-ops-11x-cis.conf`) drop-ins, `ops11x_data_internal` Docker network bootstrap, optional `restic` backup timer/wrapper, idempotent `/usr/bin/ops-11x-host-init` (`init-app`), and an optional containerized single-host runner fallback template.
   - `ops-11x-runner-host` (`2.0.0-1`): standardizes the **1-LXC LAN Runner Hub** (outbound HTTPS `443` only, zero inbound firewall ports) for both GitLab Runner (`--token glrt-...`, Docker executor only) and GitHub Actions Runner (`github-runner.compose.yml.template` + `systemd` unit).
4. **Dual-Forge CD & Self-Contained Bootstrap (`REQ-099`, `REQ-100`):**
   - Ship `blueprints/github-cd-workflows/` (GHCR, Zot, `.tar.zst`, and SHA-pinned `deploy-ssh-forced-command.yml` for `ubuntu-latest` and `[self-hosted, <client>-lan]`).
   - Default `deploy_trigger.mode` to `"ssh_forced_command"` and add `--forge gitlab_ci|github_actions` + `--ci-mode standalone|include` (default `standalone`) to `ops-11x bootstrap`.
5. **Closed-Loop Post-Deploy Verification (`REQ-101`, `REQ-102`):**
   - Add pure-stdlib read-only `ops-11x verify-deploy` and read-only MCP facade `verify_live_deployment` (`MAX_ALLOWED_MCP_TOOLS: 8 -> 9`), preserving zero embedded SSH and zero `tofu apply`.

## Consequences

- **Positive:** Smaller, faster `sinfallas/base-ops-11x` image with drastically reduced Python dependency surface; zero Ansible/Semaphore runtime overhead; unified Launchpad `.deb` baseline across Ubuntu 24.04/26.04; full parity for GitLab CI and GitHub Actions; deterministic closed-loop verification receipts for AI agents and operators.
- **Trade-offs:** Breaking `v2.0.0` removal of `blueprints/ansible-semaphore/` and `blueprints/opentofu/modules/proxmox/` (mitigated by preserving `contracts/v1.0.0-freeze.json`, `contracts/v1.1.0-freeze.json`, backward-compatible schema `"1.0"`/`"2.0"` support, and historical `analyze_plan` parsing).
