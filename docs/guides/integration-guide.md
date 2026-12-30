<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 📘 Sovereign Operations & `qa-11x` Integration Guide (`v2.1.0`)

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](integration-guide.es.md)

This guide walks platform engineers through operating `tecno-consultores/ops-11x` (`v2.1.0`) standalone or bridged to `qa-11x` via frozen JSON/SARIF contracts (`0` code coupling, `0` live credentials inside `qa-11x` or AI agents).

---

## 1. Quickstart: Standalone vs. `qa-11x` Bridged Mode

| Mode | Configuration in `client-topology.yaml` | Required Inputs |
| :--- | :--- | :--- |
| **Standalone (`ops-11x` only)** | `artifact_delivery.require_qa11x_verdict: false` | Valid topology (`schema_version: "2.0"`), `@sha256:` digest, Restic backup policy + fresh DR/backup receipt + `N-1` rollback digest (when stateful). |
| **Bridged (`qa-11x` ↔ `ops-11x`)** | `artifact_delivery.require_qa11x_verdict: true` | Same as above + canonical `.agents/artifacts/pr_verdict_attestation.json` (`v1`, `APTO PARA MERGE`, `worktree_clean: true`, `attestation_sha256`, `.hmac`/`.cosign.bundle`) + optional certified `dist/fleet.lock.json` (`"1.0"`, `certified: true`). |

1. **Bootstrap a new `<client>-ops` workspace (dry-run by default):**
   ```bash
   ops-11x bootstrap --target /path/to/client-ops --client acme-corp --provider ssh_existing --profile ghcr --forge github_actions
   ```
   Pass `--apply` only after inspecting the planned file list; existing production manifests are never overwritten.
2. **Audit hardening offline (`SEC-06` redacted SARIF 2.1.0):**
   ```bash
   ops-11x audit --workspace /path/to/client-ops --output .agents/.cache/sarif/ops-11x.sarif --json
   ```
3. **Evaluate deploy gate, generate human runbook, and verify post-deploy (`0` live mutations):**
   ```bash
   ops-11x gate --topology client-topology.yaml --target-app app --image-digest sha256:... --rollback-digest sha256:... --backup-verified --dr-receipt dr_restore_report.json --json > verdict.json
   ops-11x runbook --topology client-topology.yaml --verdict verdict.json
   ops-11x verify-deploy --topology client-topology.yaml --app app --expected-digest sha256:... --observed-file observed.json --backup-evidence dr_restore_report.json --json
   ```

---

## 2. Hybrid Provisioning (`AWS`, `Azure`, `ssh_existing` + Proxmox via `mcp-proxmox-rest`)

Per [ADR-0002](../adr/0002-simplified-hybrid-stack-no-ansible-cloud-tofu.md), OpenTofu modules under `blueprints/opentofu/modules/` (`aws`, `azure`, `ssh_existing`) consume the identical logical `client-topology.yaml` node contract and emit neutral `hosts_inventory_ini` / `hosts_json` outputs (zero Ansible/Semaphore), while on-prem Proxmox VE delegates exclusively to `@sinfallas/mcp-proxmox-rest`:
- **State Backends:** Copy `backend-gitlab.tf.template` (GitLab HTTP), `backend-s3.tf.template` (AWS S3 OIDC + native lockfile), or `backend-azurerm.tf.template` (Azure Blob OIDC).
- **OPA/Conftest Gate:** Enforce `blueprints/opentofu/policies/*.rego` (`no_public_datastores`, `require_encryption_and_imds`, `block_destructive_stateful`) before `tofu apply`.
- **Blast-Radius Classification:** Run `ops-11x blast-radius --plan tfplan.json --json` (also accepts Compose diffs and `Squawk` PG17 migration reports).

---

## 3. Manual Launchpad.net `.deb` Payloads (`2.1.0-1`) & Dual-Forge Trust Boundary

- Install pre-built `.deb` packages (`2.1.0-1`) on **Ubuntu 24.04 LTS (`noble`)** and **Ubuntu 26.04 LTS (`resolute`)** via the official Launchpad PPA (`ppa:sinfallas/stuff`) using native **DEB822** (`/etc/apt/sources.list.d/sinfallas-stuff.sources` + `/etc/apt/keyrings/sinfallas-stuff.asc`, zero `software-properties-common`) → `apt-get install -y myapt midocker ops-11x-target-host` (or `ops-11x-runner-host` for a 1-LXC dual-forge LAN Runner Hub), or assemble manually for Debian 12 from each directory's `MANIFEST.json`.
- Enforce dual-forge manual deployment gates: GitLab CI (`standalone` or 3-layer `include:` with protected `when: manual`, `OPS-GL-001..004`) and GitHub Actions (`blueprints/github-cd-workflows/` with SHA-40 pinned actions, `OPS-GH-001..004`, and `environment: production`) targeting restricted SSH forced-command `ops-11x-deploy-gate` (`deploy|rollback|deploy-zstd` via least-privilege `sudoers` `deploy-gate-exec`), followed by read-only `ops-11x verify-deploy`.

---

## 4. Day-2 Operations (`Greenmask`, `observability-lite/`, DR Drills)

- **PII-Free Staging (`Greenmask`):** Run operator-triggered Greenmask read-only against production (`PGOPTIONS="-c default_transaction_read_only=on"`), load hash seeds from `SOPS + age`, verify `0` unmasked PII via `OPS-PII-002`, and refuse identical prod/staging hosts or IPs.
- **Sub-1 GB RAM Telemetry (`observability-lite/`):** Deploy `blueprints/observability-lite/docker-compose.obs.yml` (`928 MiB <= 1024 MiB`: `VictoriaMetrics`, `VictoriaLogs`, PostgreSQL-backed `GlitchTip`, `CrowdSec` strictly `:ro` parent log dirs with `0` `docker.sock`, `Beszel`). Point apps at `SENTRY_DSN` for GlitchTip and internal `/metrics` for VictoriaMetrics.
- **Weekly DR Drill:** Run `./scripts/run-dr-restore-drill.sh --output dr_restore_report.json` (serialized non-root `--read-only` PG17 over Docker `--internal` network with row-content SHA-256 hashing) and feed the unified receipt directly into `dr-verify`, `gate --dr-receipt`, and `verify-deploy --backup-evidence`.

---

## 5. Optional Layer 2: `k8s-helm/` & Sovereign `ai-gateway/` (`Ollama` + `Bifrost`)

- **Kubernetes / Helm (`blueprints/k8s-helm/`, `v2.1.0`):** Deploy multi-release `charts/ops11x-app/` with Pod Security Admission `restricted`, lowercase `@sha256:` image pinning, real Traefik OSHP `Middleware` CRD, and default-deny `NetworkPolicy`; promote production manually via `gitops/argocd-application.yaml` or `gitops/flux-helmrelease.yaml` (`OPS-K8S-001`..`003`).
- **Sovereign AI Gateway (`blueprints/ai-gateway/`):** Deploy MIT `Ollama` + Apache-2.0 Go `maximhq/bifrost:v2.9.2` behind Traefik TLS/OSHP/rate-limit with `env.VAR` secrets, `governance.budgets` caps, and `/metrics` scraping (`OPS-AI-001`..`003`; `LiteLLM Proxy` is permanently forbidden). Point `qa-11x` `ai-evals/` at `OLLAMA_BASE_URL` / `BIFROST_BASE_URL`.

---

## 6. Fleet-Sync Registration (`sinfallas/base-ops-11x`)

Register `sinfallas/base-ops-11x` inside `qa-11x-fleet-sync` by merging [docker/base-ops-11x/fleet-manifest-entry.json](../../docker/base-ops-11x/fleet-manifest-entry.json) into `fleet-manifest.json` and running `fleet-sync rotate` → `export-lock` to pin multi-arch (`linux/amd64`, `linux/arm64`) `@sha256:` digests.
