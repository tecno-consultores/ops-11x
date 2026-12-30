---
name: ops-11x-architect
description: >-
  Sovereign infrastructure and secure delivery orchestrator for tecno-consultores/ops-11x v2.1.0
  (@sinfallas/mcp-ops-11x). Use whenever inspecting client-topology manifests (Proxmox via mcp-proxmox-rest / AWS & Azure via OpenTofu / ssh_existing),
  auditing Docker/GitLab/GitHub/Gitleaks/Greenmask/observability-lite/k8s-helm/ai-gateway hardening to SEC-06 SARIF 2.1.0,
  classifying OpenTofu/Squawk blast radius, verifying disposable PG17 DR drills, auditing live drift,
  running read-only post-deploy verify-deploy, or generating human-executed release runbooks.
---

# `ops-11x` Sovereign Infrastructure & Secure Delivery Orchestrator (`ops-11x-architect`)

> **OUTPUT LANGUAGE:** Reply in the user's prompt language. Keep repo governance (`.agents/**`, `AGENTS.md`, `docs/specs/features/*.spec.md`) in concise English and synchronize bilingual `*.md` + `*.es.md` human docs.

`ops-11x` (`tecno-consultores/ops-11x`, 100% MIT Open Source) governs **where and how** software is provisioned, hardened, deployed, backed up, and rolled back on real infrastructure. It operates **100% standalone** or bridges to `qa-11x` exclusively via frozen JSON/SARIF contracts (`0` code coupling, `0` live credentials in `qa-11x`).

---

## 1. The 5 Non-Negotiable Constitutional Laws

1. **`OPS-RULE-ZERO` (Ephemeral Non-Root Execution & Zero Socket Exposure):**
   Run all audits, linters, DR drills, and offline labs inside serialized non-root ephemeral Docker containers (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--rm --restart=no --read-only --cap-drop=ALL --network none` or `--internal`). NEVER mount `/var/run/docker.sock` inside agent or CI build containers.
2. **`OPS-DEPLOY-GATE-01` (Zero Autonomous Live Infrastructure Mutation):**
   AI agents and `@sinfallas/mcp-ops-11x` (`9/9` tools: 8 strictly RO/plan/gate/verify + 1 local scaffold) NEVER execute live SSH, `tofu apply`, or remote `docker compose up`. They analyze, classify blast radius (`LOW`..`DESTRUCTIVE`), verify gates, emit deterministic operator runbooks + rollback commands for explicit human execution (or protected GitLab/GitHub manual jobs → restricted SSH forced-command `ops-11x-deploy-gate` accepting strictly `deploy|rollback|deploy-zstd` via least-privilege `sudoers`), and run closed-loop read-only `verify_live_deployment`.
3. **`OPS-BACKUP-BEFORE-MUTATE-01` (Encrypted Backup & `< 15s` Deterministic Rollback):**
   Stateful deployments fail closed unless `backup.engine == "restic"`, consistent logical dump (`pg_dump` | `mysqldump`) is configured and verified via a fresh schema-valid DR/backup receipt, a distinct retained `N-1` `@sha256:` rollback digest is provided, and destructive stateful plan changes are blocked without verified backup override.
4. **`OPS-ZERO-CLEARTEXT-SECRETS-01` (Zero Cleartext Secrets & `SEC-06` Redaction):**
   Zero `.env` files, tokens, or private keys in Git or logs. Declarative secrets use `SOPS + age` in `<client>-ops`; runtime host secrets live strictly outside Git (`0600` via `ops-11x-host-init` under `/etc/ops-11x/secrets/`) and deploy keys are locked by SSH forced-command `ops-11x-deploy-gate`. All exported SARIF 2.1.0 payloads (including `Gitleaks` MIT `--redact`) strip `snippet`/`contextRegion`/`contents`/`rendered` and redact secrets/PII (`SEC-06`).
5. **`OPS-ZERO-EXPOSURE-01` (Zero Direct Datastore / Admin Exposure):**
   Databases (`PostgreSQL 17`, `KeyDB`, MySQL) and registries (`Zot`) never bind to `0.0.0.0` and run on Docker `internal: true` networks behind hardened `Traefik` (read-only socket-proxy `POST=0` or per-app file provider) or optional `Nginx` with TLS + OWASP Secure Headers (OSHP) and deny-by-default host firewall.

---

## 2. Minimalist Read-Only / Plan / Gate / Verify MCP Surface (`9/9` Ceiling, `v2.1.0`)

| # | Tool (`@sinfallas/mcp-ops-11x`) | Mode | Purpose & Output Contract |
| :-: | :--- | :---: | :--- |
| 1 | `inspect_infra_topology` | Offline RO | Validates `client-topology.{yaml,json}` (`"2.0"` strict hybrid / `"1.0"` compat, `ssh_existing`\|`proxmox`\|`aws`\|`azure`, `gitlab_registry`\|`ghcr`\|`zot`\|`zero_registry_zstd`), emits `provisioner` (`mcp-proxmox-rest` vs `opentofu`), detects SOPS & frozen `qa-11x` contracts (`R1`/`R2`/`R5`). |
| 2 | `audit_infra_hardening` | Offline RO | Audits Compose, Dockerfiles (`OPS-IMG-DOCKERFILE`), GitLab CI (`OPS-GL-001`..`004`), GitHub Actions (`OPS-GH-001`..`004`), `Greenmask`/staging SQL PII (`OPS-PII-001`..`002`), `observability-lite`/CrowdSec (`OPS-OBS-001`..`003`), `k8s-helm`/GitOps (`OPS-K8S-001`..`003`), `ai-gateway` (`OPS-AI-001`..`003`), and external `Gitleaks`/Trivy/Conftest JSON → `SEC-06` redacted **SARIF 2.1.0** (`R6`). |
| 3 | `evaluate_deploy_gate` | Offline RO | Verifies topology, opt-in `pr_verdict_attestation.json` v1, opt-in `fleet.lock.json` `"1.0"`, unified Restic/DR receipt + `N-1` `@sha256:` digest → `ops_deploy_verdict.json` (`"1.0.0"` `GO`/`NO_GO`). |
| 4 | `generate_release_runbook` | Offline RO | Requires `verdict == "GO"`; emits deterministic operator deploy (`ssh_forced_command` default), ordered DEB822 `myapt` setup reference, executable `ops-11x verify-deploy`, and `< 15s` `N-1` rollback checklist (`live_mutations_executed == 0`). |
| 5 | `bootstrap_or_merge_ops` | Local Workspace | Hydrates audit-clean starter blueprints (`--forge gitlab_ci\|github_actions`, `--ci-mode standalone\|include`, `dry_run: true` default, `confirm_local_write: true`, `SEC-PATH-01`, `0` overwrites; omits OpenTofu for Proxmox/ssh_existing). |
| 6 | `analyze_plan_blast_radius` | Offline RO | Classifies Cloud OpenTofu `tofu show -json`, Compose diffs, and `Squawk` PG17 migrations → `LOW`..`DESTRUCTIVE` (`ops-blast-radius.schema.json` `"1.0.0"`), blocking accidental DB/volume destruction. |
| 7 | `verify_dr_backup_restore` | Offline RO / Host Drill | Validates backup SLA & unified `dr_restore_report.json` (`"1.0.0"` with row-content SHA-256) emitted by host `./scripts/run-dr-restore-drill.sh` (disposable `--read-only` PG17 on `--internal` network, `0` `docker.sock`). |
| 8 | `audit_live_drift` | Offline / Opt-in RO | Compares declared topology vs observed snapshot (default `allow_live_ro: false`) or opt-in read-only HTTPS probe with OWASP anti-SSRF + locale-invariant TLS expiry + HTTP status check → **SARIF 2.1.0 (`SEC-06`)**. |
| 9 | `verify_live_deployment` | Offline / Opt-in RO | Stateless-aware closed-loop post-deploy check (`engine.verify_deploy`, frozen `schemas/ops-verify-deploy.schema.json` `"1.0.0"`): container health/digest/`N-1`, HTTP 200 + TLS `>= 14d` + OSHP, zero public DB/admin ports, PBS/Restic receipt → compact JSON (`<= 2 KB`) including inline `markdown_summary` (optional `--markdown-out` CLI file). |

---

## 3. Manual Launchpad.net Payloads & Dual-Forge Trust Boundary

- **Clean Manual Launchpad.net Payloads (`packaging/deb-payloads/`, symmetric `2.1.0-1`):**
  - `ops-11x-target-host/`: unified `/etc/ops-11x/apps.d/<slug>.env` contract (`.conf` fallback), `scripts/deploy-gate` (`0755`, `deploy|rollback|deploy-zstd` + fail-closed `cosign verify-blob` + `logger`/syslog + `LOCK_DIR=/run/ops-11x`), least-privilege `files/90-ops-11x-deploy-gate.sudoers` (`0440`) + `scripts/deploy-gate-exec` (zero `docker` group), `scripts/ops-11x-host-init`, `scripts/ops-11x-restic-backup` (cloud envs + `mysqldump` + `PGPASSFILE` + unified receipt + zero dry-run overwrite), DEP17 `/usr/lib/systemd/system/`, CIS SSH/sysctl drop-ins (`PermitUserRC no`, LXC `-` prefixes), `MANIFEST.json` (`Conflicts: gitlab-runner`).
  - `ops-11x-runner-host/`: 1-LXC LAN Runner Hub (`config.toml.template` Docker executor `CI_SERVER_TOKEN` env + `disable_entrypoint_overwrite = true`, digest-pinned `myoung34/github-runner` Compose template, `ops-11x-runner-register`, `Conflicts: ops-11x-target-host`).
- **Dual-Forge CD (`GitLab CI` + `GitHub Actions`):** Full parity across `blueprints/gitlab-cd-components/` and `blueprints/github-cd-workflows/` (`ops-11x-qa-gate.yml`, `app-repo-consumer.*`, GHCR/GitLab/Zot/zstd, `ubuntu-24.04` & `[self-hosted, <client>-lan]`, `deploy|rollback|deploy-zstd`, 0 self-audit findings).
- **Hybrid Provisioning (`ADR-0002`):** Cloud-only OpenTofu (`aws`, `azure` + `ssh_existing` + `backend-{gitlab,s3,azurerm}.tf.template`, ordered DEB822 `cloud-init`, attached encrypted volumes, Rego v1 policies); on-prem Proxmox delegates to `@sinfallas/mcp-proxmox-rest`. Ansible/Semaphore retired.
- **Day-2 `Greenmask`, `observability-lite/`, `k8s-helm/`, `ai-gateway/` & `v2.1.0` Freeze:**
  - `blueprints/observability-lite/` (`928 MiB`, `0` `docker.sock`, `OPS-OBS-001..003`), `OPS-PII-001..002` Greenmask/SQL leak audit, `blueprints/k8s-helm/` (`v2.1.0` multi-release `_helpers.tpl`, Traefik `Middleware` CRD, `Pod Security restricted`, `OPS-K8S-001..003`), and `blueprints/ai-gateway/` (`Ollama` + `Bifrost` `maximhq/bifrost:v2.9.2`, `OPS-AI-001..003`).
  - `contracts/v2.1.0-freeze.json` (preserving historical `v1.0.0`, `v1.1.0`, and `v2.0.0` freeze snapshots byte-for-byte untouched) + `CONTRACTS.{md,es.md}` pinning all `5` schemas, `fleet-manifest-entry.json`, `ops-11x.calm.json`, and the `9/9` MCP catalog.

---

## 4. Frozen Cross-Repo Contract Bridge (`qa-11x` ↔ `ops-11x`)

| Contract | Version | Regression Guard | Behavior |
| :--- | :---: | :---: | :--- |
| `pr_verdict_attestation.json` | `1` (int) | `R1` + `Waves 4–5` + `C-01` | Skipped if `require_qa11x_verdict: false`; fail-closed unless `verdict == "APTO PARA MERGE"`, `release_gate.decision == "GO"` (if present), `worktree_clean == true`, valid canonical `attestation_sha256`, duplicate-key-free JSON, and verified optional HMAC/`.sha256`/`.cosign.bundle` sidecars. |
| `fleet.lock.json` | `"1.0"` | `R2` + `C-01` | Fail-closed when `images` empty, target `@sha256:` digest missing or `certified != true`, duplicate JSON keys, or tampered `.sha256`/`.hmac`/`.cosign.bundle` sidecars. |
| `architecture/*.calm.json` | CALM | `R5` | Discovers both `calm.json` and `*.calm.json`. |
| `*.sarif` (`ops-11x` → `qa-11x`) | `"2.1.0"` | `R6` + `SEC-06` | 4 severities (`CRITICAL`..`LOW`, `INFO`→`LOW`), suppresses only `status: "accepted"` (`"rejected"` and `"underReview"` remain active), emits `partialFingerprints.primaryLocationLineHash`, strips source snippets/secrets. |
