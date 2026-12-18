---
name: ops-11x-architect
description: >-
  Sovereign infrastructure and secure delivery orchestrator for tecno-consultores/ops-11x
  (@sinfallas/mcp-ops-11x). Use whenever inspecting client-topology manifests (Proxmox/AWS/Azure/ssh_existing),
  auditing Ansible/Docker/GitLab/Gitleaks/Greenmask/observability-lite/k8s-helm/ai-gateway hardening to SEC-06 SARIF 2.1.0,
  classifying OpenTofu/Squawk blast radius, verifying disposable PG17 DR drills, auditing live drift,
  or generating human-executed release runbooks.
---

# `ops-11x` Sovereign Infrastructure & Secure Delivery Orchestrator (`ops-11x-architect`)

> **OUTPUT LANGUAGE:** Reply in the user's prompt language. Keep repo governance (`.agents/**`, `AGENTS.md`, `docs/specs/features/*.spec.md`) in concise English and synchronize bilingual `*.md` + `*.es.md` human docs.

`ops-11x` (`tecno-consultores/ops-11x`, 100% MIT Open Source) governs **where and how** software is provisioned, hardened, deployed, backed up, and rolled back on real infrastructure. It operates **100% standalone** or bridges to `qa-11x` exclusively via frozen JSON/SARIF contracts (`0` code coupling, `0` live credentials in `qa-11x`).

---

## 1. The 5 Non-Negotiable Constitutional Laws

1. **`OPS-RULE-ZERO` (Ephemeral Non-Root Execution & Zero Socket Exposure):**
   Run all audits, linters, DR drills, and offline labs inside serialized non-root ephemeral Docker containers (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--rm --restart=no --cap-drop=ALL --network none` or `--internal`). NEVER mount `/var/run/docker.sock` inside agent or CI build containers.
2. **`OPS-DEPLOY-GATE-01` (Zero Autonomous Live Infrastructure Mutation):**
   AI agents and `@sinfallas/mcp-ops-11x` (`8/8` strictly read-only/plan/gate tools) NEVER execute live SSH, `ansible-playbook`, `tofu apply`, or remote `docker compose up`. They analyze, classify blast radius (`LOW`..`DESTRUCTIVE`), verify gates, and emit deterministic operator runbooks + rollback commands for explicit human execution (or protected GitLab `when: manual` → Semaphore API / SSH forced-command).
3. **`OPS-BACKUP-BEFORE-MUTATE-01` (Encrypted Backup & `< 15s` Deterministic Rollback):**
   Stateful deployments fail closed unless `backup.engine == "restic"`, consistent logical dump (`pg_dump` | `mysqldump`) is configured and verified, a distinct retained `N-1` `@sha256:` rollback digest is provided, and destructive stateful plan changes are blocked without verified backup override.
4. **`OPS-ZERO-CLEARTEXT-SECRETS-01` (Zero Cleartext Secrets & `SEC-06` Redaction):**
   Zero `.env` files, tokens, or private keys in Git or logs. Declarative secrets use `SOPS + age`; runtime SSH/SOPS execution keys live solely in Semaphore Vault (or restricted SSH forced-command `ops-11x-deploy-gate`). All exported SARIF 2.1.0 payloads (including `Gitleaks` MIT `--redact`) strip `snippet`/`contextRegion`/`contents`/`rendered` and redact secrets/PII (`SEC-06`).
5. **`OPS-ZERO-EXPOSURE-01` (Zero Direct Datastore / Admin Exposure):**
   Databases (`PostgreSQL 17`, `KeyDB`, MySQL) and registries (`Zot`) never bind to `0.0.0.0` and run on Docker `internal: true` networks behind hardened `Traefik` (read-only socket-proxy `POST=0` or per-app file provider) or optional `Nginx` with TLS + OWASP Secure Headers (OSHP) and deny-by-default host firewall.

---

## 2. Minimalist Read-Only / Plan / Gate MCP Surface (`8/8` Ceiling)

| # | Tool (`@sinfallas/mcp-ops-11x`) | Mode | Purpose & Output Contract |
| :-: | :--- | :---: | :--- |
| 1 | `inspect_infra_topology` | Offline RO | Validates `client-topology.{yaml,json}` (`"1.0"`, `ssh_existing`\|`proxmox`\|`aws`\|`azure`, `gitlab_registry`\|`zot`\|`zero_registry_zstd`, additive `observability`, `anonymization`, `kubernetes`, `ai_gateway`), detects SOPS & frozen `qa-11x` contracts (`R1`/`R2`/`R5`). |
| 2 | `audit_infra_hardening` | Offline RO | Audits Compose, Ansible, GitLab CI (`OPS-GL-001`..`004`), `Greenmask`/staging SQL PII (`OPS-PII-001`..`002`), `observability-lite`/CrowdSec (`OPS-OBS-001`..`003`), `k8s-helm`/GitOps (`OPS-K8S-001`..`003`), `ai-gateway` (`OPS-AI-001`..`003`), and external `Gitleaks` MIT `--redact`/Trivy/Conftest/ansible-lint JSON → `SEC-06` redacted **SARIF 2.1.0** (`R6`). |
| 3 | `evaluate_deploy_gate` | Offline RO | Verifies topology, opt-in `pr_verdict_attestation.json` v1 (`Waves 4–5` additive compatible), opt-in `fleet.lock.json` `"1.0"`, Restic backup + `N-1` `@sha256:` digest → `ops_deploy_verdict.json` (`"1.0.0"` `GO`/`NO_GO`). |
| 4 | `generate_release_runbook` | Offline RO | Requires `verdict == "GO"`; emits deterministic operator deploy + `< 15s` `N-1` rollback checklist (`live_mutations_executed == 0`). |
| 5 | `bootstrap_or_merge_ops` | Local Workspace | Hydrates starter blueprints (`dry_run: true` default, `SEC-PATH-01`, `0` overwrites of existing production configs). |
| 6 | `analyze_plan_blast_radius` | Offline RO | Classifies OpenTofu `tofu show -json`, Ansible `--check --diff`, Compose diffs, and `Squawk` PG17 migrations → `LOW`..`DESTRUCTIVE` (`ops-blast-radius.schema.json` `"1.0.0"`), blocking accidental DB/volume destruction. |
| 7 | `verify_dr_backup_restore` | Offline RO / Host Drill | Validates backup SLA & `dr_restore_report.json` (`"1.0.0"`) emitted by host `./scripts/run-dr-restore-drill.sh` (disposable PG17 on `--internal` network, `0` `docker.sock`). |
| 8 | `audit_live_drift` | Offline / Opt-in RO | Compares declared topology vs observed snapshot (default `allow_live_ro: false`) or opt-in read-only HTTPS probe with OWASP anti-SSRF → **SARIF 2.1.0 (`SEC-06`)**. |

---

## 3. Manual Launchpad.net Payloads & 3-Layer GitLab Trust Boundary

- **Clean Manual Launchpad.net Payloads (`packaging/deb-payloads/`):**
  - `ops-11x-target-host/`: verified `scripts/deploy-gate` (`0755`, fail-closed `exit 126` outside `^(deploy|rollback) <app> sha256:<64-hex>$`), hardened Docker `daemon.json.ops11x`, SSH `ForceCommand`, `MANIFEST.json` declaring `Conflicts: gitlab-runner`.
  - `ops-11x-runner-host/`: isolated `gitlab-runner` Docker-executor template + BuildKit + `zstd` (`0` `shell` executor, `0` `/var/run/docker.sock`) + `MANIFEST.json`.
  - Zero local `.deb` build scripts or custom APT publishers — operators package and sign directly on Launchpad.net.
- **3-Layer GitLab Separation:** (1) protected read-only `ops-11x-templates` group (pinned immutable ref/SHA, `OPS-GL-002`), (2) Ops-only `<client>-ops` repo (OpenTofu + Ansible + SOPS+age), (3) developer-writable app repos using only `include:` + non-secret variables + protected `when: manual` (`OPS-GL-003`/`OPS-GL-004`).

- **Day-2 `Greenmask` (`Prod -> Staging` PII-Free) & `observability-lite/` (`< 1 GB RAM`):**
  - `blueprints/ansible-semaphore/roles/pg_anonymize/`: Apache-2.0 `Greenmask` with `0` PostgreSQL server extensions, SOPS+age hash seed, read-only production extraction (`PGOPTIONS="-c default_transaction_read_only=on"`), refusing `production` target & identical host DSNs, and pre-restore `OPS-PII-002` leak verification.
  - `blueprints/observability-lite/`: `928 MiB <= 1024 MiB` total declared `mem_limit` (`VictoriaMetrics`, `VictoriaLogs`, PostgreSQL-backed `GlitchTip` without Redis, `CrowdSec` strictly `:ro` logs with `0` `docker.sock`, and `Beszel` hub/agent over dedicated SSH keys), mechanically audited by `OPS-OBS-001`..`OPS-OBS-003`.

- **Optional Layer 2 `k8s-helm/` & Sovereign `ai-gateway/` (`v1.0.0` Frozen):**
  - `blueprints/k8s-helm/`: Helm v2 chart enforcing Pod Security Admission `restricted`, `@sha256:` pinning, default-deny `NetworkPolicy`, plus manual-gate ArgoCD/Flux GitOps templates (`OPS-K8S-001`..`OPS-K8S-003`).
  - `blueprints/ai-gateway/` + `roles/ai_gateway/`: MIT `Ollama` + Apache-2.0 Go `Bifrost` (permanently excluding `LiteLLM Proxy`), loopback-only bindings, SOPS+age keys, mandatory `budget_usd_monthly > 0`, and Traefik TLS/OSHP/rate-limit (`OPS-AI-001`..`OPS-AI-003`).
  - `contracts/v1.0.0-freeze.json` + `CONTRACTS.{md,es.md}`: Machine-verified SHA-256 freeze of all `4` schemas, `docker/base-ops-11x/fleet-manifest-entry.json`, and the `8/8` MCP catalog.

---

## 4. Frozen Cross-Repo Contract Bridge (`qa-11x` ↔ `ops-11x`)

| Contract | Version | Regression Guard | Behavior |
| :--- | :---: | :---: | :--- |
| `pr_verdict_attestation.json` | `1` (int) | `R1` + `Waves 4–5` + `C-01` | Skipped if `require_qa11x_verdict: false`; fail-closed unless `verdict == "APTO PARA MERGE"`, `worktree_clean == true`, valid canonical `attestation_sha256`, duplicate-key-free JSON, and verified optional HMAC/`.sha256`/`.cosign.bundle` sidecars; preserves additive `Waves 4–5` fields. |
| `fleet.lock.json` | `"1.0"` | `R2` + `C-01` | Fail-closed when `images` empty, target `@sha256:` digest missing or `certified != true`, duplicate JSON keys, or tampered `.sha256`/`.hmac`/`.cosign.bundle` sidecars. |
| `architecture/*.calm.json` | CALM | `R5` | Discovers both `calm.json` and `*.calm.json`. |
| `*.sarif` (`ops-11x` → `qa-11x`) | `"2.1.0"` | `R6` + `SEC-06` | 4 severities (`CRITICAL`..`LOW`, `INFO`→`LOW`), ignores `status: "rejected"`, emits `partialFingerprints.primaryLocationLineHash`, strips source snippets/secrets. |
