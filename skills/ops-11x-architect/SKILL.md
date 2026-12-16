---
name: ops-11x-architect
description: >-
  Sovereign infrastructure and secure delivery orchestrator for tecno-consultores/ops-11x
  (@sinfallas/mcp-ops-11x). Use whenever inspecting client-topology manifests, auditing Ansible/Docker/GitLab
  hardening to SEC-06 SARIF 2.1.0, evaluating deployment gates (QA-11X attestation, fleet.lock, Restic backup,
  N-1 @sha256 rollback), packaging reproducible role .deb files, or generating human-executed release runbooks.
---

# `ops-11x` Sovereign Infrastructure & Secure Delivery Orchestrator (`ops-11x-architect`)

> **OUTPUT LANGUAGE:** Reply in the user's prompt language. Keep repo governance (`.agents/**`, `AGENTS.md`, `docs/specs/features/*.spec.md`) in concise English and synchronize bilingual `*.md` + `*.es.md` human docs.

`ops-11x` (`tecno-consultores/ops-11x`, 100% MIT Open Source) governs **where and how** software is provisioned, hardened, deployed, backed up, and rolled back on real infrastructure. It operates **100% standalone** or bridges to `qa-11x` exclusively via frozen JSON/SARIF contracts (`0` code coupling, `0` live credentials in `qa-11x`).

---

## 1. The 5 Non-Negotiable Constitutional Laws

1. **`OPS-RULE-ZERO` (Ephemeral Non-Root Execution & Zero Socket Exposure):**
   Run all audits, linters, `.deb` builds, and offline labs inside serialized non-root ephemeral Docker containers (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--rm --restart=no --cap-drop=ALL --network none`). NEVER mount `/var/run/docker.sock` inside agent or CI build containers.
2. **`OPS-DEPLOY-GATE-01` (Zero Autonomous Live Infrastructure Mutation):**
   AI agents and `@sinfallas/mcp-ops-11x` (`<= 8` strictly read-only/plan/gate tools; `4` in `v0.1.0`) NEVER execute live SSH, `ansible-playbook`, `tofu apply`, or remote `docker compose up`. They analyze, verify gates, and emit deterministic operator runbooks + rollback commands for explicit human execution (or protected GitLab `when: manual` → Semaphore API / SSH forced-command).
3. **`OPS-BACKUP-BEFORE-MUTATE-01` (Encrypted Backup & `< 15s` Deterministic Rollback):**
   Stateful deployments fail closed unless `backup.engine == "restic"`, consistent logical dump (`pg_dump` | `mysqldump`) is configured and verified, and a distinct retained `N-1` `@sha256:` rollback digest is provided.
4. **`OPS-ZERO-CLEARTEXT-SECRETS-01` (Zero Cleartext Secrets & `SEC-06` Redaction):**
   Zero `.env` files, tokens, or private keys in Git or logs. Declarative secrets use `SOPS + age`; runtime SSH/SOPS execution keys live solely in Semaphore Vault (or restricted SSH forced-command `ops-11x-deploy-gate`). All exported SARIF 2.1.0 payloads strip `snippet`/`contextRegion`/`contents`/`rendered` and redact secrets/PII (`SEC-06`).
5. **`OPS-ZERO-EXPOSURE-01` (Zero Direct Datastore / Admin Exposure):**
   Databases (`PostgreSQL 17`, `KeyDB`, MySQL) never bind to `0.0.0.0` and run on Docker `internal: true` networks behind hardened `Traefik` (read-only socket-proxy `POST=0` or per-app file provider) or optional `Nginx` with TLS + OWASP Secure Headers (OSHP) and deny-by-default host firewall.

---

## 2. Minimalist Read-Only MCP Surface (`@sinfallas/mcp-ops-11x`)

Execute the 4-stage offline gate workflow in order before any operator release:

| Step | Tool (`v0.1.0`) | Mode | Purpose & Output Contract |
| :-: | :--- | :---: | :--- |
| 1 | `inspect_infra_topology` | Offline RO | Validates `client-topology.{yaml,json}` (`"1.0"`, `ssh_existing` in `v0.1.0`), detects SOPS & frozen `qa-11x` contracts (`R1`/`R2`/`R5`). |
| 2 | `audit_infra_hardening` | Offline RO | Audits Compose, Ansible, GitLab CI & optional external SARIF/Trivy/Conftest/ansible-lint JSON → `SEC-06` redacted **SARIF 2.1.0** (`R6`). |
| 3 | `evaluate_deploy_gate` | Offline RO | Verifies topology, opt-in `pr_verdict_attestation.json` v1, opt-in `fleet.lock.json` `"1.0"`, Restic backup + `N-1` `@sha256:` digest → `ops_deploy_verdict.json` (`"1.0.0"` `GO`/`NO_GO`). |
| 4 | `generate_release_runbook` | Offline RO | Requires `verdict == "GO"`; emits deterministic operator deploy + `< 15s` `N-1` rollback checklist (`live_mutations_executed == 0`). |

*Deferred to `v0.2.0` (`<= 8` total ceiling):* `bootstrap_or_merge_ops`, `analyze_plan_blast_radius`, `verify_dr_backup_restore`, `audit_live_drift`.

---

## 3. Host Role Matrix & 3-Layer GitLab Trust Boundary

- **3 Reproducible `.deb` Packages (Ubuntu `24.04` + Debian `12`, `packaging/deb/build-deb-offline.sh`):**
  - `ops-11x-deploy-gate` (`Architecture: all`): dedicated user `ops-deploy` + `/usr/local/lib/ops-11x/deploy-gate` (`0755`, fail-closed `exit 126` outside `^(deploy|rollback) <app> sha256:<64-hex>$`).
  - `ops-11x-target-host` (`Depends: ops-11x-deploy-gate`, `Conflicts: gitlab-runner`): hardened Docker daemon (zero TCP listeners), forbids co-located runner on separated prod hosts.
  - `ops-11x-runner-host`: `gitlab-runner` strictly `executor = "docker"` + BuildKit + `zstd` (zero `shell` executor, zero `/var/run/docker.sock`). Single-host fallback installs `ops-11x-runner-host` + `ops-11x-deploy-gate`.
- **3-Layer GitLab Separation:** (1) protected read-only `ops-11x-templates` group, (2) Ops-only `<client>-ops` repo (Ansible + SOPS+age), (3) developer-writable app repos using only `include:` + non-secret variables + protected `when: manual` trigger to Semaphore API (or `ops-11x-deploy-gate`).

---

## 4. Frozen Cross-Repo Contract Bridge (`qa-11x` ↔ `ops-11x`)

| Contract | Version | Regression Guard | Behavior |
| :--- | :---: | :---: | :--- |
| `pr_verdict_attestation.json` | `1` (int) | `R1` (`manifest_sha256: string \| null`) | Skipped if `require_qa11x_verdict: false`; fail-closed unless `verdict` approved (`APTO PARA MERGE` / `CERTIFIED_CLEAN`), `0` blockers, breaker unblocked. |
| `fleet.lock.json` | `"1.0"` | `R2` | Fail-closed when provided and `images` empty or missing target `@sha256:` digest. |
| `architecture/*.calm.json` | CALM | `R5` | Discovers both `calm.json` and `*.calm.json`. |
| `*.sarif` (`ops-11x` → `qa-11x`) | `"2.1.0"` | `R6` + `SEC-06` | 4 severities (`CRITICAL`..`LOW`, `INFO`→`LOW`), ignores `status: "rejected"`, emits `partialFingerprints.primaryLocationLineHash`, strips source snippets/secrets. |
