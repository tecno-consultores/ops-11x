# Feature Spec: Milestone 3 (`v0.3.0`) — `Greenmask` (`Prod -> Staging` PII-Free) & `observability-lite/` (`< 1 GB RAM`)

- **Spec-ID:** SPEC-V030-GREENMASK-OBS-LITE
- **Status:** APPROVED
- **Origin:** FORWARD
- **Scope:** `schemas/`, `blueprints/ansible-semaphore/`, `blueprints/observability-lite/`, `engine/`, `mcp-server/`, `tests/lab/`, `scripts/`, `architecture/`, `skills/`
- **Updated:** 2026-12-16

## 1. Requirements (EARS)

### A. Strictly Additive `client-topology` Schema v1.0 Evolution

- **REQ-047** `[MUST]` (`Event-driven`): WHEN validating a `client-topology` document (`schema_version == "1.0"`), THE SYSTEM SHALL accept optional additive root objects `observability` (`enabled` boolean, `metrics` enum `["victoriametrics", "none"]`, `logs` enum `["victorialogs", "none"]`, `errors` enum `["glitchtip", "none"]`, `ips` enum `["crowdsec", "none"]`, `hosts` enum `["beszel", "none"]`, `ram_budget_mb` integer in `256..1024`) and `anonymization` (`engine` constant `"greenmask"`, `sops_seed_encrypted` constant `true`, `subset_enabled` boolean, `target_environment` enum `["staging", "development", "lab"]`), PLUS additive node role `"observability"`, WHILE preserving 100% backward compatibility with `v0.1.0` and `v0.2.0` topologies and rejecting `anonymization.target_environment == "production"`, `ram_budget_mb > 1024`, or unknown fields fail-closed with exit code `!= 0`.

### B. `Greenmask` (`Prod -> Staging` PII-Free Anonymization, Zero PG Extensions)

- **REQ-048** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL provide Ansible/Semaphore role `blueprints/ansible-semaphore/roles/pg_anonymize/` (wired conditionally in `blueprints/ansible-semaphore/site.yml`) shipping declarative `templates/greenmask.yaml.j2` configuring Apache-2.0 `Greenmask` deterministic HMAC/hash PII transformers (email, national/tax ID, full name, phone, address, IP) and referentially intact table subsetting (`subset_conds`) with `0` PostgreSQL server extensions required (compatible with Proxmox PG17, Docker PG17, AWS RDS, and Azure Flexible Server) and `0` cleartext hash seeds or database credentials committed in Git.
- **REQ-049** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL provide manual Semaphore trigger template `blueprints/ansible-semaphore/roles/pg_anonymize/templates/greenmask-prod-to-staging.sh.j2` (ShellCheck `-x` clean once rendered, `no_log: true` on SOPS secret installation) executing strictly read-only against production (`PGOPTIONS="-c default_transaction_read_only=on"`), loading the hash seed exclusively from a SOPS+age runtime file, refusing `staging` target host equals `production` host (`OPS-DEPLOY-GATE-01`), running PII-leak verification before staging restore, and cleaning temporary dumps via `trap EXIT`.

### C. Hardened `observability-lite/` Stack (`< 1 GB RAM`, Zero `docker.sock`) & Day-2 Host Roles

- **REQ-050** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL provide `blueprints/observability-lite/docker-compose.obs.yml` deploying all five MIT/Apache-2.0 Day-2 services (`victoriametrics`, `victorialogs`, `glitchtip` using PostgreSQL without Redis, `crowdsec`, and `beszel-hub`) pinned by `@sha256:` digests, non-root `user:`, `read_only: true`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, `tmpfs` (`noexec,nosuid,nodev`), Docker `internal: true` networking, `0` `/var/run/docker.sock` mounts, `0` direct `0.0.0.0` admin/metrics bindings, and explicit per-service `mem_limit` values whose total sum is strictly `<= 1024 MiB` (`928 MiB` target: `128m + 128m + 384m + 192m + 96m`), accompanied by `crowdsec-acquis.yaml` (read-only log acquisition only, `0` `source: docker`), `prometheus-scrape.yml.template`, and `README.md` documenting `SENTRY_DSN` for `GlitchTip` and `/metrics` scraping.
- **REQ-051** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL provide Ansible/Semaphore role `blueprints/ansible-semaphore/roles/crowdsec_traefik/` (wired conditionally in `site.yml`) configuring `CrowdSec` + Traefik bouncer on `target_host` nodes mounting exclusively `/var/log/traefik/access.log:ro` and `/var/log/auth.log:ro` over an internal Docker network with `0` `/var/run/docker.sock` mounts (`OPS-RULE-ZERO`).
- **REQ-052** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL provide Ansible/Semaphore role `blueprints/ansible-semaphore/roles/beszel_agent/` (wired conditionally in `site.yml`) provisioning a hardened non-root `Beszel` host telemetry agent communicating strictly via a dedicated SSH public key with `0` public metrics ports exposed on `0.0.0.0` (`OPS-ZERO-EXPOSURE-01`).

### D. Pure Python 3.15 Stdlib `OPS-PII-*` & `OPS-OBS-*` Auditors (`engine/`)

- **REQ-053** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL implement `engine/_pii_guard.py`, `engine/_obs_rules.py`, and all `v0.3.0` updates to `engine/_topology_schema.py`, `engine/inspect_topology.py`, and `engine/audit_hardening.py` using exclusively the Python 3.15 standard library (`dependencies = []`), passing `mypy --strict`, Radon cyclomatic complexity `CC <= 5`, Radon maintainability index Grade `A`, Bandit `0` findings, `>= 95%` branch coverage, and `mutmut` `MSI >= 80%`.
- **REQ-054** `[MUST]` (`Unwanted`): IF a `greenmask.{yml,yaml}` file contains cleartext hash seeds/salts or raw production DSN passwords outside `ENC[AES256_GCM,...]` or `${...}` placeholders, OR IF a staging SQL seed fixture contains unmasked PII patterns (non-synthetic emails outside `*.example`/`*.invalid`/`*.test`, SSN/national-ID patterns, or Luhn-valid payment card numbers) THEN THE SYSTEM SHALL emit `OPS-PII-001` or `OPS-PII-002` in valid **SARIF 2.1.0 (`R6` + `SEC-06` redacted)** with exit code `!= 0` and `0` raw PII or secret values echoed in diagnostic messages.
- **REQ-055** `[MUST]` (`Unwanted`): IF an `observability-lite` Compose manifest or `crowdsec` acquisition config mounts `/var/run/docker.sock` or declares `source: docker`, omits `mem_limit` on observability services or exceeds `1024 MiB` total declared `mem_limit`, or binds `0.0.0.0` on observability ports `8428`, `9428`, `8000`, `8080`, or `8090` THEN THE SYSTEM SHALL emit `OPS-OBS-001`, `OPS-OBS-002`, or `OPS-OBS-003` in valid **SARIF 2.1.0 (`R6` + `SEC-06` redacted)** with exit code `!= 0`.

### E. Preserved `8/8` MCP Ceiling, Expanded Offline Lab, CALM & Bilingual Governance

- **REQ-056** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL preserve the ratified ceiling of **exactly 8 tools** in `@sinfallas/mcp-ops-11x` (`0` new MCP tools added), verifying via real MCP SDK `InMemoryTransport` tests (`>= 95%` line/function coverage) that `inspect_infra_topology` surfaces additive `observability` and `anonymization` summaries and `audit_infra_hardening` emits `OPS-PII-*` and `OPS-OBS-*` findings in `SEC-06`-redacted SARIF 2.1.0.
- **REQ-057** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL extend `tests/lab/` and `scripts/run-ops-lab.sh` with offline Milestone 3 fixtures (`tests/lab/nominal-observability-greenmask/` passing with `0` blocking findings, plus degraded fixtures triggering `OPS-PII-001`, `OPS-PII-002`, `OPS-OBS-001`, `OPS-OBS-002`, and `OPS-OBS-003` with `0` raw PII leaked in SARIF) passing under `QA_MAX_CONCURRENT_CONTAINERS=1`, Docker `--internal` network, `0` `/var/run/docker.sock` mounts, and `0` Trivy HIGH/CRITICAL IaC findings on `blueprints/observability-lite/`.
- **REQ-058** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL update `architecture/ops-11x.calm.json` (adding `observability-lite-stack` and `greenmask-anonymizer` nodes, relationships, and controls passing `validate_calm_architecture`), `skills/ops-11x-architect/SKILL.md`, `Makefile` (`qa-spec` validating `v010` + `v020` + `v030`), and bilingual documentation (`README.{md,es.md}`, `TESTING.{md,es.md}`, `ROADMAP.{md,es.md}`, `CHANGELOG.{md,es.md}`) in strict 1:1 EN/ES parity.

## 2. Out of Scope (Anti-YAGNI)

The following capabilities remain explicitly excluded from Milestone 3 (`v0.3.0`) and deferred to Milestone 4 (`v0.4.0`–`v1.0.0`) or permanently forbidden:

- Optional Layer 2 Kubernetes/Helm blueprints (`k8s-helm/`, `kubeconform`, `helm unittest`, ArgoCD/Flux GitOps) (`v0.4.0`–`v1.0.0`).
- Opt-in sovereign LLM/MCP gateway (`blueprints/ai-gateway/` with `Ollama` + `Bifrost`) (`v0.4.0`–`v1.0.0`).
- Registration of `sinfallas/base-ops-11x` inside sibling repository `qa-11x-fleet-sync` (`v0.4.0`–`v1.0.0`; sibling repos remain strictly read-only).
- Heavy observability stacks (`ELK`, classic `Prometheus` + `Grafana` + `Loki`, self-hosted `Sentry`) exceeding the `< 1 GB RAM` Proxmox LXC budget, legacy `fail2ban`, `pg_anon` as default (requires PG server extension), `LiteLLM Proxy`, and `TruffleHog`.
- Expanding `@sinfallas/mcp-ops-11x` beyond the ratified `8/8` tool ceiling or adding any tool that mutates live infrastructure (`OPS-DEPLOY-GATE-01`).

## 3. Contracts & Behavioral Invariants

- **Additive Schema Stability:** `schemas/client-topology.schema.json` remains `schema_version: "1.0"`. Both `observability` and `anonymization` are optional; all `v0.1.0` and `v0.2.0` topologies remain 100% valid with zero breaking changes.
- **RAM Budget Determinism:** `blueprints/observability-lite/docker-compose.obs.yml` declares explicit `mem_limit` on all 5 services summing to `928 MiB <= 1024 MiB`, mechanically audited by `OPS-OBS-002`.
- **Zero `docker.sock` in CrowdSec:** Both `blueprints/observability-lite/docker-compose.obs.yml` and `blueprints/ansible-semaphore/roles/crowdsec_traefik/` mount only read-only log files (`:ro`), never `/var/run/docker.sock`, mechanically audited by `OPS-OBS-001`.
- **Zero PII Leakage (`SEC-06`):** `OPS-PII-002` detects real email, SSN/national-ID, and Luhn-valid card patterns in staging SQL seed fixtures and reports only file URI, line number, and rule ID — NEVER echoing raw PII into SARIF output.

## 4. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-047 | MUST | PASS | `schemas/client-topology.schema.json:L133`, `engine/_topology_m3.py:L47`, `engine/inspect_topology.py:L118` | `tests/engine/test_m3_greenmask_and_obs.unit.py:L100`, `tests/engine/test_m3_greenmask_and_obs.unit.py:L196` | Additive observability & anonymization schema |
| REQ-048 | MUST | PASS | `blueprints/ansible-semaphore/roles/pg_anonymize/templates/greenmask.yaml.j2:L1`, `blueprints/ansible-semaphore/site.yml:L27` | `tests/engine/test_m3_greenmask_and_obs.unit.py:L206` | Greenmask pg_anonymize Ansible role (0 PG ext) |
| REQ-049 | MUST | PASS | `blueprints/ansible-semaphore/roles/pg_anonymize/templates/greenmask-prod-to-staging.sh.j2:L1`, `blueprints/ansible-semaphore/roles/pg_anonymize/tasks/main.yml:L25` | `tests/engine/test_m3_greenmask_and_obs.unit.py:L206` | Manual RO prod-to-staging Greenmask script |
| REQ-050 | MUST | PASS | `blueprints/observability-lite/docker-compose.obs.yml:L1`, `blueprints/observability-lite/crowdsec-acquis.yaml:L1` | `tests/engine/test_m3_greenmask_and_obs.unit.py:L241` | observability-lite Compose <= 928 MiB & 0 sock |
| REQ-051 | MUST | PASS | `blueprints/ansible-semaphore/roles/crowdsec_traefik/templates/crowdsec-traefik-compose.yml.j2:L1`, `blueprints/ansible-semaphore/site.yml:L29` | `tests/engine/test_m3_greenmask_and_obs.unit.py:L241` | crowdsec_traefik Ansible role (:ro logs only) |
| REQ-052 | MUST | PASS | `blueprints/ansible-semaphore/roles/beszel_agent/templates/beszel-agent-compose.yml.j2:L1`, `blueprints/ansible-semaphore/site.yml:L31` | `tests/engine/test_m3_greenmask_and_obs.unit.py:L241` | beszel_agent Ansible role (SSH-only telemetry) |
| REQ-053 | MUST | PASS | `engine/_pii_guard.py:L1`, `engine/_obs_rules.py:L1`, `engine/_obs_ports.py:L1`, `engine/_topology_m3.py:L1`, `engine/audit_hardening.py:L197` | `tests/engine/test_m3_greenmask_and_obs.unit.py:L298` | Pure Python 3.15 stdlib quality bar (CC <= 5, MSI 81.5%) |
| REQ-054 | MUST | PASS | `engine/_pii_guard.py:L182`, `engine/_pii_guard.py:L279` | `tests/engine/test_m3_greenmask_and_obs.unit.py:L298`, `tests/engine/test_m3_greenmask_and_obs.unit.py:L362`, `tests/engine/test_m3_greenmask_and_obs.unit.py:L554` | OPS-PII-001 & OPS-PII-002 SARIF SEC-06 guard |
| REQ-055 | MUST | PASS | `engine/_obs_rules.py:L289`, `engine/_obs_rules.py:L370`, `engine/_obs_ports.py:L113` | `tests/engine/test_m3_greenmask_and_obs.unit.py:L402`, `tests/engine/test_m3_greenmask_and_obs.unit.py:L554` | OPS-OBS-001..003 CrowdSec/RAM/exposure checks |
| REQ-056 | MUST | PASS | `mcp-server/src/server.ts:L10`, `mcp-server/src/server.ts:L361` | `mcp-server/tests/mcp-server.test.ts:L498` | Preserve exact 8/8 MCP ceiling on InMemory |
| REQ-057 | MUST | PASS | `tests/lab/nominal-observability-greenmask/client-topology.yaml:L1`, `scripts/run-ops-lab.sh:L207` | `tests/engine/test_m3_greenmask_and_obs.unit.py:L525` | Expanded M3 offline lab & 0 Trivy IaC findings |
| REQ-058 | MUST | PASS | `architecture/ops-11x.calm.json:L79`, `skills/ops-11x-architect/SKILL.md:L1`, `Makefile:L92` | `tests/engine/test_m3_greenmask_and_obs.unit.py:L525` | CALM update, skill, Makefile & 1:1 EN/ES docs |
