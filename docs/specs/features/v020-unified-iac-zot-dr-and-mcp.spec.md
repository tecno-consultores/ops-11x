# Feature Spec: Milestone 2 (`v0.2.0`) — Unified OpenTofu (`Proxmox`/`AWS`/`Azure`), `Zot` Registry, Automated DR Drill, `.deb` Publishing & Full 8-Tool Read-Only MCP

- **Spec-ID:** SPEC-V020-IAC-ZOT-DR
- **Status:** DRAFT
- **Origin:** FORWARD
- **Scope:** `schemas/`, `blueprints/opentofu/`, `blueprints/ansible-semaphore/`, `blueprints/gitlab-cd-components/`, `engine/`, `mcp-server/`, `packaging/deb/`, `scripts/`, `tests/lab/`, `architecture/`, `skills/`
- **Updated:** 2026-12-16

## 1. Requirements (EARS)

### A. Unified Topology Activation & Versioned `v0.2.0` Schemas

- **REQ-025** `[MUST]` (`Event-driven`): WHEN validating a `client-topology` document (`schema_version == "1.0"`), THE SYSTEM SHALL accept all four declared infrastructure providers (`ssh_existing`, `proxmox`, `aws`, `azure`) and all three artifact delivery profiles (`gitlab_registry`, `zot`, `zero_registry_zstd`), requiring `nodes[].spec` (`cpu`, `ram_mb`, `disk_gb`) whenever `provider` is in `{"proxmox", "aws", "azure"}` and requiring `artifact_delivery.registry_host` whenever `artifact_delivery.profile == "zot"`, WHILE rejecting unknown fields or cleartext secret markers (`.env` assignments, `-----BEGIN ... PRIVATE KEY-----`, or unencrypted credentials) fail-closed with exit code `!= 0` (supersedes `SPEC-V010-SECURE-DEPLOY` `REQ-002`).
- **REQ-026** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL publish `schemas/ops-blast-radius.schema.json` (`schema_version` constant `"1.0.0"`, `additionalProperties: false`, `source_format` enum `["opentofu_plan_json", "ansible_check_diff", "compose_config"]`, `risk_level` enum `["LOW", "MEDIUM", "HIGH", "DESTRUCTIVE"]`, `blocked` boolean, `resource_counts`, `destructive_targets[]`, `warnings[]`, `generated_at_utc`) AND `schemas/ops-dr-report.schema.json` (`schema_version` constant `"1.0.0"`, `additionalProperties: false`, `engine` enum `["postgres17", "mysql"]`, `dump_sha256`, `source_dataset_sha256`, `restored_dataset_sha256`, `checksum_match` boolean, `row_count_source`, `row_count_restored`, `restore_duration_seconds`, `container_destroyed` boolean, `verified_at_utc`).

### B. Unified OpenTofu Provisioning Modules & OPA/Conftest Policies

- **REQ-027** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL provide OpenTofu `>= 1.8` modules under `blueprints/opentofu/modules/` for `proxmox` (`bpg/proxmox` + `cloud-init`, VLAN tags, dedicated storage, SSH key injection), `aws` (`hashicorp/aws`, IMDSv2 `http_tokens = "required"`, encrypted EBS volumes, private subnets for datastores), `azure` (`hashicorp/azurerm`, `disable_password_authentication = true`, deny-all default NSG rule, encrypted managed disks, private datastore NICs), and `ssh_existing` (pass-through inventory adapter), pinning provider version constraints (`required_version >= 1.8`) and declaring `lifecycle { prevent_destroy = true }` on stateful database/volume resources with `0` hardcoded credentials or secrets.
- **REQ-028** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL provide a shared `blueprints/opentofu/modules/inventory_output/` module consumed by all four providers (`proxmox`, `aws`, `azure`, `ssh_existing`) emitting an identical Ansible inventory contract (`ansible_inventory_ini` and `ansible_hosts_json` grouping hosts by declared `ops-11x` node roles) so Semaphore and Ansible playbooks execute with `0` provider-specific playbook edits.
- **REQ-029** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL provide `blueprints/opentofu/backend-gitlab.tf.template` configuring GitLab Managed Terraform State via the `http` backend with lock/unlock endpoints driven exclusively by environment variables (`0` static tokens in `.tf` files), AND OPA/Conftest `.rego` policies under `blueprints/opentofu/policies/` denying `0.0.0.0/0` ingress on datastore ports (`5432`, `6379`, `3306`), unencrypted volumes/disks, AWS IMDSv1, password-based SSH auth, and unprotected destruction of stateful resources.
- **REQ-030** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL provide offline OpenTofu `>= 1.8` `mock_provider` test suites under `blueprints/opentofu/tests/` (`proxmox.tftest.hcl`, `aws.tftest.hcl`, `azure.tftest.hcl`, `ssh_existing.tftest.hcl`) verifying unified inventory output and security defaults with `0` live cloud credentials or network calls, complemented by deterministic offline Python 3.15 contract validation tests executed inside `make qa-unit` under `--network none`.

### C. Lightweight `Zot` OCI Registry (`Profile B` — Air-Gapped / Low-RAM)

- **REQ-031** `[MUST]` (`Optional`): WHERE `artifact_delivery.profile == "zot"` OR a node declares role `"zot"`, THE SYSTEM SHALL provide Ansible/Semaphore role `blueprints/ansible-semaphore/roles/zot_registry/` (wired in `blueprints/ansible-semaphore/site.yml`) deploying `Zot` pinned by `@sha256:` digest, non-root `user:`, `read_only: true`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, TLS configuration (`letsencrypt` | `corporate_ca` | `internal`), SOPS+age-encrypted authentication credentials (`0` cleartext passwords), automated storage garbage collection and tag retention policy (`gc: true`), Prometheus metrics bound strictly to `127.0.0.1` or an internal network, and exposure exclusively behind `traefik` or `nginx` (`OPS-ZERO-EXPOSURE-01`).
- **REQ-032** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL provide GitLab CD template `blueprints/gitlab-cd-components/profile-b-zot-registry.yml` implementing `Profile B` (air-gapped/self-hosted `Zot` OCI registry) building inside an isolated Docker executor runner (zero `shell` executor, zero `/var/run/docker.sock` bind mounts, zero production SSH keys in app repos) and publishing immutable `@sha256:` image digests consumable by the manual Semaphore / `ops-11x-deploy-gate` release stage.

### D. Pure Python 3.15 Stdlib Engine Expansion (`engine/`)

- **REQ-033** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL implement `engine/analyze_plan.py`, `engine/bootstrap_ops.py`, `engine/dr_restore.py`, and `engine/audit_drift.py` using exclusively the Python 3.15 standard library (`dependencies = []`), passing `mypy --strict`, Radon cyclomatic complexity `CC <= 5`, Radon maintainability index Grade `A` on every module, Bandit `0` findings, and `>= 95%` branch coverage.
- **REQ-034** `[MUST]` (`Event-driven`): WHEN `engine/analyze_plan.py` analyzes an OpenTofu plan JSON (`tofu show -json`), an Ansible `--check --diff` JSON/structured report, or a Docker Compose rendered config diff, THE SYSTEM SHALL classify blast radius deterministically into `LOW`, `MEDIUM`, `HIGH`, or `DESTRUCTIVE` conforming to `schemas/ops-blast-radius.schema.json` (`"1.0.0"`); AND IF any stateful database, persistent volume, or stateful VM/disk is scheduled for `delete` or destructive replacement (`["delete", "create"]`) without a verified backup-override attestation THEN THE SYSTEM SHALL set `risk_level == "DESTRUCTIVE"` and `blocked == true` and exit with code `!= 0` (`OPS-BACKUP-BEFORE-MUTATE-01`).
- **REQ-035** `[MUST]` (`Event-driven`): WHEN `engine/bootstrap_ops.py` hydrates starter `ops-11x` templates (`client-topology.yaml`, `docker-compose.prod.yml`, `.gitlab-ci.yml`, `backend-gitlab.tf`) into a target workspace directory, THE SYSTEM SHALL default to `dry_run == true` performing `0` filesystem writes while reporting planned actions and SHA-256 content digests; AND WHEN `dry_run == false`, THE SYSTEM SHALL skip any pre-existing target configuration file (`status: "skipped_existing"`, `0` overwrites of production configs) and reject path traversal (`..`) or symlink escapes outside the confined workspace root fail-closed (`SEC-PATH-01`).
- **REQ-036** `[MUST]` (`Event-driven`): WHEN `engine/dr_restore.py` evaluates a topology and an optional `dr_restore_report.json` against backup freshness SLA (`max_age_hours`, default `168`) and RTO bound (`max_rto_seconds`, default `300`), THE SYSTEM SHALL return `verdict == "VERIFIED"` if and only if the report validates against `schemas/ops-dr-report.schema.json` (`"1.0.0"`), `checksum_match == true`, `row_count_source == row_count_restored > 0`, `container_destroyed == true`, age is within SLA, and `restore_duration_seconds <= max_rto_seconds`; IF the report is absent, stale, tampered, or mismatched THEN THE SYSTEM SHALL fail closed with `verdict == "UNVERIFIED"`, exit code `!= 0`, and emit the exact operator command `./scripts/run-dr-restore-drill.sh` without invoking Docker itself (`OPS-RULE-ZERO`).
- **REQ-037** `[MUST]` (`Event-driven`): WHEN `engine/audit_drift.py` audits declared topology invariants (TLS, 6 OWASP Secure Headers, absent `server_tokens`, expected Ansible/OpenTofu state) against an offline observed state snapshot (`allow_live_ro == false`, default) OR against an opt-in read-only HTTPS endpoint (`allow_live_ro == true`, bounded timeout `<= 5s`, `HEAD` only), THE SYSTEM SHALL emit valid **SARIF 2.1.0 (`R6` + `SEC-06` redacted)** with `partialFingerprints` and `0` occurrences of `snippet`, `contextRegion`, `contents`, `rendered`, or raw secrets; AND IF `allow_live_ro == true` receives a non-`https://` URL, embedded URL credentials, loopback (`127.0.0.0/8`, `::1`), or link-local/cloud metadata address (`169.254.169.254`, `169.254.0.0/16`, `fe80::/10`) THEN THE SYSTEM SHALL reject the target fail-closed before opening any network socket (OWASP anti-SSRF).

### E. Full `8/8` Read-Only / Plan / Gate MCP Server (`@sinfallas/mcp-ops-11x`)

- **REQ-038** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL expand `mcp-server/` (`@sinfallas/mcp-ops-11x`, strict TypeScript, `.npmrc` `ignore-scripts=true`, `>= 95%` line and function coverage) to expose **exactly 8 tools** matching the ratified product ceiling (`inspect_infra_topology`, `audit_infra_hardening`, `evaluate_deploy_gate`, `generate_release_runbook`, `bootstrap_or_merge_ops`, `analyze_plan_blast_radius`, `verify_dr_backup_restore`, `audit_live_drift`), maintaining `0` tools that execute live SSH, `ansible-playbook`, `tofu apply`, or remote container mutations (`OPS-DEPLOY-GATE-01`), and passing contract tests across all 8 tools over the real MCP SDK `InMemoryTransport` (`QA-CONTRACT-SDK-01`) (supersedes `SPEC-V010-SECURE-DEPLOY` `REQ-021`).
- **REQ-039** `[MUST]` (`Unwanted`): IF any of the 4 newly added MCP tools (`bootstrap_or_merge_ops`, `analyze_plan_blast_radius`, `verify_dr_backup_restore`, `audit_live_drift`) receives path traversal (`..`), a symlink escaping the workspace root, schema-invalid arguments, or an SSRF-forbidden target URL THEN THE SYSTEM SHALL reject the tool call fail-closed with a structured error (`SEC-PATH-01`) without mutating production files or issuing unsafe network connections.

### F. Host-Orchestrated Disposable PG17 DR Drill & `.deb` Publishing Workflow

- **REQ-040** `[MUST]` (`Event-driven`): WHEN host script `scripts/run-dr-restore-drill.sh` (mode `0755`, ShellCheck `-x` clean, `shfmt` formatted) executes, THE SYSTEM SHALL run serialized non-root ephemeral containers (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--rm --restart=no --cap-drop=ALL`, `0` `/var/run/docker.sock` mounts) using the pinned PostgreSQL 17 image (`postgres@sha256:d3244e8ce3f165ee3c93d9c4a4b1d0fe48b3a89e2287b17fdcbbde92d405065`) over a disposable Docker `--internal` network, seeding deterministic rows, executing `pg_dump`, restoring into a clean database/container, verifying identical dataset SHA-256 checksum and row counts, destroying all drill containers and networks via `trap EXIT`, and writing a schema-valid `dr_restore_report.json` (`"1.0.0"`); accompanied by Ansible/Semaphore scheduled drill template `blueprints/ansible-semaphore/roles/restic_backup/templates/restic-dr-drill.sh.j2`.
- **REQ-041** `[MUST]` (`Event-driven`): WHEN `packaging/deb/publish-apt-repo.sh` (mode `0755`, ShellCheck `-x` clean, `shfmt` formatted) executes in `static-apt` mode with fixed `SOURCE_DATE_EPOCH`, THE SYSTEM SHALL generate a reproducible offline APT repository tree (`dists/<suite>/main/binary-all/Packages`, `Packages.gz`, and `Release` containing exact `SHA256` and `Size` entries) whose `Release` SHA-256 is byte-for-byte identical across two consecutive runs, supporting optional GPG signing strictly via runtime key material (`0` private keys in Git); AND WHEN executed in `gitlab-registry` mode, THE SYSTEM SHALL default to `--dry-run` emitting deterministic `curl` upload commands with runtime `${GITLAB_TOKEN}` placeholders (`0` hardcoded tokens), accompanied by Launchpad PPA source-upload blueprints under `packaging/deb/launchpad-ppa/`.
- **REQ-042** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL verify all Milestone 2 Bash scripts (`scripts/run-dr-restore-drill.sh` helper/validation paths and `packaging/deb/publish-apt-repo.sh`) with BATS unit/integration suites reaching `>= 95%` rootless `kcov` line coverage inside `make qa-unit`.

### G. Expanded Offline Lab, CALM Model & Bilingual Governance Parity

- **REQ-043** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL extend `tests/lab/` and `scripts/run-ops-lab.sh` with offline Milestone 2 fixtures (OpenTofu destructive database plan blocking in `analyze_plan_blast_radius`, nominal `proxmox` + `zot` topology validation, degraded live-drift snapshot emitting `SEC-06`-redacted SARIF 2.1.0, and verified `dr_restore_report.json` flow) passing under `QA_MAX_CONCURRENT_CONTAINERS=1`, Docker `--internal` network, and `0` `/var/run/docker.sock` mounts inside test containers.
- **REQ-044** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL update `architecture/ops-11x.calm.json` (modeling OpenTofu IaC, `Zot` OCI registry, and ephemeral DR verification controls and passing `validate_calm_architecture`), `skills/ops-11x-architect/SKILL.md` (routing all `8/8` MCP tools), and bilingual documentation (`README.{md,es.md}`, `TESTING.{md,es.md}`, `ROADMAP.{md,es.md}`, `CHANGELOG.{md,es.md}`) in strict 1:1 EN/ES parity.

## 2. Brownfield Delta on `SPEC-V010-SECURE-DEPLOY` (Applied Upon Approval)

Upon human approval of this specification (`DRAFT -> APPROVED`), exactly two `v0.1.0` transitional guardrails in `docs/specs/features/v010-secure-deploy-and-bootstrap.spec.md` are retired (removed from Section 1 active bullets and marked `RETIRED` in Section 4 Conformance Matrix while preserving all other 22 `v0.1.0` requirements as `PASS`):

| Retired `v0.1.0` REQ | Reason for Retirement | Replacement in `SPEC-V020-IAC-ZOT-DR` |
| :--- | :--- | :--- |
| `REQ-002` | `v0.1.0` temporarily rejected `proxmox`, `aws`, `azure`, and `zot` as deferred to `v0.2.0`. | Replaced by `REQ-025` (activates all 4 providers & 3 profiles while preserving strict unknown-key & cleartext-secret fail-closed guards). |
| `REQ-021` | `v0.1.0` asserted an exact count of `4` MCP tools. | Replaced by `REQ-038` (expands to the ratified `8/8` tool ceiling with `0` live mutation tools). |

## 3. Out of Scope (Anti-YAGNI)

The following capabilities remain explicitly excluded from Milestone 2 (`v0.2.0`) and deferred to Milestone 3 (`v0.4.0`–`v1.0.0`) or permanently forbidden:

- Optional Layer 2 Kubernetes/Helm blueprints (`k8s-helm/`, `kubeconform`, `helm unittest`, ArgoCD/Flux GitOps) (`v0.4.0`–`v1.0.0`).
- Registration of `sinfallas/base-ops-11x` in external repository `qa-11x-fleet-sync` (`v0.4.0`–`v1.0.0`; sibling repos remain strictly read-only).
- Live network pulls or live provisioning against real Proxmox, AWS, Azure, Launchpad PPA, or GitLab endpoints during automated CI/local QA (`--network none` / `--internal` offline determinism).
- RHEL/Rocky RPM packaging, VMware/vSphere providers, and KVM/libvirt providers.
- Any autonomous AI agent or MCP tool capable of mutating live production infrastructure (`OPS-DEPLOY-GATE-01`), or any container mounting `/var/run/docker.sock` (`OPS-RULE-ZERO`).

## 4. Contracts & Behavioral Invariants

- **Inputs / Outputs:**
  - `client-topology.{yaml,json}` (`"1.0"`): all 4 providers (`ssh_existing`, `proxmox`, `aws`, `azure`) and 3 profiles (`gitlab_registry`, `zot`, `zero_registry_zstd`) active.
  - `ops_blast_radius.json`: conforms to `schemas/ops-blast-radius.schema.json` (`"1.0.0"`).
  - `dr_restore_report.json`: conforms to `schemas/ops-dr-report.schema.json` (`"1.0.0"`).
  - `audit_live_drift` output: **SARIF 2.1.0** (`R6`: 4 levels `error`/`warning`/`note`/`none`, `partialFingerprints`) with strict **`SEC-06` redaction** (`0` `snippet`/`contextRegion`/`contents`/`rendered` or raw secret strings).
- **Security & Isolation:**
  - Enforces all 5 Constitutional Laws (`OPS-RULE-ZERO`, `OPS-DEPLOY-GATE-01`, `OPS-BACKUP-BEFORE-MUTATE-01`, `OPS-ZERO-CLEARTEXT-SECRETS-01`, `OPS-ZERO-EXPOSURE-01`).
  - `bootstrap_or_merge_ops` defaults to `dry_run: true` and never overwrites pre-existing production config files.
  - `audit_live_drift` defaults to offline observed-state snapshot comparison (`allow_live_ro: false`) and enforces OWASP anti-SSRF before opening any socket when `allow_live_ro: true`.
  - `verify_dr_backup_restore` never touches `/var/run/docker.sock`; live disposable PG17 drill runs strictly from host script `scripts/run-dr-restore-drill.sh` over a Docker `--internal` network.

## 5. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-025 | MUST | PENDING | TBD | TBD | Unified 4-provider & Zot validation |
| REQ-026 | MUST | PENDING | TBD | TBD | Blast-radius & DR report v1.0.0 schemas |
| REQ-027 | MUST | PENDING | TBD | TBD | OpenTofu Proxmox/AWS/Azure/ssh_existing |
| REQ-028 | MUST | PENDING | TBD | TBD | Unified inventory_output contract |
| REQ-029 | MUST | PENDING | TBD | TBD | GitLab TF state & OPA Rego policies |
| REQ-030 | MUST | PENDING | TBD | TBD | Offline mock_provider & Python tests |
| REQ-031 | MUST | PENDING | TBD | TBD | Hardened Zot Ansible role (Profile B) |
| REQ-032 | MUST | PENDING | TBD | TBD | GitLab CD Profile B Zot template |
| REQ-033 | MUST | PENDING | TBD | TBD | Pure Python 3.15 stdlib quality bar |
| REQ-034 | MUST | PENDING | TBD | TBD | analyze_plan_blast_radius DB guard |
| REQ-035 | MUST | PENDING | TBD | TBD | bootstrap_ops dry_run & no-overwrite |
| REQ-036 | MUST | PENDING | TBD | TBD | dr_restore offline report & SLA gate |
| REQ-037 | MUST | PENDING | TBD | TBD | audit_drift SARIF SEC-06 & anti-SSRF |
| REQ-038 | MUST | PENDING | TBD | TBD | MCP 8/8 ceiling & InMemoryTransport |
| REQ-039 | MUST | PENDING | TBD | TBD | SEC-PATH-01 & anti-SSRF on tools 5-8 |
| REQ-040 | MUST | PENDING | TBD | TBD | Host disposable PG17 DR restore drill |
| REQ-041 | MUST | PENDING | TBD | TBD | Static APT, GitLab dry-run & PPA |
| REQ-042 | MUST | PENDING | TBD | TBD | BATS + rootless kcov >= 95% on M2 Bash |
| REQ-043 | MUST | PENDING | TBD | TBD | Expanded offline lab & trimodal tests |
| REQ-044 | MUST | PENDING | TBD | TBD | CALM update, skill & 1:1 EN/ES docs |
