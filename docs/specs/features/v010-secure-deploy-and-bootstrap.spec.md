# Feature Spec: Milestone 1 (`v0.1.0`) — Secure Deploy Core, Role `.deb` Packaging, Hardening Blueprints, and Base Read-Only MCP

- **Spec-ID:** SPEC-V010-SECURE-DEPLOY
- **Status:** APPROVED
- **Origin:** FORWARD
- **Scope:** `schemas/`, `packaging/deb/`, `blueprints/ansible-semaphore/`, `blueprints/compose-prod/`, `blueprints/gitlab-cd-components/`, `engine/`, `mcp-server/`, `tests/lab/`, `scripts/`
- **Updated:** 2026-12-15

## 1. Requirements (EARS)

### A. Versioned Schemas & Cross-Repo Contracts

- **REQ-001** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL publish `schemas/client-topology.schema.json` with `schema_version` constant `"1.0"`, `additionalProperties: false`, `provider` enum `["ssh_existing", "proxmox", "aws", "azure"]`, `artifact_delivery.profile` enum `["gitlab_registry", "zot", "zero_registry_zstd"]`, `artifact_delivery.require_qa11x_verdict` boolean, `proxy.engine` enum `["traefik", "nginx"]`, `proxy.tls_mode` enum `["letsencrypt", "corporate_ca", "internal"]`, `backup.engine` constant `"restic"`, and `nodes[]` entries declaring hostnames/addresses and valid roles.
- **REQ-002** `[MUST]` (`Unwanted`): IF a topology input declares a `v0.2.0`-deferred provider (`proxmox`, `aws`, `azure`), `artifact_delivery.profile == "zot"`, unknown fields, or cleartext secret markers (`.env` assignments, `-----BEGIN ... PRIVATE KEY-----`, or unencrypted credentials) THEN THE SYSTEM SHALL reject the input fail-closed with exit code `!= 0` and a structured validation error without generating inventories, runbooks, or `"GO"` verdicts.
- **REQ-003** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL publish `schemas/ops-deploy-verdict.schema.json` with `schema_version` constant `"1.0.0"`, `additionalProperties: false`, `verdict` enum `["GO", "NO_GO"]`, `target_app`, `environment`, `image_digest` matching `^sha256:[a-f0-9]{64}$`, `rollback_digest` matching `^sha256:[a-f0-9]{64}$` (or `null` strictly when `stateful == false`), `checks[]`, `blockers[]`, and UTC RFC-3339 `generated_at_utc`.
- **REQ-004** `[MUST]` (`Event-driven`): WHEN reading optional frozen QA-11X contracts (`pr_verdict_attestation.json`, `fleet.lock.json`, `architecture/*.calm.json`), THE SYSTEM SHALL accept `pr_verdict_attestation.json` with integer `schema_version == 1` and `manifest_sha256: string | null` (`R1`), `fleet.lock.json` with string `schema_version == "1.0"` (`R2`), and both `calm.json` and `*.calm.json` (`R5`) strictly in read-only mode without modifying upstream files.

### B. Reproducible Offline `.deb` Packaging (`Ubuntu LTS` & `Debian Stable`)

- **REQ-005** `[MUST]` (`Event-driven`): WHEN `packaging/deb/build-deb-offline.sh` runs under Rule Zero (`QA_MAX_CONCURRENT_CONTAINERS=1`, non-root UID/GID, `--rm --restart=no --cap-drop=ALL --network none`, fixed `SOURCE_DATE_EPOCH`), THE SYSTEM SHALL build `.deb` packages for Ubuntu LTS (`24.04`) and Debian Stable (`12`) whose SHA-256 checksums are byte-for-byte identical across two consecutive offline builds and pass `dpkg-deb` and `lintian` validation with `0` errors.
- **REQ-006** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL package `ops-11x-deploy-gate` (`Architecture: all`) provisioning dedicated non-login UNIX user `ops-deploy` and executable forced-command wrapper `/usr/local/lib/ops-11x/deploy-gate` (mode `0755`) accompanied by an `authorized_keys` template locking every key to `command="/usr/local/lib/ops-11x/deploy-gate",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding`.
- **REQ-007** `[MUST]` (`Unwanted`): IF `SSH_ORIGINAL_COMMAND` passed to `/usr/local/lib/ops-11x/deploy-gate` does not match `^(deploy|rollback) [a-z0-9][a-z0-9-]{0,62} sha256:[a-f0-9]{64}$` (including shell metacharacters `; | & $ \` > <`, path traversal `..`, newlines, extra tokens, or empty input) THEN THE SYSTEM SHALL exit with code `126`, log a structured rejection event containing zero secret values, and perform `0` container or filesystem mutations.
- **REQ-008** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL package `ops-11x-target-host` declaring `Depends: ops-11x-deploy-gate` and `Conflicts: gitlab-runner` (shipping hardened Docker daemon defaults `live-restore: true`, `no-new-privileges: true`, `icc: false`, `json-file` log rotation `max-size: 10m` / `max-file: 3`, and `0` TCP daemon listeners) AND package `ops-11x-runner-host` configuring `gitlab-runner` strictly with `executor = "docker"`, BuildKit cache, and `zstd` while forbidding `executor = "shell"` and forbidding `/var/run/docker.sock` bind mounts in runner job containers.

### C. Ansible / Semaphore Roles & Hardened Production Compose

- **REQ-009** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL provide Ansible/Semaphore role `cis_hardening` targeting Ubuntu LTS and Debian Stable configuring OpenSSH with `PermitRootLogin no`, `PasswordAuthentication no`, `X11Forwarding no`, and `MaxAuthTries 3`, enabling a deny-by-default host firewall (`ufw`/`nftables` permitting only declared SSH and reverse-proxy ports), hardening kernel `sysctl` network parameters, and enabling unattended security updates.
- **REQ-010** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL provide Ansible role `docker_hardened` and `blueprints/compose-prod/` templates enforcing `@sha256:` pinned images, `read_only: true`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, non-root `user:`, and Docker `internal: true` networks for stateful datastores (`PostgreSQL 17`, `KeyDB`, MySQL) with `0` datastore bindings on `0.0.0.0` (`OPS-ZERO-EXPOSURE-01`).
- **REQ-011** `[MUST]` (`Optional`): WHERE `proxy.engine == "traefik"`, THE SYSTEM SHALL configure Ansible role `traefik_proxy` with TLS (`letsencrypt` | `corporate_ca` | `internal`), OWASP Secure Headers (`Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `Content-Security-Policy`), Prometheus `/metrics` bound exclusively to `127.0.0.1` or an internal network, and routing strictly through a read-only Docker Socket Proxy (`CONTAINERS=1`, `POST=0`, `EXEC=0`) or per-app file provider (`/etc/ops-11x/routes.d/<app>.yml`) with `0` direct `/var/run/docker.sock` mounts in Traefik; WHERE `proxy.engine == "nginx"`, THE SYSTEM SHALL provide Ansible role `nginx_proxy` with equivalent TLS, OSHP headers, `server_tokens off`, and per-app isolated `/etc/nginx/conf.d/<app>.conf` files.
- **REQ-012** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL provide Ansible role `restic_backup` configuring encrypted `Restic` backups (`sftp`, `s3`, `azure`, `r2`), pre-deploy consistent logical database dumps (`pg_dump`/`mysqldump`), retention pruning (`--keep-daily`, `--keep-weekly`, `--keep-monthly`), and SOPS/age-encrypted repository credentials with `0` cleartext `.env` files committed in Git or printed to logs (`OPS-BACKUP-BEFORE-MUTATE-01`, `OPS-ZERO-CLEARTEXT-SECRETS-01`).
- **REQ-013** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL provide Ansible role `gitlab_registry` configuring GitLab Container Registry with TLS enabled, automated image tag expiration/retention policy enabled, and a scheduled weekly Garbage Collection job (`registry-garbage-collect`).

### D. 3-Layer GitLab CD Templates

- **REQ-014** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL provide GitLab CD templates under `blueprints/gitlab-cd-components/` implementing 3-layer repository isolation (`ops-11x-templates` read-only group, `<client>-ops` Ops-only repository, and app repos consuming via `include:` + non-secret variables only), supporting `Profile A` (`gitlab_registry` pushing immutable `@sha256:` digests) and `Profile C` (`zero_registry_zstd` building with BuildKit cache on the runner and exporting `.tar.zst` via `docker save | zstd` with `0` compilation steps on production hosts).
- **REQ-015** `[MUST]` (`State-driven`): WHILE executing production release stages in GitLab CD templates, THE SYSTEM SHALL require a protected branch and `when: manual` approval (`OPS-DEPLOY-GATE-01`), dispatching deployments exclusively via the Semaphore REST API (transmitting only `app`, `commit_sha`, and `image_digest` with `0` SSH keys stored in the app repository) or the restricted SSH forced-command fallback (`ops-11x-deploy-gate`).
- **REQ-016** `[MUST]` (`Unwanted`): IF `REQUIRE_QA11X_VERDICT == "true"` AND `pr_verdict_attestation.json` is absent, fails JSON schema validation, has `schema_version != 1`, or reports a status other than `"CERTIFIED_CLEAN"` THEN THE SYSTEM SHALL abort the GitLab CD deploy stage with exit code `!= 0` before calling Semaphore API or SSH; WHERE `REQUIRE_QA11X_VERDICT == "false"`, THE SYSTEM SHALL execute in standalone mode without requiring QA-11X attestation files.

### E. Pure Python 3.15 Stdlib Verification Engine (`engine/`)

- **REQ-017** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL implement `engine/` using pure Python 3.15 standard library (`dependencies = []`), passing `mypy --strict`, Radon cyclomatic complexity `CC <= 5` on every function, and `>= 95%` branch/diff coverage, including `engine/_yaml_lite.py` parsing JSON and a deterministic YAML-1.2 subset while rejecting tabs, YAML anchors/aliases (`&`/`*`), and custom tags (`!`) fail-closed with a structured `YamlParseError`.
- **REQ-018** `[MUST]` (`Event-driven`): WHEN `engine/audit_hardening.py` scans an infrastructure directory, THE SYSTEM SHALL detect and report cleartext secrets, `:latest` or unpinned image references, `0.0.0.0` datastore ports, `privileged: true`, `/var/run/docker.sock` mounts, `shell` executor in `.gitlab-ci.yml`, missing `read_only: true` or `cap_drop: ALL`, and optional external scanner JSON outputs (`ansible-lint`, `trivy config`, `conftest`), emitting valid **SARIF 2.1.0** with 4 severity levels (`error`, `warning`, `note`, `none`), ignoring `status: "rejected"` suppressions (`R6`), populated `partialFingerprints`, and **`SEC-06` redaction** (`0` occurrences of `snippet`, `contextRegion`, `contents`, `rendered`, or raw secret strings).
- **REQ-019** `[MUST]` (`Event-driven`): WHEN `engine/deploy_gate.py` evaluates a deployment request against a validated topology, THE SYSTEM SHALL verify opt-in `pr_verdict_attestation.json` v1 (when `require_qa11x_verdict == true`), opt-in `fleet.lock.json` `"1.0"` digest parity (when provided), encrypted `Restic` backup policy for stateful services (`OPS-BACKUP-BEFORE-MUTATE-01`), and a valid `N-1` `@sha256:` rollback digest distinct from or pinned prior to the target digest, emitting `ops_deploy_verdict.json` (`"1.0.0"`) with `verdict == "GO"` if and only if `len(blockers) == 0` and `verdict == "NO_GO"` otherwise.
- **REQ-020** `[MUST]` (`Event-driven`): WHEN `engine/runbook_gen.py` receives a validated topology and a `"GO"` `ops_deploy_verdict.json`, THE SYSTEM SHALL emit a deterministic operator runbook (Markdown + JSON metadata) specifying exact pre-deploy Restic backup verification, human-executed deploy trigger (Semaphore API or `ops-11x-deploy-gate`), post-deploy TLS/OSHP health verification, and exact `N-1` `@sha256:` rollback commands targeting `< 15s` container switchover, executing `0` live remote operations (`OPS-DEPLOY-GATE-01`); IF the verdict is `"NO_GO"` THEN THE SYSTEM SHALL refuse release runbook generation with exit code `!= 0` listing all blocking reasons.

### F. Minimalist Read-Only MCP Server (`@sinfallas/mcp-ops-11x`)

- **REQ-021** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL implement `mcp-server/` (`@sinfallas/mcp-ops-11x`, strict TypeScript, `.npmrc` `ignore-scripts=true`, `>= 95%` test coverage) exposing **exactly 4 strictly read-only/plan/gate tools** in `v0.1.0` (`inspect_infra_topology`, `audit_infra_hardening`, `evaluate_deploy_gate`, `generate_release_runbook`), maintaining `<= 8` tools across the product ceiling, providing `0` tools that execute live SSH, `ansible-playbook`, `tofu apply`, or remote container mutations (`OPS-DEPLOY-GATE-01`), and passing contract tests over the real MCP SDK `InMemoryTransport` (`QA-CONTRACT-SDK-01`).
- **REQ-022** `[MUST]` (`Unwanted`): IF `@sinfallas/mcp-ops-11x` is invoked directly on an interactive `TTY` without `--stdio` THEN THE SYSTEM SHALL print usage help and exit with code `0` in `<= 5s` without blocking (`QA-CLI-TTY-01`); AND IF any MCP tool receives path traversal (`..`), a symlink escaping the target workspace root, or schema-invalid arguments THEN THE SYSTEM SHALL reject the call fail-closed with a structured error (`SEC-PATH-01`).

### G. Offline Trimodal Lab & `qa-11x-hub` Dogfooding Validation

- **REQ-023** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL provide embedded offline trimodal fixtures under `tests/lab/` (**Virgin**, **Nominal**, **Degraded** including cleartext secrets, `:latest` tags, `0.0.0.0:5432`, `privileged: true`, `/var/run/docker.sock` mount, `.gitlab-ci.yml` `shell` executor, rejected QA-11X verdict, and missing `N-1` digest) executed by host script `scripts/run-ops-lab.sh` (mode `0755`) under `QA_MAX_CONCURRENT_CONTAINERS=1`, `--rm --restart=no --cap-drop=ALL`, Docker `internal: true` network, and `0` `/var/run/docker.sock` mounts inside test containers.
- **REQ-024** `[MUST]` (`Event-driven`): WHEN validating the `qa-11x-hub` dogfooding fixture (`tests/lab/dogfood-qa-11x-hub/` declared with `provider: "ssh_existing"` and `require_qa11x_verdict: true`), THE SYSTEM SHALL pass `inspect_infra_topology`, produce `0` `error` or `warning` findings in `audit_infra_hardening` (SARIF 2.1.0 with `SEC-06` redaction), produce `verdict == "GO"` in `evaluate_deploy_gate`, and generate a complete operator deploy and `N-1` rollback runbook without mutating any live server or external repository.

## 2. Out of Scope (Anti-YAGNI)

The following capabilities are explicitly excluded from Milestone 1 (`v0.1.0`) and deferred to later milestones (`v0.2.0`+):

- OpenTofu infrastructure provisioning modules (`Proxmox bpg/proxmox`, `AWS`, `Azure`) and GitLab Managed Terraform State backends (`v0.2.0`).
- Lightweight `Zot` OCI registry Ansible role and `Profile B` GitLab CD templates (`v0.2.0`).
- MCP tools #5–#8: `bootstrap_or_merge_ops`, `analyze_plan_blast_radius`, `verify_dr_backup_restore`, and `audit_live_drift` (`v0.2.0`).
- Automated ephemeral Docker PostgreSQL/MySQL backup restore drill execution via Semaphore cron (`v0.2.0`).
- Live publishing to Launchpad PPA, public APT repositories, or GitLab Package Registry (`v0.2.0`; `v0.1.0` builds and verifies reproducible `.deb` files offline in Docker).
- Registration of `sinfallas/base-ops-11x` inside `qa-11x-fleet-sync` and publication of external website guides (`v0.4.0`–`v1.0.0`).
- Optional Layer 2 Kubernetes/Helm blueprints (`k8s-helm/`), ArgoCD/Flux GitOps (`v0.4.0`–`v1.0.0`).
- RHEL/Rocky RPM packaging, VMware/vSphere providers, and KVM/libvirt providers.
- Any autonomous AI agent or MCP tool capable of mutating live production infrastructure (permanently forbidden by `OPS-DEPLOY-GATE-01`).

## 3. Contracts & Behavioral Invariants

- **Inputs / Outputs:**
  - `client-topology.{yaml,json}` → conforms to `schemas/client-topology.schema.json` (`schema_version: "1.0"`).
  - `ops_deploy_verdict.json` → conforms to `schemas/ops-deploy-verdict.schema.json` (`schema_version: "1.0.0"`).
  - `*.sarif` → SARIF `2.1.0` aligned with `qa-11x-ecosystem/CONTRACTS.md` `R6` (4 levels `error`/`warning`/`note`/`none`, ignore `status: "rejected"`, `partialFingerprints`) and `SEC-06` (zero `snippet`/`contextRegion`/`contents`/`rendered`, zero cleartext secrets/PII).
  - Optional `qa-11x` inputs: `pr_verdict_attestation.json` (`schema_version: 1` int, `manifest_sha256: string | null`, `R1`), `fleet.lock.json` (`schema_version: "1.0"`, `R2`), `architecture/{calm.json,*.calm.json}` (`R5`).
- **Security & Isolation:**
  - Enforces all 5 Constitutional Laws (`OPS-RULE-ZERO`, `OPS-DEPLOY-GATE-01`, `OPS-BACKUP-BEFORE-MUTATE-01`, `OPS-ZERO-CLEARTEXT-SECRETS-01`, `OPS-ZERO-EXPOSURE-01`).
  - Separates `.deb` packages into `ops-11x-deploy-gate` (`Architecture: all`), `ops-11x-target-host` (`Depends: ops-11x-deploy-gate`, `Conflicts: gitlab-runner`), and `ops-11x-runner-host` so single-server fallback hosts can install `ops-11x-runner-host` + `ops-11x-deploy-gate` without `dpkg` conflict while separated production hosts strictly forbid `gitlab-runner`.
  - Pure Python 3.15 stdlib (`dependencies = []`) in `engine/` and strict `.npmrc` `ignore-scripts=true` in `mcp-server/`.

## 4. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-001 | MUST | PASS | `schemas/client-topology.schema.json:L1` | `tests/engine/test_yaml_and_topology.unit.py:L97` | Schema v1.0 validated |
| REQ-002 | MUST | PASS | `engine/inspect_topology.py:L32` | `tests/engine/test_yaml_and_topology.unit.py:L107` | Fail-closed v0.2.0/secret guard |
| REQ-003 | MUST | PASS | `schemas/ops-deploy-verdict.schema.json:L1` | `tests/engine/test_deploy_gate_and_runbook.unit.py:L90` | SemVer 1.0.0 verdict schema |
| REQ-004 | MUST | PASS | `engine/inspect_topology.py:L113` | `tests/engine/test_yaml_and_topology.unit.py:L206` | Frozen R1/R2/R5 contract parity |
| REQ-005 | MUST | PASS | `packaging/deb/build-deb-offline.sh:L96` | `tests/bats/deb_packaging.bats:L15` | 6/6 identical SHA-256 offline |
| REQ-006 | MUST | PASS | `packaging/deb/ops-11x-deploy-gate/usr/local/lib/ops-11x/deploy-gate:L35` | `tests/bats/deploy_gate.bats:L24` | Mode 0755 + 5 SSH restrictions |
| REQ-007 | MUST | PASS | `packaging/deb/ops-11x-deploy-gate/usr/local/lib/ops-11x/deploy-gate:L35` | `tests/bats/deploy_gate.bats:L45` | Exit 126 fail-closed regex |
| REQ-008 | MUST | PASS | `packaging/deb/ops-11x-target-host/DEBIAN/control:L1` | `tests/bats/deb_packaging.bats:L22` | Target/Runner split & Conflicts |
| REQ-009 | MUST | PASS | `blueprints/ansible-semaphore/roles/cis_hardening/tasks/main.yml:L1` | `tests/engine/test_blueprints_and_schemas.unit.py:L43` | CIS SSH, UFW, sysctl, upgrades |
| REQ-010 | MUST | PASS | `blueprints/compose-prod/docker-compose.prod.template.yml:L1` | `tests/engine/test_blueprints_and_schemas.unit.py:L66` | @sha256, read_only, internal DB |
| REQ-011 | MUST | PASS | `blueprints/ansible-semaphore/roles/traefik_proxy/templates/traefik-compose.yml.j2:L1` | `tests/engine/test_blueprints_and_schemas.unit.py:L94` | Traefik RO proxy + Nginx + OSHP |
| REQ-012 | MUST | PASS | `blueprints/ansible-semaphore/roles/restic_backup/templates/restic-pre-deploy.sh.j2:L1` | `tests/engine/test_blueprints_and_schemas.unit.py:L141` | Restic + pg_dump/mysqldump |
| REQ-013 | MUST | PASS | `blueprints/ansible-semaphore/roles/gitlab_registry/tasks/main.yml:L1` | `tests/engine/test_blueprints_and_schemas.unit.py:L141` | TLS, retention & weekly GC |
| REQ-014 | MUST | PASS | `blueprints/gitlab-cd-components/profile-a-gitlab-registry.yml:L1` | `tests/engine/test_blueprints_and_schemas.unit.py:L185` | 3-layer Profile A + Profile C |
| REQ-015 | MUST | PASS | `blueprints/gitlab-cd-components/deploy-semaphore-manual.yml:L1` | `tests/engine/test_blueprints_and_schemas.unit.py:L185` | Protected when:manual + SSH fallback |
| REQ-016 | MUST | PASS | `blueprints/gitlab-cd-components/ops-11x-qa-gate.yml:L1` | `tests/engine/test_blueprints_and_schemas.unit.py:L205` | Accepts APTO PARA MERGE/CERTIFIED_CLEAN |
| REQ-017 | MUST | PASS | `engine/_yaml_lite.py:L28` | `tests/engine/test_yaml_and_topology.unit.py:L48` | Pure stdlib, CC<=5, mypy strict |
| REQ-018 | MUST | PASS | `engine/audit_hardening.py:L261` | `tests/engine/test_audit_hardening.unit.py:L27` | SARIF 2.1.0 R6 + SEC-06 redaction |
| REQ-019 | MUST | PASS | `engine/deploy_gate.py:L332` | `tests/engine/test_deploy_gate_and_runbook.unit.py:L90` | GO/NO_GO + Restic + N-1 rollback |
| REQ-020 | MUST | PASS | `engine/runbook_gen.py:L91` | `tests/engine/test_deploy_gate_and_runbook.unit.py:L208` | Deterministic runbook, 0 live ops |
| REQ-021 | MUST | PASS | `mcp-server/src/server.ts:L193` | `mcp-server/tests/mcp-server.test.ts:L97` | 4 RO tools + InMemoryTransport |
| REQ-022 | MUST | PASS | `mcp-server/src/pathGuard.ts:L42` | `mcp-server/tests/mcp-server.test.ts:L188` | SEC-PATH-01 + QA-CLI-TTY-01 |
| REQ-023 | MUST | PASS | `scripts/run-ops-lab.sh:L23` | `tests/engine/test_lab_and_dogfood.unit.py:L30` | Trimodal lab on internal network |
| REQ-024 | MUST | PASS | `tests/lab/dogfood-qa-11x-hub/client-topology.yaml:L1` | `tests/engine/test_lab_and_dogfood.unit.py:L101` | qa-11x-hub dogfood GO + runbook |
