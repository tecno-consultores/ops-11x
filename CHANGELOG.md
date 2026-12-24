<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 📜 Changelog — `ops-11x`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](CHANGELOG.es.md)

All notable changes to `tecno-consultores/ops-11x` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [2.0.0] - 2026-12-24

### BREAKING
- **Simplified Hybrid Delivery Stack (`SPEC-V200-SIMPLIFIED-HYBRID-STACK`, `ADR-0002`, `REQ-095..REQ-104`):** Removed `blueprints/opentofu/modules/proxmox/` (`bpg/proxmox`, delegated exclusively to `@sinfallas/mcp-proxmox-rest` `v2.2.0`), removed `blueprints/ansible-semaphore/` and `blueprints/gitlab-cd-components/deploy-semaphore-manual.yml`, stripped `ansible-core`, `ansible-lint`, and Ansible collections from `docker/base-ops-11x/Dockerfile` (`15 -> 13` embedded binaries), defaulted `deploy_trigger.mode` to `"ssh_forced_command"`, and expanded `@sinfallas/mcp-ops-11x` frozen ceiling from `8` to `9` tools (`contracts/v2.0.0-freeze.json`; `v1.0.0-freeze.json` and `v1.1.0-freeze.json` preserved untouched).

### Added
- **Cloud-Only OpenTofu + Native DEB822 `cloud-init` (`REQ-095`):** Embedded `cloud-init-deb822-myapt.yaml.tftpl` into `blueprints/opentofu/modules/{aws,azure}/` configuring `ppa:sinfallas/stuff` via `/etc/apt/sources.list.d/sinfallas-stuff.sources` + `/etc/apt/keyrings/sinfallas-stuff.asc` (zero `software-properties-common`, zero `gnupg`) to install `myapt`, `midocker`, and `ops-11x-target-host`.
- **Hardened `2.0.0-1` Launchpad `.deb` Payloads (`REQ-097`, `REQ-098`, `REQ-104`):** Expanded strictly the 2 existing `.deb` packages: `ops-11x-target-host` (CIS SSH `10-ops-11x-cis.conf`, CIS sysctl `99-ops-11x-cis.conf`, idempotent `ops11x_data_internal` network creation, optional `ops-11x-restic-backup` + `systemd` timer, Dual-UX `/usr/bin/ops-11x-host-init init-app`, and optional single-host containerized runner fallback preserving `Conflicts: gitlab-runner`) and `ops-11x-runner-host` (1-LXC LAN Runner Hub supporting GitLab Docker `--token glrt-...` and GitHub Actions `github-runner.compose.yml.template` + `ops-11x-runner-register`).
- **GitHub Actions CD Blueprints Parity (`REQ-099`):** Added `blueprints/github-cd-workflows/` (`profile-a-ghcr.yml`, `profile-b-zot.yml`, `profile-c-zero-registry-zstd.yml`, and SHA-40 pinned `deploy-ssh-forced-command.yml` for `ubuntu-latest` and `[self-hosted, <client>-lan]`).
- **Dual-Forge Self-Contained Bootstrap (`REQ-100`):** Added `--forge gitlab_ci|github_actions` and `--ci-mode standalone|include` (default `standalone`) to `ops-11x bootstrap`, `schema_version: "2.0"` (`"1.0"` backward-compatible) + `ghcr` profile, `provisioner` annotation (`mcp-proxmox-rest` vs `opentofu`), and native DEB822 `myapt` setup references in `engine/runbook_gen.py`.
- **Read-Only Post-Deploy Verification (`REQ-101`, `REQ-102`):** Added `ops-11x verify-deploy` (`engine/verify_deploy.py`, `engine/_verify_checks.py`) and read-only MCP tool `verify_live_deployment` (`@sinfallas/mcp-ops-11x` `9/9`) verifying containers/digests/`N-1`, HTTP `200` + TLS `>= 14d` + OSHP, zero public DB/admin ports, and PBS/Restic backup receipts (`PASS <= 2 KB` minified JSON + ticket Markdown closure).
- **ADR-0002 & `v2.0.0` Freeze (`REQ-096`, `REQ-103`):** Added bilingual `docs/adr/0002-simplified-hybrid-stack-no-ansible-cloud-tofu.{md,es.md}`, promoted `docs/specs/features/v200-simplified-hybrid-stack.spec.md`, and froze `contracts/v2.0.0-freeze.json`.

## [1.2.0] - 2026-12-23

### Added
- **Dual SSRF-Guarded Update Check (`doctor --live`) & Assisted `upgrade` (`mcp-server/`, `REQ-092..REQ-094`):** Added offline-by-default CLI `doctor [--live] [--offline] [--json]` (verifying Python engine resolution, stale `_npx` caches, and SSRF-guarded npm + PyPI latest versions with `64 KiB`/`128 KiB` caps, public DNS validation, strict SemVer comparison, local drift detection, and redacted fail-soft errors) and CLI `upgrade [--cache-only] [--offline] [--dry-run] [--json]` (anti-symlink `~/.npm/_npx` cache pruning + explicit `npx`/`uv`/`pip` upgrade commands and IDE reload notice, preserving the frozen `8/8` MCP tool ceiling and `OPS-DEPLOY-GATE-01`).

### Fixed
- Restored the required `## [Unreleased]` section header in `CHANGELOG.md` and `CHANGELOG.es.md` after the `v1.1.2` release so `make certify` (`certify_11x_gate`) passes in `QA-11X Enterprise CI`.

## [1.1.2] - 2026-12-22

### Security
- **Ola 0 Fail-Closed Hardening (`SEG-01`, `SEG-09`, `SEG-18`, `SEG-21`, `SEG-22`, `ARQ-05`, `QA-09`, `QA-10`)**:
  - Made Cosign bundle verification fail-closed whenever `.cosign.bundle` exists without `OPS11X_COSIGN_PUBLIC_KEY` or OIDC identity/issuer, added `OPS11X_COSIGN_BIN` & `OPS11X_PYTHON_BIN` executable allowlist validation, and defaulted `OPS11X_REQUIRE_HMAC` to `True` (unconditionally `True` in `production`).
  - Required verifiable fresh `--dr-receipt` JSON evidence on stateful topologies in `engine/deploy_gate.py` (rejecting bare `--backup-verified` self-attestation) and forwarded `dr_receipt_path` in `mcp-server/src/server.ts`.
  - Replaced all 5 synthetic `@sha256:` placeholders across Ansible/Helm blueprints with real OCI digests, added `OPS-IMG-SYNTHETIC-DIGEST` detection in `engine/_sarif_rules.py`, replaced TOFU checksum downloads in `docker/base-ops-11x/Dockerfile` with hardcoded AMD64/ARM64 SHA-256 pins for all 11 binaries, replaced 5 static `test -r`/`test -d` healthchecks with real probes, added root `.dockerignore`, hardened `docker-compose.qa.yml` (`read_only: true`), enforced `0600` `.env*` permissions in `scripts/verificar-secretos.sh`, added blocking Mode 1 (`$0` offline) MCP Tool-Poisoning tests, OpenTofu native test (`inventory_output.tftest.hcl`), expanded `mutmut` targets, and EARS spec `docs/specs/features/v112-ola0-hardening.spec.md`.

### Added
- Added Official MCP Registry manifest (`mcp-server/server.json`, `io.github.tecno-consultores/mcp-ops-11x`) and `mcpName` in `mcp-server/package.json` for `@sinfallas/mcp-ops-11x@1.1.1`.
- Added 5 mutation-hardening unit test suites (`tests/engine/test_mutation_hardening_{wave1..wave4,margin}.unit.py`) raising `engine/` coverage to `>= 98.7%` and certifying the full `27/27` `QA-11X Mutation Nightly` suite above `80.0%` MSI with `timeout=0` and `not_checked=0`.

### Fixed
- Fixed `QA-11X Enterprise CI` (`make qa-lint`) secret-scan regression on clean checkouts: annotated synthetic cleartext fixture in `tests/engine/test_yaml_and_topology.unit.py` with `# qa-secret-fixture-ok`, switched `tests/lab/degraded/bifrost-config.bad.json` (and `scripts/run-ops-lab.sh` SEC-06 assertion) to `example_placeholder`, and hardened `scripts/verificar-secretos.sh` to automatically scan the full repository whenever the scanner script itself is modified.
- Replaced unbounded `while` loops in `engine/_gitlab_rules.py` and `engine/_yaml_lite.py` with bounded `for` iteration to eliminate `SIGXCPU` mutation timeouts (`timeout=0` across all `27/27` modules).
- Upgraded `actions/checkout` to `v5.1.0` (SHA-40) and `actions/setup-python` to `v7.1.0` (SHA-40) across `.github/workflows/qa-11x-{pr,mutation-nightly}.yml` (clearing Node.js 20 deprecation warnings), pulled pinned `sinfallas/remote-graphify` and ran `./scripts/actualizar-grafos-graphify.sh` before `make certify` in `qa-11x-pr.yml` so clean CI checkouts have fresh AST graphs, and moved `pyproject.toml` restoration into the `EXIT` trap of `qa-11x-mutation-nightly.yml`.

### Changed
- Bumped `blueprints/gitlab-cd-components/app-repo-consumer.gitlab-ci.yml` pinned template ref from `v1.0.0` to `v1.1.0` and updated Docker Hub `sinfallas/base-ops-11x:latest` to point to `1.1.0` (`sha256:c3e14331...`).
- Published `ops-11x@1.1.0` (PyPI), `@sinfallas/mcp-ops-11x@1.1.0` (npmjs), and `sinfallas/base-ops-11x:1.1.0` (`linux/amd64`, digest `sha256:c3e143310386beddc7fc923368b740a9dca31f93c7fca9b65788fd432ff9a3e8`, embedding `ops-11x==1.1.0`, `0` Python CVEs, `0` secrets; OS/Go CVE rebase tracked in `ROADMAP.md` `v1.1.1`) and rotated pinned digests across `fleet-manifest-entry.json`, `contracts/v1.{0,1}.0-freeze.json`, `docker-compose.qa.yml`, `ops-11x-qa-gate.yml`, `qa-11x-pr.yml`, and `config.toml.template`.

## [1.1.0] - 2026-12-19

### Security & Hardening (`SPEC-V110-AUDIT-HARDENING`, `REQ-080`..`REQ-091`)
- **Fail-Closed Deploy Gate & Hybrid Cosign (`engine/deploy_gate.py`, `engine/_deploy_sidecars.py`, `blueprints/gitlab-cd-components/ops-11x-qa-gate.yml`):** Flipped `backup_verified` default to `False`, removed `--hmac-key`/`--fleet-hmac-key`/`--backup-unverified` CLI argv flags in favor of `0600` `--hmac-key-file`/`--fleet-hmac-key-file` and `--backup-verified`, enforced `OPS11X_REQUIRE_HMAC=1`, confined `--output` (`O_NOFOLLOW`, `0o600`), added `cosign verify-blob` delegation when verifier key/identity env is set (documenting offline stdlib structural+SHA-256 scope), and removed ~220 lines of duplicated inline Python crypto from `ops-11x-qa-gate.yml`.
- **SARIF `SEC-06`, External Suppression & Residual Engine Hardening:** Tightened per-value SOPS exemptions, removed `unix://` bypass, flagged `nginx:${TAG}`, expanded `[::]:`/shorthand DB port & secret regexes (`pypi-`, `AGE-SECRET-KEY-1`, `glft-`), scanned `.sh`/`.tf`/`.tfvars`/`Dockerfile*`, treated `status: "underReview"` as active, confined `--external-sarif` symlink chains, hardened `_token_econ.py` (`mkdtemp` `0700`, `O_NOFOLLOW` `0o600`), `_drift_ssrf.py` (NAT64/`::/96` + port allowlist), `audit_drift.py`/`dr_restore.py` size/symlink/strict-JSON guards, `_gitlab_rules.py` semantic `rules[]` precedence, `_k8s_rules.py` fail-closed PSA & ArgoCD `spec.sources[]`, and deleted dead `_is_positive_int()`.
- **Async Hardened MCP Bridge (`mcp-server/`):** Migrated `engineBridge.ts` to async `execFile` with minimal env allowlist (never leaking `PYTHONPATH`), `isAbsolute`+`X_OK` PATH guard, safe `1024 B` shebang parsing, `stderr` redaction, `index.ts` error JSON on `stderr` + child-process test, and `--test-coverage-branches=95`.
- **Docker Supply Chain, Scripts & Infra Policies:** Pinned official SHA-256 digests for `age`/`squawk`/`greenmask` + read-only `/opt/ops11x` in `docker/base-ops-11x/Dockerfile`, fixed truthful `trivy_status` + `trivy image --input` + `sha256sum -c` + `--read-only --tmpfs /tmp` in `run-image-lab.sh`, deleted orphan `scripts/audit-edge.sh`, fixed `limpieza.sh` sibling-prefix bug, enforced `--cap-drop=ALL` across scripts, hardened `deploy-gate`/`postinst.sh` (`flock`, opt-in `--remove-orphans`, compose-root allowlist, root-owned `/var/log/ops-11x`), replaced Greenmask `source` with strict env allowlist, minimized `*_egress` + added 7 healthchecks, and made OpenTofu Rego v1 policies fail-closed across all `5/5` modules.
- **CI Parity, Tiered Mutation & `v1.1.0` Freeze:** Fixed `mutmut_gates.py` (`timeout`/`not_checked` accounting + summary parser), expanded PR `only_mutate` to `10/27` + nightly `27/27` workflow, unified Python `>=3.12` (Ruff `py312`, Mypy `3.12`, CI `3.12`+`3.15`), pinned `hatchling==1.33.0`, added `qa-tofu` (`5/5`) + Trivy + `certify` to PR CI, tightened `scripts/_governance_specs.py` for `MUST`, preserved `contracts/v1.0.0-freeze.json` untouched, and added `contracts/v1.1.0-freeze.json`.

### Removed
- Deleted orphaned `scripts/audit-edge.sh` template (`0` references in repository).

## [1.0.4] - 2026-12-19

### Added
- Documented the end-to-end architecture connecting `@sinfallas/mcp-ops-11x` (Node adapter), `ops-11x` (PyPI core engine/CLI), `sinfallas/base-ops-11x` (Docker toolbox), and Launchpad `.deb` host roles in `README.{md,es.md}` and new `mcp-server/README.{md,es.md}`, shipping `README.md` inside `@sinfallas/mcp-ops-11x@1.0.4` on npmjs and refreshing `ops-11x@1.0.3` on PyPI.

## [1.0.3] - 2026-12-19

### Added
- Embedded `ops-11x==1.0.2` inside `sinfallas/base-ops-11x:1.0.2` (`docker/base-ops-11x/{pyproject.toml,uv.lock,Dockerfile}`, `15/15` verified tools incl. `ops-11x version --json`, Trivy `0` HIGH/CRITICAL, published digest `sha256:0a3ca53f...`) and synced `fleet-manifest-entry.json`, `contracts/v1.0.0-freeze.json`, `docker-compose.qa.yml`, `config.toml.template`, and `scripts/run-image-lab.sh`.
- Upgraded `mcp-server/src/engineBridge.ts` (`@sinfallas/mcp-ops-11x@1.0.3`, published on npmjs) to auto-resolve the Python `engine` across `OPS11X_PYTHON_BIN`, local monorepo checkouts, isolated `uv tool install ops-11x` / `pipx` shebangs on `PATH`, and `pip install ops-11x` (`python3`) without clobbering `PYTHONPATH`.
- Published `ops-11x@1.0.2` (`requires-python >= 3.12`, pure stdlib, lean sdist) to PyPI (`https://pypi.org/project/ops-11x/`) and updated `README.{md,es.md}` with `uv tool install ops-11x` / `pip install ops-11x`.
- Added `.env.pypi.example` template (with `!.env.pypi.example` allowlisted in `.gitignore` while `.env.pypi` stays ignored) for non-interactive PyPI publishing of `ops-11x` via `uv publish` inside ephemeral Docker, and pinned `scripts/run-qa11x-cli.sh` to `@sinfallas/mcp-qa-11x@3.23.2`.
- Published `@sinfallas/mcp-ops-11x@1.0.2` to npmjs (`https://www.npmjs.com/package/@sinfallas/mcp-ops-11x`) and updated `README.{md,es.md}` with the live package link and `npx -y @sinfallas/mcp-ops-11x --stdio` command.
- Added `mcp-server/.env.example` template for non-interactive npmjs publishing of `@sinfallas/mcp-ops-11x` (`NODE_AUTH_TOKEN`, `NPM_REGISTRY`, `NPM_ACCESS`, `NPM_TAG`, optional `NPM_OTP`; real `.env.npm` remains gitignored under `OPS-ZERO-CLEARTEXT-SECRETS-01`).

## [1.0.2] - 2026-12-19

### Added & Hardened (Wave 5.5 — Sister Interoperability, Stabilization & Official Distribution)
- **Official Launchpad PPA (`ppa:sinfallas/stuff`) & Release Sync:** Documented live signed `.deb` packages (`ops-11x-target-host` and `ops-11x-runner-host` for Ubuntu 24.04 LTS `noble` and Ubuntu 26.04 LTS `resolute`) and official distribution channels (Launchpad PPA, Docker Hub `sinfallas/base-ops-11x:1.0.1`, Git-installable CLI, and MCP server) across `README.{md,es.md}`, `packaging/deb-payloads/README.{md,es.md}`, and `docs/guides/integration-guide.{md,es.md}`, and bumped engine/MCP package metadata to `1.0.2`.
- **Official Brand Assets (`docs/brand/`):** Added canonical `ops-11x-logo.svg`, `ops-11x-logo.jpg`, and OpenGraph banner `og-default.jpg` aligned with the `QA-11X` shield visual family.
- **Cryptographic Deploy Gate & QA-11X Contract Bridge (`C-01`):** Hardened `engine/deploy_gate.py` and `blueprints/gitlab-cd-components/templates/ops-11x-qa-gate.yml` to verify canonical `"APTO PARA MERGE"`, `attestation_sha256`, `worktree_clean: true`, detached `.hmac`/`.cosign.bundle` sidecars, and `fleet.lock.json` (`certified=true` + `.sha256`), integrated into `qa-11x-lab` Stage 9 (`E2E-01`/`E2E-02`).
- **Pure Thin-Repo Governance & Boundaries (`H-01`, `H-02`):** Removed vendored `.agents/scripts/` and `.agents/schemas/`, wired `scripts/run-qa11x-cli.sh` and `scripts/check_governance.py --json`, aligned `.agents/boundaries.json` (`source`/`forbidden`, `0` cycles), and synced `architecture/ops-11x.calm.json` (`$schema` + `QA-11X v3.23` metadata).
- **Prod Hardening, Real OCI Digests, Anti-SSRF & MCP Guard (`H-04`, `H-05`, `H-06`, `H-08`, `M-01`, `M-03`):** Added KeyDB ACL template (`keydb-users.acl.template`), resolved `7` real upstream OCI digests (`--group ops-11x`), enforced SARIF `SEC-06`/`SEC-PATH-01`/`I4` hygiene, hardened `@sinfallas/mcp-ops-11x` (`OPS11X_WORKSPACE_ROOTS`, controlled local-scaffold `bootstrap_or_merge_ops` with `confirm_local_write`, frozen `pnpm-lock.yaml`), enforced default-deny RFC1918 + `OPS11X_DRIFT_ALLOW_CIDRS` in `engine/_drift_ssrf.py`, and hardened SSH drop-in `ops-11x-deploy-gate` (`192/192` Pytest `97.79%`, `29/29` BATS `98.5%` kcov, Graphify AST `2,850` nodes / `0` violations).

### Fixed
- Annotated synthetic SEC-06 redaction and HMAC unit-test fixtures in `tests/engine/test_audit_hardening.unit.py` and `tests/engine/test_deploy_gate_and_runbook.unit.py` with `# qa-secret-fixture-ok` so full-repo `./scripts/verificar-secretos.sh` passes cleanly on clean GitHub Actions checkouts (`0` exposed secrets across `279` files).
- Migrated `scripts/run-qa11x-cli.sh` (`--prefetch-dir` and online `QA_OFFLINE=0` fallback) from blocked `npm install` / absent `npx` to `pnpm add --dir /qa11x-cli --ignore-scripts --config.lockfile=false --config.package-import-method=copy` and `pnpm dlx --yes` for hardened `sinfallas/base-node-ionic:26`, extracted `scripts/_governance_specs.py` so both governance scripts pass Radon `MI Grade A (>= 20.0)` in `make qa-lint`, and isolated pytest cache to `/tmp/pytest-cache` in `pyproject.toml` so `.pytest_cache/README.md` never breaks EN/ES doc parity in GitHub Actions CI.
- Synced `contracts/v1.0.0-freeze.json` (`architecture/ops-11x.calm.json` SHA-256 `2f5f25a9...`) after Wave 5.5 added `$schema` and `QA-11X v3.23` metadata to the CALM model, and aligned `llms.txt` (`7 RO + 1 local scaffold`, `<= 4 KB`) with `AGENTS.md`.
- Replaced non-allowlisted external `owasp.org` `requirement-url` values across all 5 controls in `architecture/ops-11x.calm.json` with the offline-bundled FINOS CALM 1.2 meta-schema (`https://calm.finos.org/release/1.2/meta/control-requirement.json`) so `@finos/calm-cli --strict` passes under `--network none` in GitHub Actions CI, refreshed the CALM SHA-256 pin in `contracts/v1.0.0-freeze.json`, synced the pre-pulled `sinfallas/base-python-uv` digest in `.github/workflows/qa-11x-pr.yml`, and locked both invariants with a RED-to-GREEN regression test.

## [1.0.1] - 2026-12-17

### Added
- Applied all 4 Ecosystem Section 7 universal quality mandates across `ops-11x` without mutating any frozen `v1.0.0` schema or MCP tool contract:
  1. **Dual Human + AI-Agent UX (`QA-CLI-DUAL-UX-01`):** Added unified `ops-11x` CLI (`engine/cli.py` + `engine/_cli_ux.py` + `[project.scripts]`), uniform `--help`/`--json`/`--human` support with remediation hints and fixed exit codes (`0`/`1`/`2`/`20`) across all 8 `engine/*.py` validators, `ops-11x-deploy-gate` (`--help`/`--status --json` when `SSH_ORIGINAL_COMMAND` is empty), `mcp-ops-11x --json`, `scripts/run-ops-lab.sh --json`, and `scripts/run-dr-restore-drill.sh --json`.
  2. **Dedicated Docker Image Offline Lab (`make qa-lab-image`):** Added `scripts/run-image-lab.sh` (`--network none`, non-root `UID != 0`, `0` `/var/run/docker.sock`, Trivy `0` HIGH/CRITICAL, `14` embedded tool binary probes, deterministic `--json` + exit `20` N/A when image is absent from offline cache) with BATS + rootless `kcov >= 95%` coverage.
  3. **100% EN + ES Human Documentation Parity:** Added missing Spanish 1:1 mirrors with reciprocal language banners and H2/H3 parity for `docker/base-ops-11x/README.es.md`, `blueprints/{ai-gateway,k8s-helm,observability-lite}/README.es.md`, `packaging/deb-payloads/README.es.md`, and `docs/adr/0001-record-architecture-decisions.es.md`.
  4. **Dual Documentation (Humans + AI Agents):** Added concise root `llms.txt` (`<= 4 KB`) summarizing the 5 constitutional laws, CLI subcommands, frozen `8/8` MCP tools, `--json` flags, fixed exit codes, and frozen schemas.
- Enforced strict AI Token Economy (`OPS-AI-TOKEN-ECON-01`, `SPEC-V102-AI-TOKEN-ECONOMY`, `REQ-075`..`REQ-079`):
  - **Pass-Quiet / Fail-Verbose & Minified Summary-First JSON:** Added `engine/_token_econ.py` enforcing `NO_COLOR=1`, `0` ANSI escapes, minified JSON omitting `null`/empty keys, `PASS --json <= 2 KB`, `FAIL --json <= 8 KB` capped at `top 15` (`file:line`, `rule_id`, 1-line remediation) + `truncated: true, remaining: N` + full SARIF cached under `.agents/.cache/sarif/` (`--summary` default vs `--full`, `--limit`/`--offset`).
  - **Lightweight MCP Surface:** Defaulted `audit_infra_hardening` and `audit_live_drift` to `detail: "summary"` (with opt-in `detail: "full"`), minified all 8 MCP tool responses, and enforced `description <= 160` chars, parameter `<= 80` chars, and `tools/list <= 5 KB`.
  - **Automated Lab Gate:** Added Scenario #8 in `scripts/run-ops-lab.sh` plus Python and TypeScript token-budget suites asserting `PASS <= 2 KB`, massive `FAIL <= 8 KB` with `truncated: true`, `0` ANSI, `llms.txt <= 4 KB`, `AGENTS.md <= 8 KB`, and MCP `tools/list <= 5 KB`.
- Built, verified (`make qa-lab-image` `exit 0`, `14/14` binaries, `0` OS/Python HIGH/CRITICAL Trivy CVEs), and published `sinfallas/base-ops-11x:1.0.1` (`linux/amd64`, digest `sha256:fbaad34a579ccaad932b2cbe191a2b5ab17050a9452ba09ee83cd226f8cd2770`) to Docker Hub, pinning the real digest across `docker/base-ops-11x/fleet-manifest-entry.json`, `docker-compose.qa.yml`, and `packaging/deb-payloads/ops-11x-runner-host/files/config.toml.template`.

### Fixed
- Hardened `docker/base-ops-11x/Dockerfile` on patched `sinfallas/base-python-uv@sha256:b7b2fe03...` using `uv sync --frozen` (`docker/base-ops-11x/{pyproject.toml,uv.lock}`, satisfying `QA-DOCKER-LOCK-01`) + `apt-get upgrade`, verified 2026 pinned tool versions and SHA-256 checksums, and pre-baked `community.general==14.1.0` & `community.docker==5.4.2` collections for 100% offline `ansible-playbook --syntax-check`.
- Fixed OpenTofu formatting in `blueprints/opentofu/modules/azure/main.tf`, added `blueprints/opentofu/tests/versions.tf`, added ARM ID resource mocks and a valid `ssh-ed25519` test key in `blueprints/opentofu/tests/azure.tftest.hcl` (all `4/4` `mock_provider` suites passing live under OpenTofu `1.13.11`), and updated `Makefile`'s `qa-tofu` target (`conftest test --all-namespaces` + offline `tofu fmt`/`validate` + `ansible-playbook --syntax-check`).
- Synchronized local QA-11X governance scripts to `@sinfallas/mcp-qa-11x@3.22.0`.

## [1.0.0] - 2026-12-16

### Added
- Authored and certified Milestone 4 (`v0.4.0` → `v1.0.0`) EARS specification (`docs/specs/features/v040-k8s-helm-ai-gateway-and-v100-freeze.spec.md`, `REQ-059`..`REQ-070`, `12/12 PASS`), graduating the complete `ops-11x` sovereign infrastructure & secure delivery suite to **`v1.0.0`**.
- Completed final additive extension of `schemas/client-topology.schema.json` (`"1.0"`), `engine/_topology_m4.py`, `engine/_topology_schema.py`, and `engine/inspect_topology.py` with optional `kubernetes` (`pod_security_standard: "restricted"`), `ai_gateway` (`ollama` + `bifrost`, banning `litellm`), and node roles `"k8s_control"`, `"k8s_worker"`, and `"ai_gateway"`.
- Added optional Layer 2 `blueprints/k8s-helm/` featuring hardened Helm v2 chart `charts/ops11x-app/` (Pod Security Admission `restricted`, mandatory `@sha256:` image digests, `automountServiceAccountToken: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: [ALL]`, `RuntimeDefault` seccomp, default-deny `NetworkPolicy`, TLS+OSHP `Ingress`, `PodDisruptionBudget`, and `helm unittest` contract suite) plus manual-gate `gitops/{argocd-application,flux-helmrelease}.yaml` (`OPS-DEPLOY-GATE-01`).
- Added opt-in sovereign `blueprints/ai-gateway/` (`Ollama` MIT + `Bifrost` Go Apache-2.0, permanently banning `LiteLLM Proxy`, loopback-only `127.0.0.1` binds, SOPS+age runtime keys, positive `budget_usd_monthly` caps, internal `/metrics` for `VictoriaMetrics`, Traefik TLS+OSHP+rate-limit+CIDR allowlist) and Ansible role `blueprints/ansible-semaphore/roles/ai_gateway/` wired in `site.yml`.
- Added pure Python 3.15 stdlib auditors `engine/_k8s_rules.py` (`OPS-K8S-001`..`OPS-K8S-003`) and `engine/_ai_rules.py` (`OPS-AI-001`..`OPS-AI-003`) integrated into `engine/audit_hardening.py` (`SARIF 2.1.0` `SEC-06` redacted, `CC <= 5`, `MI >= A`, `mypy --strict`, Bandit `0`, `>= 95%` branch coverage, `mutmut` `MSI >= 80%`).
- Added self-contained `qa-11x-fleet-sync` `"1.0"` registration artifact `docker/base-ops-11x/fleet-manifest-entry.json` (`amd64`/`arm64`, non-root, Trivy `0/0`, 16 runtime probes; `0` writes to sibling repos).
- Published frozen `v1.0.0` contracts ledger (`CONTRACTS.{md,es.md}` + machine-verifiable `contracts/v1.0.0-freeze.json` pinning SHA-256 digests of all 4 JSON schemas, `fleet-manifest-entry.json`, and the frozen **`8/8` MCP tool catalog**), bilingual operator & `qa-11x` integration guides (`docs/guides/integration-guide.{md,es.md}`), expanded offline lab (`tests/lab/nominal-k8s-ai-gateway/` + degraded M4 fixtures), and updated FINOS CALM (`architecture/ops-11x.calm.json`: `16` nodes, `16` relationships, `5` controls), `skills/ops-11x-architect/SKILL.md`, `Makefile` (`qa-spec` across `v010`–`v040`), and graduated `ROADMAP.{md,es.md}`.

## [0.3.0] - 2026-12-16

### Added
- Authored and certified Milestone 3 (`v0.3.0`) EARS specification (`docs/specs/features/v030-greenmask-and-observability-lite.spec.md`, `REQ-047`..`REQ-058`, `12/12 PASS`).
- Extended `schemas/client-topology.schema.json` (`"1.0"`, strictly additive & backward-compatible), `engine/_topology_m3.py`, `engine/_topology_schema.py`, and `engine/inspect_topology.py` with optional `observability` (`<= 1024 MiB` budget), `anonymization` (`engine: "greenmask"`, `sops_seed_encrypted: true`, forbidding `"production"` target), and `"observability"` node role.
- Added `Greenmask` (`Prod -> Staging` PII-free, Apache-2.0, zero PostgreSQL server extensions) Ansible/Semaphore role `blueprints/ansible-semaphore/roles/pg_anonymize/` with deterministic HMAC masking, referential subsetting (`subset_conds`), SOPS+age runtime seed (`no_log: true`), read-only production guard (`PGOPTIONS="-c default_transaction_read_only=on"`), fail-closed host equality checks, `umask 077`, and pre-restore PII leak verification.
- Added hardened `blueprints/observability-lite/` stack (`928 MiB <= 1024 MiB` total declared `mem_limit`: `VictoriaMetrics` `128m`, `VictoriaLogs` `128m`, PostgreSQL-backed `GlitchTip` `384m` without Redis, `CrowdSec` `192m` mounting strictly `:ro` logs with `0` `/var/run/docker.sock`, and `Beszel Hub` `96m`) plus Ansible Day-2 roles `crowdsec_traefik` and `beszel_agent` wired in `site.yml` (`0` Trivy HIGH/CRITICAL IaC findings).
- Added pure Python 3.15 stdlib auditors `engine/_pii_guard.py` (`OPS-PII-001` Greenmask cleartext seed/DSN guard, `OPS-PII-002` staging SQL unmasked email/SSN/Luhn card guard with `0` raw PII echoed under `SEC-06`) and `engine/_obs_rules.py` (`OPS-OBS-001` CrowdSec `docker.sock`/`source: docker` ban, `OPS-OBS-002` observability RAM `<= 1024 MiB` enforcement, `OPS-OBS-003` zero `0.0.0.0`/wildcard exposure on ports `8428`/`9428`/`8000`/`8080`/`8090`), wired into `engine/audit_hardening.py` (`SARIF 2.1.0`, `CC <= 5`, `MI >= A`, `mypy --strict`, `>= 95%` branch coverage).
- Preserved the exact `8/8` read-only MCP tool ceiling in `@sinfallas/mcp-ops-11x` (`0` new tools) verified over real SDK `InMemoryTransport`, expanded offline lab `tests/lab/` + `scripts/run-ops-lab.sh`, and updated FINOS CALM (`architecture/ops-11x.calm.json`: `14` nodes, `14` relationships, `5` controls), `skills/ops-11x-architect/SKILL.md`, `Makefile` (`qa-spec` across `v010`–`v030`), and bilingual EN/ES documentation.

## [0.2.0] - 2026-12-16

### Added
- Authored and certified Milestone 2 (`v0.2.0`) EARS specification (`docs/specs/features/v020-unified-iac-zot-dr-and-mcp.spec.md`, `REQ-025`..`REQ-046`, `22/22 PASS`) with clean Brownfield retirement of `v0.1.0` `REQ-002`, `REQ-005`, and `REQ-021`.
- Published versioned JSON schemas (`schemas/ops-blast-radius.schema.json` `"1.0.0"` and `schemas/ops-dr-report.schema.json` `"1.0.0"`) and activated all 4 topology providers (`ssh_existing`, `proxmox`, `aws`, `azure`) and all 3 artifact profiles (`gitlab_registry`, `zot`, `zero_registry_zstd`) with strict node connectivity/spec validation and `Waves 4–5` additive `pr_verdict_attestation.json` compatibility.
- Added unified OpenTofu `>= 1.8` modules (`blueprints/opentofu/modules/{proxmox,aws,azure,ssh_existing,inventory_output}`), GitLab Managed Terraform State HTTP backend template (`backend-gitlab.tf.template`), Rego v1 OPA/Conftest policies (`no_public_datastores.rego`, `require_encryption_and_imds.rego`, `block_destructive_stateful.rego`), and offline `mock_provider` `.tftest.hcl` suites (`0` Trivy HIGH/CRITICAL IaC findings).
- Added hardened `Zot` lightweight OCI registry Ansible role (`blueprints/ansible-semaphore/roles/zot_registry/`, wired in `site.yml`) and air-gapped GitLab CD `Profile B` template (`blueprints/gitlab-cd-components/profile-b-zot-registry.yml`).
- Added pure Python 3.15 stdlib engine modules (`engine/_gitlab_rules.py` implementing `OPS-GL-001`..`OPS-GL-004` + fail-closed block-scalar handling + `Gitleaks` MIT `--redact` SEC-06 ingestion, `engine/analyze_plan.py` for OpenTofu/Ansible/Compose/`Squawk` PG17 migrations, `engine/bootstrap_ops.py` with `dry_run: true` default and zero production overwrites, `engine/dr_restore.py`, and `engine/audit_drift.py` with pinned-IP OWASP anti-SSRF and IPv4-mapped IPv6/ULA/IMDS protection → SARIF 2.1.0 `SEC-06`).
- Expanded `@sinfallas/mcp-ops-11x` (`mcp-server/`) from `4` to the ratified `8/8` read-only/plan/gate tool ceiling (`bootstrap_or_merge_ops`, `analyze_plan_blast_radius`, `verify_dr_backup_restore`, `audit_live_drift`) with broken-symlink `SEC-PATH-01` protection and full SDK `InMemoryTransport` coverage (`>= 95%`).
- Added host-orchestrated serialized non-root disposable PostgreSQL 17 DR restore drill (`scripts/run-dr-restore-drill.sh` over Docker `--internal` network with schema-agnostic table/row SHA-256 parity and `0` `docker.sock` inside containers) plus Ansible weekly cron template (`restic-dr-drill.sh.j2`).
- Added hardened non-root multi-stage `docker/base-ops-11x/Dockerfile` (`USER 10001:10001`, upstream SHA-256 verification, `0` Trivy findings) with opt-in `qa-ops-tools` Docker Compose profile.
- Updated FINOS CALM model (`architecture/ops-11x.calm.json`: `12` nodes, `12` relationships, `5` controls), `skills/ops-11x-architect/SKILL.md`, and expanded offline trimodal lab (`tests/lab/` + `scripts/run-ops-lab.sh`).

### Changed
- Migrated `packaging/deb/` to clean manual Launchpad.net payloads under `packaging/deb-payloads/ops-11x-{target,runner}-host/` (`MANIFEST.json`, verified `0755` scripts, `Conflicts: gitlab-runner`, `>= 95%` rootless `kcov` Bash coverage), removing `build-deb-offline.sh` and custom APT builders.
- Hardened `engine/runbook_gen.py` with `shlex.quote` escaping and `engine/audit_hardening.py` with fail-closed Compose YAML parse reporting.

## [0.1.0] - 2026-12-16

### Added
- Initialized QA-11X Enterprise governance (`.qa-11x.json` v3, Thin-Repo `AGENTS.md` connector + 5 `ops-11x` Constitutional Laws, `.gitignore`, `.agents/boundaries.json`, `.github/CODEOWNERS`).
- Added FINOS CALM trust-boundary model (`architecture/ops-11x.calm.json`), initial architectural decision record (`docs/adr/0001-record-architecture-decisions.md`), and progressive AI agent skill (`skills/ops-11x-architect/SKILL.md`).
- Added 1:1 bilingual repository documentation (`README`, `ROADMAP`, `CHANGELOG`, `TESTING`, `SECURITY`, `CONTRIBUTING`, `CODE_OF_CONDUCT`) and self-contained ratified architecture blueprint (`docs/architecture/ops-11x-blueprint.{md,es.md}`).
- Authored Milestone 1 (`v0.1.0`) EARS specification (`docs/specs/features/v010-secure-deploy-and-bootstrap.spec.md`, `REQ-001`..`REQ-024`, `APPROVED` with `24/24` physical conformance verified).
- Hydrated Rule Zero Docker QA harness (`Makefile`, `docker-compose.qa.yml`, `pyproject.toml` with `dependencies = []`, `lefthook.yml`, `.github/workflows/qa-11x-pr.yml` SHA-40 pinned, `.agents/scripts/`, `scripts/`, `docker/base-ops-11x/Dockerfile`, rootless Bash `kcov >= 95%`, and `make qa-mutation` `MSI >= 80%`).
- Published versioned JSON schemas (`schemas/client-topology.schema.json` `"1.0"` and `schemas/ops-deploy-verdict.schema.json` `"1.0.0"`).
- Implemented reproducible offline Docker `.deb` packages (`ops-11x-deploy-gate`, `ops-11x-target-host` with `Conflicts: gitlab-runner`, `ops-11x-runner-host`) for Ubuntu LTS (`24.04`) and Debian Stable (`12`) with ShellCheck, `shfmt`, `15` BATS tests (`96.8%` `kcov` line coverage), and `6/6` byte-identical SHA-256 verification.
- Implemented Ansible/Semaphore roles (`cis_hardening`, `docker_hardened`, `traefik_proxy` with RO socket-proxy/file provider + TLS/ACME + OSHP, optional `nginx_proxy`, `restic_backup`, `gitlab_registry`), hardened `blueprints/compose-prod/`, and 3-layer GitLab CD components (`Profile A`, `Profile C`, `when: manual` Semaphore API / SSH forced-command, opt-in QA-11X verdict gate).
- Implemented pure Python 3.15 stdlib verification engine (`engine/`: `_yaml_lite`, `_topology_schema`, `inspect_topology`, `_sarif_rules`, `audit_hardening` SARIF 2.1.0 `R6` + `SEC-06` + native Trivy/Conftest/ansible-lint ingestion, `deploy_gate`, `runbook_gen`) passing `mypy --strict`, Radon Grade A (`CC <= 5`, `MI >= A`), Bandit, `>= 95%` branch coverage (`97.77%`), and `mutmut` `MSI >= 80%` (`87.07%`).
- Implemented minimalist 4-tool read-only TypeScript MCP server (`mcp-server/`, `@sinfallas/mcp-ops-11x`) passing real SDK `InMemoryTransport` contract tests, `SEC-PATH-01`, `QA-CLI-TTY-01`, and `>= 95%` line/function coverage (`99.33%` / `100%`).
- Implemented offline trimodal lab (`tests/lab/{virgin,nominal,degraded}`), host orchestrator `scripts/run-ops-lab.sh` over Docker `internal: true` network, and `qa-11x-hub` `ssh_existing` dogfooding validation (`tests/lab/dogfood-qa-11x-hub/`).
