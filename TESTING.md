<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🧪 Testing Strategy & Rule Zero Verification — `ops-11x`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](TESTING.es.md)

`ops-11x` enforces **Standard QA-11X (Tier: `enterprise`)** and **`OPS-RULE-ZERO`** across every stack in the monorepo (`node-backend`, `python`, `bash-scripts`).

---

## 1. Rule Zero Execution Contract

- **Zero Host Tool Runs:** All linters, typecheckers, unit tests, BATS suites, `.deb` packaging, and lab validations execute inside serialized non-root ephemeral Linux Docker containers:
  - `QA_MAX_CONCURRENT_CONTAINERS=1` (zero parallel subagent `docker run` invocations).
  - `-u "$(id -u):$(id -g)"`, `HOME=/tmp`, `--rm --restart=no --cap-drop=ALL`, `--network none` (`QA_OFFLINE=1`).
  - Zero `/var/run/docker.sock` mounts inside agent or build containers.
- **Sovereign Local Commit Gate (`QA-GIT-GATE-01`):** Every commit passes `certify_11x_gate` and `clean_workspace_11x` (purging L1 caches while keeping reports/images) before local `git commit`. Automated `git push` is strictly forbidden.

---

## 2. Stack-Specific Quality Thresholds

| Subsystem | Stack | Gates & Thresholds |
| :--- | :--- | :--- |
| `engine/` | Python 3.15 pure stdlib (`dependencies = []`) | `ruff`, `mypy --strict`, Radon `CC <= 5`, `pytest` `>= 95%` branch/diff coverage (`COVERAGE_FILE=/tmp/.coverage`), mutation testing (`MSI >= 80%`). |
| `mcp-server/` | TypeScript / Node (`@sinfallas/mcp-ops-11x`) | `tsc --noEmit` strict, ESLint / SonarJS `<= 15`, `.npmrc` `ignore-scripts=true`, Vitest `>= 95%` coverage, SDK `InMemoryTransport` contract tests (`QA-CONTRACT-SDK-01`), dual CLI/MCP `TTY` anti-hang (`QA-CLI-TTY-01`). |
| `packaging/deb/` & `scripts/` | Bash + dpkg | `shellcheck -x`, `shfmt`, BATS unit & integration suites, reproducible `.deb` builds (`SOURCE_DATE_EPOCH`) + `dpkg-deb` / `lintian` checks for Ubuntu LTS & Debian Stable, executable bit `100755` (`QA-GIT-MODE-01`). |
| `blueprints/` & `schemas/` | Ansible, GitLab CI, Compose, JSON Schema | `ansible-lint`, `trivy config`, OPA/Conftest policies, JSON Schema validation, zero `:latest` images, zero `0.0.0.0` DB exposure. |
| `architecture/` | FINOS CALM | `validate_calm_architecture` against `architecture/ops-11x.calm.json`. |
| `docs/specs/features/` | SDD / EARS | `verify_spec_conformance.py` enforcing `REQ-NNN` traceability (`file:L<line>` + literal `REQ-NNN` in tests) with zero `PENDING`/`MISSING` `MUST` items before production code certification. |

---

## 3. Embedded Offline Trimodal Lab (`tests/lab/`)

Planned for Milestone 1 (`v0.1.0`), `tests/lab/` validates every security invariant offline over a Docker `internal: true` network (host-orchestrated via `scripts/run-ops-lab.sh`):

1. **Virgin:** Minimal valid `ssh_existing` topology without optional QA-11X attestation (`require_qa11x_verdict: false`).
2. **Nominal:** Hardened multi-node topology (`ops-11x-runner-host` + `ops-11x-target-host`), Traefik RO socket-proxy + TLS/OSHP, Restic encrypted backup policy, `N-1` `@sha256:` digest, valid `pr_verdict_attestation.json` v1 (`CERTIFIED_CLEAN`), and `fleet.lock.json` v1.0.
3. **Degraded (Fail-Closed Negative Fixtures):** Cleartext `.env`/keys, `:latest` tags, `0.0.0.0:5432` DB exposure, `privileged: true`, `/var/run/docker.sock` mount, `.gitlab-ci.yml` `shell` executor, rejected/missing QA-11X verdict, and missing `N-1` rollback digest — all verified to fail closed with `SEC-06`-redacted SARIF 2.1.0 findings and `NO_GO` deploy verdicts.

---

## 4. Executable Rule Zero QA Commands (`Makefile`)

All validation targets run serialized inside non-root ephemeral Docker containers (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--network none` / `internal: true`):
- `make qa-lint` — Secret scan, Ruff check/format, `mypy --strict`, Radon Grade A (`CC <= 5`, `MI >= A`), Bandit, JSON duplicate-key check, GitHub Actions workflow audit (`lint_workflows.py`), `tsc --noEmit`, ShellCheck (`-x`), and `shfmt -i 2 -ci -d`.
- `make qa-unit` — Pytest (`>= 95%` branch coverage on `engine/`), TypeScript MCP SDK `InMemoryTransport` suite (`>= 95%` line/function coverage on `mcp-server/src/`), and BATS + rootless `kcov` (`>= 95%` line coverage writing `.agents/.cache/coverage/bash.xml`).
- `make qa-mutation` — Python `mutmut` mutation testing + deterministic `mutmut_gates.py` gate (`MSI >= 80%`).
- `make qa-deb` — Reproducible offline `.deb` build & SHA-256 verification across Ubuntu `24.04` and Debian `12` (`SOURCE_DATE_EPOCH`).
- `make qa-lab` — Offline trimodal lab (`Virgin`/`Nominal`/`Degraded`) + `qa-11x-hub` dogfooding over a Docker `--internal` network (`0` live mutations).
- `make qa-spec` — `verify_roadmap_consistency.py` and `verify_spec_conformance.py` (`REQ-001`..`REQ-024`).
- `make qa-ci` / `make qa-all` / `make certify` — Full CI parity and QA-11X certification gate.
