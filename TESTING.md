<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🧪 Testing Strategy & Rule Zero Verification — `ops-11x`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](TESTING.es.md)

`ops-11x` enforces **Standard QA-11X (Tier: `enterprise`)** and **`OPS-RULE-ZERO`** across every stack in the monorepo (`node-backend`, `python`, `bash-scripts`).

---

## 1. Rule Zero Execution Contract

- **Zero Host Tool Runs:** All linters, typecheckers, unit tests, integration suites, BATS/kcov runs, `.deb` payload verifications, and lab validations execute inside serialized non-root ephemeral Linux Docker containers:
  - `QA_MAX_CONCURRENT_CONTAINERS=1` (zero parallel subagent `docker run` invocations).
  - `-u "$(id -u):$(id -g)"`, `HOME=/tmp`, `--rm --restart=no --read-only --cap-drop=ALL`, `--network none` (`QA_OFFLINE=1`).
  - Zero `/var/run/docker.sock` mounts inside agent or CI build containers.
- **Sovereign Local Commit Gate (`QA-GIT-GATE-01`):** Every commit passes `certify_11x_gate` and `clean_workspace_11x` (purging L1 caches while keeping reports/images) before local `git commit`. Automated `git push` is strictly forbidden.

---

## 2. Stack-Specific Quality Thresholds

| Subsystem | Stack | Gates & Thresholds |
| :--- | :--- | :--- |
| `engine/` | Python `>= 3.12` pure stdlib (Docker `3.15`; `dependencies = []`) | `ruff` (`py312`), `mypy --strict` (`3.12`, incl. `tests/`, `mutmut_gates.py`, `run-bash-kcov.py`), Radon Grade A (`CC <= 5`, `MI >= A`), `bandit`, `pytest` `>= 95%` branch/diff coverage (`COVERAGE_FILE=/tmp/.coverage`), tiered `mutmut` (`25+` critical modules PR + all modules nightly in isolated `:ro` copy, `MSI >= 80%`). |
| `mcp-server/` | TypeScript / Node (`@sinfallas/mcp-ops-11x`) | `tsc --noEmit` strict, offline ESLint (`mcp-server/eslint.config.mjs`) + TypeScript Compiler API AST linter (`scripts/lint-mcp-ts.mjs`), `.npmrc` `ignore-scripts=true`, `node --test --experimental-test-coverage` (`>= 95%` line/function/branch coverage), SDK `InMemoryTransport` & real `dist/src/index.js --stdio` contract tests (`QA-CONTRACT-SDK-01`), dual CLI/MCP `TTY` anti-hang (`QA-CLI-TTY-01`). |
| `packaging/deb-payloads/` & `scripts/` | Bash (manual Launchpad.net `2.1.1-1` payloads & host drills) | `shellcheck -x`, `shfmt -i 2 -ci -d`, BATS unit & integration suites + rootless `kcov >= 95%` across **all 9/9 `scripts/*.sh`** + all `.deb` payload scripts (incl. `deploy-gate-exec`), `MANIFEST.json` contract validation (`Conflicts: gitlab-runner` / `ops-11x-target-host`), executable bit `100755` (`QA-GIT-MODE-01`), real disposable `--read-only` PG17 `--internal` DR drill with row-content SHA-256 hashing. |
| `blueprints/`, `docker/` & `schemas/` | Cloud OpenTofu (AWS/Azure), OPA Rego v1, GitLab CI, GitHub Actions CD, Compose, Helm v2, Dockerfile, JSON Schema | `trivy config` / `trivy image` (`0.77.0`, `0` HIGH/CRITICAL), fail-closed Rego v1 OPA/Conftest policies across positive, delete-only & negative `tfplan-*.json` fixtures, `tofu fmt` + offline `tofu validate`/`test` (`inventory_output`, `ssh_existing`; `aws`/`azure` under `QA_OFFLINE=0`) + `tflint` (`4/4`), `helm lint --strict` + `helm template` + `helm unittest` (`9/9`), `actionlint` on all GitHub workflows, `docker compose config -q` on all 5 Compose templates, JSON Schema validation (`"2.0"` strict hybrid / `"1.0"` compat, `5/5` schemas), zero `:latest` images, zero `0.0.0.0` DB exposure. |
| `architecture/` | FINOS CALM | `validate_calm_architecture` against `architecture/ops-11x.calm.json` (`2.1.1`, 0 Ansible/Semaphore). |
| `docs/specs/features/` | SDD / EARS | `scripts/check_governance.py` (enforcing global `REQ-NNN` uniqueness + `file:L<line>` traceability) and pinned `@sinfallas/mcp-qa-11x@3.23.2`. |

---

## 3. Embedded Offline Trimodal Lab (`tests/lab/`) & Real-World Integration Chains (`tests/integration/`)

Active across `v0.1.0`–`v2.1.0`, `tests/lab/` and `tests/integration/` validate every security and runtime invariant offline:

1. **Virgin & Nominal Topologies (`tests/lab/`):** Standalone stateless (`virgin/`), hardened stateful (`nominal/`), Proxmox + Zot (`nominal-proxmox-zot/`), `observability-lite` (`928 MiB`, `0` `docker.sock`) + `Greenmask` (`nominal-observability-greenmask/`), `k8s-helm` (`Pod Security restricted` + manual GitOps) + sovereign `ai-gateway` (`Ollama`+`maximhq/bifrost`), `dogfood-qa-11x-hub/`, and `v2.0` strict hybrid + GitHub Actions fixtures.
2. **Degraded Negative Fixtures (`tests/lab/degraded/`):** Cleartext `.env`/keys, `:latest` tags, `0.0.0.0:5432` DB exposure, `privileged: true`, `/var/run/docker.sock` mount, `.gitlab-ci.yml` `OPS-GL-*` violations, `Gitleaks` redacted leaks, `Greenmask` cleartext seeds (`OPS-PII-001`), unmasked staging SQL PII (`OPS-PII-002`), CrowdSec `docker.sock` (`OPS-OBS-001`), RAM `> 1024 MiB` (`OPS-OBS-002`), `0.0.0.0:8428` (`OPS-OBS-003`), insecure K8s/Helm & unattended GitOps (`OPS-K8S-001..003`), banned `LiteLLM` (`OPS-AI-001..003`), destructive OpenTofu/Squawk plans, and tampered attestations — all verified to fail closed (`SEC-06` SARIF / `NO_GO`).
3. **Real-World Integration Chains (`tests/integration/test_real_world_chains.int.py`):** Chains `bootstrap -> inspect -> audit -> dr-verify -> gate -> runbook -> verify-deploy` against frozen JSON Schemas, runs `ops-11x audit` over all shipping `blueprints/` (`0` findings), parses `config.toml.template` via stdlib `tomllib`, exercises real loopback HTTPS/TLS handshakes (`ssl.cert_time_to_seconds()`) under non-English `LC_TIME` locales, validates all 5 Compose templates with `docker compose config -q`, and verifies real `cosign generate-key-pair` + `sign-blob` + `verify-blob` inside `qa-ops-tools`.

---

## 4. Executable Rule Zero QA Commands (`Makefile`)

All validation targets run serialized inside non-root ephemeral Docker containers (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--network none` / `internal: true`):
- `make qa-lint` — Secret scan, Ruff check/format, `mypy --strict`, Radon Grade A (`CC <= 5`, `MI >= A`), Bandit, global `REQ-NNN` uniqueness & `.agents/boundaries.json` (`scripts/check_governance.py`), pinned `@sinfallas/mcp-qa-11x@3.23.2` security audit, `tsc --noEmit`, `lint-mcp-ts.mjs`, offline ESLint, ShellCheck (`-x`), `shfmt`, and `actionlint`.
- `make qa-unit` — Pytest (`>= 95%` branch coverage on `engine/`), TypeScript MCP SDK `InMemoryTransport` & real CLI subprocess suite (`>= 95%` line/function/branch coverage on `mcp-server/src/`), and BATS + rootless `kcov` (`>= 95%` line coverage across **9/9** `scripts/*.sh` + all `.deb` payload scripts).
- `make qa-integration` — Real-world chained integration tests (`tests/integration/`), `docker compose config -q` across all 5 Compose templates, and real `cosign verify-blob` inside `qa-ops-tools`.
- `make qa-helm` — Real `helm lint --strict`, `helm template`, and `helm unittest` (`9/9`) on `blueprints/k8s-helm/charts/ops11x-app`.
- `make qa-mutation` — Python `mutmut` mutation testing (`26` critical modules in PR; nightly workflow runs all modules in an isolated `:ro` tmpfs copy) + fail-closed `mutmut_gates.py` gate (`MSI >= 80%`).
- `make qa-tofu` — `tofu fmt -check -recursive`, `inventory_output` & `ssh_existing` `validate` + `test` (`aws`/`azure` under `QA_OFFLINE=0`), `tflint` (`4/4` modules), and positive/delete-only/negative Conftest OPA Rego v1 checks.
- `make qa-dr` — Serialized non-root `--read-only` disposable PG17 backup restore drill (`scripts/run-dr-restore-drill.sh`) hashing actual row contents over a Docker `--internal` network (`0` `docker.sock`).
- `make qa-lab` & `make qa-lab-image` — Offline trimodal lab (`9` scenarios + `qa-11x-hub` dogfooding) and fail-closed `sinfallas/base-ops-11x` image lab (`13` binaries, Trivy `0.77.0` `0` HIGH/CRITICAL).
- `make qa-live-compose` — Opt-in/nightly ephemeral non-root Compose boot smoke.
- `make qa-spec` / `make validate-calm` / `make certify` — EARS specs, Living Roadmap, boundaries, FINOS CALM, and QA-11X certification gate.
