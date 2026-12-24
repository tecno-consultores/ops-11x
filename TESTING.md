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
| `engine/` | Python `>= 3.12` pure stdlib (Docker `3.15`; `dependencies = []`) | `ruff` (`py312`), `mypy --strict` (`3.12`, incl. `tests/engine/`, `mutmut_gates.py`, `run-bash-kcov.py`), Radon `CC <= 5`, `pytest` `>= 95%` branch/diff coverage (`COVERAGE_FILE=/tmp/.coverage`), tiered `mutmut` (`10/27` PR + `27/27` nightly, `MSI >= 80%`). |
| `mcp-server/` | TypeScript / Node (`@sinfallas/mcp-ops-11x`) | `tsc --noEmit` strict, `.npmrc` `ignore-scripts=true`, `node --test --experimental-test-coverage` (`>= 95%` line/function/branch coverage), SDK `InMemoryTransport` contract tests (`QA-CONTRACT-SDK-01`), dual CLI/MCP `TTY` anti-hang (`QA-CLI-TTY-01`). |
| `packaging/deb-payloads/` & `scripts/` | Bash (manual Launchpad.net payloads & host drills) | `shellcheck -x`, `shfmt`, BATS unit & integration suites + rootless `kcov >= 95%`, `MANIFEST.json` contract validation (`Conflicts: gitlab-runner`), executable bit `100755` (`QA-GIT-MODE-01`), real disposable PG17 `--internal` DR drill. |
| `blueprints/`, `docker/` & `schemas/` | Cloud OpenTofu (AWS/Azure), OPA Rego v1, GitLab CI, GitHub Actions CD, Compose, Dockerfile, JSON Schema | `trivy config` / `trivy image` (`0` HIGH/CRITICAL), fail-closed Rego v1 OPA/Conftest policies across all `tfplan-*.json` fixtures, `tofu fmt` (`4/4` cloud+inventory) + offline `tofu validate` (`2/4`; `aws`/`azure` under `QA_OFFLINE=0`), SHA-40 pinned GitHub Actions, JSON Schema validation (`"2.0"`/`"1.0"`), zero `:latest` images, zero `0.0.0.0` DB exposure (Ansible/Semaphore & `bpg/proxmox` retired in `v2.0.0`). |
| `architecture/` | FINOS CALM | `validate_calm_architecture` against `architecture/ops-11x.calm.json`. |
| `docs/specs/features/` | SDD / EARS | `scripts/check_governance.py` and pinned `@sinfallas/mcp-qa-11x@3.23.2` enforcing `REQ-NNN` traceability (`file:L<line>` + literal `REQ-NNN` in tests) with zero non-`PASS` `MUST` items before production code certification. |

---

## 3. Embedded Offline Trimodal Lab (`tests/lab/`)

Active across `v0.1.0`–`v2.0.0`, `tests/lab/` validates every security invariant offline over a Docker `internal: true` network (host-orchestrated via `scripts/run-ops-lab.sh`):

1. **Virgin:** Minimal valid `ssh_existing` topology without optional QA-11X attestation (`require_qa11x_verdict: false`).
2. **Nominal (`nominal/`, `nominal-proxmox-zot/`, `nominal-observability-greenmask/`, `nominal-k8s-ai-gateway/`, `dogfood-qa-11x-hub/`):** Hardened topologies covering Traefik RO socket-proxy + TLS/OSHP, Restic encrypted backup policy, `N-1` `@sha256:` digest, canonical `pr_verdict_attestation.json` v1 (`APTO PARA MERGE`, `worktree_clean: true`, real `attestation_sha256`), certified `fleet.lock.json` v1.0 (`certified: true` + `.sha256`), Proxmox + Zot, `observability-lite` (`928 MiB`, `0` `docker.sock`) + `Greenmask` masked SQL (`0` PII), and `k8s-helm` (`Pod Security restricted` + manual GitOps) + sovereign `ai-gateway` (`Ollama`+`Bifrost`).
3. **Degraded (Fail-Closed Negative Fixtures):** Cleartext `.env`/keys, `:latest` tags, `0.0.0.0:5432` DB exposure, `privileged: true`, `/var/run/docker.sock` mount, `.gitlab-ci.yml` `shell` executor / `OPS-GL-*` violations, `Gitleaks` redacted leaks, `Greenmask` cleartext seeds (`OPS-PII-001`), unmasked staging SQL PII (`OPS-PII-002`), CrowdSec `docker.sock`/`source: docker` (`OPS-OBS-001`), observability RAM `> 1024 MiB` (`OPS-OBS-002`), `0.0.0.0:8428` exposure (`OPS-OBS-003`), insecure K8s/Helm & unattended GitOps (`OPS-K8S-001..003`), banned `LiteLLM` / `0.0.0.0:11434` / cleartext AI keys & zero budget (`OPS-AI-001..003`), destructive OpenTofu/Squawk plans, rejected QA-11X verdicts, and missing `N-1` rollback digests — all verified to fail closed with `SEC-06`-redacted SARIF 2.1.0 findings and `NO_GO` deploy verdicts.

---

## 4. Executable Rule Zero QA Commands (`Makefile`)

All validation targets run serialized inside non-root ephemeral Docker containers (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--network none` / `internal: true`):
- `make qa-lint` — Secret scan, Ruff check/format, `mypy --strict`, Radon Grade A (`CC <= 5`, `MI >= A`), Bandit, JSON duplicate-key & `.agents/boundaries.json` check (`scripts/check_governance.py`), pinned `@sinfallas/mcp-qa-11x@3.23.2` security & GitHub Actions workflow audit (`scripts/run-qa11x-cli.sh`), `tsc --noEmit`, ShellCheck (`-x`), and `shfmt -i 2 -ci -d`.
- `make qa-unit` — Pytest (`>= 95%` branch coverage on `engine/`), TypeScript MCP SDK `InMemoryTransport` suite (`>= 95%` line/function/branch coverage on `mcp-server/src/`), and BATS + rootless `kcov` (`>= 95%` line coverage writing `.agents/.cache/coverage/bash.xml`).
- `make qa-mutation` — Python `mutmut` mutation testing (`10/27` critical modules in PR; nightly workflow runs `27/27`) + fail-closed `mutmut_gates.py` gate (`MSI >= 80%`, `timeout`/`not_checked` counted & failed).
- `make qa-payloads` — Validates manual Launchpad.net `.deb` payloads (`packaging/deb-payloads/`), manifests, permissions, and BATS/kcov (`>= 95%`).
- `make qa-dr` — Runs host-orchestrated serialized non-root disposable PG17 backup restore drill (`scripts/run-dr-restore-drill.sh`) over a Docker `--internal` network (`0` `docker.sock` inside containers).
- `make qa-tofu` — Optional `sinfallas/base-ops-11x` profile (`--profile ops-tools`) executing `tofu fmt`, offline `tofu validate` (`inventory_output`, `ssh_existing`; `aws`/`azure`/`proxmox` when `QA_OFFLINE=0`), multi-fixture Conftest OPA Rego v1 checks (`tests/lab/degraded/tfplan-*.json`), and `ansible-playbook --syntax-check`.
- `make qa-lab` — Offline trimodal lab (`8` scenarios: `Virgin`/`Nominal`/`Degraded` + `Proxmox`/`Zot`/Blast-Radius/`Squawk`/`Gitleaks`/`OPS-GL-*`/Drift/DR + `Greenmask`/`observability-lite`/`OPS-PII-*`/`OPS-OBS-*` + `k8s-helm`/`ai-gateway`/`OPS-K8S-*`/`OPS-AI-*` + `OPS-AI-TOKEN-ECON-01` token-budget gate) + `qa-11x-hub` dogfooding over a Docker `--internal` network (`0` live mutations).
- `make qa-lab-image` — Dedicated offline Docker image lab for `sinfallas/base-ops-11x` (`scripts/run-image-lab.sh`: `--network none`, `--read-only --tmpfs /tmp`, non-root `UID != 0`, `0` `docker.sock`, `sha256sum -c /opt/ops11x/bin.sha256sums`, `trivy image --input` `0` HIGH/CRITICAL or truthful `SKIPPED`, and `15` binaries / `17` probes; supports `--json` and exit codes `0`/`1`/`2`/`20`).
- `make qa-spec` / `make validate-calm` — Living Roadmap, `.agents/boundaries.json`, auto-discovered EARS specs `v010` (`REQ-001`..`REQ-024`, 3 `RETIRED`), `v020` (`REQ-025`..`REQ-046`), `v030` (`REQ-047`..`REQ-058`), `v040`/`v1.0.0` (`REQ-059`..`REQ-070`), `v101` (`REQ-071`..`REQ-074`), `v102` (`REQ-075`..`REQ-079`), `v110` (`REQ-080`..`REQ-091`) via `scripts/check_governance.py`, plus FINOS CALM validation via pinned `@sinfallas/mcp-qa-11x@3.23.2`.
- `make qa-ci` / `make qa-all` / `make certify` — Full CI parity and QA-11X certification gate.
