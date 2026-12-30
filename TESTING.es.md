<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🧪 Estrategia de Pruebas y Verificación Regla Cero — `ops-11x`

> 🌐 **Idioma:** [🇬🇧 Read in English (Canonical)](TESTING.md) · **Español (Espejo 1:1)**

`ops-11x` aplica el **Estándar QA-11X (Tier: `enterprise`)** y **`OPS-RULE-ZERO`** en todos los stacks del monorepo (`node-backend`, `python`, `bash-scripts`).

---

## 1. Contrato de Ejecución Regla Cero

- **Cero Ejecuciones en el Host:** Todos los linters, verificadores de tipos, pruebas unitarias, suites de integración, ejecuciones BATS/kcov, verificaciones de payloads `.deb` y validaciones del laboratorio se ejecutan dentro de contenedores Linux efímeros non-root serializados:
  - `QA_MAX_CONCURRENT_CONTAINERS=1` (cero invocaciones paralelas de `docker run` por subagentes).
  - `-u "$(id -u):$(id -g)"`, `HOME=/tmp`, `--rm --restart=no --read-only --cap-drop=ALL`, `--network none` (`QA_OFFLINE=1`).
  - Cero montajes de `/var/run/docker.sock` dentro de contenedores del agente o de compilación CI.
- **Compuerta de Commit Local Soberano (`QA-GIT-GATE-01`):** Cada commit aprueba `certify_11x_gate` y `clean_workspace_11x` (purgando cachés L1 y preservando reportes/imágenes) antes del `git commit` local. El `git push` automático está estrictamente prohibido.

---

## 2. Umbrales de Calidad por Stack

| Subsistema | Stack | Compuertas y Umbrales |
| :--- | :--- | :--- |
| `engine/` | Python `>= 3.12` stdlib puro (Docker `3.15`; `dependencies = []`) | `ruff` (`py312`), `mypy --strict` (`3.12`, incl. `tests/`, `mutmut_gates.py`, `run-bash-kcov.py`), Radon Grado A (`CC <= 5`, `MI >= A`), `bandit`, `pytest` cobertura de ramas/diff `>= 95%` (`COVERAGE_FILE=/tmp/.coverage`), `mutmut` por niveles (`25+` módulos críticos en PR + todos los módulos en nightly sobre copia `:ro` aislada, `MSI >= 80%`). |
| `mcp-server/` | TypeScript / Node (`@sinfallas/mcp-ops-11x`) | `tsc --noEmit` estricto, ESLint offline (`mcp-server/eslint.config.mjs`) + linter AST con TypeScript Compiler API (`scripts/lint-mcp-ts.mjs`), `.npmrc` `ignore-scripts=true`, `node --test --experimental-test-coverage` (`>= 95%` cobertura de líneas/funciones/ramas), pruebas de contrato SDK `InMemoryTransport` y subproceso real `dist/src/index.js --stdio` (`QA-CONTRACT-SDK-01`), anti-cuelgue `TTY` dual CLI/MCP (`QA-CLI-TTY-01`). |
| `packaging/deb-payloads/` y `scripts/` | Bash (payloads Launchpad.net `2.1.1-1` y simulacros host) | `shellcheck -x`, `shfmt -i 2 -ci -d`, suites BATS unitarias/integración + `kcov >= 95%` rootless cubriendo **los 9/9 `scripts/*.sh`** + todos los scripts de payloads `.deb` (incl. `deploy-gate-exec`), validación de `MANIFEST.json` (`Conflicts: gitlab-runner` / `ops-11x-target-host`), permiso ejecutable `100755` (`QA-GIT-MODE-01`), simulacro real desechable `--read-only` PG17 sobre red `--internal` con hash de contenido de filas. |
| `blueprints/`, `docker/` y `schemas/` | OpenTofu Cloud (AWS/Azure), OPA Rego v1, GitLab CI, GitHub Actions CD, Compose, Helm v2, Dockerfile, JSON Schema | `trivy config` / `trivy image` (`0.77.0`, `0` HIGH/CRITICAL), políticas OPA/Conftest Rego v1 fail-closed sobre planes positivos, `delete`-only y negativos (`tfplan-*.json`), `tofu fmt` + `tofu validate`/`test` offline (`inventory_output`, `ssh_existing`; `aws`/`azure` con `QA_OFFLINE=0`) + `tflint` (`4/4`), `helm lint --strict` + `helm template` + `helm unittest` (`9/9`), `actionlint` en todos los workflows GitHub, `docker compose config -q` en las 5 plantillas Compose, validación JSON Schema (`"2.0"` híbrido estricto / compat `"1.0"`, `5/5` esquemas), cero `:latest`, cero exposición `0.0.0.0`. |
| `architecture/` | FINOS CALM | `validate_calm_architecture` sobre `architecture/ops-11x.calm.json` (`2.1.1`, 0 Ansible/Semaphore). |
| `docs/specs/features/` | SDD / EARS | `scripts/check_governance.py` (exigiendo unicidad global `REQ-NNN` + trazabilidad `archivo:L<línea>`) y `@sinfallas/mcp-qa-11x@3.23.2` fijado. |

---

## 3. Laboratorio Offline Trimodal (`tests/lab/`) y Cadenas de Integración Real (`tests/integration/`)

Activo en `v0.1.0`–`v2.1.0`, `tests/lab/` y `tests/integration/` validan cada invariante de seguridad y ejecución offline:

1. **Topologías Virgin y Nominal (`tests/lab/`):** Autónomo sin estado (`virgin/`), productivo con estado (`nominal/`), Proxmox + Zot (`nominal-proxmox-zot/`), `observability-lite` (`928 MiB`, `0` `docker.sock`) + `Greenmask` (`nominal-observability-greenmask/`), `k8s-helm` (`Pod Security restricted` + GitOps manual) + `ai-gateway` soberano (`Ollama`+`maximhq/bifrost`), `dogfood-qa-11x-hub/` y fixtures híbridos estrictos `v2.0` + GitHub Actions.
2. **Fixtures Negativos Degraded (`tests/lab/degraded/`):** `.env`/llaves en texto plano, etiquetas `:latest`, exposición `0.0.0.0:5432`, `privileged: true`, montaje `/var/run/docker.sock`, violaciones `OPS-GL-*`, fugas redactadas `Gitleaks`, semillas en claro `Greenmask` (`OPS-PII-001`), PII sin enmascarar (`OPS-PII-002`), CrowdSec `docker.sock` (`OPS-OBS-001`), RAM `> 1024 MiB` (`OPS-OBS-002`), `0.0.0.0:8428` (`OPS-OBS-003`), K8s/Helm inseguros (`OPS-K8S-001..003`), `LiteLLM` prohibido (`OPS-AI-001..003`), planes destructivos OpenTofu/Squawk y atestaciones manipuladas — todos verificados para fallar cerrados (`SARIF SEC-06` / `NO_GO`).
3. **Cadenas de Integración Real (`tests/integration/test_real_world_chains.int.py`):** Encadena `bootstrap -> inspect -> audit -> dr-verify -> gate -> runbook -> verify-deploy` validando contra los JSON Schemas congelados, ejecuta `ops-11x audit` sobre todos los `blueprints/` (`0` hallazgos), parsea `config.toml.template` con `tomllib`, ejercita handshakes HTTPS/TLS reales en loopback (`ssl.cert_time_to_seconds()`) bajo locales `LC_TIME` no ingleses, valida las 5 plantillas Compose con `docker compose config -q` y verifica `cosign generate-key-pair` + `sign-blob` + `verify-blob` real dentro de `qa-ops-tools`.

---

## 4. Comandos Ejecutables Regla Cero (`Makefile`)

Todos los objetivos se ejecutan serializados dentro de contenedores Docker Linux efímeros non-root (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--network none` / `internal: true`):
- `make qa-lint` — Escaneo de secretos, Ruff check/format, `mypy --strict`, Radon Grado A (`CC <= 5`, `MI >= A`), Bandit, unicidad global `REQ-NNN` y `.agents/boundaries.json` (`scripts/check_governance.py`), auditoría de seguridad vía `@sinfallas/mcp-qa-11x@3.23.2`, `tsc --noEmit`, `lint-mcp-ts.mjs`, ESLint offline, ShellCheck (`-x`), `shfmt` y `actionlint`.
- `make qa-unit` — Pytest (`>= 95%` cobertura de ramas en `engine/`), suite TypeScript MCP SDK `InMemoryTransport` y subproceso CLI real (`>= 95%` cobertura de líneas/funciones/ramas en `mcp-server/src/`) y BATS + `kcov` rootless (`>= 95%` cobertura de líneas sobre **9/9** `scripts/*.sh` + todos los payloads `.deb`).
- `make qa-integration` — Pruebas de integración encadenadas reales (`tests/integration/`), `docker compose config -q` sobre las 5 plantillas Compose y `cosign verify-blob` real en `qa-ops-tools`.
- `make qa-helm` — `helm lint --strict`, `helm template` y `helm unittest` (`9/9`) reales sobre `blueprints/k8s-helm/charts/ops11x-app`.
- `make qa-mutation` — Pruebas de mutación Python `mutmut` (`26` módulos críticos en PR; nightly corre todos los módulos en copia tmpfs `:ro` aislada) + compuerta fail-closed `mutmut_gates.py` (`MSI >= 80%`).
- `make qa-tofu` — `tofu fmt -check -recursive`, `validate` + `test` en `inventory_output` y `ssh_existing` (`aws`/`azure` con `QA_OFFLINE=0`), `tflint` (`4/4` módulos) y Conftest OPA Rego v1 positivo, `delete`-only y negativo.
- `make qa-dr` — Simulacro desechable serializado non-root `--read-only` de restore PG17 (`scripts/run-dr-restore-drill.sh`) con hash de contenido real de filas sobre red `--internal` (`0` `docker.sock`).
- `make qa-lab` y `make qa-lab-image` — Laboratorio offline trimodal (`9` escenarios + dogfooding `qa-11x-hub`) y laboratorio fail-closed de imagen `sinfallas/base-ops-11x` (`13` binarios, Trivy `0.77.0` `0` HIGH/CRITICAL).
- `make qa-live-compose` — Smoke efímero non-root de arranque real (opt-in/nightly).
- `make qa-spec` / `make validate-calm` / `make certify` — Specs EARS, Hoja de Ruta Viva, fronteras, FINOS CALM y compuerta de certificación QA-11X.
