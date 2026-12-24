<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🧪 Estrategia de Pruebas y Verificación Regla Cero — `ops-11x`

> 🌐 **Idioma:** [🇬🇧 Read in English (Canonical)](TESTING.md) · **Español (Espejo 1:1)**

`ops-11x` aplica el **Estándar QA-11X (Tier: `enterprise`)** y **`OPS-RULE-ZERO`** en todos los stacks del monorepo (`node-backend`, `python`, `bash-scripts`).

---

## 1. Contrato de Ejecución Regla Cero

- **Cero Ejecuciones en el Host:** Todos los linters, verificadores de tipos, pruebas unitarias, suites BATS, empaquetado `.deb` y validaciones del laboratorio se ejecutan dentro de contenedores Linux efímeros non-root serializados:
  - `QA_MAX_CONCURRENT_CONTAINERS=1` (cero invocaciones paralelas de `docker run` por subagentes).
  - `-u "$(id -u):$(id -g)"`, `HOME=/tmp`, `--rm --restart=no --cap-drop=ALL`, `--network none` (`QA_OFFLINE=1`).
  - Cero montajes de `/var/run/docker.sock` dentro de contenedores del agente o de compilación CI.
- **Compuerta de Commit Local Soberano (`QA-GIT-GATE-01`):** Cada commit aprueba `certify_11x_gate` y `clean_workspace_11x` (purgando cachés L1 y preservando reportes/imágenes) antes del `git commit` local. El `git push` automático está estrictamente prohibido.

---

## 2. Umbrales de Calidad por Stack

| Subsistema | Stack | Compuertas y Umbrales |
| :--- | :--- | :--- |
| `engine/` | Python `>= 3.12` stdlib puro (Docker `3.15`; `dependencies = []`) | `ruff` (`py312`), `mypy --strict` (`3.12`, incl. `tests/engine/`, `mutmut_gates.py`, `run-bash-kcov.py`), Radon `CC <= 5`, `pytest` cobertura de ramas/diff `>= 95%` (`COVERAGE_FILE=/tmp/.coverage`), `mutmut` por niveles (`10/27` PR + `27/27` nightly, `MSI >= 80%`). |
| `mcp-server/` | TypeScript / Node (`@sinfallas/mcp-ops-11x`) | `tsc --noEmit` estricto, `.npmrc` `ignore-scripts=true`, `node --test --experimental-test-coverage` (`>= 95%` cobertura de líneas/funciones/ramas), pruebas de contrato SDK `InMemoryTransport` (`QA-CONTRACT-SDK-01`), anti-cuelgue `TTY` dual CLI/MCP (`QA-CLI-TTY-01`). |
| `packaging/deb-payloads/` y `scripts/` | Bash (payloads Launchpad.net manuales y simulacros host) | `shellcheck -x`, `shfmt`, suites BATS unitarias/integración + `kcov >= 95%` rootless, validación de `MANIFEST.json` (`Conflicts: gitlab-runner`), permiso ejecutable `100755` (`QA-GIT-MODE-01`), simulacro real desechable PG17 sobre red `--internal`. |
| `blueprints/`, `docker/` y `schemas/` | OpenTofu Cloud (AWS/Azure), OPA Rego v1, GitLab CI, GitHub Actions CD, Compose, Dockerfile, JSON Schema | `trivy config` / `trivy image` (`0` HIGH/CRITICAL), políticas OPA/Conftest Rego v1 fail-closed sobre todos los `tfplan-*.json`, `tofu fmt` (`4/4` cloud+inventory) + `tofu validate` offline (`2/4`; `aws`/`azure` con `QA_OFFLINE=0`), GitHub Actions fijadas por SHA-40, validación JSON Schema (`"2.0"`/`"1.0"`), cero etiquetas `:latest`, cero exposición de BD en `0.0.0.0` (Ansible/Semaphore y `bpg/proxmox` retirados en `v2.0.0`). |
| `architecture/` | FINOS CALM | `validate_calm_architecture` sobre `architecture/ops-11x.calm.json`. |
| `docs/specs/features/` | SDD / EARS | `scripts/check_governance.py` y `@sinfallas/mcp-qa-11x@3.23.2` fijado exigiendo trazabilidad `REQ-NNN` (`archivo:L<línea>` + token literal `REQ-NNN` en tests) con cero requisitos `MUST` distintos de `PASS` antes de certificar código productivo. |

---

## 3. Laboratorio Offline Trimodal Embebido (`tests/lab/`)

Activo en `v0.1.0`–`v2.0.0`, `tests/lab/` valida cada invariante de seguridad offline sobre una red Docker `internal: true` (orquestado desde el host vía `scripts/run-ops-lab.sh`):

1. **Virgin:** Topología mínima válida `ssh_existing` sin atestación opcional de QA-11X (`require_qa11x_verdict: false`).
2. **Nominal (`nominal/`, `nominal-proxmox-zot/`, `nominal-observability-greenmask/`, `nominal-k8s-ai-gateway/`, `dogfood-qa-11x-hub/`):** Topologías endurecidas cubriendo Traefik con socket-proxy RO + TLS/OSHP, política de respaldo cifrado Restic, digest `N-1` `@sha256:`, `pr_verdict_attestation.json` v1 canónico (`APTO PARA MERGE`, `worktree_clean: true`, `attestation_sha256` real), `fleet.lock.json` v1.0 certificado (`certified: true` + `.sha256`), Proxmox + Zot, `observability-lite` (`928 MiB`, `0` `docker.sock`) + SQL enmascarado con `Greenmask` (`0` PII) y `k8s-helm` (`Pod Security restricted` + GitOps manual) + `ai-gateway` soberano (`Ollama`+`Bifrost`).
3. **Degraded (Fixtures Negativos Fail-Closed):** `.env`/llaves en texto plano, etiquetas `:latest`, exposición `0.0.0.0:5432`, `privileged: true`, montaje `/var/run/docker.sock`, `shell` executor / violaciones `OPS-GL-*` en `.gitlab-ci.yml`, fugas redactadas `Gitleaks`, semillas en claro en `Greenmask` (`OPS-PII-001`), PII sin enmascarar en SQL de staging (`OPS-PII-002`), CrowdSec `docker.sock`/`source: docker` (`OPS-OBS-001`), RAM de observabilidad `> 1024 MiB` (`OPS-OBS-002`), exposición `0.0.0.0:8428` (`OPS-OBS-003`), K8s/Helm inseguros y GitOps sin gate manual (`OPS-K8S-001..003`), `LiteLLM` prohibido / `0.0.0.0:11434` / llaves IA en claro y presupuesto cero (`OPS-AI-001..003`), planes destructivos OpenTofu/Squawk, veredictos QA-11X rechazados y ausencia de digest `N-1` — todos verificados para bloquear de forma segura con hallazgos SARIF 2.1.0 redactados (`SEC-06`) y veredicto `NO_GO`.

---

## 4. Comandos Ejecutables Regla Cero (`Makefile`)

Todos los objetivos se ejecutan serializados dentro de contenedores Docker Linux efímeros non-root (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--network none` / `internal: true`):
- `make qa-lint` — Escaneo de secretos, Ruff check/format, `mypy --strict`, Radon Grado A (`CC <= 5`, `MI >= A`), Bandit, validación de llaves JSON duplicadas y `.agents/boundaries.json` (`scripts/check_governance.py`), auditoría de seguridad y workflows GitHub Actions vía `@sinfallas/mcp-qa-11x@3.23.2` fijado (`scripts/run-qa11x-cli.sh`), `tsc --noEmit`, ShellCheck (`-x`) y `shfmt -i 2 -ci -d`.
- `make qa-unit` — Pytest (`>= 95%` cobertura de ramas en `engine/`), suite TypeScript MCP SDK `InMemoryTransport` (`>= 95%` cobertura de líneas/funciones/ramas en `mcp-server/src/`) y BATS + `kcov` rootless (`>= 95%` cobertura de líneas en `.agents/.cache/coverage/bash.xml`).
- `make qa-mutation` — Pruebas de mutación Python `mutmut` (`10/27` módulos críticos en PR; nightly corre `27/27`) + compuerta fail-closed `mutmut_gates.py` (`MSI >= 80%`, contabiliza y bloquea `timeout`/`not_checked`).
- `make qa-payloads` — Valida los payloads manuales para Launchpad.net (`packaging/deb-payloads/`), manifiestos, permisos y BATS/kcov (`>= 95%`).
- `make qa-dr` — Ejecuta el simulacro desechable serializado non-root de restore PG17 (`scripts/run-dr-restore-drill.sh`) sobre red Docker `--internal` (`0` `docker.sock` dentro de contenedores).
- `make qa-tofu` — Perfil opcional `sinfallas/base-ops-11x` (`--profile ops-tools`) ejecutando `tofu fmt`, `tofu validate` offline (`inventory_output`, `ssh_existing`; `aws`/`azure`/`proxmox` con `QA_OFFLINE=0`), Conftest OPA Rego v1 multi-fixture (`tests/lab/degraded/tfplan-*.json`) y `ansible-playbook --syntax-check`.
- `make qa-lab` — Laboratorio offline trimodal (`8` escenarios: `Virgin`/`Nominal`/`Degraded` + `Proxmox`/`Zot`/Blast-Radius/`Squawk`/`Gitleaks`/`OPS-GL-*`/Drift/DR + `Greenmask`/`observability-lite`/`OPS-PII-*`/`OPS-OBS-*` + `k8s-helm`/`ai-gateway`/`OPS-K8S-*`/`OPS-AI-*` + compuerta de economía de tokens `OPS-AI-TOKEN-ECON-01`) + dogfooding `qa-11x-hub` sobre red Docker `--internal` (`0` mutaciones vivas).
- `make qa-lab-image` — Laboratorio offline dedicado para la imagen Docker `sinfallas/base-ops-11x` (`scripts/run-image-lab.sh`: `--network none`, `--read-only --tmpfs /tmp`, non-root `UID != 0`, `0` `docker.sock`, `sha256sum -c /opt/ops11x/bin.sha256sums`, `trivy image --input` `0` HIGH/CRITICAL o `SKIPPED` veraz, y `15` binarios / `17` sondas; soporta `--json` y códigos de salida `0`/`1`/`2`/`20`).
- `make qa-spec` / `make validate-calm` — Hoja de Ruta Viva, `.agents/boundaries.json`, autodescubrimiento de specs EARS `v010` (`REQ-001`..`REQ-024`, 3 `RETIRED`), `v020` (`REQ-025`..`REQ-046`), `v030` (`REQ-047`..`REQ-058`), `v040`/`v1.0.0` (`REQ-059`..`REQ-070`), `v101` (`REQ-071`..`REQ-074`), `v102` (`REQ-075`..`REQ-079`), `v110` (`REQ-080`..`REQ-091`) vía `scripts/check_governance.py`, más validación FINOS CALM vía `@sinfallas/mcp-qa-11x@3.23.2` fijado.
- `make qa-ci` / `make qa-all` / `make certify` — Paridad completa de CI y compuerta de certificación QA-11X.
