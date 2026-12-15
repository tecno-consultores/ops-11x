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
| `engine/` | Python 3.15 stdlib puro (`dependencies = []`) | `ruff`, `mypy --strict`, Radon `CC <= 5`, `pytest` cobertura de ramas/diff `>= 95%` (`COVERAGE_FILE=/tmp/.coverage`), pruebas de mutación (`MSI >= 80%`). |
| `mcp-server/` | TypeScript / Node (`@sinfallas/mcp-ops-11x`) | `tsc --noEmit` estricto, ESLint / SonarJS `<= 15`, `.npmrc` `ignore-scripts=true`, Vitest cobertura `>= 95%`, pruebas de contrato SDK `InMemoryTransport` (`QA-CONTRACT-SDK-01`), anti-cuelgue `TTY` dual CLI/MCP (`QA-CLI-TTY-01`). |
| `packaging/deb/` y `scripts/` | Bash + dpkg | `shellcheck -x`, `shfmt`, suites BATS unitarias y de integración, compilación `.deb` reproducible (`SOURCE_DATE_EPOCH`) + verificación `dpkg-deb`/`lintian` para Ubuntu LTS y Debian Stable, permiso ejecutable `100755` (`QA-GIT-MODE-01`). |
| `blueprints/` y `schemas/` | Ansible, GitLab CI, Compose, JSON Schema | `ansible-lint`, `trivy config`, políticas OPA/Conftest, validación JSON Schema, cero etiquetas `:latest`, cero exposición de BD en `0.0.0.0`. |
| `architecture/` | FINOS CALM | `validate_calm_architecture` sobre `architecture/ops-11x.calm.json`. |
| `docs/specs/features/` | SDD / EARS | `verify_spec_conformance.py` exigiendo trazabilidad `REQ-NNN` (`archivo:L<línea>` + token literal `REQ-NNN` en tests) con cero requisitos `MUST` en `PENDING`/`MISSING` antes de certificar código productivo. |

---

## 3. Laboratorio Offline Trimodal Embebido (`tests/lab/`)

Planificado para el Milestone 1 (`v0.1.0`), `tests/lab/` valida cada invariante de seguridad offline sobre una red Docker `internal: true` (orquestado desde el host vía `scripts/run-ops-lab.sh`):

1. **Virgin:** Topología mínima válida `ssh_existing` sin atestación opcional de QA-11X (`require_qa11x_verdict: false`).
2. **Nominal:** Topología multi-nodo endurecida (`ops-11x-runner-host` + `ops-11x-target-host`), Traefik con socket-proxy RO + TLS/OSHP, política de respaldo cifrado Restic, digest `N-1` `@sha256:`, `pr_verdict_attestation.json` v1 válido (`CERTIFIED_CLEAN`) y `fleet.lock.json` v1.0.
3. **Degraded (Fixtures Negativos Fail-Closed):** `.env`/llaves en texto plano, etiquetas `:latest`, exposición `0.0.0.0:5432`, `privileged: true`, montaje `/var/run/docker.sock`, `shell` executor en `.gitlab-ci.yml`, veredicto QA-11X rechazado o ausente y ausencia de digest `N-1` de rollback — todos verificados para bloquear de forma segura con hallazgos SARIF 2.1.0 redactados (`SEC-06`) y veredicto `NO_GO`.

---

## 4. Verificación en Fase 0

Durante la Fase 0 (gobernanza, documentación bilingüe, modelo CALM y spec EARS `DRAFT` — cero código de producción):
- Validar el modelo FINOS CALM mediante MCP `validate_calm_architecture`.
- Auditar higiene de gobernanza mediante MCP `reconcile_agents_governance`.
- Auditar reglas estáticas de seguridad y compuertas documentales mediante MCP `audit_security_stig_owasp` y `certify_11x_gate`.
- Los objetivos ejecutables de `Makefile` / `docker-compose.qa.yml` se activarán en la Ola 1 del Milestone 1 inmediatamente después de promover `v010-secure-deploy-and-bootstrap.spec.md` de `DRAFT` a `APPROVED`.
