<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 📜 Registro de Cambios — `ops-11x`

> 🌐 **Idioma:** [🇬🇧 Read in English (Canonical)](CHANGELOG.md) · **Español (Espejo 1:1)**

Todos los cambios relevantes en `tecno-consultores/ops-11x` se documentan en este archivo.

El formato sigue [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) y el proyecto adhiere a [Versionado Semántico](https://semver.org/lang/es/).

## [Unreleased]

### Añadido
- Inicialización de la gobernanza QA-11X Enterprise (`.qa-11x.json` v3, conector Thin-Repo `AGENTS.md` + las 5 Leyes Constitucionales de `ops-11x`, `.gitignore`, `.agents/boundaries.json`, `.github/CODEOWNERS`).
- Modelo FINOS CALM de fronteras de confianza (`architecture/ops-11x.calm.json`) y registro inicial de decisiones arquitectónicas (`docs/adr/0001-record-architecture-decisions.md`).
- Documentación bilingüe 1:1 del repositorio (`README`, `ROADMAP`, `CHANGELOG`, `TESTING`, `SECURITY`, `CONTRIBUTING`, `CODE_OF_CONDUCT`) y copia autosuficiente del blueprint arquitectónico ratificado (`docs/architecture/ops-11x-blueprint.{md,es.md}`).
- Especificación EARS de Milestone 1 (`v0.1.0`) (`docs/specs/features/v010-secure-deploy-and-bootstrap.spec.md`, `REQ-001`..`REQ-024`, promovida a `APPROVED` con `24/24` conformidad verificada).
- Arnés Docker Regla Cero QA-11X hidratado (`Makefile`, `docker-compose.qa.yml`, `pyproject.toml` con `dependencies = []`, `lefthook.yml`, `.agents/scripts/`, `scripts/`, `docker/base-ops-11x/Dockerfile`).
- Esquemas JSON versionados publicados (`schemas/client-topology.schema.json` `"1.0"` y `schemas/ops-deploy-verdict.schema.json` `"1.0.0"`).
- Paquetes `.deb` reproducibles offline en Docker (`ops-11x-deploy-gate`, `ops-11x-target-host` con `Conflicts: gitlab-runner`, `ops-11x-runner-host`) para Ubuntu LTS (`24.04`) y Debian Stable (`12`) con ShellCheck, `shfmt` y `11` pruebas BATS (`6/6` SHA-256 idénticos).
- Roles Ansible/Semaphore (`cis_hardening`, `docker_hardened`, `traefik_proxy` con socket-proxy RO/file provider + OSHP, `nginx_proxy` opcional, `restic_backup`, `gitlab_registry`), plantilla endurecida `blueprints/compose-prod/` y componentes GitLab CD de 3 capas (`Perfil A`, `Perfil C`, `when: manual` API Semaphore / SSH forced-command y puente opt-in con veredicto QA-11X).
- Motor Python 3.15 stdlib puro (`engine/`: `_yaml_lite`, `inspect_topology`, `audit_hardening` SARIF 2.1.0 `R6` + `SEC-06`, `deploy_gate`, `runbook_gen`) aprobando `mypy --strict`, Radon Grado A (`CC <= 5`), Bandit y `>= 95%` cobertura de ramas.
- Servidor MCP TypeScript minimalista de 4 tools solo lectura (`mcp-server/`, `@sinfallas/mcp-ops-11x`) aprobando pruebas de contrato reales con SDK `InMemoryTransport`, `SEC-PATH-01`, `QA-CLI-TTY-01` y `>= 95%` cobertura de líneas/funciones.
- Laboratorio offline trimodal (`tests/lab/{virgin,nominal,degraded}`), orquestador `scripts/run-ops-lab.sh` sobre red Docker `internal: true` y validación de dogfooding `ssh_existing` para `qa-11x-hub` (`tests/lab/dogfood-qa-11x-hub/`).
