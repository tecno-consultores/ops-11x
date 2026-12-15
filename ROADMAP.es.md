<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🗺️ Hoja de Ruta Viva — `ops-11x`

> 🌐 **Idioma:** [🇬🇧 Read in English (Canonical)](ROADMAP.md) · **Español (Espejo 1:1)**

**Política:** Hoja de Ruta Viva Patrón A (verificada mecánicamente por `verify_roadmap_consistency.py`).

## 📊 Resumen de Hitos

| Hito | Nombre | Especificación / Blueprint | Estado | Progreso |
| :--- | :--- | :--- | :---: | :---: |
| **Hito 0** | Fundación, Gobernanza QA-11X Enterprise y Spec `v0.1.0` | [v010-secure-deploy-and-bootstrap.spec.md](docs/specs/features/v010-secure-deploy-and-bootstrap.spec.md) | 🚧 En Progreso | 80% |
| **Hito 1** | `v0.1.0` — Núcleo de Despliegue Seguro, `.deb`, Ansible, GitLab CD y MCP Base | [v010-secure-deploy-and-bootstrap.spec.md](docs/specs/features/v010-secure-deploy-and-bootstrap.spec.md) | ⏳ Pendiente | 0% |
| **Hito 2** | `v0.2.0` — OpenTofu Unificado (`Proxmox`/`AWS`/`Azure`), `Zot` y Simulacro DR | [ops-11x-blueprint.es.md](docs/architecture/ops-11x-blueprint.es.md) | ⏳ Pendiente | 0% |
| **Hito 3** | `v0.4.0–v1.0.0` — Capa Cloud-Native, Fleet Sync y Congelación `v1.0.0` | [ops-11x-blueprint.es.md](docs/architecture/ops-11x-blueprint.es.md) | ⏳ Pendiente | 0% |

---

## 🚧 Hito 0: Fundación, Gobernanza QA-11X Enterprise y Spec `v0.1.0`

- [x] Inicializar gobernanza QA-11X Enterprise (`.qa-11x.json` v3, `AGENTS.md` con las 5 leyes constitucionales, `.gitignore`, `.agents/boundaries.json`, `architecture/ops-11x.calm.json`, `ADR-0001`, `.github/CODEOWNERS`).
- [x] Redactar documentación bilingüe 1:1 del repositorio (`README`, `ROADMAP`, `CHANGELOG`, `TESTING`, `SECURITY`, `CONTRIBUTING`, `CODE_OF_CONDUCT`).
- [x] Incorporar copia autosuficiente del blueprint arquitectónico ratificado (`docs/architecture/ops-11x-blueprint.{md,es.md}`).
- [x] Redactar especificación EARS de Milestone 1 (`docs/specs/features/v010-secure-deploy-and-bootstrap.spec.md`, `REQ-001`..`REQ-024`, `Status: DRAFT`).
- [ ] Revisión y aprobación humana de la especificación EARS de Milestone 1 (`DRAFT` → `APPROVED`).

## ⏳ Hito 1: `v0.1.0` — Núcleo de Despliegue Seguro, `.deb`, Ansible, GitLab CD y MCP Base

- [ ] Hidratar el arnés Docker Regla Cero QA-11X (`Makefile`, `docker-compose.qa.yml`, `lefthook.yml`, `.agents/scripts/`, `scripts/`, `docker/base-ops-11x/`).
- [ ] Publicar esquemas versionados (`schemas/client-topology.schema.json` `"1.0"`, `schemas/ops-deploy-verdict.schema.json` `"1.0.0"`).
- [ ] Construir paquetes `.deb` reproducibles offline en Docker (`ops-11x-deploy-gate`, `ops-11x-target-host`, `ops-11x-runner-host`) para Ubuntu LTS y Debian Stable con suites ShellCheck + BATS.
- [ ] Implementar roles Ansible/Semaphore (`cis_hardening`, `docker_hardened`, `traefik_proxy`, `nginx_proxy`, `restic_backup`, `gitlab_registry`) y plantillas endurecidas `compose-prod/`.
- [ ] Implementar templates GitLab CD de 3 capas (`Perfil A` GitLab Registry, `Perfil C` BuildKit/`zstd`, `when: manual` → API de Semaphore / SSH forced-command, puente opt-in con veredicto QA-11X).
- [ ] Implementar motor Python 3.15 stdlib puro `engine/` (`_yaml_lite`, `inspect_topology`, `audit_hardening` SARIF 2.1.0 + `SEC-06`, `deploy_gate`, `runbook_gen`) con `CC <= 5`, `mypy --strict`, `>= 95%` cobertura.
- [ ] Implementar servidor MCP TypeScript `@sinfallas/mcp-ops-11x` exponiendo 4 tools estrictamente RO/plan/gate (`inspect_infra_topology`, `audit_infra_hardening`, `evaluate_deploy_gate`, `generate_release_runbook`) con pruebas `InMemoryTransport` y `QA-CLI-TTY-01`.
- [ ] Construir laboratorio offline trimodal (`tests/lab/` Virgin/Nominal/Degraded) y validar topología `ssh_existing` y runbook de dogfooding para `qa-11x-hub`.

## ⏳ Hito 2: `v0.2.0` — OpenTofu Unificado (`Proxmox`/`AWS`/`Azure`), `Zot` y Simulacro DR

- [ ] Implementar módulos OpenTofu unificados (`Proxmox bpg/proxmox` + `cloud-init`, `AWS`, `Azure`) con GitLab Managed Terraform State y `tofu test` offline (`mock_provider`).
- [ ] Implementar `analyze_plan_blast_radius` (`engine/analyze_plan.py` + tool MCP) bloqueando borrados accidentales de bases de datos o volúmenes.
- [ ] Implementar rol Ansible para registro OCI ligero `Zot` (`Perfil B`, entornos *air-gapped*).
- [ ] Implementar `bootstrap_or_merge_ops`, `verify_dr_backup_restore` (simulacro efímero automático de restore en Docker) y `audit_live_drift` (SARIF 2.1.0 solo lectura opt-in).
- [ ] Incorporar flujo de publicación Launchpad PPA / APT estático / GitLab Package Registry para artefactos `.deb` reproducibles.

## ⏳ Hito 3: `v0.4.0–v1.0.0` — Capa Cloud-Native, Fleet Sync y Congelación `v1.0.0`

- [ ] Implementar capa 2 opcional `k8s-helm/` (`kubeconform`, `helm unittest`, Pod Security `restricted`, GitOps ArgoCD/Flux).
- [ ] Registrar `sinfallas/base-ops-11x` en `qa-11x-fleet-sync` con rotación de digests `@sha256:`.
- [ ] Publicar guía de integración bilingüe y congelar contratos de esquemas y MCP `v1.0.0` (`<= 8` tools RO).
