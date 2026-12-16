<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🗺️ Hoja de Ruta Viva — `ops-11x`

> 🌐 **Idioma:** [🇬🇧 Read in English (Canonical)](ROADMAP.md) · **Español (Espejo 1:1)**

**Política:** Hoja de Ruta Viva Patrón A (verificada mecánicamente por `verify_roadmap_consistency.py`).

## 📊 Resumen de Hitos

| Hito | Nombre | Especificación / Blueprint | Estado | Progreso |
| :--- | :--- | :--- | :---: | :---: |
| **Hito 2** | `v0.2.0` — OpenTofu Unificado (`Proxmox`/`AWS`/`Azure`), `Zot` y Simulacro DR | [ops-11x-blueprint.es.md](docs/architecture/ops-11x-blueprint.es.md) | ⏳ Pendiente | 0% |
| **Hito 3** | `v0.4.0–v1.0.0` — Capa Cloud-Native, Fleet Sync y Congelación `v1.0.0` | [ops-11x-blueprint.es.md](docs/architecture/ops-11x-blueprint.es.md) | ⏳ Pendiente | 0% |

---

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
