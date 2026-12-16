<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🗺️ Hoja de Ruta Viva — `ops-11x`

> 🌐 **Idioma:** [🇬🇧 Read in English (Canonical)](ROADMAP.md) · **Español (Espejo 1:1)**

**Política:** Hoja de Ruta Viva Patrón A (verificada mecánicamente por `verify_roadmap_consistency.py`; los hitos completados se gradúan en [CHANGELOG.es.md](CHANGELOG.es.md)).

## 📊 Resumen de Hitos

| Hito | Nombre | Especificación / Blueprint | Estado | Progreso |
| :--- | :--- | :--- | :---: | :---: |
| **Hito 3** | `v0.3.0` — `Greenmask` (`Prod -> Staging` sin PII) y `observability-lite/` (`< 1 GB RAM`) | [v030-greenmask-and-observability-lite.spec.md](docs/specs/features/v030-greenmask-and-observability-lite.spec.md) | ⏳ Pendiente | 0% |
| **Hito 4** | `v0.4.0–v1.0.0` — `k8s-helm/`, `ai-gateway/` Soberano (`Ollama`+`Bifrost`), Fleet Sync y Congelación `v1.0.0` | [ops-11x-blueprint.es.md](docs/architecture/ops-11x-blueprint.es.md) | ⏳ Pendiente | 0% |

---

## ⏳ Hito 3: `v0.3.0` — `Greenmask` (`Prod -> Staging` sin PII) y `observability-lite/` (`< 1 GB RAM`)

- [ ] Implementar rol Ansible/Semaphore `pg-anonymize` usando `Greenmask` (Apache-2.0) para subconjuntos referencialmente íntegros `Prod -> Staging` y enmascaramiento determinista de PII sin extensiones en PostgreSQL (semilla en SOPS+age).
- [ ] Implementar `blueprints/observability-lite/` (`< 1 GB RAM`: `VictoriaMetrics`, `VictoriaLogs`, `GlitchTip`, `CrowdSec` montando logs `:ro` con `0` `docker.sock` y `Beszel` hub/agente) con bloque opcional `observability` en `client-topology.yaml`.

## ⏳ Hito 4: `v0.4.0–v1.0.0` — `k8s-helm/`, `ai-gateway/` Soberano (`Ollama`+`Bifrost`), Fleet Sync y Congelación `v1.0.0`

- [ ] Implementar capa 2 opcional `k8s-helm/` (`kubeconform`, `helm unittest`, Pod Security `restricted`, GitOps ArgoCD/Flux).
- [ ] Implementar `blueprints/ai-gateway/` opt-in para inferencia LLM/MCP soberana con `Ollama` + `Bifrost` (Go, Apache-2.0, excluyendo explícitamente `LiteLLM Proxy`) detrás de Traefik con secretos SOPS+age y telemetría `VictoriaMetrics`.
- [ ] Registrar `sinfallas/base-ops-11x` en `qa-11x-fleet-sync` con rotación de digests `@sha256:`, publicar guías bilingües de integración y congelar contratos de esquemas y MCP `v1.0.0` (`<= 8` tools RO).
