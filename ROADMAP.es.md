<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🗺️ Hoja de Ruta Viva — `ops-11x`

> 🌐 **Idioma:** [🇬🇧 Read in English (Canonical)](ROADMAP.md) · **Español (Espejo 1:1)**

**Política:** Hoja de Ruta Viva Patrón A (verificada mecánicamente por `verify_roadmap_consistency.py`; los hitos completados se gradúan en [CHANGELOG.es.md](CHANGELOG.es.md)).

## 📊 Resumen de Hitos

| Hito | Nombre | Especificación / Blueprint | Estado | Progreso |
| :--- | :--- | :--- | :---: | :---: |
| **Hito 4** | `v0.4.0–v1.0.0` — `k8s-helm/`, `ai-gateway/` Soberano (`Ollama`+`Bifrost`), Fleet Sync y Congelación `v1.0.0` | [v040-k8s-helm-ai-gateway-and-v100-freeze.spec.md](docs/specs/features/v040-k8s-helm-ai-gateway-and-v100-freeze.spec.md) | ⏳ Pendiente | 0% |

---

## ⏳ Hito 4: `v0.4.0–v1.0.0` — `k8s-helm/`, `ai-gateway/` Soberano (`Ollama`+`Bifrost`), Fleet Sync y Congelación `v1.0.0`

- [ ] Implementar capa 2 opcional `k8s-helm/` (`kubeconform`, `helm unittest`, Pod Security `restricted`, GitOps ArgoCD/Flux).
- [ ] Implementar `blueprints/ai-gateway/` opt-in para inferencia LLM/MCP soberana con `Ollama` + `Bifrost` (Go, Apache-2.0, excluyendo explícitamente `LiteLLM Proxy`) detrás de Traefik con secretos SOPS+age y telemetría `VictoriaMetrics`.
- [ ] Registrar `sinfallas/base-ops-11x` en `qa-11x-fleet-sync` con rotación de digests `@sha256:`, publicar guías bilingües de integración y congelar contratos de esquemas y MCP `v1.0.0` (`<= 8` tools RO).
