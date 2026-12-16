<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🗺️ Living Roadmap — `ops-11x`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](ROADMAP.es.md)

**Policy:** Living Roadmap Pattern A (mechanically verified by `verify_roadmap_consistency.py`; completed milestones are graduated into [CHANGELOG.md](CHANGELOG.md)).

## 📊 Milestones Summary

| Milestone | Name | Specification / Blueprint | Status | Progress |
| :--- | :--- | :--- | :---: | :---: |
| **Milestone 4** | `v0.4.0–v1.0.0` — `k8s-helm/`, Sovereign `ai-gateway/` (`Ollama`+`Bifrost`), Fleet Sync & `v1.0.0` Freeze | [ops-11x-blueprint.md](docs/architecture/ops-11x-blueprint.md) | ⏳ Pending | 0% |

---

## ⏳ Milestone 4: `v0.4.0–v1.0.0` — `k8s-helm/`, Sovereign `ai-gateway/` (`Ollama`+`Bifrost`), Fleet Sync & `v1.0.0` Freeze

- [ ] Implement optional Layer 2 `k8s-helm/` blueprints (`kubeconform`, `helm unittest`, Pod Security `restricted`, ArgoCD/Flux GitOps).
- [ ] Implement opt-in `blueprints/ai-gateway/` for sovereign LLM/MCP inference using `Ollama` + `Bifrost` (Go, Apache-2.0, explicitly excluding `LiteLLM Proxy`) behind Traefik with SOPS+age secrets and `VictoriaMetrics` telemetry.
- [ ] Register `sinfallas/base-ops-11x` in `qa-11x-fleet-sync` with `@sha256:` pinned digest rotation, publish bilingual integration guides, and freeze `v1.0.0` schemas and MCP tool contracts (`<= 8` RO tools).
