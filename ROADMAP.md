<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🗺️ Living Roadmap — `ops-11x`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](ROADMAP.es.md)

**Policy:** Living Roadmap Pattern A (mechanically verified by `verify_roadmap_consistency.py`; completed milestones are graduated into [CHANGELOG.md](CHANGELOG.md)).

## 📊 Milestones Summary

| Milestone | Name | Specification / Blueprint | Status | Progress |
| :--- | :--- | :--- | :---: | :---: |
| **Milestone 3** | `v0.3.0` — `Greenmask` (`Prod -> Staging` PII-Free) & `observability-lite/` (`< 1 GB RAM`) | [v030-greenmask-and-observability-lite.spec.md](docs/specs/features/v030-greenmask-and-observability-lite.spec.md) | ⏳ Pending | 0% |
| **Milestone 4** | `v0.4.0–v1.0.0` — `k8s-helm/`, Sovereign `ai-gateway/` (`Ollama`+`Bifrost`), Fleet Sync & `v1.0.0` Freeze | [ops-11x-blueprint.md](docs/architecture/ops-11x-blueprint.md) | ⏳ Pending | 0% |

---

## ⏳ Milestone 3: `v0.3.0` — `Greenmask` (`Prod -> Staging` PII-Free) & `observability-lite/` (`< 1 GB RAM`)

- [ ] Implement Ansible/Semaphore role `pg-anonymize` using `Greenmask` (Apache-2.0) for referentially intact `Prod -> Staging` subsetting and deterministic PII masking without PostgreSQL server extensions (SOPS+age hash seed).
- [ ] Implement `blueprints/observability-lite/` (`< 1 GB RAM`: `VictoriaMetrics`, `VictoriaLogs`, `GlitchTip`, `CrowdSec` mounting logs `:ro` with `0` `docker.sock`, and `Beszel` hub/agent) with optional `client-topology.yaml` `observability` block.

## ⏳ Milestone 4: `v0.4.0–v1.0.0` — `k8s-helm/`, Sovereign `ai-gateway/` (`Ollama`+`Bifrost`), Fleet Sync & `v1.0.0` Freeze

- [ ] Implement optional Layer 2 `k8s-helm/` blueprints (`kubeconform`, `helm unittest`, Pod Security `restricted`, ArgoCD/Flux GitOps).
- [ ] Implement opt-in `blueprints/ai-gateway/` for sovereign LLM/MCP inference using `Ollama` + `Bifrost` (Go, Apache-2.0, explicitly excluding `LiteLLM Proxy`) behind Traefik with SOPS+age secrets and `VictoriaMetrics` telemetry.
- [ ] Register `sinfallas/base-ops-11x` in `qa-11x-fleet-sync` with `@sha256:` pinned digest rotation, publish bilingual integration guides, and freeze `v1.0.0` schemas and MCP tool contracts (`<= 8` RO tools).
