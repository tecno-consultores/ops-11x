<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🔐 Registro de Contratos Congelados `v1.0.0` (`CONTRACTS.es.md`) — `ops-11x`

> 🌐 **Idioma:** [🇬🇧 Read in English (Canonical)](CONTRACTS.md) · **Español (Espejo 1:1)**

**Alcance:** Fuente única de verdad que congela todos los JSON Schemas de `ops-11x`, el catálogo de `8/8` herramientas MCP de solo lectura, la entrada de `fleet-sync` para `sinfallas/base-ops-11x` y el puente desacoplado bidireccional con `qa-11x-ecosystem`.  
**Checksums Verificables por Máquina:** [contracts/v1.0.0-freeze.json](contracts/v1.0.0-freeze.json) (verificados automáticamente por las suites unitarias de Python y TypeScript).

---

## 1. Contratos Propios de `ops-11x` Congelados (`v1.0.0`)

| Contrato / Artefacto | Archivo | Versión Congelada | Garantía de Compatibilidad | Estado |
| :--- | :--- | :---: | :--- | :---: |
| Esquema de Topología de Cliente | `schemas/client-topology.schema.json` | `"1.0"` | Estrictamente aditivo (`ssh_existing`\|`proxmox`\|`aws`\|`azure`, `gitlab_registry`\|`zot`\|`zero_registry_zstd`, `observability`, `anonymization`, `kubernetes`, `ai_gateway`). | ✅ Congelado `v1.0.0` |
| Esquema de Veredicto de Despliegue | `schemas/ops-deploy-verdict.schema.json` | `"1.0.0"` | Registro fail-closed `GO`/`NO_GO` (`OPS-DEPLOY-GATE-01` y `OPS-BACKUP-BEFORE-MUTATE-01`). | ✅ Congelado `v1.0.0` |
| Esquema de Radio de Impacto | `schemas/ops-blast-radius.schema.json` | `"1.0.0"` | Clasificación determinista `LOW`/`MEDIUM`/`HIGH`/`DESTRUCTIVE` para OpenTofu/Ansible/Compose/`Squawk`. | ✅ Congelado `v1.0.0` |
| Esquema de Reporte DR | `schemas/ops-dr-report.schema.json` | `"1.0.0"` | Reporte de paridad SHA-256 del simulacro desechable PG17 orquestado en host (`0` `docker.sock`). | ✅ Congelado `v1.0.0` |
| Entrada Fleet-Sync | `docker/base-ops-11x/fleet-manifest-entry.json` | `"1.0"` | Entrada conforme a `qa-11x-fleet-sync` para `sinfallas/base-ops-11x` (`amd64`/`arm64`, non-root, Trivy `0/0`). | ✅ Congelado `v1.0.0` |
| Superficie MCP (`@sinfallas/mcp-ops-11x`) | `mcp-server/src/server.ts` | `"1.0.0"` | Exactamente **`8/8`** herramientas estrictamente RO/plan/gate (`MAX_ALLOWED_MCP_TOOLS === 8`, `0` mutaciones vivas). | ✅ Congelado `v1.0.0` |
| Arquitectura FINOS CALM | `architecture/ops-11x.calm.json` | CALM | `16` nodos, `16` relaciones, `5` controles constitucionales (`validate_calm_architecture`). | ✅ Congelado `v1.0.0` |

---

## 2. Catálogo Congelado de `8/8` Herramientas MCP de Solo Lectura

1. `inspect_infra_topology`
2. `audit_infra_hardening`
3. `evaluate_deploy_gate`
4. `generate_release_runbook`
5. `bootstrap_or_merge_ops`
6. `analyze_plan_blast_radius`
7. `verify_dr_backup_restore`
8. `audit_live_drift`

---

## 3. Contratos del Puente Bidireccional con `qa-11x` (`0` Acoplamiento de Código)

| Dirección | Contrato | Versión | Guardia de Regresión | Cumplimiento |
| :--- | :--- | :---: | :---: | :--- |
| `qa-11x` → `ops-11x` | `pr_verdict_attestation.json` | `1` (int) | `R1` + `Waves 4–5` + `C-01` | Opt-in vía `require_qa11x_verdict`; fail-closed salvo `verdict == "APTO PARA MERGE"`, `worktree_clean == true`, JSON sin claves duplicadas, `attestation_sha256` canónico verificado y sidecars opcionales HMAC/`.sha256`/`.cosign.bundle`; acepta `manifest_sha256: string \| null`. |
| `qa-11x` → `ops-11x` | `dist/fleet.lock.json` | `"1.0"` | `R2` + `C-01` | Fail-closed ante claves JSON duplicadas, digest `@sha256:` objetivo ausente o no certificado (`certified == true`), o sidecars `.sha256`/`.hmac`/`.cosign.bundle` manipulados. |
| `qa-11x` ↔ `ops-11x` | `architecture/*.calm.json` | CALM | `R5` | Descubre tanto `calm.json` como `*.calm.json`. |
| `ops-11x` → `qa-11x` | `*.sarif` (`OPS-*`, `GITLEAKS-*`) | `"2.1.0"` | `R6` + `SEC-06` | 4 severidades (`CRITICAL`..`LOW`), ignora `status: "rejected"`, emite `partialFingerprints.primaryLocationLineHash`, elimina fragmentos de código/secretos/PII. |

---

## 4. Política de Evolución (`v1.x`)

- **Sin Cambios Rupturistas en `v1.x`:** Los campos requeridos, tipos escalares, IDs de reglas (`OPS-*`) y el techo de `8/8` herramientas MCP son inmutables en `v1.x`.
- **Solo Extensiones Aditivas:** Cualquier bloque opcional futuro debe preservar 100% de retrocompatibilidad y actualizar `contracts/v1.0.0-freeze.json` únicamente bajo una versión menor documentada (`v1.x.0`) con paridad bilingüe en `CONTRACTS.{md,es.md}`.
