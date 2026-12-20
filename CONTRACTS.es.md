<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🔐 Registro de Contratos Congelados (`CONTRACTS.es.md`) — `ops-11x`

> 🌐 **Idioma:** [🇬🇧 Read in English (Canonical)](CONTRACTS.md) · **Español (Espejo 1:1)**

**Alcance:** Fuente única de verdad que congela todos los JSON Schemas de `ops-11x`, el catálogo de `8/8` herramientas MCP (`7` solo lectura/plan/gate + `1` scaffold local opt-in), la entrada de `fleet-sync` para `sinfallas/base-ops-11x` y el puente desacoplado bidireccional con `qa-11x-ecosystem`.  
**Checksums Verificables por Máquina:** Base inmutable [contracts/v1.0.0-freeze.json](contracts/v1.0.0-freeze.json) (intacta byte-a-byte) y snapshot aditivo endurecido [contracts/v1.1.0-freeze.json](contracts/v1.1.0-freeze.json) (verificados automáticamente por las suites unitarias de Python y TypeScript).

---

## 1. Contratos Propios de `ops-11x` Congelados (`v1.0.0` → `v1.1.0`)

| Contrato / Artefacto | Archivo | Versión Congelada | Garantía de Compatibilidad | Estado |
| :--- | :--- | :---: | :--- | :---: |
| Esquema de Topología de Cliente | `schemas/client-topology.schema.json` | `"1.0"` | Estrictamente aditivo (`ssh_existing`\|`proxmox`\|`aws`\|`azure`, `gitlab_registry`\|`zot`\|`zero_registry_zstd`, `observability`, `anonymization`, `kubernetes`, `ai_gateway`). | ✅ Congelado `v1.0.0` |
| Esquema de Veredicto de Despliegue | `schemas/ops-deploy-verdict.schema.json` | `"1.0.0"` | Registro fail-closed `GO`/`NO_GO` (`OPS-DEPLOY-GATE-01` y `OPS-BACKUP-BEFORE-MUTATE-01`; CLI asume `backup_verified=False`, solo `--hmac-key-file` `0600`). | ✅ Congelado `v1.0.0` |
| Esquema de Radio de Impacto | `schemas/ops-blast-radius.schema.json` | `"1.0.0"` | Clasificación determinista `LOW`/`MEDIUM`/`HIGH`/`DESTRUCTIVE` para OpenTofu/Ansible/Compose/`Squawk`. | ✅ Congelado `v1.0.0` |
| Esquema de Reporte DR | `schemas/ops-dr-report.schema.json` | `"1.0.0"` | Reporte de paridad SHA-256 del simulacro desechable PG17 orquestado en host (`0` `docker.sock`). | ✅ Congelado `v1.0.0` |
| Entrada Fleet-Sync | `docker/base-ops-11x/fleet-manifest-entry.json` | `"1.0"` | Entrada conforme a `qa-11x-fleet-sync` para `sinfallas/base-ops-11x` (`linux/amd64` publicado; `arm64` pendiente de QEMU/builder nativo; non-root, Trivy `0/0`, `15` binarios / `17` sondas). | ✅ Congelado `v1.0.0` |
| Superficie MCP (`@sinfallas/mcp-ops-11x`) | `mcp-server/src/server.ts` | `"1.1.0"` | Exactamente **`8/8`** herramientas (`MAX_ALLOWED_MCP_TOOLS === 8`): `7` RO/plan/gate (`readOnlyHint: true`) + `1` scaffold local opt-in `bootstrap_or_merge_ops` (`readOnlyHint: false`, `dry_run=true` por defecto, `confirm_local_write=true`). | ✅ Congelado `v1.1.0` |
| Paquete Motor Python Core | `engine/__init__.py` | `"1.1.0"` | Stdlib puro (`dependencies = []`), `requires-python >= 3.12` (la caja Docker usa `3.15`). | ✅ Congelado `v1.1.0` |
| Arquitectura FINOS CALM | `architecture/ops-11x.calm.json` | CALM | `16` nodos, `16` relaciones, `5` controles constitucionales (`validate_calm_architecture`). | ✅ Congelado `v1.0.0` |

---

## 2. Catálogo Congelado de `8/8` Herramientas MCP (`7` RO + `1` Scaffold Local Opt-In)

1. `inspect_infra_topology` (`readOnlyHint: true`)
2. `audit_infra_hardening` (`readOnlyHint: true`)
3. `evaluate_deploy_gate` (`readOnlyHint: true`)
4. `generate_release_runbook` (`readOnlyHint: true`)
5. `bootstrap_or_merge_ops` (`readOnlyHint: false`, `idempotentHint: true`, `destructiveHint: false`, `dry_run=true` por defecto, `confirm_local_write=true`)
6. `analyze_plan_blast_radius` (`readOnlyHint: true`)
7. `verify_dr_backup_restore` (`readOnlyHint: true`)
8. `audit_live_drift` (`readOnlyHint: true`)

---

## 3. Contratos del Puente Bidireccional con `qa-11x` (`0` Acoplamiento de Código)

| Dirección | Contrato | Versión | Guardia de Regresión | Cumplimiento |
| :--- | :--- | :---: | :---: | :--- |
| `qa-11x` → `ops-11x` | `pr_verdict_attestation.json` | `1` (int) | `R1` + `Waves 4–5` + `C-01` | Opt-in vía `require_qa11x_verdict`; fail-closed salvo `verdict == "APTO PARA MERGE"`, `worktree_clean == true`, JSON sin claves duplicadas, `attestation_sha256` canónico verificado y sidecars opcionales HMAC (`OPS11X_REQUIRE_HMAC=1` falla cerrado sin archivo de llave)/`.sha256`/`.cosign.bundle`; acepta `manifest_sha256: string \| null`. Si se configura `OPS11X_COSIGN_PUBLIC_KEY` o `OPS11X_COSIGN_CERT_IDENTITY`+`OPS11X_COSIGN_CERT_OIDC_ISSUER`, delega en `cosign verify-blob`; el modo offline stdlib sin `cosign` solo realiza validación estructural + SHA-256. |
| `qa-11x` → `ops-11x` | `dist/fleet.lock.json` | `"1.0"` | `R2` + `C-01` | Fail-closed ante claves JSON duplicadas, digest `@sha256:` objetivo ausente o no certificado (`certified == true`), o sidecars `.sha256`/`.hmac`/`.cosign.bundle` manipulados (`deploy-gate` mantiene `FLEET_LOCK_PATH` opt-in). |
| `qa-11x` ↔ `ops-11x` | `architecture/*.calm.json` | CALM | `R5` | Descubre tanto `calm.json` como `*.calm.json`. |
| `ops-11x` → `qa-11x` | `*.sarif` (`OPS-*`, `GITLEAKS-*`) | `"2.1.0"` | `R6` + `SEC-06` | 4 severidades (`CRITICAL`..`LOW`), suprime únicamente `status: "accepted"` (tanto `"rejected"` como `"underReview"` permanecen activos), emite `partialFingerprints.primaryLocationLineHash`, elimina fragmentos de código/secretos/PII. |

---

## 4. Política de Evolución (`v1.x`)

- **Sin Cambios Rupturistas en `v1.x`:** Los campos requeridos, tipos escalares, IDs de reglas (`OPS-*`) y el techo de `8/8` herramientas MCP son inmutables en `v1.x`.
- **Snapshots Fail-Closed de Endurecimiento:** `contracts/v1.0.0-freeze.json` permanece inmutable byte-a-byte. Las versiones de endurecimiento añaden un nuevo snapshot versionado (`contracts/v1.1.0-freeze.json`) únicamente bajo una versión menor documentada (`v1.x.0`) con paridad bilingüe en `CONTRACTS.{md,es.md}`.
