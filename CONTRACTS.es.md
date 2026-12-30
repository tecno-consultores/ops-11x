<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🔐 Registro de Contratos Congelados (`CONTRACTS.es.md`) — `ops-11x`

> 🌐 **Idioma:** [🇬🇧 Read in English (Canonical)](CONTRACTS.md) · **Español (Espejo 1:1)**

**Alcance:** Fuente única de verdad que congela todos los JSON Schemas de `ops-11x` (`5/5`), el catálogo de `9/9` herramientas MCP (`8` solo lectura/plan/gate/verify + `1` scaffold local opt-in), la entrada de `fleet-sync` para `sinfallas/base-ops-11x` y el puente desacoplado bidireccional con `qa-11x-ecosystem`.  
**Checksums Verificables por Máquina:** Congelación activa `v2.1.0` [contracts/v2.1.0-freeze.json](contracts/v2.1.0-freeze.json) junto con los snapshots históricos intactos byte-a-byte [contracts/v1.0.0-freeze.json](contracts/v1.0.0-freeze.json), [contracts/v1.1.0-freeze.json](contracts/v1.1.0-freeze.json) y [contracts/v2.0.0-freeze.json](contracts/v2.0.0-freeze.json) (verificados automáticamente por las suites unitarias de Python y TypeScript).

---

## 1. Contratos Propios de `ops-11x` Congelados (`v2.1.0`)

| Contrato / Artefacto | Archivo | Versión Congelada | Garantía de Compatibilidad | Estado |
| :--- | :--- | :---: | :--- | :---: |
| Esquema de Topología de Cliente | `schemas/client-topology.schema.json` | `"2.0"` (compat `"1.0"`) | Híbrido estricto `ADR-0002` en `"2.0"` (rechaza `semaphore_api`/rol `semaphore` retirados manteniendo compatibilidad RO `"1.0"`), `ssh_existing`\|`proxmox`\|`aws`\|`azure`, `gitlab_registry`\|`ghcr`\|`zot`\|`zero_registry_zstd`, más `observability`, `anonymization`, `kubernetes`, `ai_gateway`. | ✅ Congelado `v2.1.0` |
| Esquema de Veredicto de Despliegue | `schemas/ops-deploy-verdict.schema.json` | `"1.0.0"` | Registro fail-closed `GO`/`NO_GO` (`OPS-DEPLOY-GATE-01` y `OPS-BACKUP-BEFORE-MUTATE-01`; preserva `"rollback_digest": null`, CLI asume `backup_verified=False`, solo `--hmac-key-file` `0600`). | ✅ Congelado `v2.1.0` |
| Esquema de Radio de Impacto | `schemas/ops-blast-radius.schema.json` | `"1.0.0"` | Clasificación determinista `LOW`/`MEDIUM`/`HIGH`/`DESTRUCTIVE` para OpenTofu Cloud, Compose y `Squawk`. | ✅ Congelado `v2.1.0` |
| Esquema de Reporte DR | `schemas/ops-dr-report.schema.json` | `"1.0.0"` | Gobierna el reporte del simulacro desechable `--read-only` de restauración DR PG17/MySQL (`status`, `backup_sha256`/`dump_sha256`, SHA-256 de contenido de filas, `0` `docker.sock`); `ops-11x-restic-backup` emite por separado un recibo compacto Restic `schema_version: "1.0.0"` (`engine: "restic"`, `backup_sha256`, `snapshot_sha256`, `verified_at_utc`) aceptado por `ops-11x gate --dr-receipt` y `ops-11x verify-deploy --backup-evidence`. | ✅ Congelado `v2.1.0` |
| Esquema de Verificación Post-Despliegue | `schemas/ops-verify-deploy.schema.json` | `"1.0.0"` | Veredicto de verificación de lazo cerrado consciente de servicios sin estado (`PASS`/`FAIL`, `verified_at_utc`, contenedores, TLS/OSHP, puertos, recibo de backup) emitido por `ops-11x verify-deploy` / `verify_live_deployment`. | ✅ Congelado `v2.1.0` |
| Entrada Fleet-Sync | `docker/base-ops-11x/fleet-manifest-entry.json` | `"2.1.0"` | Entrada conforme a `qa-11x-fleet-sync` para `sinfallas/base-ops-11x:2.1.0` aligerada (`13` binarios / `15` sondas, cero Ansible/colecciones, non-root, Trivy `0/0`). | ✅ Congelado `v2.1.0` |
| Superficie MCP (`@sinfallas/mcp-ops-11x`) | `mcp-server/src/server.ts` | `"2.1.0"` | Exactamente **`9/9`** herramientas (`MAX_ALLOWED_MCP_TOOLS === 9`): `8` RO/plan/gate/verify (`readOnlyHint: true`, `openWorldHint` explícito, incl. `verify_live_deployment`) + `1` scaffold local opt-in `bootstrap_or_merge_ops` (`readOnlyHint: false`, `dry_run=true` por defecto, `confirm_local_write=true`). | ✅ Congelado `v2.1.0` |
| Paquete Motor Python Core | `engine/__init__.py` | `"2.1.0"` | Stdlib puro (`dependencies = []`), `requires-python >= 3.12` (la caja Docker usa `3.15`). | ✅ Congelado `v2.1.0` |
| Arquitectura FINOS CALM | `architecture/ops-11x.calm.json` | CALM (`2.1.0`) | `16` nodos, `16` relaciones, `5` controles constitucionales (`validate_calm_architecture`, 0 Ansible/Semaphore). | ✅ Congelado `v2.1.0` |

---

## 2. Catálogo Congelado de `9/9` Herramientas MCP (`8` RO + `1` Scaffold Local Opt-In)

1. `inspect_infra_topology` (`readOnlyHint: true`, `openWorldHint: false`)
2. `audit_infra_hardening` (`readOnlyHint: true`, `openWorldHint: false`)
3. `evaluate_deploy_gate` (`readOnlyHint: true`, `openWorldHint: false`)
4. `generate_release_runbook` (`readOnlyHint: true`, `openWorldHint: false`)
5. `bootstrap_or_merge_ops` (`readOnlyHint: false`, `idempotentHint: true`, `destructiveHint: false`, `openWorldHint: false`, `dry_run=true` por defecto, `confirm_local_write=true`)
6. `analyze_plan_blast_radius` (`readOnlyHint: true`, `openWorldHint: false`)
7. `verify_dr_backup_restore` (`readOnlyHint: true`, `openWorldHint: false`)
8. `audit_live_drift` (`readOnlyHint: true`, `openWorldHint: true`)
9. `verify_live_deployment` (`readOnlyHint: true`, `openWorldHint: true`, verificación post-despliegue de lazo cerrado sobre `engine.verify_deploy`)

---

## 3. Contratos del Puente Bidireccional con `qa-11x` (`0` Acoplamiento de Código)

| Dirección | Contrato | Versión | Guardia de Regresión | Cumplimiento |
| :--- | :--- | :---: | :---: | :--- |
| `qa-11x` → `ops-11x` | `pr_verdict_attestation.json` | `1` (int) | `R1` + `Waves 4–5` + `C-01` | Opt-in vía `require_qa11x_verdict`; fail-closed salvo `verdict == "APTO PARA MERGE"`, `release_gate.decision == "GO"` (si existe), `worktree_clean == true`, JSON sin claves duplicadas, `attestation_sha256` canónico verificado y sidecars opcionales HMAC (`OPS11X_REQUIRE_HMAC=1`)/`.sha256`/`.cosign.bundle`; acepta `manifest_sha256: string \| null`. |
| `qa-11x` → `ops-11x` | `dist/fleet.lock.json` | `"1.0"` | `R2` + `C-01` | Fail-closed ante claves JSON duplicadas, digest `@sha256:` objetivo ausente o no certificado (`certified == true`), o sidecars `.sha256`/`.hmac`/`.cosign.bundle` manipulados. |
| `qa-11x` ↔ `ops-11x` | `architecture/*.calm.json` | CALM | `R5` | Descubre tanto `calm.json` como `*.calm.json`. |
| `ops-11x` → `qa-11x` | `*.sarif` (`OPS-*`, `GITLEAKS-*`) | `"2.1.0"` | `R6` + `SEC-06` | 4 severidades (`CRITICAL`..`LOW`), suprime únicamente `status: "accepted"` (`"rejected"` y `"underReview"` permanecen activos), emite `partialFingerprints.primaryLocationLineHash`, elimina fragmentos de código/secretos/PII. |

---

## 4. Política de Evolución (`v2.x`)

- **Sin Cambios Rupturistas en `v2.x`:** Los campos requeridos, tipos escalares, IDs de reglas (`OPS-*`) y el techo de `9/9` herramientas MCP son inmutables en `v2.x`.
- **Snapshots Históricos Inmutables:** `contracts/v1.0.0-freeze.json`, `contracts/v1.1.0-freeze.json` y `contracts/v2.0.0-freeze.json` permanecen intactos byte-a-byte. Cada congelación de endurecimiento añade un nuevo snapshot encadenado (`contracts/v2.1.0-freeze.json`) con paridad bilingüe en `CONTRACTS.{md,es.md}`.
