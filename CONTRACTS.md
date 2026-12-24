<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🔐 Frozen Contracts Registry (`CONTRACTS.md`) — `ops-11x`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](CONTRACTS.es.md)

**Scope:** Single source of truth freezing all `ops-11x` JSON Schemas, the `9/9` MCP tool catalog (`8` read-only/plan/gate/verify + `1` opt-in local scaffold), the `sinfallas/base-ops-11x` fleet-sync entry, and the bidirectional decoupled contract bridge with `qa-11x-ecosystem`.  
**Machine-Verifiable Checksums:** Active `v2.0.0` freeze [contracts/v2.0.0-freeze.json](contracts/v2.0.0-freeze.json) alongside byte-for-byte untouched historical snapshots [contracts/v1.0.0-freeze.json](contracts/v1.0.0-freeze.json) and [contracts/v1.1.0-freeze.json](contracts/v1.1.0-freeze.json) (asserted automatically in Python & TypeScript unit suites).

---

## 1. Frozen `ops-11x` Owned Contracts (`v2.0.0`)

| Contract / Artifact | File | Frozen Version | Compatibility Guarantee | Status |
| :--- | :--- | :---: | :--- | :---: |
| Client Topology Schema | `schemas/client-topology.schema.json` | `"2.0"` (`"1.0"` compat) | Supports `ssh_existing`\|`proxmox` (`mcp-proxmox-rest`)\|`aws`\|`azure` (`opentofu`), `gitlab_registry`\|`ghcr`\|`zot`\|`zero_registry_zstd`, `ssh_forced_command` default, plus `observability`, `anonymization`, `kubernetes`, `ai_gateway`. | ✅ Frozen `v2.0.0` |
| Deploy Gate Verdict Schema | `schemas/ops-deploy-verdict.schema.json` | `"1.0.0"` | Fail-closed `GO`/`NO_GO` verdict ledger (`OPS-DEPLOY-GATE-01` & `OPS-BACKUP-BEFORE-MUTATE-01`; CLI defaults `backup_verified=False`, `--hmac-key-file` `0600` only). | ✅ Frozen `v2.0.0` |
| Blast-Radius Report Schema | `schemas/ops-blast-radius.schema.json` | `"1.0.0"` | Deterministic `LOW`/`MEDIUM`/`HIGH`/`DESTRUCTIVE` classification for Cloud OpenTofu, Compose & `Squawk`. | ✅ Frozen `v2.0.0` |
| DR Restore Report Schema | `schemas/ops-dr-report.schema.json` | `"1.0.0"` | Host-orchestrated disposable PG17 restore SHA-256 parity report (`0` `docker.sock`). | ✅ Frozen `v2.0.0` |
| Fleet-Sync Manifest Entry | `docker/base-ops-11x/fleet-manifest-entry.json` | `"2.0.0"` | Conformant `qa-11x-fleet-sync` entry for slimmed `sinfallas/base-ops-11x:2.0.0` (`13` binaries / `15` probes, zero Ansible/collections, non-root, Trivy `0/0`). | ✅ Frozen `v2.0.0` |
| MCP Tool Surface (`@sinfallas/mcp-ops-11x`) | `mcp-server/src/server.ts` | `"2.0.0"` | Exactly **`9/9`** tools (`MAX_ALLOWED_MCP_TOOLS === 9`): `8` RO/plan/gate/verify (`readOnlyHint: true`, incl. `verify_live_deployment`) + `1` opt-in local scaffold `bootstrap_or_merge_ops` (`readOnlyHint: false`, `dry_run=true` default, `confirm_local_write=true`). | ✅ Frozen `v2.0.0` |
| Python Core Engine Package | `engine/__init__.py` | `"2.0.0"` | Pure stdlib (`dependencies = []`), `requires-python >= 3.12` (Docker toolbox runs `3.15`). | ✅ Frozen `v2.0.0` |
| FINOS CALM Architecture | `architecture/ops-11x.calm.json` | CALM (`2.0.0`) | `16` nodes, `16` relationships, `5` constitutional controls (`validate_calm_architecture`). | ✅ Frozen `v2.0.0` |

---

## 2. Frozen `9/9` MCP Tool Catalog (`8` RO + `1` Opt-In Local Scaffold)

1. `inspect_infra_topology` (`readOnlyHint: true`)
2. `audit_infra_hardening` (`readOnlyHint: true`)
3. `evaluate_deploy_gate` (`readOnlyHint: true`)
4. `generate_release_runbook` (`readOnlyHint: true`)
5. `bootstrap_or_merge_ops` (`readOnlyHint: false`, `idempotentHint: true`, `destructiveHint: false`, `dry_run=true` default, `confirm_local_write=true`)
6. `analyze_plan_blast_radius` (`readOnlyHint: true`)
7. `verify_dr_backup_restore` (`readOnlyHint: true`)
8. `audit_live_drift` (`readOnlyHint: true`)
9. `verify_live_deployment` (`readOnlyHint: true`, closed-loop post-deploy verification over `engine.verify_deploy`)

---

## 3. Consumed & Emitted `qa-11x` Bridge Contracts (`0` Code Coupling)

| Direction | Contract | Version | Regression Guard | Enforcement |
| :--- | :--- | :---: | :---: | :--- |
| `qa-11x` → `ops-11x` | `pr_verdict_attestation.json` | `1` (int) | `R1` + `Waves 4–5` + `C-01` | Opt-in via `require_qa11x_verdict`; fail-closed unless `verdict == "APTO PARA MERGE"`, `worktree_clean == true`, duplicate-key-free JSON, verified canonical `attestation_sha256`, and optional HMAC (`OPS11X_REQUIRE_HMAC=1`)/`.sha256`/`.cosign.bundle` sidecars; accepts `manifest_sha256: string \| null`. |
| `qa-11x` → `ops-11x` | `dist/fleet.lock.json` | `"1.0"` | `R2` + `C-01` | Fail-closed on duplicate JSON keys, uncertified/missing target `@sha256:` entry (`certified == true` required), or tampered `.sha256`/`.hmac`/`.cosign.bundle` sidecars. |
| `qa-11x` ↔ `ops-11x` | `architecture/*.calm.json` | CALM | `R5` | Discovers both `calm.json` and `*.calm.json`. |
| `ops-11x` → `qa-11x` | `*.sarif` (`OPS-*`, `GITLEAKS-*`) | `"2.1.0"` | `R6` + `SEC-06` | 4 severities (`CRITICAL`..`LOW`), suppresses only `status: "accepted"` (`"rejected"` and `"underReview"` remain active), emits `partialFingerprints.primaryLocationLineHash`, strips source snippets/secrets/PII. |

---

## 4. Evolution Policy (`v2.x`)

- **No Breaking Changes in `v2.x`:** Required fields, scalar types, rule IDs (`OPS-*`), and the `9/9` MCP ceiling are immutable across `v2.x`.
- **Immutable Historical Snapshots:** `contracts/v1.0.0-freeze.json` and `contracts/v1.1.0-freeze.json` remain untouched byte-for-byte. Every major or hardening freeze adds a new chained snapshot (`contracts/v2.0.0-freeze.json`) with matching bilingual `CONTRACTS.{md,es.md}` updates.
