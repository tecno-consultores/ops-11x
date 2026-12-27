<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🔐 Política de Seguridad — `ops-11x`

> 🌐 **Idioma:** [🇬🇧 Read in English (Canonical)](SECURITY.md) · **Español (Espejo 1:1)**

La seguridad es una invariante constitucional de `tecno-consultores/ops-11x`, no un complemento opcional.

---

## 1. Garantías Constitucionales de Seguridad

1. **`OPS-RULE-ZERO`:** Todas las auditorías, linters, verificaciones de payloads para Launchpad.net y verificaciones del laboratorio corren en contenedores Docker Linux efímeros non-root serializados (`--rm --restart=no --cap-drop=ALL --network none`, `QA_MAX_CONCURRENT_CONTAINERS=1`). `/var/run/docker.sock` NUNCA se monta dentro de contenedores del agente o de compilación CI.
2. **`OPS-DEPLOY-GATE-01`:** `@sinfallas/mcp-ops-11x` expone el techo congelado de `9/9` tools (`8` solo lectura/plan/gate/verify incl. `verify_live_deployment` + `1` scaffold local opt-in `bootstrap_or_merge_ops` que exige `dry_run=true` por defecto, `confirm_local_write=true`, cero sobrescrituras y `OPS11X_WORKSPACE_ROOTS`). Ni el servidor MCP ni ningún agente IA ejecuta SSH en vivo, `tofu apply` ni mutaciones remotas de contenedores.
3. **`OPS-BACKUP-BEFORE-MUTATE-01`:** Los despliegues con estado fallan de forma segura (*fail-closed*) en `evaluate_deploy_gate` (`backup_verified=False` por defecto) sin política verificada de respaldo cifrado `Restic` + dumps lógicos consistentes y digest `@sha256:` `N-1` retenido para rollback (`< 15s`).
4. **`OPS-ZERO-CLEARTEXT-SECRETS-01`:** Cero archivos `.env`, llaves privadas o tokens de API en repositorios Git o logs de CI. Los secretos declarativos se cifran con `SOPS + age`; los secretos de ejecución del host viven estrictamente fuera de Git (`0600` vía `ops-11x-host-init` en `/etc/ops-11x/secrets/`); las llaves HMAC se leen únicamente desde archivos `0600` (`--hmac-key-file`/`--fleet-hmac-key-file`, nunca por flags de línea de comandos) y `OPS11X_REQUIRE_HMAC=1` falla cerrado sin ellas; los bundles Cosign ejecutan `cosign verify-blob` fail-closed tanto en `engine/_deploy_cosign.py` como en `ops-11x-deploy-gate`; las llaves de despliegue invocan el SSH forced-command restringido `ops-11x-deploy-gate` (`deploy|rollback|deploy-zstd` vía helper `sudoers` de mínimo privilegio `deploy-gate-exec`, cero pertenencia al grupo `docker`).
5. **`OPS-ZERO-EXPOSURE-01`:** Las bases de datos (`PostgreSQL 17`, `KeyDB`, MySQL) y sockets administrativos nunca escuchan en `0.0.0.0`. Las bases de datos productivas corren en redes Docker `internal: true` detrás de `Traefik` endurecido (socket-proxy Docker solo lectura `POST=0` o file provider por app) o `Nginx` opcional con TLS + cabeceras OWASP Secure Headers (OSHP) y firewall deny-by-default.

---

## 2. Redacción Entre Repositorios (`SEC-06`)

Todos los reportes SARIF 2.1.0 exportados por `ops-11x` (para anotaciones locales en MR o ingesta en `qa-11x-hub` / `qa-11x-compliance-bundle`) aplican estrictamente `SEC-06`:
- Eliminan fragmentos de código fuente (`snippet`, `contextRegion`, `contents`, `rendered`).
- Redactan secretos, tokens, llaves privadas y PII antes de emitir la salida.
- Emiten `partialFingerprints` y respetan el perfil de 4 niveles de severidad (`error`, `warning`, `note`, `none`), suprimiendo únicamente entradas aprobadas con `status: "accepted"` (`"rejected"` y `"underReview"` permanecen activas).

---

## 3. Versiones Soportadas

| Versión | Soporte de Seguridad |
| :--- | :---: |
| `v2.1.x` (actual) | Activo |
| `v2.0.x` | Correcciones de seguridad vía actualización a `v2.1.x` |
| `v0.1.x`–`v1.2.x` | Correcciones de seguridad vía actualización a `v2.1.x` |

---

## 4. Reporte Responsable de Vulnerabilidades

**NO** abras issues públicos en GitHub para posibles vulnerabilidades de seguridad.

Reporta vulnerabilidades de forma privada a **Seguridad de Tecno Consultores**:
- **Correo:** `soporte@tecnoconsultores.net` (asunto: `[SECURITY][ops-11x] <resumen conciso>`)
- **Acuse de recibo inicial:** en menos de `48 horas`.
- **Triaje y remediación:** Los hallazgos Críticos/Altos se atienden con prioridad inmediata, pruebas de regresión (`QA-TEST-SYNC-01`) y divulgación coordinada.
