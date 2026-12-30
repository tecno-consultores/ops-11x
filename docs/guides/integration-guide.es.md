<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 📘 Guía de Operación Soberana e Integración con `qa-11x` (`v2.1.0`)

> 🌐 **Idioma:** [🇬🇧 Read in English (Canonical)](integration-guide.md) · **Español (Espejo 1:1)**

Esta guía orienta a ingenieros de plataforma para operar `tecno-consultores/ops-11x` (`v2.1.0`) de forma autónoma o conectado con `qa-11x` mediante contratos JSON/SARIF congelados (`0` acoplamiento de código, `0` credenciales vivas dentro de `qa-11x` o agentes IA).

---

## 1. Inicio Rápido: Modo Autónomo vs. Puente con `qa-11x`

| Modo | Configuración en `client-topology.yaml` | Entradas Requeridas |
| :--- | :--- | :--- |
| **Autónomo (solo `ops-11x`)** | `artifact_delivery.require_qa11x_verdict: false` | Topología válida (`schema_version: "2.0"`), digest `@sha256:`, política de respaldo Restic + recibo DR/backup fresco + digest `N-1` de rollback (si es con estado). |
| **Conectado (`qa-11x` ↔ `ops-11x`)** | `artifact_delivery.require_qa11x_verdict: true` | Lo anterior + `.agents/artifacts/pr_verdict_attestation.json` canónico (`v1`, `APTO PARA MERGE`, `worktree_clean: true`, `attestation_sha256`, `.hmac`/`.cosign.bundle`) + `dist/fleet.lock.json` certificado opcional (`"1.0"`, `certified: true`). |

1. **Inicializar un workspace `<cliente>-ops` (modo `dry-run` por defecto):**
   ```bash
   ops-11x bootstrap --target /ruta/a/cliente-ops --client acme-corp --provider ssh_existing --profile ghcr --forge github_actions
   ```
   Añade `--apply` solo tras revisar la lista planeada; nunca sobrescribe configuraciones productivas existentes.
2. **Auditar endurecimiento offline (SARIF 2.1.0 redactado `SEC-06`):**
   ```bash
   ops-11x audit --workspace /ruta/a/cliente-ops --output .agents/.cache/sarif/ops-11x.sarif --json
   ```
3. **Evaluar compuerta de despliegue, generar runbook humano y verificar post-despliegue (`0` mutaciones vivas):**
   ```bash
   ops-11x gate --topology client-topology.yaml --target-app app --image-digest sha256:... --rollback-digest sha256:... --backup-verified --dr-receipt dr_restore_report.json --json > verdict.json
   ops-11x runbook --topology client-topology.yaml --verdict verdict.json
   ops-11x verify-deploy --topology client-topology.yaml --app app --expected-digest sha256:... --observed-file observed.json --backup-evidence dr_restore_report.json --json
   ```

---

## 2. Aprovisionamiento Híbrido (`AWS`, `Azure`, `ssh_existing` + Proxmox vía `mcp-proxmox-rest`)

Conforme a [ADR-0002](../adr/0002-simplified-hybrid-stack-no-ansible-cloud-tofu.es.md), los módulos OpenTofu bajo `blueprints/opentofu/modules/` (`aws`, `azure`, `ssh_existing`) consumen el mismo contrato lógico en `client-topology.yaml` y emiten salidas neutras `hosts_inventory_ini` / `hosts_json` (cero Ansible/Semaphore), mientras Proxmox VE on-prem delega exclusivamente en `@sinfallas/mcp-proxmox-rest`:
- **Backends de Estado:** Copia `backend-gitlab.tf.template` (GitLab HTTP), `backend-s3.tf.template` (AWS S3 OIDC + lockfile nativo) o `backend-azurerm.tf.template` (Azure Blob OIDC).
- **Compuerta OPA/Conftest:** Ejecuta `blueprints/opentofu/policies/*.rego` (`no_public_datastores`, `require_encryption_and_imds`, `block_destructive_stateful`) antes de `tofu apply`.
- **Clasificación de Radio de Impacto:** Ejecuta `ops-11x blast-radius --plan tfplan.json --json` (también acepta diffs Compose y reportes `Squawk` de migraciones PG17).

---

## 3. Payloads `.deb` Manuales en Launchpad.net (`2.1.0-1`) y Frontera Dual-Forge

- Instala los paquetes `.deb` precompilados (`2.1.0-1`) en **Ubuntu 24.04 LTS (`noble`)** y **Ubuntu 26.04 LTS (`resolute`)** mediante el PPA oficial de Launchpad (`ppa:sinfallas/stuff`) usando **DEB822 nativo** (`/etc/apt/sources.list.d/sinfallas-stuff.sources` + `/etc/apt/keyrings/sinfallas-stuff.asc`, cero `software-properties-common`) → `apt-get install -y myapt midocker ops-11x-target-host` (o `ops-11x-runner-host` para un Hub Runner LAN 1-LXC dual-forge), o ensambla manualmente para Debian 12 siguiendo el `MANIFEST.json` de cada rol.
- Aplica compuertas manuales dual-forge: GitLab CI (`standalone` o 3 capas `include:` con `when: manual` protegido, `OPS-GL-001..004`) y GitHub Actions (`blueprints/github-cd-workflows/` con acciones fijadas por SHA-40, `OPS-GH-001..004` y `environment: production`) apuntando al SSH forced-command restringido `ops-11x-deploy-gate` (`deploy|rollback|deploy-zstd` vía helper `sudoers` de mínimo privilegio `deploy-gate-exec`), seguido de verificación de solo lectura `ops-11x verify-deploy`.

---

## 4. Operación Día-2 (`Greenmask`, `observability-lite/`, Simulacros DR)

- **Staging sin PII (`Greenmask`):** Ejecuta Greenmask disparado manualmente en modo solo lectura contra producción (`PGOPTIONS="-c default_transaction_read_only=on"`), carga semillas desde `SOPS + age`, verifica `0` fugas PII mediante `OPS-PII-002` y bloquea hosts o IPs idénticos entre producción y staging.
- **Telemetría `< 1 GB RAM` (`observability-lite/`):** Despliega `blueprints/observability-lite/docker-compose.obs.yml` (`928 MiB <= 1024 MiB`: `VictoriaMetrics`, `VictoriaLogs`, `GlitchTip` sobre PostgreSQL sin Redis, `CrowdSec` con directorios padre de logs `:ro` y `0` `docker.sock`, `Beszel`). Apunta tus apps a `SENTRY_DSN` para GlitchTip y `/metrics` interno para VictoriaMetrics.
- **Simulacro DR Semanal:** Ejecuta `./scripts/run-dr-restore-drill.sh --output dr_restore_report.json` (PG17 desechable `--read-only` serializado non-root sobre red `--internal` con hash de contenido de filas) y alimenta el recibo unificado directamente a `dr-verify`, `gate --dr-receipt` y `verify-deploy --backup-evidence`.

---

## 5. Capa 2 Opcional: `k8s-helm/` y `ai-gateway/` Soberano (`Ollama` + `Bifrost`)

- **Kubernetes / Helm (`blueprints/k8s-helm/`, `v2.1.0`):** Despliega `charts/ops11x-app/` multi-release con Pod Security Admission `restricted`, digests `@sha256:` en minúscula, CRD `Middleware` OSHP real de Traefik y `NetworkPolicy` deny-by-default; promueve producción manualmente mediante `gitops/argocd-application.yaml` o `gitops/flux-helmrelease.yaml` (`OPS-K8S-001`..`003`).
- **Gateway IA Soberano (`blueprints/ai-gateway/`):** Despliega `Ollama` (MIT) + `maximhq/bifrost:v2.9.2` (Go Apache-2.0) detrás de Traefik TLS/OSHP/rate-limit con secretos `env.VAR`, topes `governance.budgets` y raspado `/metrics` (`OPS-AI-001`..`003`; `LiteLLM Proxy` está prohibido permanentemente). Apunta `ai-evals/` de `qa-11x` a `OLLAMA_BASE_URL` / `BIFROST_BASE_URL`.

---

## 6. Registro en Fleet-Sync (`sinfallas/base-ops-11x`)

Registra `sinfallas/base-ops-11x` dentro de `qa-11x-fleet-sync` incorporando [docker/base-ops-11x/fleet-manifest-entry.json](../../docker/base-ops-11x/fleet-manifest-entry.json) en `fleet-manifest.json` y ejecutando `fleet-sync rotate` → `export-lock` para fijar los digests multi-arch (`linux/amd64`, `linux/arm64`) `@sha256:`.
