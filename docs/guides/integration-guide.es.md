<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 📘 Guía de Operación Soberana e Integración con `qa-11x` (`v1.0.0`)

> 🌐 **Idioma:** [🇬🇧 Read in English (Canonical)](integration-guide.md) · **Español (Espejo 1:1)**

Esta guía orienta a ingenieros de plataforma para operar `tecno-consultores/ops-11x` de forma autónoma o conectado con `qa-11x` mediante contratos JSON/SARIF congelados `v1.0.0` (`0` acoplamiento de código, `0` credenciales vivas dentro de `qa-11x` o agentes IA).

---

## 1. Inicio Rápido: Modo Autónomo vs. Puente con `qa-11x`

| Modo | Configuración en `client-topology.yaml` | Entradas Requeridas |
| :--- | :--- | :--- |
| **Autónomo (solo `ops-11x`)** | `artifact_delivery.require_qa11x_verdict: false` | Topología válida, digest `@sha256:`, política de respaldo Restic + digest `N-1` de rollback (si es con estado). |
| **Conectado (`qa-11x` ↔ `ops-11x`)** | `artifact_delivery.require_qa11x_verdict: true` | Lo anterior + `.agents/artifacts/pr_verdict_attestation.json` canónico (`v1`, `APTO PARA MERGE`, `worktree_clean: true`, `attestation_sha256`) + `dist/fleet.lock.json` certificado opcional (`"1.0"`, `certified: true`). |

1. **Inicializar un workspace `<cliente>-ops` (modo `dry-run` por defecto):**
   ```bash
   python3 -m engine.bootstrap_ops --target /ruta/a/cliente-ops --client acme-corp --provider proxmox --profile zot
   ```
   Añade `--apply` solo tras revisar la lista planeada; nunca sobrescribe configuraciones productivas existentes.
2. **Auditar endurecimiento offline (SARIF 2.1.0 redactado `SEC-06`):**
   ```bash
   python3 -m engine.audit_hardening --workspace /ruta/a/cliente-ops --output .agents/.cache/sarif/ops-11x.sarif
   ```
3. **Evaluar compuerta de despliegue y generar runbook humano (`0` mutaciones vivas):**
   ```bash
   python3 -m engine.deploy_gate --topology client-topology.yaml --target-app app --image-digest sha256:... --rollback-digest sha256:... > verdict.json
   python3 -m engine.runbook_gen --topology client-topology.yaml --verdict verdict.json --format markdown
   ```

---

## 2. Aprovisionamiento Multi-Proveedor (`Proxmox`, `AWS`, `Azure`, `ssh_existing`)

Los cuatro proveedores bajo `blueprints/opentofu/modules/` consumen el mismo contrato lógico de nodos en `client-topology.yaml` y emiten exactamente el mismo inventario Ansible (`[ops11x_targets:children]`), permitiendo playbooks idénticos en Semaphore on-prem y nube:
- **Backend de Estado:** Copia `blueprints/opentofu/backend-gitlab.tf.template` para GitLab Managed Terraform State.
- **Compuerta OPA/Conftest:** Ejecuta `blueprints/opentofu/policies/*.rego` (`no_public_datastores`, `require_encryption_and_imds`, `block_destructive_stateful`) antes de `tofu apply`.
- **Clasificación de Radio de Impacto:** Ejecuta `python3 -m engine.analyze_plan --plan tfplan.json` (también acepta Ansible `--check`, Compose y reportes `Squawk` de migraciones PG17).

---

## 3. Payloads `.deb` Manuales en Launchpad.net y Frontera GitLab de 3 Capas

- Instala los paquetes `.deb` precompilados (`2.0.0-1`) en **Ubuntu 24.04 LTS (`noble`)** y **Ubuntu 26.04 LTS (`resolute`)** mediante el PPA oficial de Launchpad (`ppa:sinfallas/stuff`) usando **DEB822 nativo** (`/etc/apt/sources.list.d/sinfallas-stuff.sources` + `/etc/apt/keyrings/sinfallas-stuff.asc`, cero `software-properties-common`) → `apt-get install -y myapt midocker ops-11x-target-host` (o `ops-11x-runner-host` para un Hub Runner LAN 1-LXC dual-forge), o ensambla manualmente para Debian 12 siguiendo el `MANIFEST.json` de cada rol.
- Aplica compuertas manuales dual-forge: GitLab CI (`standalone` o 3 capas `include:` con `when: manual` protegido, `OPS-GL-002..004`) y GitHub Actions (`blueprints/github-cd-workflows/` con acciones fijadas por SHA-40 y `environment: production`) apuntando al SSH forced-command restringido `ops-11x-deploy-gate`, seguido de verificación de solo lectura `ops-11x verify-deploy`.

---

## 4. Operación Día-2 (`Greenmask`, `observability-lite/`, Simulacros DR)

- **Staging sin PII (`Greenmask`):** Activa `ops11x_enable_pg_anonymize: true` en Semaphore. El rol lee producción en solo lectura (`PGOPTIONS="-c default_transaction_read_only=on"`), carga semillas desde SOPS+age, verifica `0` fugas PII mediante `OPS-PII-002` y bloquea hosts o IPs idénticos entre producción y staging.
- **Telemetría `< 1 GB RAM` (`observability-lite/`):** Despliega `blueprints/observability-lite/docker-compose.obs.yml` (`928 MiB <= 1024 MiB`: `VictoriaMetrics`, `VictoriaLogs`, `GlitchTip` sobre PostgreSQL sin Redis, `CrowdSec` con logs `:ro` y `0` `docker.sock`, `Beszel`). Apunta tus apps a `SENTRY_DSN` para GlitchTip y `/metrics` interno para VictoriaMetrics.
- **Simulacro DR Semanal:** Ejecuta `./scripts/run-dr-restore-drill.sh --output dr_restore_report.json` (PG17 desechable serializado non-root sobre red `--internal`) y valida el SLA con `verify_dr_backup_restore`.

---

## 5. Capa 2 Opcional: `k8s-helm/` y `ai-gateway/` Soberano (`Ollama` + `Bifrost`)

- **Kubernetes / Helm (`blueprints/k8s-helm/`):** Despliega `charts/ops11x-app/` con Pod Security Admission `restricted`, digests `@sha256:` y `NetworkPolicy` deny-by-default; promueve producción manualmente mediante `gitops/argocd-application.yaml` o `gitops/flux-helmrelease.yaml` (`OPS-K8S-001`..`003`).
- **Gateway IA Soberano (`blueprints/ai-gateway/`):** Despliega `Ollama` (MIT) + `Bifrost` (Go Apache-2.0) detrás de Traefik TLS/OSHP/rate-limit con llaves SOPS+age, topes `budget_usd_monthly` y raspado `/metrics` (`OPS-AI-001`..`003`; `LiteLLM Proxy` está prohibido permanentemente). Apunta `ai-evals/` de `qa-11x` a `OLLAMA_BASE_URL` / `BIFROST_BASE_URL`.

---

## 6. Registro en Fleet-Sync (`sinfallas/base-ops-11x`)

Registra `sinfallas/base-ops-11x` dentro de `qa-11x-fleet-sync` incorporando [docker/base-ops-11x/fleet-manifest-entry.json](../../docker/base-ops-11x/fleet-manifest-entry.json) en `fleet-manifest.json` y ejecutando `fleet-sync rotate` → `export-lock` para fijar los digests multi-arch (`linux/amd64`, `linux/arm64`) `@sha256:`.
