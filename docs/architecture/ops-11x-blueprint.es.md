<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Blueprint Arquitectónico — `ops-11x` (`tecno-consultores/ops-11x`)

> 🌐 **Idioma:** [🇬🇧 Read in English (Canonical)](ops-11x-blueprint.md) · **Español (Espejo 1:1)**

**Estado:** `LINEA_BASE_HISTORICA_V010` (Decisiones arquitectónicas originales 12/12 de [ADR-0001](../adr/0001-record-architecture-decisions.es.md); Ansible/Semaphore y `bpg/proxmox` fueron retirados en `v2.0.0+` según [ADR-0002](../adr/0002-simplified-hybrid-stack-no-ansible-cloud-tofu.es.md))  
**Licencia y Distribución:** 100% MIT Open Source (`github.com/tecno-consultores/ops-11x`, `npx @sinfallas/mcp-ops-11x`, `sinfallas/base-ops-11x`, payloads `.deb` verificados empaquetados manualmente por el operador en Launchpad.net)  
**Relación con `qa-11x`:** Producto hermano independiente de Tecno Consultores; 100% utilizable de forma autónoma y conectado a `qa-11x-ecosystem` (`CONTRACTS.md`) exclusivamente mediante contratos JSON/SARIF congelados (`0` acoplamiento de código, `0` credenciales de producción dentro de `qa-11x`).

---

## 1. Propósito y Frontera Constitucional

`qa-11x` gobierna **qué se entrega** (verificación offline, pruebas, seguridad, arquitectura, sin credenciales ni deploys).  
`ops-11x` gobierna **dónde y cómo se aprovisiona, despliega y opera** en infraestructura real de clientes (GitLab autohosteado, Proxmox VE, servidores Linux existentes, AWS, Azure, Ansible/Semaphore).

> [!IMPORTANT]
> **`ops-11x` arranca como 1 solo monorepo modular.** No se crea un segundo ecosistema multi-repo hasta que exista fricción real comprobada en campo. Mantiene el mismo stack interno probado de `qa-11x` (**TypeScript/Node MCP + Python 3.15 stdlib puro + Bash/BATS + Docker non-root**) para auto-certificarse con `qa-11x` desde el día 1.

### Las 5 Leyes Constitucionales de `ops-11x`

| Ley | Regla Innegociable |
| :--- | :--- |
| **`OPS-RULE-ZERO`** | Toda auditoría, lint, validación de payloads, verificación de planes y laboratorio corre en contenedores Linux efímeros non-root (`--rm --restart=no --cap-drop=ALL --network none`). La red solo se habilita explícitamente en comandos de operador (`plan`, `drift`, `apply`). Nunca se monta `/var/run/docker.sock` dentro de contenedores del agente. |
| **`OPS-DEPLOY-GATE-01`** | **El agente IA y el servidor MCP nunca mutan infraestructura viva.** Jamás ejecutan `ansible-playbook` en vivo, `tofu apply`, `docker compose up` remoto ni borrados. Analizan, clasifican el riesgo (`LOW`/`MEDIUM`/`HIGH`/`DESTRUCTIVE`), verifican gates y generan el runbook/comando exacto + rollback para ejecución humana explícita (o botón manual en GitLab/Semaphore). |
| **`OPS-BACKUP-BEFORE-MUTATE-01`** | Ningún despliegue sobre servicios con estado aprueba el gate sin respaldo cifrado previo (`Restic` + dump lógico consistente) y digest `@sha256:` anterior retenido para rollback determinista (`< 15s`). |
| **`OPS-ZERO-CLEARTEXT-SECRETS-01`** | Cero `.env` ni llaves privadas en texto plano en Git o logs. Secretos declarativos cifrados con **`SOPS + age`** en Git; llaves SSH de ejecución custodiadas exclusivamente en **Semaphore Vault** (o SSH forced-command restringido). |
| **`OPS-ZERO-EXPOSURE-01`** | Bases de datos (`PostgreSQL 17`, `KeyDB`, MySQL), sockets administrativos y paneles internos jamás se exponen en `0.0.0.0`. Toda exposición pasa por reverse proxy endurecido (`Traefik` / `Nginx` opcional) con TLS + cabeceras OSHP y firewall deny-by-default. |

---

## 2. Resumen de Decisiones Ratificadas (12/12 + Herramientas 2026)

| # | Rama de Diseño | Decisión Ratificada |
| :-: | :--- | :--- |
| 1 | **Topología de hosts** | Principal separada (`VM/LXC Runner+Semaphore` ≠ `VM/LXC Prod`) + fallback endurecido de servidor único Linux (`Docker executor` aislado + SSH restringido, **nunca** `shell executor` en el host). |
| 2 | **Disparador y custodia** | Híbrido fuera del repo: GitLab CI protegido (`when: manual`) → **API de Semaphore** (custodio único de llaves SSH/SOPS); fallback a **SSH forced-command** (`ops-11x-deploy-gate`) para clientes pequeños sin Semaphore. |
| 3 | **Entrega de imágenes** | 3 perfiles inmutables por `@sha256:`: **A)** GitLab Container Registry (gestionado por Ansible con TLS + retención + GC semanal), **B)** `Zot` OCI ultraligero (~50 MB RAM, ideal *air-gapped*), **C)** Cero Registro (`BuildKit cache` en Runner + `docker save \| zstd` hacia target, cero compilación en producción). |
| 4 | **Proveedores de infra** | Núcleo inicial: **Proxmox VE** (`bpg/proxmox`) + **Host Linux existente por SSH** (adaptador universal para bare-metal/VMware/Hyper-V/VPS) + **AWS** + **Azure**. VMware/vSphere y KVM/libvirt diferidos a demanda real. |
| 5 | **Estado y secretos** | **GitLab Managed Terraform State** como backend principal (funciona igual on-prem para Proxmox y en nube, con S3/Azure Blob opcional) + **`SOPS + age`** en Git + **Semaphore Vault** para llaves de ejecución. |
| 6 | **SO y payloads `.deb`** | **Ubuntu LTS + Debian Stable**; `ops-11x` entrega únicamente payloads verificados bajo `packaging/deb-payloads/` (scripts validados con ShellCheck/BATS, permisos exactos, lista de dependencias y manifiesto de rutas destino) y **el operador arma y publica los `.deb` manualmente en Launchpad.net**. RHEL/Rocky diferido. |
| 7 | **Stack interno** | TypeScript/Node (`@sinfallas/mcp-ops-11x`) + Python 3.15 stdlib puro (motor de validación, análisis de planes y SARIF) + Bash/BATS (wrappers y payloads `.deb`) + 1 imagen herramienta `sinfallas/base-ops-11x`. |
| 8 | **Reverse proxy y TLS** | **Traefik** estándar para hosts Docker multi-app (enrutamiento dinámico sin editar configs compartidas, TLS Let's Encrypt o CA corporativa, cabeceras OSHP, métricas Prometheus, vía *socket proxy* solo lectura o *file provider* por app) + perfil opcional **Nginx**. |
| 9 | **Backups y DR** | **`Restic`** cifrado como transporte universal (NAS/SFTP on-prem, MinIO/S3, Azure Blob, R2) + dumps lógicos consistentes (`pg_dump`/`mysqldump`) + **simulacro efímero automático de restore en Docker** disparado desde Semaphore (coexistiendo con Proxmox PBS o snapshots RDS). |
| 10 | **Repos en GitLab cliente** | Separación estricta en **3 capas**: (1) grupo protegido `ops-11x-templates` (solo lectura para devs), (2) repo central `<cliente>-ops` (OpenTofu, inventarios, Semaphore, SOPS, cero escritura para devs), (3) repos de aplicación (solo `include:` + variables seguras). |
| 11 | **Nombre y licencia** | `ops-11x` (`tecno-consultores/ops-11x`), **100% MIT Open Source**. |
| 12 | **Herramientas 2026** | Adoptar **`Gitleaks`** (MIT, offline `--redact`; descartando `TruffleHog` AGPL/online), reglas estáticas GitLab CI **`OPS-GL-*`**, **`Squawk`** (migraciones PG17), **`Greenmask`** (Apache-2.0, `Prod -> Staging` sin extensiones en PG), **`observability-lite/`** (`< 1 GB RAM`: `VictoriaMetrics`, `VictoriaLogs`, `GlitchTip`, `CrowdSec` logs `:ro` con `0` `docker.sock`, `Beszel`) y **`Ollama` + `Bifrost`** opt-in (Go Apache-2.0; descartando explícitamente **`LiteLLM Proxy`** por incidentes 2026 de supply-chain/CISA KEV y licencia comercial). |

---

## 3. Arquitectura de Fronteras de Confianza (GitLab CI → Semaphore → Prod)

Este flujo erradica estructuralmente el incidente en el que una edición de `.gitlab-ci.yml` por un desarrollador puede alterar o borrar archivos del servidor de producción.

```mermaid
flowchart LR
    subgraph GitLab["GitLab Autohosteado del Cliente"]
        AppRepo["Repo App (Devs: escritura)"]
        Templates["Grupo Protegido: ops-11x-templates (Devs: solo lectura)"]
        OpsRepo["Repo Central: cliente-ops (Solo Ops: OpenTofu + Ansible + SOPS)"]
        TFState["GitLab Managed TF State + Container Registry"]
    end

    subgraph Runner["Nodo Runner (VM/LXC Aislado - Docker Executor)"]
        QA["Stage 1-2: qa-11x-ci-adapters (Opcional, solo verificacion)"]
        Build["Stage 3: BuildKit Cache + Imagenes Base @sha256"]
    end

    subgraph Gate["OPS-DEPLOY-GATE-01 (Rama Protegida + when: manual)"]
        Trigger["API Semaphore (Token Protegido) o SSH Forced-Command"]
    end

    subgraph Control["Semaphore UI (Vault SSH + SOPS/age)"]
        Ansible["Playbooks Auditados + Restic Pre-Deploy + Rollback"]
    end

    subgraph Prod["Servidor Produccion (SIN gitlab-runner, SIN codigo fuente)"]
        Proxy["Traefik (TLS + OSHP) / Nginx Opcional"]
        App["Contenedores Inmutables (@sha256 + N-1 retenido)"]
        DB["PostgreSQL 17 / KeyDB (Red internal: true)"]
    end

    AppRepo -->|"include:"| Templates
    AppRepo --> QA
    QA -->|"pr_verdict_attestation.json"| Build
    Build -->|"Digest @sha256 o .tar.zst"| TFState
    Build --> Trigger
    OpsRepo --> Control
    Trigger -->|"Solo app + sha + digest"| Control
    Control -->|"SSH + Ansible"| Prod
    Proxy --> App --> DB
```

### Detalle de endurecimiento clave
- **Modo servidor único (fallback):** Si un cliente no tiene hipervisor ni 2ª VM, `gitlab-runner` **nunca** corre como *shell executor* en el host. Corre como *Docker executor* sin `docker.sock` ni montajes del host y despliega invocando un usuario UNIX dedicado (`ops-deploy`) con `authorized_keys` bloqueado por `command="/usr/local/lib/ops-11x/deploy-gate",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding`. Ese wrapper valida por regex estricta únicamente `deploy <app> <sha256>` y `rollback <app> <sha256>`.
- **Traefik sin `docker.sock` privilegiado:** En el host de producción, Traefik lee etiquetas a través de un *Docker Socket Proxy* de solo lectura (`CONTAINERS=1`, `POST=0`, `EXEC=0`) o mediante *file provider* por directorio de aplicación (`/etc/ops-11x/routes.d/<app>.yml`) generado por el playbook de Semaphore.

---

## 4. Modelo Declarativo Unificado (`client-topology.yaml`)

Para eliminar la reescritura de scripts locales por cliente (Proxmox u otros), el **qué** (datos del cliente) se separa completamente del **cómo** (módulos OpenTofu + roles Ansible idénticos):

```yaml
# Ejemplo conceptual en <cliente>-ops/topology/prod.yaml (sin secretos en claro)
schema_version: "1.0"
client: "acme-corp"
environment: "production"
provider: "proxmox" # proxmox | ssh_existing | aws | azure

artifact_delivery:
  profile: "gitlab_registry" # gitlab_registry | zot | zero_registry_zstd
  require_qa11x_verdict: true # false en modo standalone sin QA-11X

proxy:
  engine: "traefik" # traefik | nginx
  tls_mode: "corporate_ca" # letsencrypt | corporate_ca | internal

backup:
  engine: "restic"
  target: "sftp://backup-nas.internal/backups/acme" # sftp | s3 | azure | r2
  verify_restore_cron: "0 4 * * 0" # simulacro semanal en Docker efimero

nodes:
  - name: "ops-ctrl-01"
    roles: ["runner", "semaphore"]
    spec: { cpu: 4, ram_mb: 8192, disk_gb: 80, vlan: 20 }
  - name: "app-prod-01"
    roles: ["target_host", "traefik", "postgres17"]
    spec: { cpu: 8, ram_mb: 16384, disk_gb: 200, vlan: 30 }
```

- **Proxmox (`bpg/proxmox`):** crea VMs/LXCs con `cloud-init`, asigna VLANs/storages y genera el inventario Ansible automáticamente (`v0.2.0`).
- **Host Linux existente (`ssh_existing`):** omite la creación de VM en OpenTofu y genera el mismo inventario Ansible a partir de IPs/hostnames ya entregados por el cliente (VMware, Hyper-V, bare-metal o VPS) (`v0.1.0`).
- **AWS / Azure:** consume el mismo contrato lógico de nodos/roles y produce exactamente el mismo inventario para que **Semaphore + Ansible ejecuten los mismos playbooks sin cambiar una sola línea** (`v0.2.0`).

---

## 5. Estructura del Monorepo (`tecno-consultores/ops-11x`)

```text
ops-11x/
├── AGENTS.md / ROADMAP.{md,es.md} / CHANGELOG.{md,es.md} / TESTING.{md,es.md}
├── Makefile & docker-compose.qa.yml          # Regla Cero + auto-certificación QA-11X
├── schemas/                                  # JSON Schemas versionados
│   ├── client-topology.schema.json           # "1.0"
│   ├── ops-deploy-verdict.schema.json        # "1.0.0" (SemVer según CONTRACTS.md)
│   ├── ops-blast-radius.schema.json          # "1.0.0" [v0.2.0]
│   └── ops-dr-report.schema.json             # "1.0.0" [v0.2.0]
├── packaging/deb-payloads/                   # Payloads limpios + manifiestos para empaquetado manual en Launchpad.net
│   ├── ops-11x-target-host/                  # Scripts verificados + MANIFEST.json (Docker endurecido + deploy-gate, SIN runner)
│   └── ops-11x-runner-host/                  # Scripts verificados + MANIFEST.json (gitlab-runner Docker executor + BuildKit + zstd)
├── blueprints/
│   ├── ansible-semaphore/                    # Roles: CIS, Docker, Traefik, Nginx, Restic, GitLab Registry, Zot, CrowdSec, Beszel, Greenmask
│   ├── gitlab-cd-components/                 # Templates GitLab CI/CD (Perfil A/B/C + Semaphore API + manual gate)
│   ├── opentofu/                             # Módulos: Proxmox (bpg/proxmox), AWS, Azure, ssh_existing + políticas OPA
│   ├── compose-prod/                         # Plantillas Compose endurecidas (@sha256, read_only, internal: true)
│   ├── observability-lite/                   # (<1 GB RAM, v0.3.0): VictoriaMetrics, VictoriaLogs, GlitchTip, CrowdSec logs :ro, Beszel
│   └── ai-gateway/                           # (v0.4.0 opt-in): Gateway LLM/MCP soberano (Ollama + Bifrost Go Apache-2.0, cero LiteLLM)
├── engine/                                   # Python 3.15 stdlib puro (dependencies = [], CC <= 5, mypy --strict, >=95% cov)
│   ├── _yaml_lite.py                         # Parser acotado y fail-closed de subconjunto YAML-1.2
│   ├── inspect_topology.py                   # Valida client-topology y detecta proveedor/roles/SOPS/contratos QA-11X
│   ├── audit_hardening.py                    # Orquesta ansible-lint/trivy/conftest/tflint/gitleaks/OPS-GL-*/SOPS -> SARIF 2.1.0
│   ├── analyze_plan.py                       # Clasifica blast-radius (tofu plan -json / ansible --check / compose / Squawk) [v0.2.0]
│   ├── bootstrap_ops.py                      # Hidratador local de blueprints (dry_run por defecto, 0 sobrescrituras) [v0.2.0]
│   ├── deploy_gate.py                        # Valida pr_verdict QA-11X, fleet.lock, backup y rollback N-1 -> veredicto
│   ├── dr_restore.py                         # Valida reportes de simulacro DR y SLA de respaldo offline [v0.2.0]
│   ├── runbook_gen.py                        # Emite checklist y comandos deterministas de deploy/rollback
│   └── audit_drift.py                        # Snapshot offline + sonda HTTPS RO anti-SSRF opt-in -> SARIF 2.1.0 [v0.2.0]
├── mcp-server/                               # TypeScript/Node (@sinfallas/mcp-ops-11x, <= 8 tools RO/plan/gate)
├── skills/                                   # Skills progresivos para agentes IA (ops-11x-architect)
├── docker/base-ops-11x/                      # Dockerfile endurecido para sinfallas/base-ops-11x (binarios Go/Rust + ansible-core)
└── tests/lab/                                # Lab offline (Virgin/Nominal/Degraded + simulacro restore PG17 Docker)
```

---

## 6. Superficie MCP Minimalista (`<= 8` Tools, Cero Mutación en Vivo)

| # | Tool MCP (`@sinfallas/mcp-ops-11x`) | Modo | Hito | Salida / Contrato |
| :-: | :--- | :---: | :---: | :--- |
| 1 | `inspect_infra_topology` | Offline | `v0.1.0` | Detecta proveedor, roles, estado SOPS y contratos `qa-11x` presentes. |
| 2 | `audit_infra_hardening` | Offline Docker | `v0.1.0` (`+Gitleaks/OPS-GL-* v0.2.0`) | Ejecuta `ansible-lint`, `trivy config`, `conftest` (OPA), `tflint`, `gitleaks` MIT `--redact`, reglas GitLab `OPS-GL-*`, chequeo SOPS y `@sha256:` → **SARIF 2.1.0 (`SEC-06`)**. |
| 3 | `evaluate_deploy_gate` | Offline | `v0.1.0` | Verifica `pr_verdict_attestation.json` (v1, opt-in), `fleet.lock.json` (`"1.0"`), política de backup y digest `N-1` → `ops_deploy_verdict.json` (`"1.0.0"`). |
| 4 | `generate_release_runbook` | Offline | `v0.1.0` | Emite checklist determinista con los comandos exactos de deploy y rollback para el operador humano. |
| 5 | `bootstrap_or_merge_ops` | Workspace local | `v0.2.0` | Hidrata blueprints iniciales (`dry_run: true` por defecto) sin sobrescribir configs productivas. |
| 6 | `analyze_plan_blast_radius` | Offline | `v0.2.0` | Analiza `tofu plan -json`, `ansible --check --diff`, `compose config` y migraciones PG17 `Squawk` → riesgo `LOW`..`DESTRUCTIVE` (bloquea `destroy` accidental de BD/volúmenes). |
| 7 | `verify_dr_backup_restore` | Offline / Simulacro Host | `v0.2.0` | Verifica `dr_restore_report.json` emitido por el simulacro desechable PG17 ejecutado desde el host (`0` `docker.sock` dentro de contenedores). |
| 8 | `audit_live_drift` | Offline / Opt-in RO | `v0.2.0` | Compara estado declarado vs. snapshot observado o sonda HTTPS RO anti-SSRF opt-in (TLS, cabeceras OSHP, drift Ansible/OpenTofu) → **SARIF 2.1.0 (`SEC-06`)** sin mutar nada. |

---

## 7. Puente de Contratos con `qa-11x` (Bidireccional, Desacoplado)

| Dirección | Contrato | Comportamiento Standalone (sin `qa-11x`) | Comportamiento Integrado (con `qa-11x`) |
| :--- | :--- | :--- | :--- |
| `qa-11x` → `ops-11x` | `pr_verdict_attestation.json` (`v1`, int) | Omitido si `require_qa11x_verdict: false`. | Fail-closed: rechaza deploy salvo `APTO PARA MERGE` con `worktree_clean: true` y `attestation_sha256` canónico verificado (acepta `manifest_sha256: string \| null` (`R1`) y campos aditivos `Waves 4–5`). |
| `qa-11x` → `ops-11x` | `fleet.lock.json` (`"1.0"`, `qa-11x-fleet-sync`) | Valida digests `@sha256:` locales. | Exige que imágenes base/runtime coincidan con digests certificados de la flota (`R2`). |
| `qa-11x` → `ops-11x` | `architecture/*.calm.json` (`R5`) | Aplica políticas OPA base de `ops-11x`. | Valida reglas de aislamiento/mTLS definidas en CALM contra el compose/OpenTofu real. |
| `ops-11x` → `qa-11x` | `*.sarif` (`2.1.0`, `SEC-06` redactado, `R6`) | Reporte local y anotaciones GitLab MR. | Ingesta nativa en `qa-11x-hub`, `qa-11x-ui` y `qa-11x-compliance-bundle` (OSCAL) con **0 cambios en `qa-11x`**. |
| `ops-11x` → `qa-11x` | `ops_deploy_verdict.json` (`"1.0.0"`) | Bitácora local verificable de releases/rollbacks. | Evidencia de trazabilidad "artefacto verificado ↔ versión desplegada" para auditorías. |

---

## 8. Imagen Herramienta `sinfallas/base-ops-11x` y Laboratorio Offline

- **Composición liviana:** Binarios estáticos Go/Rust (`opentofu`, `tflint`, `sops`, `age`, `conftest`, `trivy`, `restic`, `zstd`, `cosign`, `squawk`, `gitleaks`, `greenmask`) + Python minimalista para `ansible-core` y `ansible-lint`. Pinned por `@sha256:` (repo Docker Hub `sinfallas/base-ops-11x` aprovisionado) y gestionable por `qa-11x-fleet-sync`.
- **Laboratorio embebido (`tests/lab/`):**
  - Fixtures trimodales (**Virgin**, **Nominal**, **Degraded** con secretos en claro, hallazgos `Gitleaks`, GitLab CI inseguro `OPS-GL-*`, `:latest`, `0.0.0.0:5432`, `privileged: true`, montaje `/var/run/docker.sock`, plan OpenTofu destructivo sobre BD y migración insegura `Squawk`).
  - Orquestado desde el host (`scripts/run-ops-lab.sh` + `scripts/run-dr-restore-drill.sh`, `QA_MAX_CONCURRENT_CONTAINERS=1`, `0` `docker.sock` dentro de contenedores) sobre red Docker `internal: true`.

---

## 9. Hitos de la Hoja de Ruta

1. **`v0.1.0` — Núcleo de Despliegue Seguro y Bootstrap (Publicado, Dogfooding con `qa-11x-hub`):**
   - `client-topology.schema.json` (`"1.0"`) + `ops-deploy-verdict.schema.json` (`"1.0.0"`), roles Ansible/Semaphore (hardening CIS, Docker, Traefik, Nginx, Restic, GitLab Registry), templates GitLab CD Perfiles A/C, motor Python 3.15, MCP RO base (4 tools) y lab trimodal offline.
2. **`v0.2.0` — Payloads Launchpad, `Gitleaks`/`OPS-GL-*`, OpenTofu Unificado, `Zot`, Simulacro DR y MCP `8/8`:**
   - Migrar `packaging/deb/` → `packaging/deb-payloads/` limpio para empaquetado manual en Launchpad.net + `docker/base-ops-11x/Dockerfile`.
   - Incorporar `Gitleaks` MIT (`--redact`) + reglas estáticas GitLab CI `OPS-GL-*` + ingesta de `Squawk` en `analyze_plan_blast_radius`.
   - Módulos OpenTofu unificados (`Proxmox bpg/proxmox` + `cloud-init`, `AWS`, `Azure`, `ssh_existing`) + GitLab Managed TF State + OPA `.rego` + pruebas offline `mock_provider` `.tftest.hcl`.
   - Registro OCI `Zot` (`Perfil B`), `bootstrap_or_merge_ops`, `analyze_plan_blast_radius`, `verify_dr_backup_restore` (simulacro PG17 desde host) y `audit_live_drift` (SARIF 2.1.0 `SEC-06` + anti-SSRF) → techo `8/8` MCP.
3. **`v0.3.0` — Staging Anonimizado (`Greenmask`) y `observability-lite/` Día-2 (`< 1 GB RAM`):**
   - Rol Ansible `pg-anonymize` con `Greenmask` (Apache-2.0, `Prod -> Staging` íntegro sin PII ni extensiones PG + semilla en SOPS).
   - `blueprints/observability-lite/` (`VictoriaMetrics`, `VictoriaLogs`, `GlitchTip`, `CrowdSec` solo logs `:ro` con `0` `docker.sock`, `Beszel` hub/agente) en 1 solo LXC Proxmox de 2 GB RAM.
4. **`v0.4.0` → `v1.0.0` — Capa Cloud-Native, Gateway LLM Soberano y Congelación `v1.0.0`:**
   - Capa 2 opcional: `k8s-helm/` (`kubeconform`, `helm unittest`, Pod Security `restricted`, ArgoCD/Flux) + `blueprints/ai-gateway/` opt-in (**`Ollama`** + **`Bifrost`** Go Apache-2.0, excluyendo explícitamente `LiteLLM`).
   - Registro de `sinfallas/base-ops-11x` en `qa-11x-fleet-sync`, guía bilingüe de integración y congelación de contratos `v1.0.0`.
