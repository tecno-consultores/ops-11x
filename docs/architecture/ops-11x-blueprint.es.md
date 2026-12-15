<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Blueprint Arquitectónico — `ops-11x` (`tecno-consultores/ops-11x`)

> 🌐 **Idioma:** [🇬🇧 Read in English (Canonical)](ops-11x-blueprint.md) · **Español (Espejo 1:1)**

**Estado:** `CONCEPT_RATIFIED` (Post-QA-11X `v1.0.0` · 12/12 decisiones arquitectónicas ratificadas; ver [ADR-0001](../adr/0001-record-architecture-decisions.md))  
**Licencia y Distribución:** 100% MIT Open Source (`github.com/tecno-consultores/ops-11x`, `npx @sinfallas/mcp-ops-11x`, `sinfallas/base-ops-11x`, `.deb` reproducibles vía Launchpad PPA + APT estático / GitLab Package Registry)  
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
| **`OPS-RULE-ZERO`** | Toda auditoría, lint, empaquetado `.deb`, validación de planes y laboratorio corre en contenedores Linux efímeros non-root (`--rm --restart=no --cap-drop=ALL --network none`). La red solo se habilita explícitamente en comandos de operador (`plan`, `drift`, `apply`). Nunca se monta `/var/run/docker.sock` dentro de contenedores del agente. |
| **`OPS-DEPLOY-GATE-01`** | **El agente IA y el servidor MCP nunca mutan infraestructura viva.** Jamás ejecutan `ansible-playbook` en vivo, `tofu apply`, `docker compose up` remoto ni borrados. Analizan, clasifican el riesgo (`LOW`/`MEDIUM`/`HIGH`/`DESTRUCTIVE`), verifican gates y generan el runbook/comando exacto + rollback para ejecución humana explícita (o botón manual en GitLab/Semaphore). |
| **`OPS-BACKUP-BEFORE-MUTATE-01`** | Ningún despliegue sobre servicios con estado aprueba el gate sin respaldo cifrado previo (`Restic` + dump lógico consistente) y digest `@sha256:` anterior retenido para rollback determinista (`< 15s`). |
| **`OPS-ZERO-CLEARTEXT-SECRETS-01`** | Cero `.env` ni llaves privadas en texto plano en Git o logs. Secretos declarativos cifrados con **`SOPS + age`** en Git; llaves SSH de ejecución custodiadas exclusivamente en **Semaphore Vault** (o SSH forced-command restringido). |
| **`OPS-ZERO-EXPOSURE-01`** | Bases de datos (`PostgreSQL 17`, `KeyDB`, MySQL), sockets administrativos y paneles internos jamás se exponen en `0.0.0.0`. Toda exposición pasa por reverse proxy endurecido (`Traefik` / `Nginx` opcional) con TLS + cabeceras OSHP y firewall deny-by-default. |

---

## 2. Resumen de Decisiones Ratificadas (12/12)

| # | Rama de Diseño | Decisión Ratificada |
| :-: | :--- | :--- |
| 1 | **Topología de hosts** | Principal separada (`VM/LXC Runner+Semaphore` ≠ `VM/LXC Prod`) + fallback endurecido de servidor único Linux (`Docker executor` aislado + SSH restringido, **nunca** `shell executor` en el host). |
| 2 | **Disparador y custodia** | Híbrido fuera del repo: GitLab CI protegido (`when: manual`) → **API de Semaphore** (custodio único de llaves SSH/SOPS); fallback a **SSH forced-command** (`ops-11x-deploy-gate`) para clientes pequeños sin Semaphore. |
| 3 | **Entrega de imágenes** | 3 perfiles inmutables por `@sha256:`: **A)** GitLab Container Registry (gestionado por Ansible con TLS + retención + GC semanal), **B)** `Zot` OCI ultraligero (~50 MB RAM, ideal *air-gapped*), **C)** Cero Registro (`BuildKit cache` en Runner + `docker save \| zstd` hacia target, cero compilación en producción). |
| 4 | **Proveedores de infra** | Núcleo inicial: **Proxmox VE** (`bpg/proxmox`) + **Host Linux existente por SSH** (adaptador universal para bare-metal/VMware/Hyper-V/VPS) + **AWS** + **Azure**. VMware/vSphere y KVM/libvirt diferidos a demanda real. |
| 5 | **Estado y secretos** | **GitLab Managed Terraform State** como backend principal (funciona igual on-prem para Proxmox y en nube, con S3/Azure Blob opcional) + **`SOPS + age`** en Git + **Semaphore Vault** para llaves de ejecución. |
| 6 | **SO y paquetes `.deb`** | **Ubuntu LTS + Debian Stable**; `.deb` reproducibles por rol construidos en Docker y publicables en **Launchpad PPA** + repo APT estático / **GitLab Package Registry** (para Debian puro y entornos *air-gapped*). RHEL/Rocky diferido. *(Según [ADR-0001](../adr/0001-record-architecture-decisions.md), `ops-11x-deploy-gate` se empaqueta por separado para que `ops-11x-target-host` dependa de él manteniendo `Conflicts: gitlab-runner` sin romper el fallback de servidor único.)* |
| 7 | **Stack interno** | TypeScript/Node (`@sinfallas/mcp-ops-11x`) + Python 3.15 stdlib puro (motor de validación, análisis de planes y SARIF) + Bash/BATS (wrappers y `.deb`) + 1 imagen nueva `sinfallas/base-ops-11x`. |
| 8 | **Reverse proxy y TLS** | **Traefik** estándar para hosts Docker multi-app (enrutamiento dinámico sin editar configs compartidas, TLS Let's Encrypt o CA corporativa, cabeceras OSHP, métricas Prometheus, vía *socket proxy* solo lectura o *file provider* por app) + perfil opcional **Nginx**. |
| 9 | **Backups y DR** | **`Restic`** cifrado como transporte universal (NAS/SFTP on-prem, MinIO/S3, Azure Blob, R2) + dumps lógicos consistentes (`pg_dump`/`mysqldump`) + **simulacro efímero automático de restore en Docker** disparado desde Semaphore (coexistiendo con Proxmox PBS o snapshots RDS). |
| 10 | **Repos en GitLab cliente** | Separación estricta en **3 capas**: (1) grupo protegido `ops-11x-templates` (solo lectura para devs), (2) repo central `<cliente>-ops` (OpenTofu, inventarios, Semaphore, SOPS, cero escritura para devs), (3) repos de aplicación (solo `include:` + variables seguras). |
| 11 | **Nombre y licencia** | `ops-11x` (`tecno-consultores/ops-11x`), **100% MIT Open Source**. |
| 12 | **Corte MVP `v0.1` → `v0.2`** | **`v0.1`**: Despliegue seguro + Bootstrap (`.deb` por rol, Ansible/Semaphore hardening/Traefik/Restic/GitLab Registry, templates GitLab CD, CLI/MCP base + SARIF + puente QA-11X) validado con `qa-11x-hub` y lab Docker offline. **`v0.2`**: OpenTofu unificado (`Proxmox + AWS + Azure`), `Zot` y simulacro DR automatizado. |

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

Para eliminar la reescritura de scripts locales por cliente, el **qué** (datos del cliente) se separa completamente del **cómo** (módulos OpenTofu + roles Ansible idénticos):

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
│   └── ops-deploy-verdict.schema.json        # "1.0.0" (SemVer según CONTRACTS.md)
├── packaging/deb/                            # Paquetes .deb reproducibles (Ubuntu + Debian)
│   ├── ops-11x-deploy-gate/                  # Usuario ops-deploy + wrapper forced-command
│   ├── ops-11x-target-host/                  # Docker endurecido + Depends: ops-11x-deploy-gate (Conflicts: gitlab-runner)
│   ├── ops-11x-runner-host/                  # gitlab-runner (Docker executor) + BuildKit + zstd
│   └── build-deb-offline.sh                  # Build Docker -> PPA Launchpad / APT estático
├── blueprints/
│   ├── ansible-semaphore/                    # Roles CIS, Docker, Traefik, Nginx, Restic, GitLab Registry, Zot
│   ├── gitlab-cd-components/                 # Templates GitLab CI/CD (Perfil A/B/C + Semaphore API + manual gate)
│   ├── opentofu/                             # Módulos Proxmox (bpg/proxmox), AWS, Azure, ssh_existing + OPA policies
│   └── compose-prod/                         # Plantillas Compose endurecidas (@sha256, read_only, internal: true)
├── engine/                                   # Python 3.15 stdlib puro (dependencies = [], CC <= 5, mypy --strict, >=95% cov)
│   ├── _yaml_lite.py                         # Parser stdlib acotado fail-closed para YAML-1.2 subset
│   ├── inspect_topology.py                   # Valida client-topology y detecta proveedor/roles/SOPS/contratos QA-11X
│   ├── audit_hardening.py                    # Orquesta ansible-lint/trivy/conftest/SOPS -> SARIF 2.1.0 (SEC-06)
│   ├── analyze_plan.py                       # Clasifica blast-radius (tofu plan -json / ansible --check) [v0.2.0]
│   ├── deploy_gate.py                        # Valida pr_verdict QA-11X, fleet.lock, backup y rollback N-1 -> veredicto
│   └── runbook_gen.py                        # Genera checklist y comandos deterministas de deploy/rollback
├── mcp-server/                               # TypeScript/Node (@sinfallas/mcp-ops-11x, <= 8 tools RO; 4 en v0.1.0)
├── skills/                                   # Skills progresivos para agentes IA (ops-11x-architect)
├── docker/base-ops-11x/                      # Imagen sinfallas/base-ops-11x (binarios Go + ansible-core)
└── tests/lab/                                # Lab offline (Virgin/Nominal/Degraded + restore drill Docker)
```

---

## 6. Superficie MCP Minimalista (`<= 8` Tools, Cero Mutación en Vivo)

| # | Tool MCP (`@sinfallas/mcp-ops-11x`) | Modo | Hito | Salida / Contrato |
| :-: | :--- | :---: | :---: | :--- |
| 1 | `inspect_infra_topology` | Offline | `v0.1.0` | Detecta proveedor, roles, estado SOPS y contratos `qa-11x` presentes. |
| 2 | `audit_infra_hardening` | Offline Docker | `v0.1.0` | Ejecuta `ansible-lint`, `trivy config`, `conftest` (OPA), chequeo SOPS, `@sha256:` y exposición → **SARIF 2.1.0 (`SEC-06`)**. |
| 3 | `evaluate_deploy_gate` | Offline | `v0.1.0` | Verifica `pr_verdict_attestation.json` opt-in (`v1`), `fleet.lock.json` (`"1.0"`), política de backup y digest `N-1` → `ops_deploy_verdict.json` (`"1.0.0"`). |
| 4 | `generate_release_runbook` | Offline | `v0.1.0` | Emite checklist determinista con los comandos exactos de deploy y rollback para el operador humano. |
| 5 | `bootstrap_or_merge_ops` | Local workspace | `v0.2.0` | Hidrata blueprints `.example` sin sobreescribir configs productivas. |
| 6 | `analyze_plan_blast_radius` | Offline | `v0.2.0` | Analiza `tofu plan -json`, `ansible --check --diff` o `compose config` → riesgo `LOW`..`DESTRUCTIVE` (bloquea `destroy` accidental de BD/volúmenes). |
| 7 | `verify_dr_backup_restore` | Offline Docker | `v0.2.0` | Restaura un respaldo en contenedor PG17/MySQL desechable, valida integridad/checksums y destruye el contenedor. |
| 8 | `audit_live_drift` | Opt-in RO | `v0.2.0` | Compara estado declarado vs. entorno vivo (TLS, cabeceras OSHP, drift Ansible/OpenTofu) → **SARIF 2.1.0** sin mutar nada. |

---

## 7. Puente de Contratos con `qa-11x` (Bidireccional, Desacoplado)

| Dirección | Contrato | Comportamiento Standalone (sin `qa-11x`) | Comportamiento Integrado (con `qa-11x`) |
| :--- | :--- | :--- | :--- |
| `qa-11x` → `ops-11x` | `pr_verdict_attestation.json` (`v1`, int) | Omitido si `require_qa11x_verdict: false`. | Fail-closed: rechaza deploy si la app no está `CERTIFIED_CLEAN` (acepta `manifest_sha256: string \| null`, `R1`). |
| `qa-11x` → `ops-11x` | `fleet.lock.json` (`"1.0"`, `qa-11x-fleet-sync`) | Valida digests `@sha256:` locales. | Exige que imágenes base/runtime coincidan con digests certificados de la flota (`R2`). |
| `qa-11x` → `ops-11x` | `architecture/*.calm.json` (`R5`) | Aplica políticas OPA base de `ops-11x`. | Valida reglas de aislamiento/mTLS definidas en CALM contra el compose/OpenTofu real. |
| `ops-11x` → `qa-11x` | `*.sarif` (`2.1.0`, `SEC-06` redactado, `R6`) | Reporte local y anotaciones GitLab MR. | Ingesta nativa en `qa-11x-hub`, `qa-11x-ui` y `qa-11x-compliance-bundle` (OSCAL) con **0 cambios en `qa-11x`**. |
| `ops-11x` → `qa-11x` | `ops_deploy_verdict.json` (`"1.0.0"`) | Bitácora local verificable de releases/rollbacks. | Evidencia de trazabilidad "artefacto verificado ↔ versión desplegada" para auditorías. |

---

## 8. Imagen Herramienta `sinfallas/base-ops-11x` y Laboratorio Offline

- **Composición liviana:** Priorizar binarios Go estáticos (`opentofu`, `tflint`, `sops`, `age`, `conftest`, `trivy`, `restic`, `zstd`) + Python minimalista para `ansible-core` y `ansible-lint`. Pinned por `@sha256:` y gestionable después por `qa-11x-fleet-sync`.
- **Laboratorio embebido (`tests/lab/`):**
  - Fixtures trimodales (**Virgin**, **Nominal**, **Degraded** con secretos en claro, `:latest`, `0.0.0.0:5432`, `privileged: true`, montaje `/var/run/docker.sock`, `.gitlab-ci.yml` con shell executor inseguro).
  - Orquestado desde el host (`scripts/run-ops-lab.sh`, `QA_MAX_CONCURRENT_CONTAINERS=1`, `0` `docker.sock` dentro de contenedores) sobre red Docker `internal: true` para probar flujos offline de punta a punta.

---

## 9. Hoja de Ruta

1. **`v0.1.0` — Núcleo de Despliegue Seguro y Bootstrap (Dogfood con `qa-11x-hub`):**
   - Esquema `client-topology.schema.json` (`"1.0"`, `ssh_existing` listo) + `ops-deploy-verdict.schema.json` (`"1.0.0"`).
   - Paquetes `.deb` por rol (`ops-11x-deploy-gate`, `ops-11x-target-host`, `ops-11x-runner-host`) compilados offline en Docker para Ubuntu LTS y Debian Stable.
   - Roles Ansible/Semaphore: hardening CIS base, Docker endurecido, Traefik (TLS + OSHP + socket-proxy RO / file provider), Nginx opcional, Restic backup, configuración gestionada de GitLab Container Registry (retención + GC semanal).
   - Templates GitLab CD (`Perfil A` GitLab Registry + `Perfil C` BuildKit/`zstd` + trigger API Semaphore + fallback SSH forced-command + `when: manual` + puente opt-in con veredicto QA-11X).
   - Motor Python 3.15 stdlib + MCP base de 4 tools (`inspect_infra_topology`, `audit_infra_hardening`, `evaluate_deploy_gate`, `generate_release_runbook`) + lab offline trimodal + validación de dogfooding de `qa-11x-hub`.
2. **`v0.2.0` — Infraestructura Declarativa Unificada, `Zot` y DR Automatizado:**
   - Módulos OpenTofu unificados: **Proxmox VE (`bpg/proxmox` + `cloud-init`)**, **AWS** y **Azure** con GitLab Managed Terraform State + `tofu test` (`mock_provider`, `\$0` offline) + `analyze_plan_blast_radius`.
   - Rol Ansible para **`Zot`** (`Perfil B` OCI ligero para *air-gapped*).
   - `bootstrap_or_merge_ops`, `verify_dr_backup_restore` y `audit_live_drift` operativos + espejo APT/GitLab Package Registry.
3. **`v0.4.0` → `v1.0.0` — Cloud-Native y Certificación de Suite:**
   - Capa 2 opcional: `k8s-helm/` (`kubeconform`, `helm unittest`, Pod Security `restricted`, GitOps ArgoCD/Flux).
   - Registro de `sinfallas/base-ops-11x` en `qa-11x-fleet-sync`, publicación de guías de integración bilingües y congelación de contratos `v1.0.0`.
