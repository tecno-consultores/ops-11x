<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🛡️ `ops-11x` — Infraestructura Soberana y Entrega Segura

> 🌐 **Idioma:** [🇬🇧 Read in English (Canonical)](README.md) · **Español (Espejo 1:1)** · 📚 **[Documentación Completa (`docs-11x`)](https://docs-11x.tecnoconsultores.net/es/ops-11x/)**

Monorepo modular **100% MIT Open Source** (`tecno-consultores/ops-11x`) para el aprovisionamiento, endurecimiento, despliegue seguro, respaldo cifrado y rollback determinista sobre infraestructura real (GitLab autohosteado, servidores Linux Ubuntu LTS y Debian Stable, Proxmox VE, AWS y Azure).

`ops-11x` es el producto hermano independiente de [`qa-11x`](https://github.com/tecno-consultores/qa-11x-ecosystem):
- **`qa-11x`** gobierna **qué** se entrega (verificación offline, pirámide de pruebas de 13 capas, auditorías de seguridad y arquitectura, cero credenciales de producción).
- **`ops-11x`** gobierna **dónde y cómo** se construyen, validan, despliegan, respaldan y revierten artefactos en infraestructura real.
- **Cero acoplamiento de código:** `ops-11x` funciona 100% autónomo o se conecta bidireccionalmente con `qa-11x` únicamente mediante contratos JSON/SARIF congelados (`pr_verdict_attestation.json` v1, `fleet.lock.json` v1.0, `SARIF 2.1.0` con redacción `SEC-06` y FINOS CALM `*.calm.json`).

---

## 🏛️ Las 5 Leyes Constitucionales de `ops-11x`

| Ley | Regla Innegociable |
| :--- | :--- |
| **`OPS-RULE-ZERO`** | Toda auditoría, lint, verificación de payloads para Launchpad.net, validación de planes y laboratorio offline corre en contenedores Linux efímeros non-root serializados (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--rm --restart=no --read-only --cap-drop=ALL --network none`). Nunca se monta `/var/run/docker.sock` dentro de contenedores del agente o de compilación CI. |
| **`OPS-DEPLOY-GATE-01`** | Los agentes IA y `@sinfallas/mcp-ops-11x` (techo congelado `9/9`: `8` tools estrictamente de solo lectura/plan/gate/verify + `1` scaffold local opt-in) **nunca mutan infraestructura viva**. Clasifican el radio de impacto, verifican compuertas y emiten runbooks y comandos deterministas de despliegue/rollback para ejecución humana explícita (o botón `when: manual` en GitLab / `environment: production` en GitHub → SSH forced-command restringido `ops-11x-deploy-gate`). |
| **`OPS-BACKUP-BEFORE-MUTATE-01`** | Ningún despliegue sobre servicios con estado aprueba el gate sin política verificada de respaldo cifrado `Restic` + recibo de dump lógico consistente (`pg_dump`/`mysqldump`) y digest `@sha256:` `N-1` retenido para rollback determinista (`< 15s`). |
| **`OPS-ZERO-CLEARTEXT-SECRETS-01`** | Cero `.env` ni llaves privadas en texto plano en Git o logs. Los secretos declarativos usan `SOPS + age` en Git; los secretos de ejecución del host viven estrictamente fuera de Git (`0600` vía `ops-11x-host-init`) y las llaves de despliegue quedan bloqueadas por SSH forced-command restringido `ops-11x-deploy-gate` con `sudoers` de mínimo privilegio. |
| **`OPS-ZERO-EXPOSURE-01`** | Bases de datos (`PostgreSQL 17`, `KeyDB`, MySQL), sockets administrativos y paneles internos jamás se exponen en `0.0.0.0`. Las bases de datos de producción corren en redes Docker `internal: true` detrás de un reverse proxy endurecido (`Traefik` vía socket-proxy RO `POST=0` o file provider por app, o `Nginx` opcional) con TLS + cabeceras OSHP y firewall deny-by-default. |

---

## 📦 Arquitectura del Monorepo

```text
ops-11x/
├── AGENTS.md / .qa-11x.json                    # Gobernanza QA-11X Enterprise y leyes constitucionales
├── architecture/ops-11x.calm.json              # Modelo FINOS CALM de fronteras de confianza
├── docs/
│   ├── adr/                                    # Registros de Decisiones Arquitectónicas (ADR-0001+)
│   ├── architecture/ops-11x-blueprint.es.md    # Blueprint arquitectónico ratificado 12/12 (EN + ES)
│   └── specs/features/                         # Especificaciones EARS REQ-NNN (ciclo SDD)
├── schemas/                                    # JSON Schemas versionados (client-topology, ops-deploy-verdict, ops-blast-radius, ops-dr-report, ops-verify-deploy)
├── packaging/deb-payloads/                     # Scripts verificados, permisos y MANIFEST.json (2.1.0-1) para empaquetado manual en Launchpad.net
├── docker/base-ops-11x/                        # Dockerfile endurecido non-root para sinfallas/base-ops-11x (herramientas 2026)
├── blueprints/                                 # OpenTofu solo-cloud (AWS/Azure + backends S3/AzureRM/GitLab + cloud-init DEB822), GitLab CI, GitHub Actions CD, observability-lite (<1GB), k8s-helm (v2.1.0 restricted), ai-gateway (Ollama+Bifrost v2.9.2)
├── contracts/v2.1.0-freeze.json                # Registro SHA-256 congelado v2.1.0 (snapshots históricos v1.0.0, v1.1.0 y v2.0.0 intactos)
├── engine/                                 # Motor Python >= 3.12 stdlib puro (Docker 3.15; dependencies = [], CC <= 5, mypy --strict)
├── mcp-server/                                 # TypeScript @sinfallas/mcp-ops-11x (techo congelado 9/9 tools RO/plan/gate/verify)
├── skills/ops-11x-architect/SKILL.md           # Skill progresivo de agente IA para ops-11x (9/9 tools)
└── tests/lab/                                  # Laboratorio offline trimodal + Proxmox/Zot/DR/Drift + Greenmask/Obs-Lite + K8s/AI-Gateway + dogfooding qa-11x-hub
```

---

## 🧩 Cómo Encajan las 4 Piezas (`MCP` · `PyPI` · `Docker` · `.deb`)

Solo instalas las piezas que tu flujo necesita — son capas complementarias, no herramientas redundantes:

```text
  Agente IA / IDE                         Ingeniero Humano / Pipeline CI
        │ (stdio JSON-RPC)                             │ (CLI directa)
        ▼                                              ▼
┌──────────────────────────────┐        ┌────────────────────────────────────┐
│ @sinfallas/mcp-ops-11x (npm) │───────▶│ ops-11x (PyPI · Python >= 3.12)    │
│ Adaptador MCP ligero (TS)    │ invoca │ Motor de reglas y CLI unificada    │
│ 9/9 tools · 0 lógica duplicada│ python│ 0 deps externas · JSON/SARIF SEC-06│
└──────────────────────────────┘        └─────────────────▲──────────────────┘
                                                          │ consume tfplan,
                                                          │ SARIF, Squawk, DR
                                        ┌─────────────────┴──────────────────┐
                                        │ sinfallas/base-ops-11x (Docker Hub)│
                                        │ 13 herramientas verificadas (tofu, │
                                        │ trivy, sops, age, gitleaks, restic,│
                                        │ greenmask + CLI ops-11x; 0 Ansible)│
                                        └────────────────────────────────────┘
  Solo servidores Linux remotos ──▶ Launchpad PPA `ppa:sinfallas/stuff` (DEB822 nativo + `myapt`)
                                    (`ops-11x-target-host` en prod · `ops-11x-runner-host` Hub LAN 1-LXC)
```

| Artefacto / Registro | Rol | Relación |
| :--- | :--- | :--- |
| **`ops-11x`** ([PyPI](https://pypi.org/project/ops-11x/)) | Motor de reglas y CLI (`0` deps externas) | Usado directamente por humanos/CI **e** invocado por debajo por el servidor MCP en Node (`inspect`, `audit`, `gate`, `runbook`, `bootstrap`, `blast-radius`, `dr-verify`, `drift`, `verify-deploy`). |
| **`@sinfallas/mcp-ops-11x`** ([npmjs](https://www.npmjs.com/package/@sinfallas/mcp-ops-11x)) | Fachada MCP ligera en Node/TS (`9/9` tools) | Valida rutas/parámetros (`OPS11X_WORKSPACE_ROOTS`) y delega en `ops-11x` (`OPS11X_PYTHON_BIN` → repo → shebang `uv tool`/`pipx` → `python3`). Ver [`mcp-server/README.es.md`](mcp-server/README.es.md). |
| **`sinfallas/base-ops-11x:2.1.1`** ([Docker Hub](https://hub.docker.com/r/sinfallas/base-ops-11x)) | Caja de herramientas offline aligerada (`UID 10001`, Python `3.15`) | Empaqueta 12 binarios de IaC/seguridad **más** la CLI `ops-11x` (`13` binarios / `15` sondas; cero Ansible/colecciones). |
| **`ops-11x-{target,runner}-host`** ([Launchpad PPA](https://launchpad.net/~sinfallas/+archive/ubuntu/stuff)) | Paquetes `.deb` firmados de roles de host (`2.1.1-1`) | Instalados mediante DEB822 nativo + `myapt` en servidores remotos Ubuntu `24.04`/`26.04` destino y hub runner LAN dual-forge (`Conflicts: gitlab-runner` / `ops-11x-target-host`). |

---

## 🚀 Canales Oficiales de Distribución

- **Launchpad PPA (payloads `Ubuntu 24.04` / `26.04 LTS` y `Debian 12`):** [`ppa:sinfallas/stuff`](https://launchpad.net/~sinfallas/+archive/ubuntu/stuff) configurado mediante **DEB822 nativo** (`/etc/apt/sources.list.d/sinfallas-stuff.sources` + `/etc/apt/keyrings/sinfallas-stuff.asc`, cero `software-properties-common`) → `apt-get install -y myapt midocker ops-11x-target-host` (o `ops-11x-runner-host`).
- **Docker Hub (13 Binarios Verificados / 15 Sondas, Cero Ansible):** [`sinfallas/base-ops-11x:2.1.1`](https://hub.docker.com/r/sinfallas/base-ops-11x) (non-root UID `10001`, `--network none`, `0` CVEs HIGH/CRITICAL en Trivy).
- **CLI Unificada en Python (`ops-11x`):** Python `>= 3.12` stdlib puro (`dependencies = []`) publicada en [PyPI](https://pypi.org/project/ops-11x/) (`uv tool install ops-11x` o `pip install ops-11x`).
- **Servidor MCP (`@sinfallas/mcp-ops-11x`):** Techo congelado de `9/9` tools (`8` RO/plan/gate/verify + `1` scaffold local opt-in) publicado en [npmjs](https://www.npmjs.com/package/@sinfallas/mcp-ops-11x) (`npx -y @sinfallas/mcp-ops-11x --stdio`).

---

## 🗺️ Estado del Proyecto y Documentación

- **Versión Actual:** `v2.1.1` (Endurecimiento Integral por Bucle de Convergencia QA-11X, Corrección 64-Hex `GREENMASK_SHA256_ARM64`, Delta Spec `REQ-087` `FROM scratch`, Contrato Unificado `.env` / `sudoers` mínimo privilegio / Perfil C `deploy-zstd` / Cosign fail-closed, QA de Integración Real y `kcov` 9/9, `OPS-GH-001..004`, `ops-verify-deploy.schema.json` congelado y `contracts/v2.1.0-freeze.json` — basado en [ADR-0002](docs/adr/0002-simplified-hybrid-stack-no-ansible-cloud-tofu.es.md))
- **Registro de Contratos Congelados:** [CONTRACTS.es.md](CONTRACTS.es.md) ([EN](CONTRACTS.md)) · [contracts/v2.1.0-freeze.json](contracts/v2.1.0-freeze.json) · [v2.0.0](contracts/v2.0.0-freeze.json) · [v1.1.0](contracts/v1.1.0-freeze.json) · [v1.0.0](contracts/v1.0.0-freeze.json)
- **Guía de Integración:** [docs/guides/integration-guide.es.md](docs/guides/integration-guide.es.md) ([EN](docs/guides/integration-guide.md))
- **Workflow de CI:** [.github/workflows/qa-11x-pr.yml](.github/workflows/qa-11x-pr.yml)
- **Índice Rápido para Agentes IA:** [llms.txt](llms.txt) (`<= 4 KB`) · [AGENTS.md](AGENTS.md) · [skills/ops-11x-architect/SKILL.md](skills/ops-11x-architect/SKILL.md)
- **Imagen de Herramientas y Lab Offline de Imagen:** [docker/base-ops-11x/README.es.md](docker/base-ops-11x/README.es.md) ([EN](docker/base-ops-11x/README.md)) · `make qa-lab-image`
- **Blueprint Arquitectónico:** [docs/architecture/ops-11x-blueprint.es.md](docs/architecture/ops-11x-blueprint.es.md) ([EN](docs/architecture/ops-11x-blueprint.md))
- **Especificaciones (`v0.1.0`–`v2.1.0`):** [v010](docs/specs/features/v010-secure-deploy-and-bootstrap.spec.md) · [v020](docs/specs/features/v020-unified-iac-zot-dr-and-mcp.spec.md) · [v030](docs/specs/features/v030-greenmask-and-observability-lite.spec.md) · [v040/v1.0.0](docs/specs/features/v040-k8s-helm-ai-gateway-and-v100-freeze.spec.md) · [v101](docs/specs/features/v101-universal-mandates-dual-ux-lab-docs.spec.md) · [v102](docs/specs/features/v102-ai-token-economy.spec.md) · [v110](docs/specs/features/v110-audit-hardening-and-release-freeze.spec.md) · [v112](docs/specs/features/v112-ola0-hardening.spec.md) · [v113](docs/specs/features/v113-mcp-doctor-update-check-and-upgrade.spec.md) · [v200](docs/specs/features/v200-simplified-hybrid-stack.spec.md) · [v210](docs/specs/features/v210-audit-remediation-and-real-qa.spec.md)
- **Hoja de Ruta Viva:** [ROADMAP.es.md](ROADMAP.es.md) ([EN](ROADMAP.md))
- **Registro de Cambios:** [CHANGELOG.es.md](CHANGELOG.es.md) ([EN](CHANGELOG.md))
- **Pruebas y Regla Cero:** [TESTING.es.md](TESTING.es.md) ([EN](TESTING.md))
- **Política de Seguridad:** [SECURITY.es.md](SECURITY.es.md) ([EN](SECURITY.md))
- **Guía de Contribución:** [CONTRIBUTING.es.md](CONTRIBUTING.es.md) ([EN](CONTRIBUTING.md)) · [Código de Conducta](CODE_OF_CONDUCT.es.md) ([EN](CODE_OF_CONDUCT.md))

---

## 📄 Licencia

Distribuido bajo la [Licencia MIT](LICENSE). Copyright © 2026 Tecno Consultores.
