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
| **`OPS-RULE-ZERO`** | Toda auditoría, lint, verificación de payloads para Launchpad.net, validación de planes y laboratorio offline corre en contenedores Linux efímeros non-root serializados (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--rm --restart=no --cap-drop=ALL --network none`). Nunca se monta `/var/run/docker.sock` dentro de contenedores del agente o de compilación CI. |
| **`OPS-DEPLOY-GATE-01`** | Los agentes IA y `@sinfallas/mcp-ops-11x` (`<= 8` tools estrictamente de solo lectura/plan/gate) **nunca mutan infraestructura viva**. Clasifican el radio de impacto, verifican compuertas y emiten runbooks y comandos deterministas de despliegue/rollback para ejecución humana explícita (o botón `when: manual` en GitLab → API de Semaphore / SSH forced-command). |
| **`OPS-BACKUP-BEFORE-MUTATE-01`** | Ningún despliegue sobre servicios con estado aprueba el gate sin política verificada de respaldo cifrado `Restic` + dump lógico consistente (`pg_dump`/`mysqldump`) y digest `@sha256:` `N-1` retenido para rollback determinista (`< 15s`). |
| **`OPS-ZERO-CLEARTEXT-SECRETS-01`** | Cero `.env` ni llaves privadas en texto plano en Git o logs. Los secretos declarativos usan `SOPS + age` en Git; las llaves SSH/SOPS de ejecución viven exclusivamente en Semaphore Vault (o SSH forced-command restringido `ops-11x-deploy-gate`). |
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
├── schemas/                                    # JSON Schemas versionados (client-topology, ops-deploy-verdict, ops-blast-radius, ops-dr-report)
├── packaging/deb-payloads/                     # Scripts verificados, permisos y MANIFEST.json para empaquetado manual en Launchpad.net
├── docker/base-ops-11x/                        # Dockerfile endurecido non-root para sinfallas/base-ops-11x (herramientas 2026)
├── blueprints/                                 # Roles Ansible/Semaphore (+Zot, Greenmask, CrowdSec, Beszel, IA), observability-lite (<1GB), k8s-helm (restricted), ai-gateway (Ollama+Bifrost), GitLab CD, OpenTofu
├── contracts/v1.0.0-freeze.json                # Registro SHA-256 congelado v1.0.0 (4 esquemas, entrada fleet-sync y catálogo 8/8 MCP)
├── engine/                                     # Motor Python 3.15 stdlib puro (dependencies = [], CC <= 5, mypy --strict, OPS-GL/PII/OBS/K8S/AI-*, Squawk, DR, Drift)
├── mcp-server/                                 # TypeScript @sinfallas/mcp-ops-11x (techo congelado 8/8 tools RO/plan/gate)
├── skills/ops-11x-architect/SKILL.md           # Skill progresivo de agente IA para ops-11x (8/8 tools)
└── tests/lab/                                  # Laboratorio offline trimodal + Proxmox/Zot/DR/Drift + Greenmask/Obs-Lite + K8s/AI-Gateway + dogfooding qa-11x-hub
```

---

## 🚀 Canales Oficiales de Distribución

- **Launchpad PPA (`Ubuntu 24.04 LTS` / `26.04 LTS`):** [`ppa:sinfallas/stuff`](https://launchpad.net/~sinfallas/+archive/ubuntu/stuff) (`sudo add-apt-repository ppa:sinfallas/stuff && sudo apt update && sudo apt install ops-11x-target-host` o `ops-11x-runner-host`).
- **Docker Hub (14 Binarios Estáticos Verificados por SHA-256):** [`sinfallas/base-ops-11x:1.0.1`](https://hub.docker.com/r/sinfallas/base-ops-11x) (non-root UID `10001`, `--network none`, `0` CVEs OS/Python).
- **CLI Unificada en Python (`ops-11x`):** Python 3.15 stdlib puro (`dependencies = []`) — instala desde Git con `uv tool install git+https://github.com/tecno-consultores/ops-11x.git` (o `pip install git+https://github.com/tecno-consultores/ops-11x.git`).
- **Servidor MCP (`@sinfallas/mcp-ops-11x`):** Techo congelado de `8/8` tools (`7` RO/plan/gate + `1` scaffold local opt-in) compilable desde [`mcp-server/`](mcp-server/) o vía npm tras su publicación (`npx -y @sinfallas/mcp-ops-11x --stdio`).

---

## 🗺️ Estado del Proyecto y Documentación

- **Versión Actual:** `v1.0.2` (Endurecimiento Ola 5.5, Compuerta Criptográfica QA-11X, Gobernanza Thin-Repo Pura, Digests OCI Reales, Guardia Anti-SSRF, Identidad Visual Oficial y PPA Activo `ppa:sinfallas/stuff` para Ubuntu 24.04/26.04 LTS)
- **Registro de Contratos Congelados:** [CONTRACTS.es.md](CONTRACTS.es.md) ([EN](CONTRACTS.md)) · [contracts/v1.0.0-freeze.json](contracts/v1.0.0-freeze.json)
- **Guía de Integración:** [docs/guides/integration-guide.es.md](docs/guides/integration-guide.es.md) ([EN](docs/guides/integration-guide.md))
- **Skill de Agente IA:** [skills/ops-11x-architect/SKILL.md](skills/ops-11x-architect/SKILL.md)
- **Workflow de CI:** [.github/workflows/qa-11x-pr.yml](.github/workflows/qa-11x-pr.yml)

- **Índice Rápido para Agentes IA:** [llms.txt](llms.txt) (`<= 4 KB`) · [AGENTS.md](AGENTS.md) · [skills/ops-11x-architect/SKILL.md](skills/ops-11x-architect/SKILL.md)
- **Imagen de Herramientas y Lab Offline de Imagen:** [docker/base-ops-11x/README.es.md](docker/base-ops-11x/README.es.md) ([EN](docker/base-ops-11x/README.md)) · `make qa-lab-image`
- **Blueprint Arquitectónico:** [docs/architecture/ops-11x-blueprint.es.md](docs/architecture/ops-11x-blueprint.es.md) ([EN](docs/architecture/ops-11x-blueprint.md))
- **Especificaciones (`v0.1.0`–`v1.0.0`):** [v010](docs/specs/features/v010-secure-deploy-and-bootstrap.spec.md) · [v020](docs/specs/features/v020-unified-iac-zot-dr-and-mcp.spec.md) · [v030](docs/specs/features/v030-greenmask-and-observability-lite.spec.md) · [v040/v1.0.0](docs/specs/features/v040-k8s-helm-ai-gateway-and-v100-freeze.spec.md)
- **Hoja de Ruta Viva:** [ROADMAP.es.md](ROADMAP.es.md) ([EN](ROADMAP.md))
- **Registro de Cambios:** [CHANGELOG.es.md](CHANGELOG.es.md) ([EN](CHANGELOG.md))
- **Pruebas y Regla Cero:** [TESTING.es.md](TESTING.es.md) ([EN](TESTING.md))
- **Política de Seguridad:** [SECURITY.es.md](SECURITY.es.md) ([EN](SECURITY.md))
- **Guía de Contribución:** [CONTRIBUTING.es.md](CONTRIBUTING.es.md) ([EN](CONTRIBUTING.md)) · [Código de Conducta](CODE_OF_CONDUCT.es.md) ([EN](CODE_OF_CONDUCT.md))

---

## 📄 Licencia

Distribuido bajo la [Licencia MIT](LICENSE). Copyright © 2026 Tecno Consultores.
