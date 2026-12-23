<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 📜 Registro de Cambios — `ops-11x`

> 🌐 **Idioma:** [🇬🇧 Read in English (Canonical)](CHANGELOG.md) · **Español (Espejo 1:1)**

Todos los cambios relevantes en `tecno-consultores/ops-11x` se documentan en este archivo.

El formato sigue [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) y el proyecto adhiere a [Versionado Semántico](https://semver.org/lang/es/).

## [Unreleased]

## [1.2.0] - 2026-12-23

### Agregado
- **Chequeo dual de actualizaciones con protección SSRF (`doctor --live`) y `upgrade` asistido (`mcp-server/`, `REQ-092..REQ-094`):** Añadido subcomando CLI offline por defecto `doctor [--live] [--offline] [--json]` (verificando resolución del motor Python, cachés `_npx` obsoletas y últimas versiones npm + PyPI vía HTTPS protegido contra SSRF con límites `64 KiB`/`128 KiB`, validación DNS pública, comparación SemVer estricta, detección de drift local y errores fail-soft redactados) y `upgrade [--cache-only] [--offline] [--dry-run] [--json]` (limpieza anti-symlink de cachés `~/.npm/_npx` + comandos explícitos `npx`/`uv`/`pip` y aviso de recarga IDE, preservando el techo congelado de `8/8` herramientas MCP y `OPS-DEPLOY-GATE-01`).

### Corregido
- Restaurada la sección obligatoria `## [Unreleased]` en `CHANGELOG.md` y `CHANGELOG.es.md` tras el release `v1.1.2` para que `make certify` (`certify_11x_gate`) apruebe en `QA-11X Enterprise CI`.

## [1.1.2] - 2026-12-22

### Seguridad
- **Endurecimiento Ola 0 Fail-Closed (`SEG-01`, `SEG-09`, `SEG-18`, `SEG-21`, `SEG-22`, `ARQ-05`, `QA-09`, `QA-10`)**:
  - Verificación de `.cosign.bundle` en modo fail-closed cuando faltan `OPS11X_COSIGN_PUBLIC_KEY` o identidad/emisor OIDC, validación estricta de `OPS11X_COSIGN_BIN` y `OPS11X_PYTHON_BIN`, y `OPS11X_REQUIRE_HMAC=True` por defecto (incondicional en `production`).
  - Exigido recibo JSON verificable `--dr-receipt` en topologías stateful dentro de `engine/deploy_gate.py` (rechazando auto-declaración `--backup-verified` sin recibo) y reenvío de `dr_receipt_path` en `mcp-server/src/server.ts`.
  - Sustituidos los 5 digests `@sha256:` sintéticos en Ansible/Helm por digests OCI reales, añadida la regla `OPS-IMG-SYNTHETIC-DIGEST` en `engine/_sarif_rules.py`, reemplazados los checksums TOFU de `docker/base-ops-11x/Dockerfile` por pines SHA-256 fijos AMD64/ARM64 para los 11 binarios, sustituidos 5 healthchecks estáticos `test -r`/`test -d` por sondas reales, añadido `.dockerignore`, `read_only: true` en `docker-compose.qa.yml`, rechazo de `.env*` > `0600` en `scripts/verificar-secretos.sh`, compuerta Mode 1 (`$0` offline) anti Tool-Poisoning, prueba nativa OpenTofu (`inventory_output.tftest.hcl`), expansión de `mutmut` y spec EARS `docs/specs/features/v112-ola0-hardening.spec.md`.

### Agregado
- Añadido manifiesto del Official MCP Registry (`mcp-server/server.json`, `io.github.tecno-consultores/mcp-ops-11x`) y campo `mcpName` en `mcp-server/package.json` para `@sinfallas/mcp-ops-11x@1.1.1`.
- Añadidas 5 suites unitarias de endurecimiento de mutación (`tests/engine/test_mutation_hardening_{wave1..wave4,margin}.unit.py`) elevando la cobertura de ramas de `engine/` a `>= 98.7%` y certificando la suite nocturna completa `27/27` (`QA-11X Mutation Nightly`) por encima de `80.0%` MSI con `timeout=0` y `not_checked=0`.

### Corregido
- Corregida la regresión del escáner de secretos en `QA-11X Enterprise CI` (`make qa-lint`) sobre checkouts limpios: anotado el fixture sintético en `tests/engine/test_yaml_and_topology.unit.py` con `# qa-secret-fixture-ok`, actualizado `tests/lab/degraded/bifrost-config.bad.json` (y la aserción SEC-06 en `scripts/run-ops-lab.sh`) a `example_placeholder`, y endurecido `scripts/verificar-secretos.sh` para forzar escaneo completo del repositorio cuando el propio escáner es modificado.
- Reemplazados los bucles `while` en `engine/_gitlab_rules.py` y `engine/_yaml_lite.py` por iteración `for` acotada para eliminar los timeouts `SIGXCPU` bajo mutación (`timeout=0` en los `27/27` módulos).
- Actualizados `actions/checkout` a `v5.1.0` (SHA-40) y `actions/setup-python` a `v7.1.0` (SHA-40) en `.github/workflows/qa-11x-{pr,mutation-nightly}.yml` (eliminando advertencias de deprecación de Node.js 20), añadido `docker pull sinfallas/remote-graphify` + `./scripts/actualizar-grafos-graphify.sh` antes de `make certify` en `qa-11x-pr.yml` para generar los grafos AST en checkouts limpios de CI, y movida la restauración de `pyproject.toml` al `trap EXIT` en `qa-11x-mutation-nightly.yml`.

### Cambiado
- Actualizada la referencia fija de `blueprints/gitlab-cd-components/app-repo-consumer.gitlab-ci.yml` de `v1.0.0` a `v1.1.0` y apuntado `sinfallas/base-ops-11x:latest` en Docker Hub a `1.1.0` (`sha256:c3e14331...`).
- Publicados `ops-11x@1.1.0` (PyPI), `@sinfallas/mcp-ops-11x@1.1.0` (npmjs) y `sinfallas/base-ops-11x:1.1.0` (`linux/amd64`, digest `sha256:c3e143310386beddc7fc923368b740a9dca31f93c7fca9b65788fd432ff9a3e8`, embebiendo `ops-11x==1.1.0`, `0` CVEs Python, `0` secretos; rebase de CVEs OS/Go rastreado en `ROADMAP.es.md` `v1.1.1`) y rotados los digests fijados en `fleet-manifest-entry.json`, `contracts/v1.{0,1}.0-freeze.json`, `docker-compose.qa.yml`, `ops-11x-qa-gate.yml`, `qa-11x-pr.yml` y `config.toml.template`.

## [1.1.0] - 2026-12-19

### Seguridad y Endurecimiento (`SPEC-V110-AUDIT-HARDENING`, `REQ-080`..`REQ-091`)
- **Compuerta Fail-Closed y Cosign Híbrido (`engine/deploy_gate.py`, `engine/_deploy_sidecars.py`, `blueprints/gitlab-cd-components/ops-11x-qa-gate.yml`):** Valor por defecto `backup_verified=False`, eliminados flags CLI argv `--hmac-key`/`--fleet-hmac-key`/`--backup-unverified` (solo `--hmac-key-file`/`--fleet-hmac-key-file` `0600` y `--backup-verified`), exigido `OPS11X_REQUIRE_HMAC=1`, confinado `--output` (`O_NOFOLLOW`, `0o600`), delegación en `cosign verify-blob` cuando hay llave/identidad configurada (documentando verificación estructural+SHA-256 offline stdlib) y eliminadas ~220 líneas de criptografía Python duplicada en `ops-11x-qa-gate.yml`.
- **SARIF `SEC-06`, Supresión Externa y Endurecimiento Residual del Motor:** Exenciones SOPS estrictamente por valor, eliminado bypass `unix://`, detectados `nginx:${TAG}`, `[::]:`/puertos BD abreviados y patrones `pypi-`/`AGE-SECRET-KEY-1`/`glft-`, escaneo de `.sh`/`.tf`/`.tfvars`/`Dockerfile*`, `status: "underReview"` activo, confinamiento de symlinks en `--external-sarif`, endurecido `_token_econ.py` (`mkdtemp` `0700`, `O_NOFOLLOW` `0o600`), `_drift_ssrf.py` (NAT64/`::/96` + allowlist de puertos), límites/symlinks/JSON estricto en `audit_drift.py`/`dr_restore.py`, precedencia semántica `rules[]` en `_gitlab_rules.py`, PSA fail-closed y `spec.sources[]` de ArgoCD en `_k8s_rules.py`, y eliminado `_is_positive_int()` muerto.
- **Puente MCP Asíncrono Endurecido (`mcp-server/`):** Migrado `engineBridge.ts` a `execFile` asíncrono con allowlist mínima de entorno (sin filtrar `PYTHONPATH`), guardia `isAbsolute`+`X_OK` en `PATH`, parseo seguro de shebang (`1024 B`), redacción en `stderr`, JSON de errores de `index.ts` en `stderr` + prueba real de proceso hijo y `--test-coverage-branches=95`.
- **Cadena de Suministro Docker, Scripts y Políticas IaC:** Fijados digests SHA-256 oficiales para `age`/`squawk`/`greenmask` + `/opt/ops11x` de solo lectura en `docker/base-ops-11x/Dockerfile`, `trivy_status` veraz + `trivy image --input` + `sha256sum -c` + `--read-only --tmpfs /tmp` en `run-image-lab.sh`, eliminado `scripts/audit-edge.sh` huérfano, corregido prefijo hermano en `limpieza.sh`, `--cap-drop=ALL` en scripts, endurecidos `deploy-gate`/`postinst.sh` (`flock`, `--remove-orphans` opt-in, allowlist de rutas Compose, `/var/log/ops-11x` de `root`), parser estricto en Greenmask sin `source`, reducido `*_egress` + 7 healthchecks y políticas Rego v1 OpenTofu fail-closed en `5/5` módulos.
- **Paridad CI, Mutación por Niveles y Congelación `v1.1.0`:** Corregido `mutmut_gates.py` (conteo `timeout`/`not_checked` + parser mixto), ampliado `only_mutate` en PR a `10/27` + workflow nightly `27/27`, unificado Python `>=3.12` (Ruff `py312`, Mypy `3.12`, CI `3.12`+`3.15`), fijado `hatchling==1.33.0`, añadidos `qa-tofu` (`5/5`) + Trivy + `certify` al CI de PR, endurecido `scripts/_governance_specs.py` para `MUST`, preservado `contracts/v1.0.0-freeze.json` intacto y añadido `contracts/v1.1.0-freeze.json`.

### Eliminado
- Eliminada plantilla huérfana `scripts/audit-edge.sh` (`0` referencias en el repositorio).

## [1.0.4] - 2026-12-19

### Agregado
- Documentada la arquitectura integrada que conecta `@sinfallas/mcp-ops-11x` (adaptador Node), `ops-11x` (motor/CLI en PyPI), `sinfallas/base-ops-11x` (caja de herramientas Docker) y los `.deb` de Launchpad en `README.{md,es.md}` y los nuevos `mcp-server/README.{md,es.md}`, incluyendo `README.md` en `@sinfallas/mcp-ops-11x@1.0.4` en npmjs y actualizando `ops-11x@1.0.3` en PyPI.

## [1.0.3] - 2026-12-19

### Agregado
- Embebido `ops-11x==1.0.2` dentro de `sinfallas/base-ops-11x:1.0.2` (`docker/base-ops-11x/{pyproject.toml,uv.lock,Dockerfile}`, `15/15` herramientas verificadas incl. `ops-11x version --json`, Trivy `0` HIGH/CRITICAL, digest publicado `sha256:0a3ca53f...`) y sincronizados `fleet-manifest-entry.json`, `contracts/v1.0.0-freeze.json`, `docker-compose.qa.yml`, `config.toml.template` y `scripts/run-image-lab.sh`.
- Mejorado `mcp-server/src/engineBridge.ts` (`@sinfallas/mcp-ops-11x@1.0.3`, publicado en npmjs) para resolver automáticamente el motor Python `engine` vía `OPS11X_PYTHON_BIN`, checkout local del monorepo, shebang de `uv tool install ops-11x` / `pipx` en `PATH` o `pip install ops-11x` (`python3`) sin sobrescribir `PYTHONPATH`.
- Publicado `ops-11x@1.0.2` (`requires-python >= 3.12`, stdlib puro, sdist limpio) en PyPI (`https://pypi.org/project/ops-11x/`) y actualizados `README.{md,es.md}` con `uv tool install ops-11x` / `pip install ops-11x`.
- Añadida plantilla `.env.pypi.example` (permitida en `.gitignore` manteniendo `.env.pypi` ignorado) para publicar `ops-11x` en PyPI con `uv publish` dentro de Docker efímero, y actualizado `scripts/run-qa11x-cli.sh` a `@sinfallas/mcp-qa-11x@3.23.2`.
- Publicado `@sinfallas/mcp-ops-11x@1.0.2` en npmjs (`https://www.npmjs.com/package/@sinfallas/mcp-ops-11x`) y actualizados `README.{md,es.md}` con el enlace en vivo y el comando `npx -y @sinfallas/mcp-ops-11x --stdio`.
- Añadida plantilla `mcp-server/.env.example` para la publicación no interactiva de `@sinfallas/mcp-ops-11x` en npmjs (`NODE_AUTH_TOKEN`, `NPM_REGISTRY`, `NPM_ACCESS`, `NPM_TAG` y `NPM_OTP` opcional; el archivo real `.env.npm` permanece ignorado por Git bajo `OPS-ZERO-CLEARTEXT-SECRETS-01`).

## [1.0.2] - 2026-12-19

### Agregado y Endurecido (Ola 5.5 — Interoperabilidad Hermana, Estabilización y Distribución Oficial)
- **PPA Oficial en Launchpad (`ppa:sinfallas/stuff`) y Sincronización de Release:** Documentados los paquetes `.deb` firmados y publicados (`ops-11x-target-host` y `ops-11x-runner-host` para Ubuntu 24.04 LTS `noble` y Ubuntu 26.04 LTS `resolute`) y los canales oficiales de distribución (Launchpad PPA, Docker Hub `sinfallas/base-ops-11x:1.0.1`, CLI instalable desde Git y servidor MCP) en `README.{md,es.md}`, `packaging/deb-payloads/README.{md,es.md}` y `docs/guides/integration-guide.{md,es.md}`, elevando los metadatos del motor y MCP a `1.0.2`.
- **Identidad Visual Oficial (`docs/brand/`):** Añadidos los activos oficiales `ops-11x-logo.svg`, `ops-11x-logo.jpg` y el banner OpenGraph `og-default.jpg` alineados con la familia visual de `QA-11X`.
- **Compuerta Criptográfica de Despliegue y Puente QA-11X (`C-01`):** Endurecidos `engine/deploy_gate.py` y `blueprints/gitlab-cd-components/templates/ops-11x-qa-gate.yml` para verificar `"APTO PARA MERGE"` canónico, `attestation_sha256`, `worktree_clean: true`, sidecars `.hmac`/`.cosign.bundle` y `fleet.lock.json` (`certified=true` + `.sha256`), integrados en la Etapa 9 de `qa-11x-lab` (`E2E-01`/`E2E-02`).
- **Gobernanza Thin-Repo Pura y Fronteras (`H-01`, `H-02`):** Eliminados `.agents/scripts/` y `.agents/schemas/` vendoreados, incorporados `scripts/run-qa11x-cli.sh` y `scripts/check_governance.py --json`, alineado `.agents/boundaries.json` (`source`/`forbidden`, `0` ciclos) y actualizado `architecture/ops-11x.calm.json` (`$schema` + metadatos `QA-11X v3.23`).
- **Hardening Prod, Digests OCI Reales, Anti-SSRF y Guardia MCP (`H-04`, `H-05`, `H-06`, `H-08`, `M-01`, `M-03`):** Añadida plantilla ACL de KeyDB (`keydb-users.acl.template`), resueltos `7` digests OCI upstream reales (`--group ops-11x`), reforzada higiene SARIF `SEC-06`/`SEC-PATH-01`/`I4`, endurecido `@sinfallas/mcp-ops-11x` (`OPS11X_WORKSPACE_ROOTS`, `bootstrap_or_merge_ops` controlado con `confirm_local_write`, `pnpm-lock.yaml` congelado), impuesto default-deny RFC1918 + `OPS11X_DRIFT_ALLOW_CIDRS` en `engine/_drift_ssrf.py` y endurecido drop-in SSH `ops-11x-deploy-gate` (`192/192` Pytest `97.79%`, `29/29` BATS `98.5%` kcov, Graphify AST `2,850` nodos / `0` violaciones).

### Corregido
- Anotados los fixtures sintéticos de redacción SEC-06 y HMAC en `tests/engine/test_audit_hardening.unit.py` y `tests/engine/test_deploy_gate_and_runbook.unit.py` con `# qa-secret-fixture-ok` para que el escaneo completo `./scripts/verificar-secretos.sh` pase en limpio sobre checkouts frescos de GitHub Actions (`0` secretos expuestos en `279` archivos).
- Migrado `scripts/run-qa11x-cli.sh` (`--prefetch-dir` y modo online `QA_OFFLINE=0`) desde `npm install` (bloqueado) / `npx` (ausente) a `pnpm add --dir /qa11x-cli --ignore-scripts --config.lockfile=false --config.package-import-method=copy` y `pnpm dlx --yes` para la imagen endurecida `sinfallas/base-node-ionic:26`, extraído `scripts/_governance_specs.py` para que ambos scripts de gobernanza aprueben Radon `MI Grado A (>= 20.0)` en `make qa-lint`, y aislado `cache_dir = "/tmp/pytest-cache"` en `pyproject.toml` para que `.pytest_cache/README.md` nunca rompa la paridad EN/ES en GitHub Actions CI.
- Sincronizado `contracts/v1.0.0-freeze.json` (SHA-256 `2f5f25a9...` de `architecture/ops-11x.calm.json`) tras añadir `$schema` y metadatos `QA-11X v3.23` en Ola 5.5, y alineado `llms.txt` (`7 RO + 1 local scaffold`, `<= 4 KB`) con `AGENTS.md`.
- Reemplazadas las URLs externas no permitidas (`owasp.org`) en `requirement-url` de los 5 controles en `architecture/ops-11x.calm.json` por el meta-esquema FINOS CALM 1.2 embebido offline (`https://calm.finos.org/release/1.2/meta/control-requirement.json`) para que `@finos/calm-cli --strict` pase bajo `--network none` en GitHub Actions CI, actualizado el SHA-256 de CALM en `contracts/v1.0.0-freeze.json`, sincronizado el digest pre-descargado de `sinfallas/base-python-uv` en `.github/workflows/qa-11x-pr.yml` y bloqueados ambos invariantes con prueba de regresión RED->GREEN.

## [1.0.1] - 2026-12-17

### Añadido
- Aplicados transversalmente los 4 mandatos universales de calidad (Sección 7 del ecosistema) en `ops-11x` preservando bit-a-bit todos los contratos congelados `v1.0.0`:
  1. **UX Dual Humano + Agente IA (`QA-CLI-DUAL-UX-01`):** Nueva CLI unificada `ops-11x` (`engine/cli.py` + `engine/_cli_ux.py` + `[project.scripts]`), soporte uniforme `--help`/`--json`/`--human` con remediación y códigos de salida fijos (`0`/`1`/`2`/`20`) en los 8 validadores `engine/*.py`, `ops-11x-deploy-gate` (`--help`/`--status --json` sin `SSH_ORIGINAL_COMMAND`), `mcp-ops-11x --json`, `scripts/run-ops-lab.sh --json` y `scripts/run-dr-restore-drill.sh --json`.
  2. **Laboratorio Offline Dedicado para Imagen Docker (`make qa-lab-image`):** Nuevo `scripts/run-image-lab.sh` (`--network none`, non-root `UID != 0`, `0` `/var/run/docker.sock`, Trivy `0` HIGH/CRITICAL, verificación de los `14` binarios embebidos, `--json` determinista y exit `20` N/A si la imagen no está en caché offline) con cobertura BATS + `kcov >= 95%`.
  3. **Paridad 100% Bilingüe EN + ES en Documentación Humana:** Añadidos todos los espejos faltantes en español 1:1 con banners recíprocos y paridad H2/H3 en `docker/base-ops-11x/README.es.md`, `blueprints/{ai-gateway,k8s-helm,observability-lite}/README.es.md`, `packaging/deb-payloads/README.es.md` y `docs/adr/0001-record-architecture-decisions.es.md`.
  4. **Doble Documentación (Humanos + Agentes IA):** Añadido `llms.txt` conciso en raíz (`<= 4 KB`) con las 5 leyes constitucionales, subcomandos CLI, `8/8` tools MCP congelados, flags `--json`, códigos de salida fijos y esquemas congelados.
- Aplicada la directiva de Economía Estricta de Tokens para Agentes IA (`OPS-AI-TOKEN-ECON-01`, `SPEC-V102-AI-TOKEN-ECONOMY`, `REQ-075`..`REQ-079`):
  - **Pass-Quiet / Fail-Verbose y JSON Minificado *Summary-First*:** Añadido `engine/_token_econ.py` imponiendo `NO_COLOR=1`, `0` códigos ANSI, JSON minificado sin claves `null`/vacías, `PASS --json <= 2 KB`, `FAIL --json <= 8 KB` acotado a `top 15` (`file:line`, `rule_id`, remediación en 1 línea) + `truncated: true, remaining: N` + SARIF completo guardado en `.agents/.cache/sarif/` (`--summary` por defecto vs `--full`, `--limit`/`--offset`).
  - **Superficie MCP Ligera:** `audit_infra_hardening` y `audit_live_drift` usan `detail: "summary"` por defecto (con `detail: "full"` opt-in), minificación en los 8 tools MCP y techos automáticos `description <= 160` chars, parámetros `<= 80` chars y `tools/list <= 5 KB`.
  - **Compuerta Automática en Lab:** Añadido Escenario #8 en `scripts/run-ops-lab.sh` y suites Python/TypeScript verificando `PASS <= 2 KB`, `FAIL` masivo `<= 8 KB` con `truncated: true`, `0` ANSI, `llms.txt <= 4 KB`, `AGENTS.md <= 8 KB` y `tools/list <= 5 KB`.
- Construida, verificada (`make qa-lab-image` `exit 0`, `14/14` binarios, `0` CVEs Trivy OS/Python HIGH/CRITICAL) y publicada `sinfallas/base-ops-11x:1.0.1` (`linux/amd64`, digest `sha256:fbaad34a579ccaad932b2cbe191a2b5ab17050a9452ba09ee83cd226f8cd2770`) en Docker Hub, fijando el digest real en `docker/base-ops-11x/fleet-manifest-entry.json`, `docker-compose.qa.yml` y `packaging/deb-payloads/ops-11x-runner-host/files/config.toml.template`.

### Corregido
- Endurecido `docker/base-ops-11x/Dockerfile` sobre `sinfallas/base-python-uv@sha256:b7b2fe03...` usando `uv sync --frozen` (`docker/base-ops-11x/{pyproject.toml,uv.lock}`, cumpliendo `QA-DOCKER-LOCK-01`) + `apt-get upgrade`, versiones fijadas 2026 verificadas con SHA-256 y colecciones pre-instaladas `community.general==14.1.0` y `community.docker==5.4.2` para `ansible-playbook --syntax-check` 100% offline.
- Corregido el formato OpenTofu en `blueprints/opentofu/modules/azure/main.tf`, añadido `blueprints/opentofu/tests/versions.tf`, añadidos mocks de IDs ARM y llave `ssh-ed25519` válida de prueba en `blueprints/opentofu/tests/azure.tftest.hcl` (`4/4` suites `mock_provider` pasando en vivo con OpenTofu `1.13.11`) y actualizado `qa-tofu` en `Makefile` (`conftest test --all-namespaces` + `tofu fmt`/`validate` offline + `ansible-playbook --syntax-check`).
- Sincronizados los scripts locales de gobernanza QA-11X a `@sinfallas/mcp-qa-11x@3.22.0`.

## [1.0.0] - 2026-12-16

### Añadido
- Especificación EARS de Milestone 4 (`v0.4.0` → `v1.0.0`) redactada y certificada (`docs/specs/features/v040-k8s-helm-ai-gateway-and-v100-freeze.spec.md`, `REQ-059`..`REQ-070`, `12/12 PASS`), graduando la suite completa de infraestructura soberana y entrega segura `ops-11x` a **`v1.0.0`**.
- Extensión aditiva final de `schemas/client-topology.schema.json` (`"1.0"`), `engine/_topology_m4.py`, `engine/_topology_schema.py` e `engine/inspect_topology.py` con bloques opcionales `kubernetes` (`pod_security_standard: "restricted"`), `ai_gateway` (`ollama` + `bifrost`, prohibiendo `litellm`) y roles de nodo `"k8s_control"`, `"k8s_worker"` y `"ai_gateway"`.
- Capa 2 opcional `blueprints/k8s-helm/` con chart Helm v2 endurecido `charts/ops11x-app/` (Pod Security Admission `restricted`, digests `@sha256:` obligatorios, `automountServiceAccountToken: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: [ALL]`, seccomp `RuntimeDefault`, `NetworkPolicy` deny-by-default, `Ingress` TLS+OSHP, `PodDisruptionBudget` y suite `helm unittest`) más plantillas GitOps con compuerta manual `gitops/{argocd-application,flux-helmrelease}.yaml` (`OPS-DEPLOY-GATE-01`).
- Módulo soberano opt-in `blueprints/ai-gateway/` (`Ollama` MIT + `Bifrost` Go Apache-2.0, prohibiendo permanentemente `LiteLLM Proxy`, enlaces solo loopback `127.0.0.1`, llaves SOPS+age en tiempo de ejecución, topes positivos `budget_usd_monthly`, `/metrics` internos para `VictoriaMetrics`, ruta Traefik TLS+OSHP+rate-limit+allowlist CIDR) y rol Ansible `blueprints/ansible-semaphore/roles/ai_gateway/` integrado en `site.yml`.
- Auditores en Python 3.15 stdlib puro `engine/_k8s_rules.py` (`OPS-K8S-001`..`OPS-K8S-003`) y `engine/_ai_rules.py` (`OPS-AI-001`..`OPS-AI-003`) integrados en `engine/audit_hardening.py` (`SARIF 2.1.0` redactado `SEC-06`, `CC <= 5`, `MI >= A`, `mypy --strict`, Bandit `0`, cobertura de ramas `>= 95%`, `mutmut` `MSI >= 80%`).
- Artefacto autosuficiente de registro para `qa-11x-fleet-sync` `"1.0"` en `docker/base-ops-11x/fleet-manifest-entry.json` (`amd64`/`arm64`, non-root, Trivy `0/0`, 16 sondas runtime; `0` escrituras en repos hermanos).
- Registro de contratos congelados `v1.0.0` (`CONTRACTS.{md,es.md}` + `contracts/v1.0.0-freeze.json` verificable por máquina con SHA-256 de los 4 JSON Schemas, `fleet-manifest-entry.json` y el catálogo congelado de **`8/8` herramientas MCP**), guías bilingües de operación e integración con `qa-11x` (`docs/guides/integration-guide.{md,es.md}`), laboratorio offline ampliado (`tests/lab/nominal-k8s-ai-gateway/` + fixtures degradados M4) y actualización de FINOS CALM (`architecture/ops-11x.calm.json`: `16` nodos, `16` relaciones, `5` controles), `skills/ops-11x-architect/SKILL.md`, `Makefile` (`qa-spec` sobre `v010`–`v040`) y graduación de `ROADMAP.{md,es.md}`.

## [0.3.0] - 2026-12-16

### Añadido
- Especificación EARS de Milestone 3 (`v0.3.0`) redactada y certificada (`docs/specs/features/v030-greenmask-and-observability-lite.spec.md`, `REQ-047`..`REQ-058`, `12/12 PASS`).
- Extensión estrictamente aditiva y retrocompatible de `schemas/client-topology.schema.json` (`"1.0"`), `engine/_topology_m3.py`, `engine/_topology_schema.py` y `engine/inspect_topology.py` con bloques opcionales `observability` (presupuesto `<= 1024 MiB`), `anonymization` (`engine: "greenmask"`, `sops_seed_encrypted: true`, prohibiendo destino `"production"`) y rol de nodo `"observability"`.
- Rol Ansible/Semaphore `blueprints/ansible-semaphore/roles/pg_anonymize/` con `Greenmask` (`Prod -> Staging` sin PII, Apache-2.0, cero extensiones PostgreSQL en servidor), enmascaramiento determinista HMAC, subconjuntos referenciales (`subset_conds`), semilla SOPS+age en tiempo de ejecución (`no_log: true`), guardia de solo lectura en producción (`PGOPTIONS="-c default_transaction_read_only=on"`), rechazo fail-closed de hosts idénticos, `umask 077` y verificación anti-fuga de PII previa al restore.
- Stack endurecido `blueprints/observability-lite/` (`928 MiB <= 1024 MiB` suma total `mem_limit`: `VictoriaMetrics` `128m`, `VictoriaLogs` `128m`, `GlitchTip` `384m` sobre PostgreSQL sin Redis, `CrowdSec` `192m` montando estrictamente logs `:ro` con `0` `/var/run/docker.sock` y `Beszel Hub` `96m`) más roles Ansible Día-2 `crowdsec_traefik` y `beszel_agent` conectados en `site.yml` (`0` hallazgos Trivy HIGH/CRITICAL).
- Auditores en Python 3.15 stdlib puro `engine/_pii_guard.py` (`OPS-PII-001` bloqueo de semillas/DSN en texto plano en Greenmask, `OPS-PII-002` detección de correos reales/SSN/tarjetas Luhn en SQL de staging con `0` PII cruda expuesta bajo `SEC-06`) y `engine/_obs_rules.py` (`OPS-OBS-001` prohibición de `docker.sock`/`source: docker` en CrowdSec, `OPS-OBS-002` tope `<= 1024 MiB` en observabilidad, `OPS-OBS-003` cero exposición `0.0.0.0`/comodín en puertos `8428`/`9428`/`8000`/`8080`/`8090`), integrados en `engine/audit_hardening.py` (`SARIF 2.1.0`, `CC <= 5`, `MI >= A`, `mypy --strict`, cobertura de ramas `>= 95%`).
- Preservación del techo exacto de `8/8` herramientas solo lectura en `@sinfallas/mcp-ops-11x` (`0` herramientas nuevas) verificado sobre SDK `InMemoryTransport`, ampliación del laboratorio offline `tests/lab/` + `scripts/run-ops-lab.sh` y actualización de FINOS CALM (`architecture/ops-11x.calm.json`: `14` nodos, `14` relaciones, `5` controles), `skills/ops-11x-architect/SKILL.md`, `Makefile` (`qa-spec` sobre `v010`–`v030`) y documentación bilingüe EN/ES.

## [0.2.0] - 2026-12-16

### Añadido
- Especificación EARS de Milestone 2 (`v0.2.0`) redactada y certificada (`docs/specs/features/v020-unified-iac-zot-dr-and-mcp.spec.md`, `REQ-025`..`REQ-046`, `22/22 PASS`) con retiro Brownfield limpio de `REQ-002`, `REQ-005` y `REQ-021` en `v0.1.0`.
- Esquemas JSON versionados publicados (`schemas/ops-blast-radius.schema.json` `"1.0.0"` y `schemas/ops-dr-report.schema.json` `"1.0.0"`) y activación de los 4 proveedores (`ssh_existing`, `proxmox`, `aws`, `azure`) y 3 perfiles (`gitlab_registry`, `zot`, `zero_registry_zstd`) con validación estricta de conectividad/spec y compatibilidad con campos aditivos `Waves 4–5` de `pr_verdict_attestation.json`.
- Módulos OpenTofu `>= 1.8` unificados (`blueprints/opentofu/modules/{proxmox,aws,azure,ssh_existing,inventory_output}`), plantilla de GitLab Managed Terraform State (`backend-gitlab.tf.template`), políticas OPA/Conftest Rego v1 (`no_public_datastores.rego`, `require_encryption_and_imds.rego`, `block_destructive_stateful.rego`) y pruebas offline `mock_provider` `.tftest.hcl` (`0` hallazgos Trivy HIGH/CRITICAL).
- Rol Ansible endurecido para registro OCI ligero `Zot` (`blueprints/ansible-semaphore/roles/zot_registry/`, integrado en `site.yml`) y plantilla GitLab CD `Perfil B` (`blueprints/gitlab-cd-components/profile-b-zot-registry.yml`).
- Nuevos módulos de motor Python 3.15 stdlib puro (`engine/_gitlab_rules.py` con reglas `OPS-GL-001`..`OPS-GL-004`, manejo fail-closed de bloques escalares e ingesta `Gitleaks` MIT `--redact` `SEC-06`; `engine/analyze_plan.py` para OpenTofu/Ansible/Compose/migraciones PG17 `Squawk`; `engine/bootstrap_ops.py` con `dry_run: true` por defecto y cero sobrescritura de producción; `engine/dr_restore.py`; y `engine/audit_drift.py` con anti-SSRF OWASP por IP fijada contra IPv4-mapped IPv6/ULA/IMDS → SARIF 2.1.0 `SEC-06`).
- Expansión de `@sinfallas/mcp-ops-11x` (`mcp-server/`) de `4` al techo ratificado de `8/8` tools solo lectura/plan/gate (`bootstrap_or_merge_ops`, `analyze_plan_blast_radius`, `verify_dr_backup_restore`, `audit_live_drift`) con protección `SEC-PATH-01` ante enlaces simbólicos rotos y cobertura SDK `InMemoryTransport` (`>= 95%`).
- Simulacro desechable serializado non-root de restore PostgreSQL 17 orquestado desde host (`scripts/run-dr-restore-drill.sh` sobre red Docker `--internal` con paridad SHA-256 agnóstica al esquema y `0` `docker.sock` dentro de contenedores) y plantilla semanal Ansible (`restic-dr-drill.sh.j2`).
- `docker/base-ops-11x/Dockerfile` multi-stage non-root endurecido (`USER 10001:10001`, verificación SHA-256 de lanzamientos upstream, `0` hallazgos Trivy) con perfil opcional `qa-ops-tools` en Docker Compose.
- Actualización del modelo FINOS CALM (`architecture/ops-11x.calm.json`: `12` nodos, `12` relaciones, `5` controles), `skills/ops-11x-architect/SKILL.md` y laboratorio trimodal offline ampliado (`tests/lab/` + `scripts/run-ops-lab.sh`).

### Cambiado
- Migración de `packaging/deb/` hacia payloads limpios para empaquetado manual en Launchpad.net bajo `packaging/deb-payloads/ops-11x-{target,runner}-host/` (`MANIFEST.json`, scripts `0755` verificados, `Conflicts: gitlab-runner`, cobertura Bash `kcov >= 95%`), eliminando `build-deb-offline.sh` y constructores APT propios.
- Endurecimiento de `engine/runbook_gen.py` con escape `shlex.quote` y reporte fail-closed ante fallos de parseo YAML Compose en `engine/audit_hardening.py`.

## [0.1.0] - 2026-12-16

### Añadido
- Inicialización de la gobernanza QA-11X Enterprise (`.qa-11x.json` v3, conector Thin-Repo `AGENTS.md` + las 5 Leyes Constitucionales de `ops-11x`, `.gitignore`, `.agents/boundaries.json`, `.github/CODEOWNERS`).
- Modelo FINOS CALM de fronteras de confianza (`architecture/ops-11x.calm.json`), registro inicial de decisiones arquitectónicas (`docs/adr/0001-record-architecture-decisions.md`) y skill progresivo de agente IA (`skills/ops-11x-architect/SKILL.md`).
- Documentación bilingüe 1:1 del repositorio (`README`, `ROADMAP`, `CHANGELOG`, `TESTING`, `SECURITY`, `CONTRIBUTING`, `CODE_OF_CONDUCT`) y copia autosuficiente del blueprint arquitectónico ratificado (`docs/architecture/ops-11x-blueprint.{md,es.md}`).
- Especificación EARS de Milestone 1 (`v0.1.0`) (`docs/specs/features/v010-secure-deploy-and-bootstrap.spec.md`, `REQ-001`..`REQ-024`, `APPROVED` con `24/24` conformidad física verificada).
- Arnés Docker Regla Cero QA-11X hidratado (`Makefile`, `docker-compose.qa.yml`, `pyproject.toml` con `dependencies = []`, `lefthook.yml`, `.github/workflows/qa-11x-pr.yml` fijado a SHA-40, `.agents/scripts/`, `scripts/`, `docker/base-ops-11x/Dockerfile`, cobertura Bash `kcov >= 95%` rootless y `make qa-mutation` `MSI >= 80%`).
- Esquemas JSON versionados publicados (`schemas/client-topology.schema.json` `"1.0"` y `schemas/ops-deploy-verdict.schema.json` `"1.0.0"`).
- Paquetes `.deb` reproducibles offline en Docker (`ops-11x-deploy-gate`, `ops-11x-target-host` con `Conflicts: gitlab-runner`, `ops-11x-runner-host`) para Ubuntu LTS (`24.04`) y Debian Stable (`12`) con ShellCheck, `shfmt`, `15` pruebas BATS (`96.8%` cobertura `kcov`) y `6/6` SHA-256 idénticos.
- Roles Ansible/Semaphore (`cis_hardening`, `docker_hardened`, `traefik_proxy` con socket-proxy RO/file provider + TLS/ACME + OSHP, `nginx_proxy` opcional, `restic_backup`, `gitlab_registry`), plantilla endurecida `blueprints/compose-prod/` y componentes GitLab CD de 3 capas (`Perfil A`, `Perfil C`, `when: manual` API Semaphore / SSH forced-command y puente opt-in con veredicto QA-11X).
- Motor Python 3.15 stdlib puro (`engine/`: `_yaml_lite`, `_topology_schema`, `inspect_topology`, `_sarif_rules`, `audit_hardening` SARIF 2.1.0 `R6` + `SEC-06` + ingesta nativa Trivy/Conftest/ansible-lint, `deploy_gate`, `runbook_gen`) aprobando `mypy --strict`, Radon Grado A (`CC <= 5`, `MI >= A`), Bandit, `>= 95%` cobertura de ramas (`97.77%`) y `mutmut` `MSI >= 80%` (`87.07%`).
- Servidor MCP TypeScript minimalista de 4 tools solo lectura (`mcp-server/`, `@sinfallas/mcp-ops-11x`) aprobando pruebas de contrato reales con SDK `InMemoryTransport`, `SEC-PATH-01`, `QA-CLI-TTY-01` y `>= 95%` cobertura de líneas/funciones (`99.33%` / `100%`).
- Laboratorio offline trimodal (`tests/lab/{virgin,nominal,degraded}`), orquestador `scripts/run-ops-lab.sh` sobre red Docker `internal: true` y validación de dogfooding `ssh_existing` para `qa-11x-hub` (`tests/lab/dogfood-qa-11x-hub/`).
