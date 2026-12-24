<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 0002. Pila Híbrida Simplificada: OpenTofu Solo-Cloud, Sin Ansible/Semaphore, Roles `.deb` Endurecidos, CD Dual-Forge y `verify-deploy`

> 🌐 **Idioma:** [🇬🇧 Read in English (Canonical)](0002-simplified-hybrid-stack-no-ansible-cloud-tofu.md) · **Español (Espejo 1:1)**

- **Fecha:** 2026-12-24
- **Estado:** Aceptado
- **Decisores:** Tecno Consultores (Ratificación de Arquitectura Ola 3 `SPEC-V200-SIMPLIFIED-HYBRID-STACK`)

## Contexto

`ops-11x` `v1.x` empaquetaba OpenTofu para Proxmox (`bpg/proxmox`), playbooks y más de 10 roles de Ansible/Semaphore, y blueprints de CD únicamente para GitLab. En la práctica, operar clústeres on-premise Proxmox VE/PBS junto con nube pública (AWS/Azure) mediante agentes IA y operadores humanos reveló tres fuentes de fricción:

1. **Sin provider oficial de OpenTofu para Proxmox:** `bpg/proxmox` requería atajos SSH/root y divergía de nuestra gobernanza 100% REST con `PVEAPIToken` en `@sinfallas/mcp-proxmox-rest`.
2. **Capa duplicada de configuración Linux:** Mantener roles de Ansible/Semaphore en paralelo con paquetes `.deb` versionados (`ppa:sinfallas/stuff`: `myapt`, `midocker`, `ops-11x-target-host`, `ops-11x-runner-host`) inflaba `sinfallas/base-ops-11x` (`ansible-core`, `ansible-lint`, colecciones y un `uv.lock` de 510 líneas) y añadía un servicio extra de plano de control (Semaphore).
3. **CD de una sola forja y falta de verificación de lazo cerrado:** Los repositorios de clientes también usan GitHub Actions o instancias GitLab externas sin espejo `ops-11x-templates`, y faltaba un verificador determinista de solo lectura (`ops-11x verify-deploy`) tras el despliegue por SSH forced-command.

## Alternativas Consideradas

1. **Mantener Ansible/Semaphore y `bpg/proxmox` junto a los paquetes `.deb`:** Rechazada. Duplica el mantenimiento, mantiene el tamaño/superficie CVE de `sinfallas/base-ops-11x` y divide la gobernanza de Proxmox.
2. **Crear nuevos paquetes `.deb` o incrustar SSH/`tofu apply` dentro de `@sinfallas/mcp-ops-11x`:** Rechazada. Crear recetas adicionales en Launchpad rompe el minimalismo de empaquetado; incrustar SSH o `tofu apply` en el MCP viola `OPS-DEPLOY-GATE-01` y `OPS-RULE-ZERO`.
3. **Pila Híbrida Simplificada (`v2.0.0`, Elegida):** Separación estricta de responsabilidades entre IaC cloud, MCP REST de Proxmox, roles `.deb` versionados, CD dual-forge y verificación de solo lectura.

## Decisión

1. **Frontera Híbrida de Aprovisionamiento (`REQ-095`):**
   - Mantener OpenTofu estrictamente para nubes con providers oficiales (`aws`, `azure`, más `ssh_existing`, `inventory_output` y políticas OPA Rego) acompañado de **`cloud-init` DEB822 nativo** (`ppa:sinfallas/stuff` vía `/etc/apt/sources.list.d/sinfallas-stuff.sources`, cero `software-properties-common`, cero `gnupg`) que instala `myapt`, `midocker` y `ops-11x-target-host`.
   - Retirar `blueprints/opentofu/modules/proxmox/` (`bpg/proxmox`). El aprovisionamiento de guests en Proxmox VE y la auditoría de respaldo PBS pertenecen exclusivamente a **`@sinfallas/mcp-proxmox-rest` (`v2.2.0`)**.
2. **Retiro de Ansible y Semaphore (`REQ-096`):**
   - Retirar `blueprints/ansible-semaphore/` y `blueprints/gitlab-cd-components/deploy-semaphore-manual.yml`.
   - Eliminar `ansible-core`, `ansible-lint`, `community.general` y `community.docker` de `docker/base-ops-11x/Dockerfile`, `pyproject.toml`, `uv.lock` y `fleet-manifest-entry.json` (reduciendo de 15 a 13 binarios embebidos).
3. **Ampliación Estricta de los 2 Paquetes `.deb` Existentes (`REQ-097`, `REQ-098`, `REQ-104`):**
   - `ops-11x-target-host` (`2.0.0-1`, preservando `Conflicts: gitlab-runner` y `ops-11x-deploy-gate`): absorbe drop-ins CIS de SSH (`10-ops-11x-cis.conf`) y sysctl (`99-ops-11x-cis.conf`), creación idempotente de la red `ops11x_data_internal`, timer/wrapper opcional `restic`, CLI idempotente `/usr/bin/ops-11x-host-init` (`init-app`) y plantilla opcional de fallback single-host runner contenedorizado.
   - `ops-11x-runner-host` (`2.0.0-1`): estandariza el patrón **1-LXC LAN Runner Hub** (solo HTTPS `443` saliente, cero puertos entrantes) tanto para GitLab Runner (`--token glrt-...`, executor Docker estricto) como para GitHub Actions Runner (`github-runner.compose.yml.template` + unidad `systemd`).
4. **CD Dual-Forge y Bootstrap Autónomo (`REQ-099`, `REQ-100`):**
   - Incluir `blueprints/github-cd-workflows/` (GHCR, Zot, `.tar.zst` y `deploy-ssh-forced-command.yml` fijado por SHA-40 para `ubuntu-latest` y `[self-hosted, <client>-lan]`).
   - Fijar `deploy_trigger.mode` por defecto en `"ssh_forced_command"` y añadir `--forge gitlab_ci|github_actions` + `--ci-mode standalone|include` (por defecto `standalone`) en `ops-11x bootstrap`.
5. **Verificación Post-Despliegue de Lazo Cerrado (`REQ-101`, `REQ-102`):**
   - Añadir `ops-11x verify-deploy` (stdlib puro, solo lectura) y fachada MCP de solo lectura `verify_live_deployment` (`MAX_ALLOWED_MCP_TOOLS: 8 -> 9`), preservando cero SSH embebido y cero `tofu apply`.

## Consecuencias

- **Positivas:** Imagen `sinfallas/base-ops-11x` más ligera y segura con superficie Python mínima; cero carga operativa de Ansible/Semaphore; línea base `.deb` unificada en Ubuntu 24.04/26.04; paridad total entre GitLab CI y GitHub Actions; recibos deterministas de cierre post-despliegue para agentes IA y operadores.
- **Compromisos:** Retiro breaking en `v2.0.0` de `blueprints/ansible-semaphore/` y `blueprints/opentofu/modules/proxmox/` (mitigado conservando intactos `contracts/v1.0.0-freeze.json` y `contracts/v1.1.0-freeze.json`, soporte retrocompatible para esquemas `"1.0"`/`"2.0"` y análisis histórico en `analyze_plan`).
