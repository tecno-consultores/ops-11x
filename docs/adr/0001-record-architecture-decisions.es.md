<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 0001. Arquitectura de Monorepo Soberano, Leyes Constitucionales y Puente de Contratos Desacoplado con QA-11X

> 🌐 **Idioma:** [🇬🇧 Read in English (Canonical)](0001-record-architecture-decisions.md) · **Español (Espejo 1:1)**

- **Fecha:** 2026-12-15
- **Estado:** Aceptada (Partes de aprovisionamiento/CD parcialmente reemplazadas por [ADR-0002](0002-simplified-hybrid-stack-no-ansible-cloud-tofu.es.md) en `v2.0.0+`, que retiró Ansible/Semaphore y `bpg/proxmox`)
- **Decisores:** Tecno Consultores (Ratificación Arquitectónica `ops-11x` 12/12)

## Contexto

`qa-11x` gobierna **qué** se entrega (verificación offline, pirámide de pruebas de 13 capas, auditorías de seguridad y arquitectura, cero credenciales productivas, cero capacidad de despliegue en vivo). Los proyectos reales de clientes exigen además gobernanza repetible y auditable sobre **dónde y cómo** se aprovisiona, endurece, despliega, respalda y revierte infraestructura sobre GitLab autoalojado, servidores Linux, Proxmox VE, AWS y Azure.

Históricamente, los scripts ad-hoc por cliente y los runners GitLab `shell` co-ubicados crearon rutas críticas de escalamiento de privilegios donde editar `.gitlab-ci.yml` de una aplicación podía mutar o borrar archivos en servidores productivos.

## Alternativas Consideradas

1. **No hacer nada / incrustar scripts de despliegue dentro de `qa-11x`:** Rechazada. Mezclar orquestación viva de infraestructura o credenciales SSH productivas en `qa-11x` viola su frontera air-gapped de cero credenciales y amplía el radio de impacto.
2. **Crear un ecosistema multi-repo `ops-11x-ecosystem` desde el Día 1:** Rechazada. Separar prematuramente paquetes, motor, blueprints y servidor MCP introduce fricción de versionado cruzado sin demanda operativa comprobada.
3. **Un único monorepo modular MIT (`tecno-consultores/ops-11x`) conectado a `qa-11x` solo mediante contratos JSON/SARIF congelados (Elegida):** Preserva independencia operativa total (100% utilizable standalone sin `qa-11x`) mientras ofrece interoperabilidad con cero acoplamiento de código mediante contratos congelados (`pr_verdict_attestation.json` v1, `fleet.lock.json` v1.0, `SARIF 2.1.0` con redacción `SEC-06` y FINOS CALM `*.calm.json`).

## Decisión

1. **Monorepo Modular y Stack Interno:** Establecer `tecno-consultores/ops-11x` (100% MIT Open Source, tier QA-11X `enterprise`) con fronteras estrictas de módulo (`.agents/boundaries.json`):
   - `schemas/` — JSON Schemas versionados (`client-topology.schema.json` `"1.0"`, `ops-deploy-verdict.schema.json` `"1.0.0"` bajo evolución SemVer).
   - `packaging/deb-payloads/` — payloads `.deb` verificados para empaquetado manual en Launchpad.net (`ops-11x-target-host` con `ops-11x-deploy-gate` y `Conflicts: gitlab-runner`, y `ops-11x-runner-host`) soportando hosts separados y contingencia single-host sin conflictos `dpkg`.
   - `blueprints/` — roles Ansible/Semaphore, plantillas Compose productivas endurecidas, componentes GitLab CD de 3 capas (`Perfil A` GitLab Registry, `Perfil B` Zot, `Perfil C` BuildKit/`zstd`), OpenTofu, `observability-lite/`, `k8s-helm/` y `ai-gateway/`.
   - `engine/` — Python 3.15 stdlib puro (`dependencies = []`, `CC <= 5`, `mypy --strict`, `>= 95%` cobertura) con JSON nativo y parser acotado YAML-1.2 fail-closed (`_yaml_lite.py`) sin paquetes externos.
   - `mcp-server/` — `@sinfallas/mcp-ops-11x` (TypeScript estricto, techo congelado `8/8` herramientas estrictamente de solo lectura/plan/compuerta).
   - `tests/lab/` — laboratorio offline trimodal (Virgin/Nominal/Degraded) orquestado desde host bajo `QA_MAX_CONCURRENT_CONTAINERS=1` sobre redes Docker `internal: true`.
2. **5 Leyes Constitucionales:** Codificar `OPS-RULE-ZERO`, `OPS-DEPLOY-GATE-01`, `OPS-BACKUP-BEFORE-MUTATE-01`, `OPS-ZERO-CLEARTEXT-SECRETS-01` y `OPS-ZERO-EXPOSURE-01` en `AGENTS.md`, `SECURITY.md` y `architecture/ops-11x.calm.json`.
3. **Frontera de Confianza GitLab de 3 Capas:** Aislar repos de apps editables por desarrolladores de `ops-11x-templates` protegido de solo lectura y repos `<client>-ops` solo Ops, disparando despliegues exclusivamente vía jobs protegidos `when: manual` hacia Semaphore API (o SSH forced-command restringido `ops-11x-deploy-gate`).

## Consecuencias

- **Positivas:** Eliminación estructural del escalamiento `.gitlab-ci.yml` → host productivo; operación 100% standalone o puente opt-in sin fricción con `qa-11x-hub` / `qa-11x-compliance-bundle`; verificación determinista offline bajo Regla Cero.
- **Compromisos:** Mantener un parser YAML-1.2 stdlib acotado requiere rechazar fail-closed construcciones YAML avanzadas (anclas, tags personalizados, tabulaciones); dividir en múltiples repositorios se posterga hasta observar fricción medible entre equipos.
