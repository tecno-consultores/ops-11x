<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Componentes CI/CD de GitLab (`v2.1.0`, `REQ-014`–`REQ-016`, `REQ-115`)

> 🌐 **Idioma:** [🇬🇧 Read in English (Canonical)](README.md) · **Español (Espejo 1:1)**

Plantillas GitLab CI/CD de 3 capas diseñadas para residir en un grupo protegido de solo lectura `ops-11x-templates`, aplicando `OPS-RULE-ZERO` y `OPS-DEPLOY-GATE-01` (cero ejecutores `shell`, cero `/var/run/docker.sock`, cero llaves productivas en repos de aplicaciones).

## Componentes Incluidos

- `ops-11x-qa-gate.yml` — Verificación fail-closed de atestación criptográfica QA-11X, `fleet.lock.json`, recibo DR y `ops-11x gate` (usa valores por defecto en Bash para nunca sombrear las `variables:` globales del consumidor).
- `profile-a-gitlab-registry.yml` — Compilación BuildKit rootless inmutable `@sha256:` y publicación en GitLab Container Registry.
- `profile-b-zot-registry.yml` — Compilación BuildKit rootless inmutable `@sha256:` y publicación en registro OCI soberano Zot (`OPS11X_ARTIFACT_PROFILE: "zot"`).
- `profile-c-zero-registry-zstd.yml` — Exportación BuildKit sin registro en dos etapas + compresión `zstd`, emitiendo `OPS11X_IMAGE_DIGEST` y `OPS11X_ARCHIVE_SHA256`.
- `deploy-ssh-forced-command.yml` — Job productivo protegido `when: manual` hacia `ops-11x-deploy-gate` (`deploy`, `rollback` o streaming `stdin` Perfil C `deploy-zstd`).
- `app-repo-consumer.gitlab-ci.yml` — Ejemplo consumidor de 3 capas fijando `ops-11x-templates/gitlab-cd-components` en un tag inmutable (`v2.1.0`).

## Controles de Seguridad (`OPS-GL-001`..`OPS-GL-004`)

- Incluye plantillas estrictamente por tag SemVer inmutable o SHA de commit de 40 caracteres desde `ops-11x-templates`.
- Mantén la llave SSH de despliegue productivo y `known_hosts` únicamente en variables de archivo protegidas de GitLab CI consumidas bajo `$CI_COMMIT_REF_PROTECTED == "true"` y `when: manual`.
