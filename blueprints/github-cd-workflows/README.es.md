<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Blueprints CD de GitHub Actions (`v2.1.0`, `REQ-099`, `REQ-115`)

> 🌐 **Idioma:** [🇬🇧 Read in English (Canonical)](README.md) · **Español (Espejo 1:1)**

Workflows reutilizables de GitHub Actions con paridad completa frente a GitLab CI, apuntando a `ops-11x-deploy-gate` sobre SSH `ForceCommand` fijado:

- `ops-11x-qa-gate.yml` — Verificación efímera Regla Cero de atestación QA-11X y `ops-11x gate` (paridad con GitLab CD; usa `--dr-receipt`, sin `--backup-verified` fijo).
- `profile-a-ghcr.yml` — Construcción inmutable `@sha256:` (`docker/setup-buildx-action`) y publicación en GitHub Container Registry (`ghcr.io`).
- `profile-b-zot.yml` — Construcción inmutable `@sha256:` y publicación en registro OCI privado soberano Zot con soporte de etiquetas múltiples vía `runner_labels_json`.
- `profile-c-zero-registry-zstd.yml` — Exportación Docker tarball BuildKit sin registro comprimida con `zstd`, emitiendo `image_digest` y `archive_sha256`.
- `deploy-ssh-forced-command.yml` — Flujo de despliegue manual (`environment: production`) soportando `deploy`, `rollback` y streaming `stdin` Perfil C `deploy-zstd` en `ubuntu-24.04` (nube pública AWS/Azure) y `[self-hosted, <client>-lan]` (Proxmox on-premise tras NAT vía Hub Runner LAN 1-LXC).
- `app-repo-consumer.github-actions.yml` — Ejemplo consumidor de 3 capas encadenando `qa_verdict_gate -> build_immutable_image -> deploy_production`.

Todas las referencias `uses:` están fijadas a commit SHAs de 40 caracteres (`SEC-CI-ACTION-REF`, auditadas por `OPS-GH-001..004` y `actionlint`), con `persist-credentials: false`, `permissions:` mínimos y validación estricta vía variables `env:`.
