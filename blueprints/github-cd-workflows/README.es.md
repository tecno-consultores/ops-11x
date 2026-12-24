<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Blueprints CD de GitHub Actions (`v2.0.0`, `REQ-099`)

> 🌐 **Idioma:** [🇬🇧 Read in English (Canonical)](README.md) · **Español (Espejo 1:1)**

Workflows reutilizables de GitHub Actions con paridad funcional frente a GitLab CI, apuntando a `ops-11x-deploy-gate` sobre SSH `ForceCommand` fijado:

- `profile-a-ghcr.yml` — Construcción inmutable `@sha256:` y publicación en GitHub Container Registry (`ghcr.io`).
- `profile-b-zot.yml` — Construcción inmutable `@sha256:` y publicación en registro OCI privado soberano Zot.
- `profile-c-zero-registry-zstd.yml` — Exportación OCI BuildKit sin registro comprimida con `zstd` + verificación `.sha256`.
- `deploy-ssh-forced-command.yml` — Flujo de despliegue manual (`environment: production`) compatible con `ubuntu-latest` (nube pública AWS/Azure) y `[self-hosted, <client>-lan]` (Proxmox on-premise tras NAT vía 1-LXC LAN Runner Hub).

Todas las referencias `uses:` están fijadas a commit SHAs de 40 caracteres (`SEC-CI-ACTION-REF`), con `persist-credentials: false`, `permissions:` mínimos y validación estricta vía variables `env:`.
