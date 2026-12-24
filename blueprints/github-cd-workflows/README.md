<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# GitHub Actions CD Blueprints (`v2.0.0`, `REQ-099`)

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](README.es.md)

Feature-parity reusable GitHub Actions CD workflows targeting `ops-11x-deploy-gate` over pinned SSH `ForceCommand`:

- `profile-a-ghcr.yml` — Immutable `@sha256:` build and push to GitHub Container Registry (`ghcr.io`).
- `profile-b-zot.yml` — Immutable `@sha256:` build and push to a sovereign private Zot OCI registry.
- `profile-c-zero-registry-zstd.yml` — Zero-registry BuildKit OCI export compressed with `zstd` + `.sha256` verification.
- `deploy-ssh-forced-command.yml` — Manual-gated (`environment: production`) deploy workflow supporting both `ubuntu-latest` (public cloud AWS/Azure) and `[self-hosted, <client>-lan]` (on-premise Proxmox NAT 1-LXC LAN Runner Hub).

All `uses:` references are pinned to full 40-character commit SHAs (`SEC-CI-ACTION-REF`) with `persist-credentials: false`, minimal `permissions:`, and environment-bound input validation.
