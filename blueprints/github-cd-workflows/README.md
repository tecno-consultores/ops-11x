<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# GitHub Actions CD Blueprints (`v2.1.0`, `REQ-099`, `REQ-115`)

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](README.es.md)

Feature-parity reusable GitHub Actions CD workflows targeting `ops-11x-deploy-gate` over pinned SSH `ForceCommand`:

- `ops-11x-qa-gate.yml` — Ephemeral Rule Zero QA-11X attestation & `ops-11x gate` verification (parity with GitLab CD; uses `--dr-receipt`, zero hardcoded `--backup-verified`).
- `profile-a-ghcr.yml` — Immutable `@sha256:` build (`docker/setup-buildx-action`) and push to GitHub Container Registry (`ghcr.io`).
- `profile-b-zot.yml` — Immutable `@sha256:` build and push to a sovereign private Zot OCI registry supporting multi-label runners via `runner_labels_json`.
- `profile-c-zero-registry-zstd.yml` — Zero-registry BuildKit Docker tarball export compressed with `zstd`, emitting both `image_digest` and `archive_sha256`.
- `deploy-ssh-forced-command.yml` — Manual-gated (`environment: production`) workflow supporting `deploy`, `rollback`, and Profile C `deploy-zstd` stdin streaming on both `ubuntu-24.04` (public cloud AWS/Azure) and `[self-hosted, <client>-lan]` (on-premise Proxmox NAT 1-LXC LAN Runner Hub).
- `app-repo-consumer.github-actions.yml` — 3-layer consumer example chaining `qa_verdict_gate -> build_immutable_image -> deploy_production`.

All `uses:` references are pinned to full 40-character commit SHAs (`SEC-CI-ACTION-REF`, audited by `OPS-GH-001..004` and `actionlint`) with `persist-credentials: false`, minimal `permissions:`, and environment-bound input validation.
