<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# GitLab CI/CD Components (`v2.1.0`, `REQ-014`–`REQ-016`, `REQ-115`)

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](README.es.md)

3-layer GitLab CI/CD templates designed to live inside a protected read-only `ops-11x-templates` group and enforce `OPS-RULE-ZERO` and `OPS-DEPLOY-GATE-01` (zero shell executors, zero `/var/run/docker.sock`, zero production keys in app repos).

## Included Components

- `ops-11x-qa-gate.yml` — Fail-closed QA-11X cryptographic attestation, `fleet.lock.json`, DR receipt, and `ops-11x gate` verification (uses Bash defaults so global consumer `variables:` are never shadowed).
- `profile-a-gitlab-registry.yml` — Rootless BuildKit immutable `@sha256:` build and push to GitLab Container Registry.
- `profile-b-zot-registry.yml` — Rootless BuildKit immutable `@sha256:` build and push to a self-hosted sovereign Zot OCI registry (`OPS11X_ARTIFACT_PROFILE: "zot"`).
- `profile-c-zero-registry-zstd.yml` — Two-stage zero-registry BuildKit tarball export + `zstd` compression emitting `OPS11X_IMAGE_DIGEST` and `OPS11X_ARCHIVE_SHA256`.
- `deploy-ssh-forced-command.yml` — Protected-branch `when: manual` production job targeting `ops-11x-deploy-gate` (`deploy`, `rollback`, or Profile C `deploy-zstd` stdin streaming).
- `app-repo-consumer.gitlab-ci.yml` — 3-layer consumer example pinning `ops-11x-templates/gitlab-cd-components` at an immutable tag (`v2.1.0`).

## Security Controls (`OPS-GL-001`..`OPS-GL-004`)

- Include templates strictly by immutable SemVer tag or 40-character commit SHA from `ops-11x-templates`.
- Keep production deploy SSH key and `known_hosts` strictly in protected GitLab CI file variables consumed only under `$CI_COMMIT_REF_PROTECTED == "true"` and `when: manual`.
