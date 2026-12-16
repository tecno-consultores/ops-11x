<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 📜 Changelog — `ops-11x`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](CHANGELOG.es.md)

All notable changes to `tecno-consultores/ops-11x` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Initialized QA-11X Enterprise governance (`.qa-11x.json` v3, Thin-Repo `AGENTS.md` connector + 5 `ops-11x` Constitutional Laws, `.gitignore`, `.agents/boundaries.json`, `.github/CODEOWNERS`).
- Added FINOS CALM trust-boundary model (`architecture/ops-11x.calm.json`) and initial architectural decision record (`docs/adr/0001-record-architecture-decisions.md`).
- Added 1:1 bilingual repository documentation (`README`, `ROADMAP`, `CHANGELOG`, `TESTING`, `SECURITY`, `CONTRIBUTING`, `CODE_OF_CONDUCT`) and self-contained ratified architecture blueprint (`docs/architecture/ops-11x-blueprint.{md,es.md}`).
- Authored Milestone 1 (`v0.1.0`) EARS specification (`docs/specs/features/v010-secure-deploy-and-bootstrap.spec.md`, `REQ-001`..`REQ-024`, promoted to `APPROVED` with `24/24` conformance verified).
- Hydrated Rule Zero Docker QA harness (`Makefile`, `docker-compose.qa.yml`, `pyproject.toml` with `dependencies = []`, `lefthook.yml`, `.agents/scripts/`, `scripts/`, `docker/base-ops-11x/Dockerfile`).
- Published versioned JSON schemas (`schemas/client-topology.schema.json` `"1.0"` and `schemas/ops-deploy-verdict.schema.json` `"1.0.0"`).
- Implemented reproducible offline Docker `.deb` packages (`ops-11x-deploy-gate`, `ops-11x-target-host` with `Conflicts: gitlab-runner`, `ops-11x-runner-host`) for Ubuntu LTS (`24.04`) and Debian Stable (`12`) with ShellCheck, `shfmt`, and `11` BATS tests (`6/6` byte-identical SHA-256).
- Implemented Ansible/Semaphore roles (`cis_hardening`, `docker_hardened`, `traefik_proxy` with RO socket-proxy/file provider + OSHP, optional `nginx_proxy`, `restic_backup`, `gitlab_registry`), hardened `blueprints/compose-prod/`, and 3-layer GitLab CD components (`Profile A`, `Profile C`, `when: manual` Semaphore API / SSH forced-command, opt-in QA-11X verdict gate).
- Implemented pure Python 3.15 stdlib verification engine (`engine/`: `_yaml_lite`, `inspect_topology`, `audit_hardening` SARIF 2.1.0 `R6` + `SEC-06`, `deploy_gate`, `runbook_gen`) passing `mypy --strict`, Radon Grade A (`CC <= 5`), Bandit, and `>= 95%` branch coverage.
- Implemented minimalist 4-tool read-only TypeScript MCP server (`mcp-server/`, `@sinfallas/mcp-ops-11x`) passing real SDK `InMemoryTransport` contract tests, `SEC-PATH-01`, `QA-CLI-TTY-01`, and `>= 95%` line/function coverage.
- Implemented offline trimodal lab (`tests/lab/{virgin,nominal,degraded}`), host orchestrator `scripts/run-ops-lab.sh` over Docker `internal: true` network, and `qa-11x-hub` `ssh_existing` dogfooding validation (`tests/lab/dogfood-qa-11x-hub/`).
