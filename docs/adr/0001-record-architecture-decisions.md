<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 0001. Sovereign Monorepo Architecture, Constitutional Laws, and Decoupled QA-11X Contract Bridge

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](0001-record-architecture-decisions.es.md)

- **Date:** 2026-12-15
- **Status:** Accepted (Provisioning/CD portions partially superseded by [ADR-0002](0002-simplified-hybrid-stack-no-ansible-cloud-tofu.md) in `v2.0.0+`, which retired Ansible/Semaphore and `bpg/proxmox`)
- **Deciders:** Tecno Consultores (`ops-11x` Architecture Ratification 12/12)

## Context

`qa-11x` governs **what** is delivered (offline verification, 13-layer testing pyramid, security/architecture audits, zero production credentials, zero live deployment capability). Real client engagements additionally require repeatable, auditable governance over **where and how** infrastructure is provisioned, hardened, deployed, backed up, and rolled back across self-hosted GitLab, Linux servers, Proxmox VE, AWS, and Azure.

Historically, ad-hoc per-client scripts and co-located GitLab `shell` runners created severe privilege-escalation paths where editing an application's `.gitlab-ci.yml` could mutate or delete files on production servers.

## Alternatives Considered

1. **Do nothing / embed deployment scripts inside `qa-11x`:** Rejected. Mixing live infrastructure orchestration or production SSH credentials into `qa-11x` violates `qa-11x`'s air-gapped zero-credential security boundary and increases blast radius.
2. **Create a multi-repo `ops-11x-ecosystem` from Day 1:** Rejected. Splitting packages, engine, blueprints, and MCP server prematurely creates cross-repo versioning friction without proven operational demand.
3. **Single modular MIT monorepo (`tecno-consultores/ops-11x`) connected to `qa-11x` solely via frozen JSON/SARIF contracts (Chosen):** Preserves complete operational independence (100% usable standalone without `qa-11x`) while offering zero-code-coupling interoperability via frozen contracts (`pr_verdict_attestation.json` v1, `fleet.lock.json` v1.0, `SARIF 2.1.0` with `SEC-06` redaction, and FINOS CALM `*.calm.json`).

## Decision

1. **Modular Monorepo & Internal Stack:** Establish `tecno-consultores/ops-11x` (100% MIT Open Source, QA-11X tier `enterprise`) with strict module boundaries (`.agents/boundaries.json`):
   - `schemas/` — versioned JSON Schemas (`client-topology.schema.json` `"1.0"`, `ops-deploy-verdict.schema.json` `"1.0.0"` per SemVer evolution rules).
   - `packaging/deb-payloads/` — verified Launchpad.net `.deb` packaging payloads (`ops-11x-target-host` bundling `ops-11x-deploy-gate` with `Conflicts: gitlab-runner`, and `ops-11x-runner-host`) for manual operator packaging on Launchpad.net, supporting both separated hosts and single-server fallback cleanly without `dpkg` conflicts.
   - `blueprints/` — Ansible/Semaphore roles, hardened production Compose templates, GitLab CD 3-layer components (`Profile A` GitLab Registry + `Profile C` BuildKit/`zstd` in `v0.1.0`; `Profile B` Zot & OpenTofu in `v0.2.0`).
   - `engine/` — pure Python 3.15 stdlib (`dependencies = []`, `CC <= 5`, `mypy --strict`, `>= 95%` coverage) with native JSON and a bounded, fail-closed YAML-1.2 subset parser (`_yaml_lite.py`) so `client-topology.yaml` works with zero external Python packages.
   - `mcp-server/` — `@sinfallas/mcp-ops-11x` (TypeScript strict, ceiling `<= 8` strictly read-only/plan/gate tools; `4` tools in `v0.1.0`).
   - `tests/lab/` — offline trimodal lab (Virgin/Nominal/Degraded) orchestrated from the host under `QA_MAX_CONCURRENT_CONTAINERS=1` on Docker `internal: true` networks.
2. **5 Constitutional Laws:** Codify `OPS-RULE-ZERO`, `OPS-DEPLOY-GATE-01`, `OPS-BACKUP-BEFORE-MUTATE-01`, `OPS-ZERO-CLEARTEXT-SECRETS-01`, and `OPS-ZERO-EXPOSURE-01` in `AGENTS.md`, `SECURITY.md`, and `architecture/ops-11x.calm.json`.
3. **3-Layer GitLab Trust Boundary:** Isolate developer-writable app repos from protected read-only `ops-11x-templates` and Ops-only `<client>-ops` repos, triggering deployments exclusively via protected `when: manual` jobs to Semaphore API (or restricted SSH forced-command `ops-11x-deploy-gate`).

## Consequences

- **Positive:** Structural elimination of `.gitlab-ci.yml` → production host privilege escalation; 100% standalone operation or seamless opt-in attestation bridge with `qa-11x-hub` / `qa-11x-compliance-bundle`; deterministic offline verification under Rule Zero.
- **Trade-offs:** Maintaining a bounded stdlib YAML-1.2 subset parser requires rejecting advanced YAML constructs (anchors, custom tags, tabs) fail-closed; splitting into multiple repos is deferred until measurable multi-team cadence friction emerges.
