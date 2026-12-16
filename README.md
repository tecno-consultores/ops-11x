<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🛡️ `ops-11x` — Sovereign Infrastructure & Secure Delivery

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](README.es.md)

**100% MIT Open Source** modular monorepo (`tecno-consultores/ops-11x`) for sovereign, reproducible, and auditable infrastructure provisioning, hardening, deployment, backup, and deterministic rollback across self-hosted GitLab, Linux servers (Ubuntu LTS & Debian Stable), Proxmox VE, AWS, and Azure.

`ops-11x` is the independent sibling product to [`qa-11x`](https://github.com/tecno-consultores/qa-11x-ecosystem):
- **`qa-11x`** governs **what** is delivered (offline verification, 13-layer test pyramid, security & architecture audits, zero production credentials).
- **`ops-11x`** governs **where and how** artifacts are built, gated, deployed, backed up, and rolled back on real infrastructure.
- **Zero code coupling:** `ops-11x` operates 100% standalone or connects bidirectionally to `qa-11x` strictly via frozen JSON/SARIF contracts (`pr_verdict_attestation.json` v1, `fleet.lock.json` v1.0, `SARIF 2.1.0` with `SEC-06` redaction, and FINOS CALM `*.calm.json`).

---

## 🏛️ The 5 Constitutional Laws of `ops-11x`

| Law | Non-Negotiable Rule |
| :--- | :--- |
| **`OPS-RULE-ZERO`** | All audits, linters, `.deb` builds, plan checks, and offline labs run in serialized non-root ephemeral Linux containers (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--rm --restart=no --cap-drop=ALL --network none`). Never mount `/var/run/docker.sock` inside agent or CI build containers. |
| **`OPS-DEPLOY-GATE-01`** | AI agents and `@sinfallas/mcp-ops-11x` (`<= 8` strictly read-only/plan/gate tools) **never mutate live infrastructure**. They classify blast radius, verify gates, and emit deterministic operator runbooks and rollback commands for explicit human execution (or protected GitLab `when: manual` → Semaphore API / SSH forced-command). |
| **`OPS-BACKUP-BEFORE-MUTATE-01`** | No stateful deployment passes the deploy gate without verified encrypted `Restic` backup policy + consistent logical dump (`pg_dump`/`mysqldump`) and retained `N-1` `@sha256:` image digest for deterministic rollback (`< 15s`). |
| **`OPS-ZERO-CLEARTEXT-SECRETS-01`** | Zero `.env` files or private keys in Git or logs. Declarative secrets use `SOPS + age` in Git; runtime SSH/SOPS execution keys live strictly inside Semaphore Vault (or restricted SSH forced-command `ops-11x-deploy-gate`). |
| **`OPS-ZERO-EXPOSURE-01`** | Databases (`PostgreSQL 17`, `KeyDB`, MySQL), admin sockets, and internal panels never bind to `0.0.0.0`. Production datastores run on Docker `internal: true` networks behind a hardened reverse proxy (`Traefik` via RO socket-proxy `POST=0` or per-app file provider, or optional `Nginx`) with TLS + OSHP headers and deny-by-default host firewall. |

---

## 📦 Monorepo Architecture

```text
ops-11x/
├── AGENTS.md / .qa-11x.json                # QA-11X Enterprise governance & constitutional laws
├── architecture/ops-11x.calm.json          # FINOS CALM trust-boundary architecture model
├── docs/
│   ├── adr/                                # Architecture Decision Records (ADR-0001+)
│   ├── architecture/ops-11x-blueprint.md   # Ratified 12/12 architectural blueprint (EN + ES)
│   └── specs/features/                     # EARS REQ-NNN specifications (SDD lifecycle)
├── schemas/                                # Versioned JSON Schemas (client-topology, ops-deploy-verdict, ops-blast-radius, ops-dr-report)
├── packaging/deb-payloads/                 # Clean verified scripts, perms & MANIFEST.json for manual Launchpad.net .deb builds
├── docker/base-ops-11x/                    # Hardened non-root Dockerfile for sinfallas/base-ops-11x (2026 static toolset)
├── blueprints/                             # Ansible/Semaphore roles (+Zot, Greenmask, CrowdSec, Beszel), observability-lite (<1GB RAM), GitLab CD (Profiles A/B/C), Compose prod, OpenTofu (Proxmox/AWS/Azure/ssh_existing + OPA)
├── engine/                                 # Pure Python 3.15 stdlib engine (dependencies = [], CC <= 5, mypy --strict, Gitleaks/OPS-GL-*, OPS-PII-*, OPS-OBS-*, Squawk, DR, Drift)
├── mcp-server/                             # TypeScript @sinfallas/mcp-ops-11x (8/8 RO/plan/gate tools ceiling)
├── skills/ops-11x-architect/SKILL.md       # Progressive AI agent skill for ops-11x (8/8 tools)
└── tests/lab/                              # Offline trimodal lab + Proxmox/Zot/DR/Drift + Greenmask/observability-lite + qa-11x-hub dogfooding
```

---

## 🗺️ Project Status & Documentation

- **Current Release:** `v0.3.0` (`Greenmask` `Prod -> Staging` PII-Free Anonymization without PG Extensions, Hardened `observability-lite/` `< 1 GB RAM` Stack, `OPS-PII-*` & `OPS-OBS-*` SARIF Auditors, Preserved `8/8` RO MCP Ceiling)
- **AI Agent Skill:** [skills/ops-11x-architect/SKILL.md](skills/ops-11x-architect/SKILL.md)
- **CI Workflow:** [.github/workflows/qa-11x-pr.yml](.github/workflows/qa-11x-pr.yml)

- **Architecture Blueprint:** [docs/architecture/ops-11x-blueprint.md](docs/architecture/ops-11x-blueprint.md) ([ES](docs/architecture/ops-11x-blueprint.es.md))
- **Feature Specs (`v0.1.0`–`v0.3.0`):** [v010](docs/specs/features/v010-secure-deploy-and-bootstrap.spec.md) · [v020](docs/specs/features/v020-unified-iac-zot-dr-and-mcp.spec.md) · [v030](docs/specs/features/v030-greenmask-and-observability-lite.spec.md)
- **Living Roadmap:** [ROADMAP.md](ROADMAP.md) ([ES](ROADMAP.es.md))
- **Changelog:** [CHANGELOG.md](CHANGELOG.md) ([ES](CHANGELOG.es.md))
- **Testing & Rule Zero:** [TESTING.md](TESTING.md) ([ES](TESTING.es.md))
- **Security Policy:** [SECURITY.md](SECURITY.md) ([ES](SECURITY.es.md))
- **Contributing:** [CONTRIBUTING.md](CONTRIBUTING.md) ([ES](CONTRIBUTING.es.md)) · [Code of Conduct](CODE_OF_CONDUCT.md) ([ES](CODE_OF_CONDUCT.es.md))

---

## 📄 License

Licensed under the [MIT License](LICENSE). Copyright © 2026 Tecno Consultores.
