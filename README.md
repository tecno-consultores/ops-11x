<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🛡️ `ops-11x` — Sovereign Infrastructure & Secure Delivery

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](README.es.md) · 📚 **[Full Documentation (`docs-11x`)](https://docs-11x.tecnoconsultores.net/ops-11x/)**

**100% MIT Open Source** modular monorepo (`tecno-consultores/ops-11x`) for sovereign, reproducible, and auditable infrastructure provisioning, hardening, deployment, backup, and deterministic rollback across self-hosted GitLab, Linux servers (Ubuntu LTS & Debian Stable), Proxmox VE, AWS, and Azure.

`ops-11x` is the independent sibling product to [`qa-11x`](https://github.com/tecno-consultores/qa-11x-ecosystem):
- **`qa-11x`** governs **what** is delivered (offline verification, 13-layer test pyramid, security & architecture audits, zero production credentials).
- **`ops-11x`** governs **where and how** artifacts are built, gated, deployed, backed up, and rolled back on real infrastructure.
- **Zero code coupling:** `ops-11x` operates 100% standalone or connects bidirectionally to `qa-11x` strictly via frozen JSON/SARIF contracts (`pr_verdict_attestation.json` v1, `fleet.lock.json` v1.0, `SARIF 2.1.0` with `SEC-06` redaction, and FINOS CALM `*.calm.json`).

---

## 🏛️ The 5 Constitutional Laws of `ops-11x`

| Law | Non-Negotiable Rule |
| :--- | :--- |
| **`OPS-RULE-ZERO`** | All audits, linters, Launchpad.net payload verifications, plan checks, and offline labs run in serialized non-root ephemeral Linux containers (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--rm --restart=no --read-only --cap-drop=ALL --network none`). Never mount `/var/run/docker.sock` inside agent or CI build containers. |
| **`OPS-DEPLOY-GATE-01`** | AI agents and `@sinfallas/mcp-ops-11x` (`9/9` frozen ceiling: `8` strictly read-only/plan/gate/verify tools + `1` opt-in local scaffold) **never mutate live infrastructure**. They classify blast radius, verify gates, and emit deterministic operator runbooks and rollback commands for explicit human execution (or protected GitLab `when: manual` / GitHub `environment: production` → restricted SSH forced-command `ops-11x-deploy-gate`). |
| **`OPS-BACKUP-BEFORE-MUTATE-01`** | No stateful deployment passes the deploy gate without verified encrypted `Restic` backup policy + consistent logical dump (`pg_dump`/`mysqldump`) receipt and retained `N-1` `@sha256:` image digest for deterministic rollback (`< 15s`). |
| **`OPS-ZERO-CLEARTEXT-SECRETS-01`** | Zero `.env` files or private keys in Git or logs. Declarative secrets use `SOPS + age` in Git; runtime host secrets live strictly outside Git (`0600` via `ops-11x-host-init`) and deploy keys are locked by restricted SSH forced-command `ops-11x-deploy-gate` with least-privilege `sudoers`. |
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
├── schemas/                                # Versioned JSON Schemas (client-topology, ops-deploy-verdict, ops-blast-radius, ops-dr-report, ops-verify-deploy)
├── packaging/deb-payloads/                 # Clean verified scripts, perms & MANIFEST.json (2.1.0-1) for manual Launchpad.net .deb builds
├── docker/base-ops-11x/                    # Hardened non-root Dockerfile for sinfallas/base-ops-11x (2026 static toolset)
├── blueprints/                             # Cloud-only OpenTofu (AWS/Azure + S3/AzureRM/GitLab backends + DEB822 cloud-init), GitLab CI, GitHub Actions CD, observability-lite (<1GB), k8s-helm (v2.1.0 restricted), ai-gateway (Ollama+Bifrost v2.9.2)
├── contracts/v2.1.0-freeze.json            # Frozen v2.1.0 SHA-256 ledger (v1.0.0, v1.1.0 & v2.0.0 historical snapshots untouched)
├── engine/                                 # Pure Python >= 3.12 stdlib engine (Docker 3.15; dependencies = [], CC <= 5, mypy --strict)
├── mcp-server/                             # TypeScript @sinfallas/mcp-ops-11x (frozen 9/9 RO/plan/gate/verify tools ceiling)
├── skills/ops-11x-architect/SKILL.md       # Progressive AI agent skill for ops-11x (9/9 tools)
└── tests/lab/                              # Offline trimodal lab + Proxmox/Zot/DR/Drift + Greenmask/Obs-Lite + K8s/AI-Gateway + qa-11x-hub dogfooding
```

---

## 🧩 How the 4 Pieces Fit Together (`MCP` · `PyPI` · `Docker` · `.deb`)

You only install the pieces your workflow needs — they are complementary layers, not competing tools:

```text
  AI Agent / IDE                          Human Engineer / CI Pipeline
        │ (stdio JSON-RPC)                             │ (direct CLI)
        ▼                                              ▼
┌──────────────────────────────┐        ┌────────────────────────────────────┐
│ @sinfallas/mcp-ops-11x (npm) │───────▶│ ops-11x (PyPI · Python >= 3.12)    │
│ Thin TypeScript MCP adapter  │ invokes│ Core rule engine & unified CLI     │
│ 9/9 tools · 0 duplicated logic│ python │ 0 external deps · JSON/SARIF SEC-06│
└──────────────────────────────┘        └─────────────────▲──────────────────┘
                                                          │ consumes tfplan,
                                                          │ SARIF, Squawk, DR
                                        ┌─────────────────┴──────────────────┐
                                        │ sinfallas/base-ops-11x (Docker Hub)│
                                        │ 13 verified tools (tofu, trivy,    │
                                        │ sops, age, gitleaks, restic,       │
                                        │ greenmask + ops-11x CLI; 0 Ansible)│
                                        └────────────────────────────────────┘
  Remote Linux hosts only ──▶ Launchpad PPA `ppa:sinfallas/stuff` (native DEB822 + `myapt`)
                              (`ops-11x-target-host` on prod · `ops-11x-runner-host` 1-LXC LAN Hub)
```

| Artifact / Registry | Role | Relationship |
| :--- | :--- | :--- |
| **`ops-11x`** ([PyPI](https://pypi.org/project/ops-11x/)) | Core rule engine & CLI (`0` external deps) | Used directly by humans/CI **and** invoked underneath by the Node MCP server (`inspect`, `audit`, `gate`, `runbook`, `bootstrap`, `blast-radius`, `dr-verify`, `drift`, `verify-deploy`). |
| **`@sinfallas/mcp-ops-11x`** ([npmjs](https://www.npmjs.com/package/@sinfallas/mcp-ops-11x)) | Thin Node/TS MCP facade (`9/9` tools) | Validates paths/args (`OPS11X_WORKSPACE_ROOTS`) and delegates to `ops-11x` (`OPS11X_PYTHON_BIN` → repo → `uv tool`/`pipx` shebang → `python3`). See [`mcp-server/README.md`](mcp-server/README.md). |
| **`sinfallas/base-ops-11x:2.1.1`** ([Docker Hub](https://hub.docker.com/r/sinfallas/base-ops-11x)) | Slim offline Rule Zero toolbox (`UID 10001`, Python `3.15`) | Bundles 12 IaC/security binaries **plus** `ops-11x` CLI (`13` binaries / `15` probes; zero Ansible/collections). |
| **`ops-11x-{target,runner}-host`** ([Launchpad PPA](https://launchpad.net/~sinfallas/+archive/ubuntu/stuff)) | Signed host-role `.deb` packages (`2.1.1-1`) | Installed via native DEB822 + `myapt` on remote Ubuntu `24.04`/`26.04` target and dual-forge LAN runner hosts (`Conflicts: gitlab-runner` / `ops-11x-target-host`). |

---

## 🚀 Official Distribution Channels

- **Launchpad PPA (`Ubuntu 24.04` / `26.04 LTS` & `Debian 12` payloads):** [`ppa:sinfallas/stuff`](https://launchpad.net/~sinfallas/+archive/ubuntu/stuff) configured via native **DEB822** (`/etc/apt/sources.list.d/sinfallas-stuff.sources` + `/etc/apt/keyrings/sinfallas-stuff.asc`, zero `software-properties-common`) → `apt-get install -y myapt midocker ops-11x-target-host` (or `ops-11x-runner-host`).
- **Docker Hub (13 Verified Binaries / 15 Probes, Zero Ansible):** [`sinfallas/base-ops-11x:2.1.1`](https://hub.docker.com/r/sinfallas/base-ops-11x) (non-root UID `10001`, `--network none`, `0` HIGH/CRITICAL Trivy CVEs).
- **Unified Python CLI (`ops-11x`):** Pure Python `>= 3.12` stdlib (`dependencies = []`) published on [PyPI](https://pypi.org/project/ops-11x/) (`uv tool install ops-11x` or `pip install ops-11x`).
- **MCP Server (`@sinfallas/mcp-ops-11x`):** Frozen `9/9` tool ceiling (`8` RO/plan/gate/verify + `1` opt-in local scaffold) published on [npmjs](https://www.npmjs.com/package/@sinfallas/mcp-ops-11x) (`npx -y @sinfallas/mcp-ops-11x --stdio`).

---

## 🗺️ Project Status & Documentation

- **Current Release:** `v2.1.1` (Full QA-11X Convergence Loop Hardening, `GREENMASK_SHA256_ARM64` 64-Hex Fix, `REQ-087` `FROM scratch` Observability Delta Spec, Unified Host `.env` / Least-Privilege `sudoers` / Profile C `deploy-zstd` / Fail-Closed Cosign, Real-World Integration QA & `kcov` 9/9, `OPS-GH-001..004`, Frozen `ops-verify-deploy.schema.json` & `contracts/v2.1.0-freeze.json` — building on [ADR-0002](docs/adr/0002-simplified-hybrid-stack-no-ansible-cloud-tofu.md))
- **Frozen Contracts Ledger:** [CONTRACTS.md](CONTRACTS.md) ([ES](CONTRACTS.es.md)) · [contracts/v2.1.0-freeze.json](contracts/v2.1.0-freeze.json) · [v2.0.0](contracts/v2.0.0-freeze.json) · [v1.1.0](contracts/v1.1.0-freeze.json) · [v1.0.0](contracts/v1.0.0-freeze.json)
- **Integration Guide:** [docs/guides/integration-guide.md](docs/guides/integration-guide.md) ([ES](docs/guides/integration-guide.es.md))
- **CI Workflow:** [.github/workflows/qa-11x-pr.yml](.github/workflows/qa-11x-pr.yml)
- **AI-Agent Quick Index:** [llms.txt](llms.txt) (`<= 4 KB`) · [AGENTS.md](AGENTS.md) · [skills/ops-11x-architect/SKILL.md](skills/ops-11x-architect/SKILL.md)
- **Tool Image & Offline Image Lab:** [docker/base-ops-11x/README.md](docker/base-ops-11x/README.md) ([ES](docker/base-ops-11x/README.es.md)) · `make qa-lab-image`
- **Architecture Blueprint:** [docs/architecture/ops-11x-blueprint.md](docs/architecture/ops-11x-blueprint.md) ([ES](docs/architecture/ops-11x-blueprint.es.md))
- **Feature Specs (`v0.1.0`–`v2.1.0`):** [v010](docs/specs/features/v010-secure-deploy-and-bootstrap.spec.md) · [v020](docs/specs/features/v020-unified-iac-zot-dr-and-mcp.spec.md) · [v030](docs/specs/features/v030-greenmask-and-observability-lite.spec.md) · [v040/v1.0.0](docs/specs/features/v040-k8s-helm-ai-gateway-and-v100-freeze.spec.md) · [v101](docs/specs/features/v101-universal-mandates-dual-ux-lab-docs.spec.md) · [v102](docs/specs/features/v102-ai-token-economy.spec.md) · [v110](docs/specs/features/v110-audit-hardening-and-release-freeze.spec.md) · [v112](docs/specs/features/v112-ola0-hardening.spec.md) · [v113](docs/specs/features/v113-mcp-doctor-update-check-and-upgrade.spec.md) · [v200](docs/specs/features/v200-simplified-hybrid-stack.spec.md) · [v210](docs/specs/features/v210-audit-remediation-and-real-qa.spec.md)
- **Living Roadmap:** [ROADMAP.md](ROADMAP.md) ([ES](ROADMAP.es.md))
- **Changelog:** [CHANGELOG.md](CHANGELOG.md) ([ES](CHANGELOG.es.md))
- **Testing & Rule Zero:** [TESTING.md](TESTING.md) ([ES](TESTING.es.md))
- **Security Policy:** [SECURITY.md](SECURITY.md) ([ES](SECURITY.es.md))
- **Contributing:** [CONTRIBUTING.md](CONTRIBUTING.md) ([ES](CONTRIBUTING.es.md)) · [Code of Conduct](CODE_OF_CONDUCT.md) ([ES](CODE_OF_CONDUCT.es.md))

---

## 📄 License

Licensed under the [MIT License](LICENSE). Copyright © 2026 Tecno Consultores.
