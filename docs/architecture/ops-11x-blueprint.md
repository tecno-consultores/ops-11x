<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Architectural Blueprint — `ops-11x` (`tecno-consultores/ops-11x`)

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](ops-11x-blueprint.es.md)

**Status:** `HISTORICAL_BASELINE_V010` (Original 12/12 architectural decisions from [ADR-0001](../adr/0001-record-architecture-decisions.md); Ansible/Semaphore and `bpg/proxmox` were subsequently retired in `v2.0.0+` per [ADR-0002](../adr/0002-simplified-hybrid-stack-no-ansible-cloud-tofu.md))  
**License & Distribution:** 100% MIT Open Source (`github.com/tecno-consultores/ops-11x`, `npx @sinfallas/mcp-ops-11x`, `sinfallas/base-ops-11x`, verified `.deb` payloads packaged manually by the operator on Launchpad.net)  
**Relationship with `qa-11x`:** Independent sibling product by Tecno Consultores; 100% usable standalone and connected to `qa-11x-ecosystem` (`CONTRACTS.md`) strictly through frozen JSON/SARIF contracts (`0` code coupling, `0` production credentials inside `qa-11x`).

---

## 1. Purpose and Constitutional Boundary

`qa-11x` governs **what is delivered** (offline verification, testing, security, architecture, with zero credentials and zero deployments).  
`ops-11x` governs **where and how software is provisioned, deployed, and operated** on real client infrastructure (self-hosted GitLab, Proxmox VE, existing Linux servers, AWS, Azure, Ansible/Semaphore).

> [!IMPORTANT]
> **`ops-11x` starts as a single modular monorepo.** No second multi-repo ecosystem is created unless proven operational friction demands it. It maintains the same proven internal stack as `qa-11x` (**TypeScript/Node MCP + pure Python 3.15 stdlib + Bash/BATS + non-root Docker**) so it self-certifies under QA-11X from Day 1.

### The 5 Constitutional Laws of `ops-11x`

| Law | Non-Negotiable Rule |
| :--- | :--- |
| **`OPS-RULE-ZERO`** | All audits, linters, payload checks, plan validations, and offline labs run in ephemeral non-root Linux containers (`--rm --restart=no --cap-drop=ALL --network none`). Networking is enabled explicitly only on operator commands (`plan`, `drift`, `apply`). `/var/run/docker.sock` is NEVER mounted inside agent containers. |
| **`OPS-DEPLOY-GATE-01`** | **AI agents and the MCP server never mutate live infrastructure.** They never run live `ansible-playbook`, `tofu apply`, remote `docker compose up`, or destructive commands. They analyze, classify blast radius (`LOW`/`MEDIUM`/`HIGH`/`DESTRUCTIVE`), verify gates, and generate the exact runbook/command + rollback for explicit human execution (or manual button in GitLab/Semaphore). |
| **`OPS-BACKUP-BEFORE-MUTATE-01`** | No deployment targeting stateful services passes the gate without prior encrypted backup (`Restic` + consistent logical dump) and retained previous `@sha256:` digest for deterministic rollback (`< 15s`). |
| **`OPS-ZERO-CLEARTEXT-SECRETS-01`** | Zero `.env` files or private keys in cleartext in Git or logs. Declarative secrets are encrypted with **`SOPS + age`** in Git; execution SSH keys are custodied strictly inside **Semaphore Vault** (or restricted SSH forced-command). |
| **`OPS-ZERO-EXPOSURE-01`** | Databases (`PostgreSQL 17`, `KeyDB`, MySQL), admin sockets, and internal panels NEVER bind to `0.0.0.0`. All exposure passes through a hardened reverse proxy (`Traefik` / optional `Nginx`) with TLS + OSHP headers and deny-by-default firewall. |

---

## 2. Summary of Ratified Decisions (12/12 + 2026 Tooling)

| # | Design Branch | Ratified Decision |
| :-: | :--- | :--- |
| 1 | **Host Topology** | Primary separated (`VM/LXC Runner+Semaphore` ≠ `VM/LXC Prod`) + hardened single-server Linux fallback (isolated `Docker executor` + restricted SSH forced-command, **never** host `shell executor`). |
| 2 | **Trigger & Custody** | Out-of-repo hybrid: protected GitLab CI (`when: manual`) → **Semaphore API** (single custodian of SSH/SOPS keys); fallback to **SSH forced-command** (`ops-11x-deploy-gate`) for smaller clients without Semaphore. |
| 3 | **Image Delivery** | 3 immutable `@sha256:` profiles: **A)** GitLab Container Registry (Ansible-managed with TLS + retention + weekly GC), **B)** lightweight `Zot` OCI (~50 MB RAM, ideal for *air-gapped*), **C)** Zero-Registry (`BuildKit cache` on Runner + `docker save \| zstd` to target, zero builds in production). |
| 4 | **Infra Providers** | Initial core: **Proxmox VE** (`bpg/proxmox`) + **Existing Linux Host via SSH** (universal adapter for bare-metal/VMware/Hyper-V/VPS) + **AWS** + **Azure**. VMware/vSphere and KVM/libvirt deferred to real demand. |
| 5 | **State & Secrets** | **GitLab Managed Terraform State** as primary backend (works identically on-prem for Proxmox and in cloud, optional S3/Azure Blob) + **`SOPS + age`** in Git + **Semaphore Vault** for execution keys. |
| 6 | **OS & `.deb` Payloads** | **Ubuntu LTS + Debian Stable**; `ops-11x` delivers strictly verified payloads under `packaging/deb-payloads/` (ShellCheck/BATS-tested scripts, exact permissions, dependencies list, and installation path manifests) and **the operator packages and publishes `.deb` artifacts manually on Launchpad.net**. RHEL/Rocky deferred. |
| 7 | **Internal Stack** | TypeScript/Node (`@sinfallas/mcp-ops-11x`) + pure Python 3.15 stdlib (validation, plan analysis, SARIF engine) + Bash/BATS (wrappers and `.deb` payloads) + 1 tool image `sinfallas/base-ops-11x`. |
| 8 | **Reverse Proxy & TLS** | Standard **Traefik** for multi-app Docker hosts (dynamic routing without editing shared configs, Let's Encrypt or corporate CA TLS, OSHP headers, Prometheus metrics, via read-only *socket proxy* or per-app *file provider*) + optional **Nginx** profile. |
| 9 | **Backups & DR** | Encrypted **`Restic`** as universal transport (on-prem NAS/SFTP, MinIO/S3, Azure Blob, R2) + consistent logical dumps (`pg_dump`/`mysqldump`) + **automated ephemeral Docker restore drill** triggered from Semaphore (coexisting with Proxmox PBS or RDS snapshots). |
| 10 | **Client GitLab Repos** | Strict **3-layer separation**: (1) protected group `ops-11x-templates` (read-only for devs), (2) central repo `<client>-ops` (OpenTofu, inventories, Semaphore, SOPS, zero write access for devs), (3) app repos (`include:` + safe variables only). |
| 11 | **Name & License** | `ops-11x` (`tecno-consultores/ops-11x`), **100% MIT Open Source**. |
| 12 | **2026 External Tooling** | Adopt **`Gitleaks`** (MIT, offline `--redact`; reject AGPL/online `TruffleHog`), dedicated GitLab CI static rules **`OPS-GL-*`**, **`Squawk`** (PG17 migrations), **`Greenmask`** (Apache-2.0, `Prod -> Staging` without PG extensions), **`observability-lite/`** (`< 1 GB RAM`: `VictoriaMetrics`, `VictoriaLogs`, `GlitchTip`, `CrowdSec` logs `:ro` with `0` `docker.sock`, `Beszel`), and opt-in **`Ollama` + `Bifrost`** (Apache-2.0 Go; explicitly rejecting **`LiteLLM Proxy`** due to 2026 supply-chain/CISA KEV incidents and commercial licensing). |

---

## 3. Trust-Boundary Architecture (GitLab CI → Semaphore → Prod)

This architecture structurally eradicates the failure mode where a developer editing `.gitlab-ci.yml` can alter or delete files on a production server.

```mermaid
flowchart LR
    subgraph GitLab["Client Self-Hosted GitLab"]
        AppRepo["App Repo (Devs: write)"]
        Templates["Protected Group: ops-11x-templates (Devs: read-only)"]
        OpsRepo["Central Repo: client-ops (Ops only: OpenTofu + Ansible + SOPS)"]
        TFState["GitLab Managed TF State + Container Registry"]
    end

    subgraph Runner["Runner Node (Isolated VM/LXC - Docker Executor)"]
        QA["Stage 1-2: qa-11x-ci-adapters (Optional, verification only)"]
        Build["Stage 3: BuildKit Cache + Base Images @sha256"]
    end

    subgraph Gate["OPS-DEPLOY-GATE-01 (Protected Branch + when: manual)"]
        Trigger["Semaphore API (Protected Token) or SSH Forced-Command"]
    end

    subgraph Control["Semaphore UI (SSH Vault + SOPS/age)"]
        Ansible["Audited Playbooks + Restic Pre-Deploy + Rollback"]
    end

    subgraph Prod["Production Server (NO gitlab-runner, NO source code)"]
        Proxy["Traefik (TLS + OSHP) / Optional Nginx"]
        App["Immutable Containers (@sha256 + N-1 retained)"]
        DB["PostgreSQL 17 / KeyDB (internal: true network)"]
    end

    AppRepo -->|"include:"| Templates
    AppRepo --> QA
    QA -->|"pr_verdict_attestation.json"| Build
    Build -->|"Digest @sha256 or .tar.zst"| TFState
    Build --> Trigger
    OpsRepo --> Control
    Trigger -->|"Only app + sha + digest"| Control
    Control -->|"SSH + Ansible"| Prod
    Proxy --> App --> DB
```

### Key Hardening Details
- **Single-server fallback mode:** When a client has no hypervisor or second VM, `gitlab-runner` **never** runs as a host *shell executor*. It runs strictly as a *Docker executor* without `docker.sock` or host bind mounts and deploys by invoking a dedicated UNIX user (`ops-deploy`) whose `authorized_keys` is locked with `command="/usr/local/lib/ops-11x/deploy-gate",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding`. That wrapper validates via strict regex solely `deploy <app> <sha256>` and `rollback <app> <sha256>`.
- **Traefik without privileged `docker.sock`:** On the production host, Traefik discovers routes through a read-only *Docker Socket Proxy* (`CONTAINERS=1`, `POST=0`, `EXEC=0`) or via per-application *file provider* directories (`/etc/ops-11x/routes.d/<app>.yml`) generated by the Semaphore playbook.

---

## 4. Unified Declarative Model (`client-topology.yaml`)

To eliminate per-client script rewrites, the **what** (client data) is fully decoupled from the **how** (identical OpenTofu modules + Ansible roles):

```yaml
# Conceptual example in <client>-ops/topology/prod.yaml (zero cleartext secrets)
schema_version: "1.0"
client: "acme-corp"
environment: "production"
provider: "proxmox" # proxmox | ssh_existing | aws | azure

artifact_delivery:
  profile: "gitlab_registry" # gitlab_registry | zot | zero_registry_zstd
  require_qa11x_verdict: true # false in standalone mode without QA-11X

proxy:
  engine: "traefik" # traefik | nginx
  tls_mode: "corporate_ca" # letsencrypt | corporate_ca | internal

backup:
  engine: "restic"
  target: "sftp://backup-nas.internal/backups/acme" # sftp | s3 | azure | r2
  verify_restore_cron: "0 4 * * 0" # weekly ephemeral Docker restore drill

nodes:
  - name: "ops-ctrl-01"
    roles: ["runner", "semaphore"]
    spec: { cpu: 4, ram_mb: 8192, disk_gb: 80, vlan: 20 }
  - name: "app-prod-01"
    roles: ["target_host", "traefik", "postgres17"]
    spec: { cpu: 8, ram_mb: 16384, disk_gb: 200, vlan: 30 }
```

- **Proxmox (`bpg/proxmox`):** provisions VMs/LXCs with `cloud-init`, assigns VLANs/storages, and emits the Ansible inventory automatically (`v0.2.0`).
- **Existing Linux Host (`ssh_existing`):** skips VM provisioning and generates the identical Ansible inventory from client-provided IPs/hostnames (bare-metal, VMware, Hyper-V, or VPS) (`v0.1.0`).
- **AWS / Azure:** consumes the same logical node/role contract and outputs the exact same inventory so **Semaphore + Ansible run identical playbooks without modifying a single line** (`v0.2.0`).

---

## 5. Monorepo Structure (`tecno-consultores/ops-11x`)

```text
ops-11x/
├── AGENTS.md / ROADMAP.{md,es.md} / CHANGELOG.{md,es.md} / TESTING.{md,es.md}
├── Makefile & docker-compose.qa.yml          # Rule Zero + QA-11X self-certification
├── schemas/                                  # Versioned JSON Schemas
│   ├── client-topology.schema.json           # "1.0"
│   ├── ops-deploy-verdict.schema.json        # "1.0.0" (SemVer per CONTRACTS.md)
│   ├── ops-blast-radius.schema.json          # "1.0.0" [v0.2.0]
│   └── ops-dr-report.schema.json             # "1.0.0" [v0.2.0]
├── packaging/deb-payloads/                   # Clean payloads + manifests for manual Launchpad.net packaging
│   ├── ops-11x-target-host/                  # Verified scripts + MANIFEST.json (hardened Docker + deploy-gate, NO runner)
│   └── ops-11x-runner-host/                  # Verified scripts + MANIFEST.json (gitlab-runner Docker executor + BuildKit + zstd)
├── blueprints/
│   ├── ansible-semaphore/                    # Roles: CIS, Docker, Traefik, Nginx, Restic, GitLab Registry, Zot, CrowdSec, Beszel, Greenmask
│   ├── gitlab-cd-components/                 # GitLab CI/CD templates (Profile A/B/C + Semaphore API + manual gate)
│   ├── opentofu/                             # Modules: Proxmox (bpg/proxmox), AWS, Azure, ssh_existing + OPA policies
│   ├── compose-prod/                         # Hardened Compose templates (@sha256, read_only, internal: true)
│   ├── observability-lite/                   # (<1 GB RAM, v0.3.0): VictoriaMetrics, VictoriaLogs, GlitchTip, CrowdSec RO logs, Beszel
│   └── ai-gateway/                           # (v0.4.0 opt-in): Sovereign LLM/MCP gateway (Ollama + Bifrost Go Apache-2.0, zero LiteLLM)
├── engine/                                   # Pure Python 3.15 stdlib (dependencies = [], CC <= 5, mypy --strict, >=95% cov)
│   ├── _yaml_lite.py                         # Bounded, fail-closed stdlib YAML-1.2 subset parser
│   ├── inspect_topology.py                   # Validates client-topology & detects provider/roles/SOPS/QA-11X contracts
│   ├── audit_hardening.py                    # Orchestrates ansible-lint/trivy/conftest/tflint/gitleaks/OPS-GL-*/SOPS -> SARIF 2.1.0
│   ├── analyze_plan.py                       # Classifies blast radius (tofu plan -json / ansible --check / compose / Squawk) [v0.2.0]
│   ├── bootstrap_ops.py                      # Local workspace blueprint hydrator (dry_run default, 0 prod overwrites) [v0.2.0]
│   ├── deploy_gate.py                        # Verifies QA-11X pr_verdict, fleet.lock, backup & N-1 rollback -> verdict
│   ├── dr_restore.py                         # Validates offline DR restore reports & backup SLA [v0.2.0]
│   ├── runbook_gen.py                        # Emits deterministic operator deploy & rollback runbooks
│   └── audit_drift.py                        # Offline snapshot + opt-in RO HTTPS anti-SSRF drift -> SARIF 2.1.0 [v0.2.0]
├── mcp-server/                               # TypeScript/Node (@sinfallas/mcp-ops-11x, <= 8 RO/plan/gate tools)
├── skills/                                   # Progressive AI agent skills (ops-11x-architect)
├── docker/base-ops-11x/                      # Hardened Dockerfile for sinfallas/base-ops-11x (static Go/Rust + ansible-core)
└── tests/lab/                                # Offline lab (Virgin/Nominal/Degraded + PG17 Docker restore drill)
```

---

## 6. Minimalist MCP Surface (`<= 8` Tools, Zero Live Mutation)

| # | MCP Tool (`@sinfallas/mcp-ops-11x`) | Mode | Milestone | Output / Contract |
| :-: | :--- | :---: | :---: | :--- |
| 1 | `inspect_infra_topology` | Offline | `v0.1.0` | Detects provider, roles, SOPS status, and present `qa-11x` contracts. |
| 2 | `audit_infra_hardening` | Offline Docker | `v0.1.0` (`+Gitleaks/OPS-GL-* v0.2.0`) | Runs `ansible-lint`, `trivy config`, `conftest` (OPA), `tflint`, `gitleaks` MIT `--redact`, GitLab `OPS-GL-*`, SOPS & `@sha256:` checks → **SARIF 2.1.0 (`SEC-06`)**. |
| 3 | `evaluate_deploy_gate` | Offline | `v0.1.0` | Verifies opt-in `pr_verdict_attestation.json` (v1), `fleet.lock.json` (`"1.0"`), backup policy, and `N-1` digest → `ops_deploy_verdict.json` (`"1.0.0"`). |
| 4 | `generate_release_runbook` | Offline | `v0.1.0` | Emits deterministic checklist with exact human operator deploy and rollback commands. |
| 5 | `bootstrap_or_merge_ops` | Local workspace | `v0.2.0` | Hydrates starter blueprints (`dry_run: true` default) without overwriting production configs. |
| 6 | `analyze_plan_blast_radius` | Offline | `v0.2.0` | Analyzes `tofu plan -json`, `ansible --check --diff`, `compose config`, and `Squawk` PG17 migrations → risk `LOW`..`DESTRUCTIVE` (blocks accidental DB/volume `destroy`). |
| 7 | `verify_dr_backup_restore` | Offline / Host Drill | `v0.2.0` | Verifies `dr_restore_report.json` produced by host-orchestrated disposable PG17 restore drill (`0` `docker.sock` inside containers). |
| 8 | `audit_live_drift` | Offline / Opt-in RO | `v0.2.0` | Compares declared state vs. observed snapshot or opt-in anti-SSRF HTTPS probe (TLS, OSHP headers, Ansible/OpenTofu drift) → **SARIF 2.1.0 (`SEC-06`)** without mutating anything. |

---

## 7. Bidirectional Decoupled Contract Bridge with `qa-11x`

| Direction | Contract | Standalone Behavior (without `qa-11x`) | Integrated Behavior (with `qa-11x`) |
| :--- | :--- | :--- | :--- |
| `qa-11x` → `ops-11x` | `pr_verdict_attestation.json` (`v1`, int) | Skipped when `require_qa11x_verdict: false`. | Fail-closed: rejects deploy unless app is `APTO PARA MERGE` with `worktree_clean: true` and verified canonical `attestation_sha256` (accepts `manifest_sha256: string \| null` (`R1`) and `Waves 4–5` additive fields). |
| `qa-11x` → `ops-11x` | `fleet.lock.json` (`"1.0"`, `qa-11x-fleet-sync`) | Validates local `@sha256:` digests. | Requires base/runtime images to match certified fleet lock digests (`R2`). |
| `qa-11x` → `ops-11x` | `architecture/*.calm.json` (`R5`) | Enforces baseline `ops-11x` OPA policies. | Validates CALM isolation/mTLS rules against real Compose/OpenTofu manifests. |
| `ops-11x` → `qa-11x` | `*.sarif` (`2.1.0`, `SEC-06` redacted, `R6`) | Local report and GitLab MR annotations. | Native ingestion by `qa-11x-hub`, `qa-11x-ui`, and `qa-11x-compliance-bundle` (OSCAL) with **0 changes in `qa-11x`**. |
| `ops-11x` → `qa-11x` | `ops_deploy_verdict.json` (`"1.0.0"`) | Verifiable local release/rollback ledger. | Traceability evidence ("verified artifact ↔ deployed version") for audits. |

---

## 8. Tool Image `sinfallas/base-ops-11x` and Offline Lab

- **Lightweight composition:** Static Go/Rust binaries (`opentofu`, `tflint`, `sops`, `age`, `conftest`, `trivy`, `restic`, `zstd`, `cosign`, `squawk`, `gitleaks`, `greenmask`) + minimal Python for `ansible-core` and `ansible-lint`. Pinned by `@sha256:` (Docker Hub repo `sinfallas/base-ops-11x` provisioned) and manageable via `qa-11x-fleet-sync`.
- **Embedded lab (`tests/lab/`):**
  - Trimodal fixtures (**Virgin**, **Nominal**, **Degraded** including cleartext secrets, `Gitleaks` findings, insecure GitLab CI `OPS-GL-*`, `:latest`, `0.0.0.0:5432`, `privileged: true`, `/var/run/docker.sock` mount, OpenTofu destructive DB plan, and `Squawk` unsafe migration).
  - Host-orchestrated (`scripts/run-ops-lab.sh` + `scripts/run-dr-restore-drill.sh`, `QA_MAX_CONCURRENT_CONTAINERS=1`, `0` `docker.sock` inside containers) over Docker `internal: true` network.

---

## 9. Roadmap Milestones

1. **`v0.1.0` — Secure Deploy Core & Bootstrap (Shipped, Dogfooding with `qa-11x-hub`):**
   - `client-topology.schema.json` (`"1.0"`) + `ops-deploy-verdict.schema.json` (`"1.0.0"`), Ansible/Semaphore hardening/Traefik/Nginx/Restic/GitLab Registry roles, GitLab CD Profiles A/C, pure Python 3.15 engine, 4-tool RO MCP, and offline trimodal lab.
2. **`v0.2.0` — Launchpad Payloads, `Gitleaks`/`OPS-GL-*`, Unified OpenTofu, `Zot`, DR Drill & Full `8/8` MCP:**
   - Migrate `packaging/deb/` → clean `packaging/deb-payloads/` for manual Launchpad.net builds + `docker/base-ops-11x/Dockerfile`.
   - Add `Gitleaks` MIT (`--redact`) + GitLab CI `OPS-GL-*` static auditor rules + `Squawk` PG17 migration blast-radius ingestion.
   - Unified OpenTofu modules (`Proxmox bpg/proxmox` + `cloud-init`, `AWS`, `Azure`, `ssh_existing`) + GitLab Managed TF State + OPA `.rego` + offline `mock_provider` `.tftest.hcl`.
   - `Zot` OCI registry (`Profile B`), `bootstrap_or_merge_ops`, `analyze_plan_blast_radius`, `verify_dr_backup_restore` (host PG17 drill), and `audit_live_drift` (SARIF 2.1.0 `SEC-06` + anti-SSRF) → `8/8` MCP ceiling.
3. **`v0.3.0` — Anonymized Staging (`Greenmask`) & Day-2 `observability-lite/` (`< 1 GB RAM`):**
   - `Greenmask` (Apache-2.0) `Prod -> Staging` referential subsetting + PII masking Ansible role (`pg-anonymize` + SOPS seed, zero PG extensions).
   - `blueprints/observability-lite/` (`VictoriaMetrics`, `VictoriaLogs`, `GlitchTip`, `CrowdSec` logs `:ro` with `0` `docker.sock`, `Beszel` hub/agent) fitting inside a single 2 GB RAM Proxmox LXC.
4. **`v0.4.0` → `v1.0.0` — Cloud-Native Layer, Sovereign AI Gateway & Suite Freeze:**
   - Optional Layer 2: `k8s-helm/` (`kubeconform`, `helm unittest`, Pod Security `restricted`, ArgoCD/Flux GitOps) + opt-in `blueprints/ai-gateway/` (**`Ollama`** + **`Bifrost`** Go Apache-2.0, explicitly excluding `LiteLLM`).
   - Register `sinfallas/base-ops-11x` in `qa-11x-fleet-sync`, publish bilingual integration guides, and freeze `v1.0.0` contracts.
