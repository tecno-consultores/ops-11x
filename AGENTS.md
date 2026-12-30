# SPDX-License-Identifier: MIT
<!-- QA-11X Standard Governance -->

# 🤖 AI Agent Directives & Technical Governance — ops-11x

<!-- QA_11X_MCP_CONNECTOR_START -->
## 🤖 QA 11X Thin-Repo Connector (`@sinfallas/mcp-qa-11x`)

Project `ops-11x` enforces **Standard QA-11X** (tier: `enterprise`, stacks: `node-backend`, `python`, `bash-scripts`). Do NOT duplicate global skills/rules locally in `.agents/`.

- **Language Policy:** Interact in user's prompt language; commits & human docs match README.md/CHANGELOG.md (keep AGENTS.md & .agents/** concise English).
- **Tier & Routing (`qa-11x-architect` + MCP `qa-11x`):** Announce `[QA-11X | Tier: <tier> | Path: <DOCS_ONLY|MICRO_CHANGE|FULL_11X>]` (`.qa-11x.json` v3; default `standard`; ask once if `!tierConfirmedByUser`/missing gov docs; `/plan` reads `<=80L`; sync `CHANGELOG`/`TESTING`/`ROADMAP` pre-commit). Paths: `DOCS_ONLY` (`0` Docker), `MICRO_CHANGE` (`<=3` files), `FULL_11X` (`/plan` + `session_flight_recorder`).
- **Gates:** (1) **Rule Zero** — tests/linters/migrations in non-root ephemeral Docker (`run_ephemeral_qa`/`make`, serialized 1 container at a time; zero parallel subagent `docker run`; `--rm --restart=no --network none` offline); (2) **AST-First & Objective Critique** — `inspect_ast_blast_radius` before edits, skip praise, verify premises; (3) **`QA-TEST-SYNC-01`** — co-evolve unit (`>=95%`), BATS & integration; (4) **`QA-GIT-GATE-01`** — `certify_11x_gate`, `clean_workspace_11x` (caches; keep reports/images), local `git commit` only (NEVER auto-`git push`).
<!-- QA_11X_MCP_CONNECTOR_END -->

---

## 🏛️ `ops-11x` Constitutional Laws (Domain Invariants)

`ops-11x` (`tecno-consultores/ops-11x`, 100% MIT Open Source) is an independent sovereign infrastructure & secure delivery sibling product to `qa-11x`, integrated exclusively through frozen JSON/SARIF contracts (`0` code coupling, `0` live production credentials in `qa-11x`).

Every design, pull request, test, and AI agent action MUST uphold these **5 non-negotiable laws**:

1. **`OPS-RULE-ZERO` (Ephemeral Non-Root Execution & Zero Socket Exposure):**
   All audits, linters, Launchpad.net payload verifications, plan analyses, and offline labs run inside serialized non-root ephemeral Linux containers (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--rm --restart=no --cap-drop=ALL --network none`). Network access is only enabled explicitly on human operator commands (`plan`, `drift`, `apply`). NEVER mount `/var/run/docker.sock` inside agent or build containers.
2. **`OPS-DEPLOY-GATE-01` (Zero Autonomous Live Infrastructure Mutation):**
   AI agents and `@sinfallas/mcp-ops-11x` (`<= 9` tools: 8 read-only/plan/gate/verify + 1 opt-in local template scaffold) NEVER execute live SSH, `tofu apply`, remote `docker compose up`, or destructive operations. They analyze, classify blast radius (`LOW`/`MEDIUM`/`HIGH`/`DESTRUCTIVE`), evaluate gates, emit deterministic runbooks and rollback commands for explicit human execution (or protected GitLab/GitHub manual jobs → restricted SSH forced-command `ops-11x-deploy-gate`), run read-only post-deploy verification (`verify_live_deployment`), and allow controlled local-only template scaffolding via `bootstrap_or_merge_ops` (`dry_run=true` default + `confirm_local_write=true` + `0` overwrites + `OPS11X_WORKSPACE_ROOTS`).
3. **`OPS-BACKUP-BEFORE-MUTATE-01` (Encrypted Backup & `< 15s` Deterministic Rollback):**
   No deployment targeting stateful services passes `evaluate_deploy_gate` without verified encrypted `Restic` backup policy + consistent logical dump (`pg_dump`/`mysqldump`) and retained `N-1` `@sha256:` image digest for deterministic rollback (`< 15s`).
4. **`OPS-ZERO-CLEARTEXT-SECRETS-01` (Zero Cleartext Secrets in Git or Logs):**
   Zero `.env` files, API tokens, or private keys in Git or logs. Declarative secrets use `SOPS + age` in `<client>-ops`; runtime host secrets live strictly outside Git (`0600` via `ops-11x-host-init`) and deploy keys are restricted by SSH forced-command `ops-11x-deploy-gate`. All exported SARIF 2.1.0 payloads enforce `SEC-06` redaction (stripping `snippet`, `contextRegion`, `contents`, `rendered` and redacting secrets/PII).
5. **`OPS-ZERO-EXPOSURE-01` (Zero Direct Datastore / Admin Exposure):**
   Databases (`PostgreSQL 17`, `KeyDB`, MySQL), admin sockets, and internal dashboards NEVER bind to `0.0.0.0`. Production databases run on Docker `internal: true` networks; all public traffic traverses a hardened reverse proxy (`Traefik` via read-only socket-proxy `POST=0` or per-app file provider, or optional `Nginx`) with TLS + OSHP headers and deny-by-default host firewall.

---

## 🧱 Monorepo Stack & Quality Contracts

| Subsystem | Stack | Mandatory Quality Bar |
| :--- | :--- | :--- |
| `mcp-server/` (`@sinfallas/mcp-ops-11x`) | `node-backend` (TypeScript strict) | `<= 9` tools (`9/9` frozen in `v2.0.0`: 8 RO/plan/gate/verify incl. `verify_live_deployment` + 1 opt-in local scaffold `bootstrap_or_merge_ops` requiring `dry_run=true` default, `confirm_local_write=true`, `OPS11X_WORKSPACE_ROOTS`), `.npmrc` `ignore-scripts=true`, `QA-CLI-TTY-01`, SDK `InMemoryTransport` tests (`QA-CONTRACT-SDK-01`), `>= 95%` coverage. |
| `engine/` | `python` (Python >= 3.12 pure stdlib; Docker 3.15) | `dependencies = []`, `CC <= 5`, `mypy --strict`, `>= 95%` branch/diff coverage, deterministic JSON/YAML-1.2 subset parser. |
| `packaging/deb-payloads/` & `scripts/` | `bash-scripts` (Bash + Launchpad.net payloads) | ShellCheck (`-x`), BATS unit/integration suites + rootless `kcov >= 95%`, verified Launchpad.net `MANIFEST.json` payloads (`2.1.0-1`, Ubuntu `24.04`/`26.04` + Debian `12`), mode `100755` (`QA-GIT-MODE-01`). |
| `blueprints/` & `schemas/` | Cloud OpenTofu (AWS/Azure) / GitLab CI / GitHub Actions / Compose / JSON Schema | `tofu fmt`/`conftest` OPA policies, `trivy config`, SHA-40 pinned actions, strict schema validation (`"2.0"`/`"1.0"`), zero `:latest` tags (Ansible/Semaphore & `bpg/proxmox` retired in `ADR-0002`). |
