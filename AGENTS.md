# SPDX-License-Identifier: MIT
<!-- QA-11X Standard Governance -->

# 🤖 AI Agent Directives & Technical Governance — ops-11x

<!-- QA_11X_MCP_CONNECTOR_START -->
## 🤖 QA 11X Thin-Repo Connector (`@sinfallas/mcp-qa-11x`)

Project `ops-11x` enforces **Standard QA-11X** (tier: `enterprise`, stacks: `node-backend`, `python`, `bash-scripts`). Do NOT duplicate global skills/rules locally in `.agents/`.

- **Language Policy:** Interact in user's prompt language; commits & human docs match README.md/CHANGELOG.md (keep AGENTS.md & .agents/** concise English; maintain 1:1 EN `*.md` + ES `*.es.md` mirrors for human docs).
- **Tier & Routing (`qa-11x-architect` + MCP `qa-11x`):** Announce `[QA-11X | Tier: enterprise | Path: <DOCS_ONLY|MICRO_CHANGE|FULL_11X>]` (`.qa-11x.json` v3; `/plan` reads `<=80L`; sync `CHANGELOG`/`TESTING`/`ROADMAP` pre-commit). Paths: `DOCS_ONLY` (`0` Docker), `MICRO_CHANGE` (`<=3` files), `FULL_11X` (`/plan` + `qa-11x-spec-driven` + `session_flight_recorder`).
- **Gates:** (1) **Rule Zero** — tests/linters/migrations/packaging in non-root ephemeral Docker (`run_ephemeral_qa`/`make`, serialized 1 container at a time `QA_MAX_CONCURRENT_CONTAINERS=1`; zero parallel subagent `docker run`; `--rm --restart=no --cap-drop=ALL --network none` offline); (2) **AST-First & Objective Critique** — `inspect_ast_blast_radius` before edits, skip praise, verify premises; (3) **`QA-TEST-SYNC-01`** — co-evolve unit (`>=95%`), BATS/ShellCheck & contract tests; (4) **`QA-GIT-GATE-01`** — `certify_11x_gate`, `clean_workspace_11x` (caches; keep reports/images), local `git commit` only (NEVER auto-`git push`).
<!-- QA_11X_MCP_CONNECTOR_END -->

---

## 🏛️ `ops-11x` Constitutional Laws (Domain Invariants)

`ops-11x` (`tecno-consultores/ops-11x`, 100% MIT Open Source) is an independent sovereign infrastructure & secure delivery sibling product to `qa-11x`, integrated exclusively through frozen JSON/SARIF contracts (`0` code coupling, `0` live production credentials in `qa-11x`).

Every design, pull request, test, and AI agent action MUST uphold these **5 non-negotiable laws**:

1. **`OPS-RULE-ZERO` (Ephemeral Non-Root Execution & Zero Socket Exposure):**
   All audits, linters, `.deb` builds, plan analyses, and offline labs run inside serialized non-root ephemeral Linux containers (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--rm --restart=no --cap-drop=ALL --network none`). Network access is only enabled explicitly on human operator commands (`plan`, `drift`, `apply`). NEVER mount `/var/run/docker.sock` inside agent or build containers.
2. **`OPS-DEPLOY-GATE-01` (Zero Autonomous Live Infrastructure Mutation):**
   AI agents and `@sinfallas/mcp-ops-11x` (`<= 8` strictly read-only/plan/gate tools) NEVER execute live `ansible-playbook`, `tofu apply`, remote `docker compose up`, or destructive operations. They analyze, classify blast radius (`LOW`/`MEDIUM`/`HIGH`/`DESTRUCTIVE`), evaluate gates, and emit deterministic runbooks and rollback commands for explicit human execution (or protected GitLab `when: manual` → Semaphore API / SSH forced-command).
3. **`OPS-BACKUP-BEFORE-MUTATE-01` (Encrypted Backup & `< 15s` Deterministic Rollback):**
   No deployment targeting stateful services passes `evaluate_deploy_gate` without verified encrypted `Restic` backup policy + consistent logical dump (`pg_dump`/`mysqldump`) and retained `N-1` `@sha256:` image digest for deterministic rollback (`< 15s`).
4. **`OPS-ZERO-CLEARTEXT-SECRETS-01` (Zero Cleartext Secrets in Git or Logs):**
   Zero `.env` files, API tokens, or private keys in Git or logs. Declarative secrets use `SOPS + age` in `<client>-ops`; runtime SSH/SOPS execution keys live exclusively inside Semaphore Vault (or restricted SSH forced-command `ops-11x-deploy-gate`). All exported SARIF 2.1.0 payloads enforce `SEC-06` redaction (stripping `snippet`, `contextRegion`, `contents`, `rendered` and redacting secrets/PII).
5. **`OPS-ZERO-EXPOSURE-01` (Zero Direct Datastore / Admin Exposure):**
   Databases (`PostgreSQL 17`, `KeyDB`, MySQL), admin sockets, and internal dashboards NEVER bind to `0.0.0.0`. Production databases run on Docker `internal: true` networks; all public traffic traverses a hardened reverse proxy (`Traefik` via read-only socket-proxy `POST=0` or per-app file provider, or optional `Nginx`) with TLS + OSHP headers and deny-by-default host firewall.

---

## 🧱 Monorepo Stack & Quality Contracts

| Subsystem | Stack | Mandatory Quality Bar |
| :--- | :--- | :--- |
| `mcp-server/` (`@sinfallas/mcp-ops-11x`) | `node-backend` (TypeScript strict) | `<= 8` RO/plan/gate tools (`4` in `v0.1.0`), `.npmrc` `ignore-scripts=true`, `QA-CLI-TTY-01`, SDK `InMemoryTransport` tests (`QA-CONTRACT-SDK-01`), `>= 95%` coverage. |
| `engine/` | `python` (Python 3.15 pure stdlib) | `dependencies = []`, `CC <= 5`, `mypy --strict`, `>= 95%` branch/diff coverage, deterministic JSON/YAML-1.2 subset parser. |
| `packaging/deb/` & `scripts/` | `bash-scripts` (Bash + dpkg) | ShellCheck (`-x`), BATS unit/integration suites, reproducible offline Docker `.deb` builds (`SOURCE_DATE_EPOCH`, Ubuntu LTS + Debian Stable), mode `100755` (`QA-GIT-MODE-01`). |
| `blueprints/` & `schemas/` | Ansible / GitLab CI / Compose / JSON Schema | `ansible-lint`, `trivy config`, OPA/Conftest policies, strict schema validation, zero `:latest` tags. |
