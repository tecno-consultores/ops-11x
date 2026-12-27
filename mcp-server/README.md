<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# `@sinfallas/mcp-ops-11x` — Read-Only & Gate MCP Server for `ops-11x`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](README.es.md) · 📚 **[Full Documentation (`docs-11x`)](https://docs-11x.tecnoconsultores.net/mcp/ops-11x-tools/)**

Thin TypeScript MCP adapter (`@modelcontextprotocol/sdk` + `zod`) exposing the frozen **`9/9` tool ceiling** of [`tecno-consultores/ops-11x`](https://github.com/tecno-consultores/ops-11x) (`v2.1.0`) over `stdio` under **`OPS-DEPLOY-GATE-01`** (zero live SSH, zero `tofu apply`, zero autonomous production mutations).

## How It Works (Thin Adapter → Python `ops-11x` Engine)

`@sinfallas/mcp-ops-11x` does **not** duplicate infrastructure rules in TypeScript. It validates arguments and workspace paths (`OPS11X_WORKSPACE_ROOTS`, `SEC-PATH-01`), then delegates execution via `engineBridge.ts` (zero shell interpolation, strict 9-module allowlist, `QA_OFFLINE=1`) to the pure-stdlib Python engine [`ops-11x`](https://pypi.org/project/ops-11x/).

```text
AI Agent / IDE  ──(stdio MCP)──▶  @sinfallas/mcp-ops-11x (Node/TS)  ──(async execFile)──▶  ops-11x (PyPI Python engine)
```

### Prerequisite & Automatic Python Resolution (`v1.0.3+`)

Install the pure-stdlib Python engine once on the same machine (`Python >= 3.12`, zero external dependencies):

```bash
uv tool install ops-11x
# or:
pip install ops-11x
```

`engineBridge.ts` automatically resolves the Python interpreter in this deterministic order:
1. **`OPS11X_PYTHON_BIN`** environment variable (explicit interpreter override).
2. **Local monorepo checkout** (when `engine/__init__.py` exists alongside `mcp-server/`).
3. **`ops-11x` CLI on `PATH`** (reads the shebang of `uv tool install ops-11x` / `pipx` isolated venvs).
4. **System `python3`** fallback (`pip install ops-11x`).

## Quick Usage

```bash
# Inspect frozen 9-tool catalog, diagnose installation, or upgrade offline/online
npx -y @sinfallas/mcp-ops-11x --json
npx -y @sinfallas/mcp-ops-11x doctor --live --json
npx -y @sinfallas/mcp-ops-11x upgrade --cache-only --dry-run --json
npx -y @sinfallas/mcp-ops-11x --version

# Run MCP server over stdio scoped to approved client workspaces
OPS11X_WORKSPACE_ROOTS="/path/to/client-ops" \
  npx -y @sinfallas/mcp-ops-11x --stdio
```

### MCP Client Configuration Example

```json
{
  "mcpServers": {
    "ops-11x": {
      "command": "npx",
      "args": ["-y", "@sinfallas/mcp-ops-11x", "--stdio"],
      "env": {
        "OPS11X_WORKSPACE_ROOTS": "/path/to/client-ops"
      }
    }
  }
}
```

## Frozen `9/9` MCP Tools (`tools/list <= 6 KB`)

| Tool | Mode | Purpose |
| :--- | :--- | :--- |
| `inspect_infra_topology` | Read-Only | Validate `client-topology.yml` against schema `v2.0` (`v1.0` compat) & resolve `provisioner` |
| `audit_infra_hardening` | Read-Only | Audit Compose/Dockerfiles/GitLab/GitHub/K8s/AI/Greenmask/Obs → redacted `SARIF 2.1.0` (`SEC-06`) |
| `analyze_plan_blast_radius` | Read-Only | Classify Cloud OpenTofu, Compose & Squawk PG17 plans (`LOW..DESTRUCTIVE`) |
| `evaluate_deploy_gate` | Read-Only Gate | Emit `GO` / `NO_GO` verdict checking backups, `N-1` `@sha256:`, and optional QA-11X attestations |
| `generate_release_runbook` | Plan / Runbook | Emit `shlex`-safe human deploy (`ssh_forced_command`), DEB822 bootstrap, and `< 15s` rollback commands |
| `verify_dr_backup_restore` | Read-Only | Verify weekly isolated PostgreSQL 17 DR restore drill SLA & SHA-256 parity |
| `audit_live_drift` | Read-Only Drift | Audit TLS/OSHP drift with pre-DNS anti-SSRF RFC1918 default-deny |
| `bootstrap_or_merge_ops` | Opt-In Local Scaffold | Preview (`dry_run=true`) or write dual-forge (`gitlab_ci`/`github_actions`, `standalone`/`include`) starter files (`confirm_local_write=true`, 0 overwrites) |
| `verify_live_deployment` | Read-Only Verify | Closed-loop post-deploy check (`engine.verify_deploy`: containers, TLS/OSHP, zero-exposure ports, PBS/Restic receipt) |

## License

Licensed under the [MIT License](https://github.com/tecno-consultores/ops-11x/blob/main/LICENSE). Copyright © 2026 Tecno Consultores.
