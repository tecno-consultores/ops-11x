<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# SPEC-V102-AI-TOKEN-ECONOMY — Strict AI Token Economy Directive (`OPS-AI-TOKEN-ECON-01`)

- **Spec ID:** `SPEC-V102-AI-TOKEN-ECONOMY`
- **Target Version:** `v1.0.2` (non-breaking additive optimization preserving all frozen `v1.0.0` schemas & `8/8` MCP ceiling)
- **Status:** `APPROVED`
- **Owner:** Tecno Consultores (`ops-11x`)

## 1. Context & Non-Breaking Guarantee

Enforces Section 8 (`OPS-AI-TOKEN-ECON-01`) across all `ops-11x` CLIs, wrappers, scripts, MCP server, AI docs, and offline lab without mutating any of the 6 frozen `v1.0.0` SHA-256 artifacts in `contracts/v1.0.0-freeze.json`.

## 2. EARS Requirements (`REQ-075`..`REQ-079`)

- **REQ-075 (MUST — Pass-Quiet / Fail-Verbose & Bounded Findings):** Every `ops-11x` CLI and MCP audit tool SHALL emit `1–3` lines or minified `--json` `<= 2 KB` on `PASS` (`exit 0`), and on `FAIL` (`exit 1`) emit only actionable findings (`location` `file:line`, `rule_id`, `severity`, 1-line `remediation`) capped at `top 15` (`<= 8 KB`) with `truncated: true`, `remaining: N`, and `report_path` pointing to the full SARIF 2.1.0 report cached under `.agents/.cache/sarif/`. IF a massive failure produces more than `limit` findings, THEN the CLI and MCP server SHALL NOT dump the full SARIF payload to `stdout` unless `--full` / `detail: "full"` is explicitly requested.
- **REQ-076 (MUST — Minified Summary-First JSON & Zero ANSI Noise):** Every `--json` CLI output and MCP response SHALL emit minified deterministic JSON (`separators=(",", ":")`), omit `null` and empty-string keys, support `--summary` (default) vs `--full` and `--limit`/`--offset` pagination, enforce `NO_COLOR=1`, and strip all ANSI escape sequences (`\x1b[`).
- **REQ-077 (MUST — Lightweight MCP Surface Ceiling):** `@sinfallas/mcp-ops-11x` SHALL preserve its frozen `8/8` read-only tool ceiling, keep every tool `description <= 160` chars and every parameter description `<= 80` chars, keep total `tools/list` JSON payload `<= 5120 bytes`, and default `audit_infra_hardening` / `audit_live_drift` to `detail: "summary"` (with opt-in `detail: "full"`).
- **REQ-078 (MUST — Budgeted AI Documentation):** Root `llms.txt` SHALL remain `<= 4096 bytes` and `AGENTS.md` SHALL remain `<= 8192 bytes`, delegating verbose reference details to on-demand human docs.
- **REQ-079 (MUST — Automated Token-Economy Lab & Unit Gate):** `scripts/run-ops-lab.sh` (Scenario #8), `tests/engine/test_token_economy.unit.py`, and `mcp-server/tests/mcp-server.test.ts` SHALL mechanically assert `PASS --json <= 2 KB`, massive `FAIL --json <= 8 KB` with `truncated: true`, `0` ANSI escapes (`\x1b[`), `llms.txt <= 4 KB`, `AGENTS.md <= 8 KB`, and MCP `tools/list <= 5 KB`.

## 3. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-075 | MUST | PASS | `engine/_token_econ.py:L150`, `engine/_cli_ux.py:L97`, `engine/cli.py:L191` | `tests/engine/test_token_economy.unit.py:L36`, `tests/engine/test_token_economy.unit.py:L111` | Pass-Quiet <= 2 KB, Fail-Verbose top-15 + report_path |
| REQ-076 | MUST | PASS | `engine/_token_econ.py:L70`, `engine/audit_hardening.py:L353`, `engine/audit_drift.py:L522`, `mcp-server/src/index.ts:L33` | `tests/engine/test_token_economy.unit.py:L36`, `tests/engine/test_token_economy.unit.py:L111` | Minified JSON, 0 null/empty keys, 0 ANSI, --limit/--offset |
| REQ-077 | MUST | PASS | `mcp-server/src/server.ts:L28`, `mcp-server/src/server.ts:L75`, `mcp-server/src/server.ts:L335`, `mcp-server/src/engineBridge.ts:L48` | `mcp-server/tests/mcp-server.test.ts:L832` | 8/8 MCP tools, desc <= 160, params <= 80, tools/list <= 5 KB |
| REQ-078 | MUST | PASS | `llms.txt:L1`, `AGENTS.md:L1` | `tests/engine/test_token_economy.unit.py:L207` | llms.txt <= 4096 B, AGENTS.md <= 8192 B |
| REQ-079 | MUST | PASS | `scripts/run_ops_lab_scenarios.py:L331` | `tests/engine/test_token_economy.unit.py:L111`, `tests/engine/test_token_economy.unit.py:L207`, `mcp-server/tests/mcp-server.test.ts:L832` | Automated lab Scenario #8 + Python/TS token-budget gates |
