<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# EARS Specification — `@sinfallas/mcp-ops-11x` Dual Update Check (`doctor --live`) & Assisted `upgrade`

- **Status:** APPROVED
- **Standard:** QA-11X v3.24 (Enterprise)
- **Scope:** `mcp-server/src/updateCheck.ts`, `mcp-server/src/doctor.ts`, `mcp-server/src/upgrade.ts`, `mcp-server/src/index.ts`, `mcp-server/tests/update-check-and-upgrade.test.ts`

## EARS Requirements

- **REQ-092:** WHEN the operator invokes `mcp-ops-11x doctor --live` without offline mode (`--offline`, `OPS11X_OFFLINE=true`, or `QA_OFFLINE=1`), THE SYSTEM SHALL query `https://registry.npmjs.org/@sinfallas/mcp-ops-11x/latest` (`<= 64 KiB`) and `https://pypi.org/pypi/ops-11x/json` (`<= 128 KiB`) via SSRF-guarded HTTPS (`:443`, strict host/path allowlists, public DNS validation, `maxRedirects <= 1` validated, `<= 5000ms` timeout), compare strict numeric SemVer versions, detect local adapter-vs-engine version drift, and preserve the frozen `8/8` MCP tool ceiling.
- **REQ-093:** IF offline mode is active or `doctor` runs without `--live`, THEN THE SYSTEM SHALL make zero external network/DNS calls and report `skipped_offline`; IF either registry check fails SSRF/DNS/redirect/size/HTTP/JSON/SemVer validation, THEN THE SYSTEM SHALL degrade fail-soft to `status: "error"` with a redacted error summary (`<= 200` chars) without changing the CLI exit code.
- **REQ-094:** WHEN the operator invokes `mcp-ops-11x upgrade` (`[--cache-only] [--offline] [--dry-run] [--json] [--help]`), THE SYSTEM SHALL identify stale `~/.npm/_npx` cache entries for `@sinfallas/mcp-ops-11x`, enforce anti-symlink confinement (`SEC-PATH-01`) before deletion (skipping deletion on `--dry-run`), report dual npm and PyPI update status plus explicit human upgrade commands (`npx`, `uv tool upgrade ops-11x`, `pip install -U ops-11x`) and IDE reload notice, and NEVER auto-execute `npm`/`pnpm`/`uv`/`pip` (`OPS-DEPLOY-GATE-01`).

## Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| --- | --- | --- | --- | --- | --- |
| REQ-092 | MUST | PASS | `mcp-server/src/updateCheck.ts:L191`, `mcp-server/src/doctor.ts:L98` | `mcp-server/tests/update-check-and-upgrade.test.ts:L32` | Dual npm+PyPI SSRF allowlist & doctor --live |
| REQ-093 | MUST | PASS | `mcp-server/src/updateCheck.ts:L263`, `mcp-server/src/doctor.ts:L129` | `mcp-server/tests/update-check-and-upgrade.test.ts:L122` | Zero-egress offline & redacted fail-soft error |
| REQ-094 | MUST | PASS | `mcp-server/src/upgrade.ts:L187`, `mcp-server/src/index.ts:L59` | `mcp-server/tests/update-check-and-upgrade.test.ts:L229` | Anti-symlink _npx prune & explicit upgrade cmds |
