# EARS Specification — `ops-11x` Ola 0 Fail-Closed Security & IaC Hardening

- **Status:** APPROVED
- **Standard:** QA-11X v3.24 (Enterprise)
- **Scope:** `SEG-01`, `SEG-09`, `SEG-18`, `SEG-21`, `SEG-22`, `ARQ-05`, `QA-09`, `QA-10`

## EARS Requirements

- **REQ-105** *(renumbered from colliding v1.1.2 REQ-080)*: IF a `.cosign.bundle` sidecar exists without verification keys/OIDC identity OR HMAC verification is required (default `True` and unconditionally `True` in `production`) without a valid HMAC signature, THEN `ops-11x` SHALL fail closed and return `NO_GO`.
- **REQ-106** *(renumbered from colliding v1.1.2 REQ-081)*: IF `deploy_gate` evaluates a stateful topology without a verifiable `--dr-receipt` JSON report (including bare `--backup-verified` self-attestation), THEN `ops-11x` SHALL reject the deployment fail-closed; `audit_hardening` SHALL flag synthetic/placeholder `@sha256:` digests (`OPS-IMG-SYNTHETIC-DIGEST`).
- **REQ-107** *(renumbered from colliding v1.1.2 REQ-082)*: IF `OPS11X_PYTHON_BIN` points to a non-Python, relative, or missing executable, THEN the `ops-11x` MCP server SHALL reject execution fail-closed; the MCP server SHALL forward `dr_receipt_path`, pass a blocking Mode 1 (`$0` offline) Tool-Poisoning gate, and ship pinned SHA-256 checksums for all 11 static binaries in `docker/base-ops-11x/Dockerfile` plus real live healthchecks and OpenTofu contract tests.

## Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| --- | --- | --- | --- | --- | --- |
| REQ-105 | MUST | PASS | `engine/_deploy_cosign.py:L150`, `engine/_deploy_sidecars.py:L80` | `tests/engine/test_ola0_hardening.unit.py:L112` | Cosign & HMAC fail-closed |
| REQ-106 | MUST | PASS | `engine/_deploy_dr.py:L59`, `engine/deploy_gate.py:L245` | `tests/engine/test_ola0_hardening.unit.py:L193` | DR receipt & anti-synthetic-digest |
| REQ-107 | MUST | PASS | `mcp-server/src/engineBridge.ts:L95` | `mcp-server/tests/security-tool-poisoning.test.ts:L31` | Mode 1 MCP eval + pinned Dockerfile |
