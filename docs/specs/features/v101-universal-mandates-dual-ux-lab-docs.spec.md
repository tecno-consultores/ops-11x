<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# SPEC-V101-UNIVERSAL-MANDATES — Section 7 Universal Quality Mandates (Dual UX, Image Lab, Bilingual Docs & `llms.txt`)

- **Spec ID:** `SPEC-V101-UNIVERSAL-MANDATES`
- **Target Version:** `v1.0.1` (non-breaking additive patch preserving all frozen `v1.0.0` schemas and `8/8` MCP ceiling)
- **Status:** `APPROVED`
- **Owner:** Tecno Consultores (`ops-11x`)

## 1. Context & Non-Breaking Guarantee

Applies the 4 universal ecosystem quality mandates from Section 7 across `ops-11x` while preserving 100% bit-for-bit immutability of all 6 artifacts pinned in `contracts/v1.0.0-freeze.json` and the frozen `8/8` read-only MCP tool surface.

## 2. EARS Requirements (`REQ-071`..`REQ-074`)

- **REQ-071 (MUST — Dual Human + AI-Agent UX `QA-CLI-DUAL-UX-01`):** The repository SHALL provide a unified non-interactive `ops-11x` CLI (`engine/cli.py`, `engine/_cli_ux.py`, `[project.scripts]`) and uniform `--help`/`--json` dual UX across all 8 `engine/*.py` validators, `ops-11x-deploy-gate` (when `SSH_ORIGINAL_COMMAND` is empty), `mcp-ops-11x`, `scripts/run-ops-lab.sh`, and `scripts/run-dr-restore-drill.sh` with clear human remediation hints, stable `OPS-*` diagnostic codes, fixed exit codes (`0`/`1`/`2`/`20`), and zero blocking interactive prompts. IF an unknown CLI flag or invalid workspace/topology input is supplied, THEN the CLI SHALL fail closed with exit code `2` (`OPS-CLI-001` / `OPS-GATE-002`) and a remediation hint without printing raw Python stack traces.
- **REQ-072 (MUST — Dedicated Docker Image Offline Lab `make qa-lab-image`):** The repository SHALL ship an executable offline image lab (`scripts/run-image-lab.sh`, `Makefile` target `qa-lab-image`) verifying `sinfallas/base-ops-11x` under `--network none`, non-root `UID != 0`, `--cap-drop=ALL`, `0` `/var/run/docker.sock`, Trivy `0` HIGH/CRITICAL, and all `14` embedded tool binaries, covered by BATS + rootless `kcov >= 95%`. IF the target image is absent from the local offline Docker cache, THEN the lab SHALL validate the static Dockerfile/manifest contract + offline Trivy gate and exit `20` (`OPS-IMG-NA-001`) with explicit build remediation instructions.
- **REQ-073 (MUST — 100% EN + ES Human Documentation Parity):** Every human-facing Markdown file across the repository (including `docker/base-ops-11x/README.{md,es.md}`, `blueprints/*/README.{md,es.md}`, `packaging/deb-payloads/README.{md,es.md}`, and `docs/adr/0001-*.{md,es.md}`) SHALL maintain 1:1 EN + ES mirrors with reciprocal language banners, identical `H2`/`H3` heading counts, and zero broken relative links.
- **REQ-074 (MUST — Dual Documentation: Humans + AI Agents `llms.txt`):** The repository root SHALL publish a concise `llms.txt` (`<= 4096 bytes`, English) alongside `AGENTS.md` and `skills/ops-11x-architect/SKILL.md` documenting the 5 constitutional laws (`OPS-*`), unified CLI subcommands, frozen `8/8` MCP tools, `--json` flags, fixed exit codes, and frozen schema paths.

## 3. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-071 | MUST | PASS | `engine/_cli_ux.py:L1`, `engine/cli.py:L383`, `packaging/deb-payloads/ops-11x-target-host/scripts/deploy-gate:L14`, `mcp-server/src/index.ts:L26`, `scripts/run-ops-lab.sh:L18` | `tests/engine/test_mandates_dual_ux_and_docs.unit.py:L88`, `tests/engine/test_mandates_dual_ux_and_docs.unit.py:L333`, `mcp-server/tests/mcp-server.test.ts:L453`, `tests/bats/deploy_gate.bats:L120` | Dual UX CLI, 8 validators, deploy-gate, MCP & lab scripts |
| REQ-072 | MUST | PASS | `scripts/run-image-lab.sh:L161`, `Makefile:L122`, `scripts/run-bash-kcov.py:L70` | `tests/bats/image_lab.bats:L49`, `tests/engine/test_mandates_dual_ux_and_docs.unit.py:L484` | Dedicated offline image lab for sinfallas/base-ops-11x |
| REQ-073 | MUST | PASS | `docker/base-ops-11x/README.es.md:L1`, `blueprints/ai-gateway/README.es.md:L1`, `blueprints/k8s-helm/README.es.md:L1`, `blueprints/observability-lite/README.es.md:L1`, `packaging/deb-payloads/README.es.md:L1`, `docs/adr/0001-record-architecture-decisions.es.md:L1` | `tests/engine/test_mandates_dual_ux_and_docs.unit.py:L484` | 100% EN/ES parity, H2/H3 counts & 0 broken links |
| REQ-074 | MUST | PASS | `llms.txt:L1`, `README.md:L60`, `README.es.md:L60` | `tests/engine/test_mandates_dual_ux_and_docs.unit.py:L484` | Concise root llms.txt (3957 B <= 4096 B) for AI agents |
