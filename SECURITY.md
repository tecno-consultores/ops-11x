<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🔐 Security Policy — `ops-11x`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](SECURITY.es.md)

Security is a constitutional invariant of `tecno-consultores/ops-11x`, not an optional plugin.

---

## 1. Constitutional Security Guarantees

1. **`OPS-RULE-ZERO`:** All audits, linters, Launchpad.net payload verifications, and lab checks execute in serialized non-root ephemeral Docker containers (`--rm --restart=no --cap-drop=ALL --network none`, `QA_MAX_CONCURRENT_CONTAINERS=1`). `/var/run/docker.sock` is NEVER mounted inside agent or CI build containers.
2. **`OPS-DEPLOY-GATE-01`:** `@sinfallas/mcp-ops-11x` exposes strictly read-only, plan, and gate tools (`8/8` frozen ceiling in `v1.0.0`). Neither the MCP server nor any AI agent executes live SSH, `ansible-playbook`, `tofu apply`, or remote container mutations.
3. **`OPS-BACKUP-BEFORE-MUTATE-01`:** Stateful deployments fail closed at `evaluate_deploy_gate` without verified encrypted `Restic` backup policy + consistent logical dumps and a retained `N-1` `@sha256:` rollback digest (`< 15s` rollback target).
4. **`OPS-ZERO-CLEARTEXT-SECRETS-01`:** Zero `.env` files, private keys, or API tokens in Git repositories or CI logs. Declarative secrets are encrypted with `SOPS + age`; execution SSH keys reside exclusively in Semaphore Vault (or restricted SSH forced-command `ops-11x-deploy-gate` accepting only `deploy|rollback <app> <sha256>`).
5. **`OPS-ZERO-EXPOSURE-01`:** Datastores (`PostgreSQL 17`, `KeyDB`, MySQL) and admin sockets never bind to `0.0.0.0`. Production databases run on Docker `internal: true` networks behind hardened `Traefik` (read-only Docker socket-proxy `POST=0` or per-app file provider) or optional `Nginx` with TLS + OWASP Secure Headers (OSHP) and deny-by-default host firewalls.

---

## 2. Cross-Repo Data Redaction (`SEC-06`)

All SARIF 2.1.0 reports exported by `ops-11x` (for local MR annotations or ingestion by `qa-11x-hub` / `qa-11x-compliance-bundle`) strictly enforce `SEC-06`:
- Strip source-code excerpts (`snippet`, `contextRegion`, `contents`, `rendered`).
- Redact secrets, tokens, private keys, and PII prior to output.
- Emit `partialFingerprints` and align to the 4-level severity profile (`error`, `warning`, `note`, `none`), ignoring `status: "rejected"` suppressions.

---

## 3. Supported Versions

| Version | Security Support |
| :--- | :---: |
| `v1.0.x` (stable) | Active |
| `v0.1.x`–`v0.3.x` | Security fixes via `v1.0.x` upgrade |

---

## 4. Reporting a Vulnerability

Do **NOT** open public GitHub issues for suspected security vulnerabilities.

Report vulnerabilities privately to **Tecno Consultores Security** at:
- **Email:** `soporte@tecnoconsultores.net` (subject: `[SECURITY][ops-11x] <concise summary>`)
- **Initial acknowledgement:** within `48 hours`.
- **Triage & remediation target:** Critical/High issues prioritized immediately with regression tests (`QA-TEST-SYNC-01`) and coordinated disclosure.
