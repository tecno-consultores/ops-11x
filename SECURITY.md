<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🔐 Security Policy — `ops-11x`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](SECURITY.es.md)

Security is a constitutional invariant of `tecno-consultores/ops-11x`, not an optional plugin.

---

## 1. Constitutional Security Guarantees

1. **`OPS-RULE-ZERO`:** All audits, linters, Launchpad.net payload verifications, and lab checks execute in serialized non-root ephemeral Docker containers (`--rm --restart=no --cap-drop=ALL --network none`, `QA_MAX_CONCURRENT_CONTAINERS=1`). `/var/run/docker.sock` is NEVER mounted inside agent or CI build containers.
2. **`OPS-DEPLOY-GATE-01`:** `@sinfallas/mcp-ops-11x` exposes `9/9` tools frozen ceiling (`8` read-only/plan/gate/verify incl. `verify_live_deployment` + `1` opt-in local scaffold `bootstrap_or_merge_ops` requiring `dry_run=true` default, `confirm_local_write=true`, zero overwrites, and `OPS11X_WORKSPACE_ROOTS`). Neither the MCP server nor any AI agent executes live SSH, `tofu apply`, or remote container mutations.
3. **`OPS-BACKUP-BEFORE-MUTATE-01`:** Stateful deployments fail closed at `evaluate_deploy_gate` (`backup_verified=False` default) without verified encrypted `Restic` backup policy + consistent logical dumps and a retained `N-1` `@sha256:` rollback digest (`< 15s` rollback target).
4. **`OPS-ZERO-CLEARTEXT-SECRETS-01`:** Zero `.env` files, private keys, or API tokens in Git repositories or CI logs. Declarative secrets are encrypted with `SOPS + age`; runtime host secrets live strictly outside Git (`0600` via `ops-11x-host-init` under `/etc/ops-11x/secrets/`); HMAC keys use `0600` files (`--hmac-key-file`/`--fleet-hmac-key-file`, never CLI argv flags) and `OPS11X_REQUIRE_HMAC=1` fails closed without them; Cosign bundles enforce fail-closed `cosign verify-blob` in both `engine/_deploy_cosign.py` and `ops-11x-deploy-gate`; deploy keys invoke restricted SSH forced-command `ops-11x-deploy-gate` (`deploy|rollback|deploy-zstd` via least-privilege `sudoers` helper `deploy-gate-exec`, zero `docker` group membership).
5. **`OPS-ZERO-EXPOSURE-01`:** Datastores (`PostgreSQL 17`, `KeyDB`, MySQL) and admin sockets never bind to `0.0.0.0`. Production databases run on Docker `internal: true` networks behind hardened `Traefik` (read-only Docker socket-proxy `POST=0` or per-app file provider) or optional `Nginx` with TLS + OWASP Secure Headers (OSHP) and deny-by-default host firewalls.

---

## 2. Cross-Repo Data Redaction (`SEC-06`)

All SARIF 2.1.0 reports exported by `ops-11x` (for local MR annotations or ingestion by `qa-11x-hub` / `qa-11x-compliance-bundle`) strictly enforce `SEC-06`:
- Strip source-code excerpts (`snippet`, `contextRegion`, `contents`, `rendered`).
- Redact secrets, tokens, private keys, and PII prior to output.
- Emit `partialFingerprints` and align to the 4-level severity profile (`error`, `warning`, `note`, `none`), suppressing only approved `status: "accepted"` entries (`"rejected"` and `"underReview"` remain active).

---

## 3. Supported Versions

| Version | Security Support |
| :--- | :---: |
| `v2.1.x` (current) | Active |
| `v2.0.x` | Security fixes via `v2.1.x` upgrade |
| `v0.1.x`–`v1.2.x` | Security fixes via `v2.1.x` upgrade |

---

## 4. Reporting a Vulnerability

Do **NOT** open public GitHub issues for suspected security vulnerabilities.

Report vulnerabilities privately to **Tecno Consultores Security** at:
- **Email:** `soporte@tecnoconsultores.net` (subject: `[SECURITY][ops-11x] <concise summary>`)
- **Initial acknowledgement:** within `48 hours`.
- **Triage & remediation target:** Critical/High issues prioritized immediately with regression tests (`QA-TEST-SYNC-01`) and coordinated disclosure.
