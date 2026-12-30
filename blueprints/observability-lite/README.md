<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# `observability-lite/` — Hardened Day-2 Stack (`< 1 GB RAM`, Zero `docker.sock`)

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](README.es.md)

`blueprints/observability-lite/` delivers full metrics, logs, Sentry-compatible error tracking, collaborative IPS, and lightweight host telemetry inside a single **Proxmox LXC / small VPS under `1 GB RAM`** (`928 MiB` total declared `mem_limit <= 1024 MiB`), built 100% on MIT / Apache-2.0 open-source components.

## Memory Budget (`928 MiB <= 1024 MiB`)

| Service | License | `mem_limit` | Role & Hardening |
| :--- | :---: | :---: | :--- |
| `victoriametrics` | Apache-2.0 | `128m` | Prometheus-compatible TSDB scraping `/metrics` over `obs_internal` (`127.0.0.1:8428`) |
| `victorialogs` | Apache-2.0 | `128m` | Structured JSON/syslog ingestion (`127.0.0.1:9428`) |
| `glitchtip` | MIT | `384m` | Sentry-SDK-compatible error tracking backed by PostgreSQL (`CACHE_URL=locmem://`, **zero Redis**) |
| `crowdsec` | MIT | `192m` | Collaborative IPS reading strictly `:ro` logs (`crowdsec-acquis.yaml`, **zero `/var/run/docker.sock`**) |
| `beszel-hub` | MIT | `96m` | Lightweight host telemetry hub over dedicated SSH keys (`127.0.0.1:8090`) |
| **Total** | **MIT / Apache-2.0** | **`928 MiB`** | **Strictly below `1024 MiB` (`OPS-OBS-002` enforced)** |

## Application Instrumentation

### 1. Error Tracking (`GlitchTip` via standard Sentry SDKs)

Point any application (`Python`, `Node.js`, `Go`, `Angular`, `Flutter`) at your reverse-proxied GlitchTip endpoint using standard `SENTRY_DSN`:

```bash
export SENTRY_DSN="https://<public-key>@errors.<client-domain>/1"
```

Inject `GLITCHTIP_DATABASE_URL` and `GLITCHTIP_SECRET_KEY` at runtime from `0600` `/etc/ops-11x/secrets/` env files decrypted via `SOPS + age` — never commit cleartext secrets to Git (`OPS-ZERO-CLEARTEXT-SECRETS-01`).

### 2. Metrics Scraping (`VictoriaMetrics` `/metrics`)

1. Copy `prometheus-scrape.yml.template` to `prometheus-scrape.yml` on the observability host and set internal `obs_internal` targets (`traefik.obs_internal:8082` and your application `/metrics` endpoints).
2. Keep all observability UI/API ports bound strictly to `127.0.0.1` (reverse-proxied behind Traefik/Nginx with TLS + OSHP headers or accessed via WireGuard/SSH tunnel). Direct `0.0.0.0` binding fails `OPS-OBS-003`.

### 3. CrowdSec Read-Only Log Acquisition (`OPS-RULE-ZERO`)

`crowdsec` mounts **only** parent log directories read-only (`/var/log/traefik:/var/log/host-traefik:ro` and `/var/log/ops-11x-auth:/var/log/host-auth:ro`) so log rotation never breaks bind mounts. Mounting `/var/run/docker.sock` (even `:ro`) or configuring `source: docker` in `crowdsec-acquis.yaml` is explicitly forbidden and blocked by `OPS-OBS-001`.

### 4. Loopback `/health` Probing for `FROM scratch` Services (`REQ-087` Delta)

`victoriametrics` (`v1.114.0`) and `victorialogs` (`v1.19.0-victorialogs`) are hardened `FROM scratch` binaries (no `/bin/sh` or `wget`), so Docker `CMD-SHELL` healthchecks are intentionally omitted to keep minimal attack surface while preserving container `healthcheck:` blocks on `glitchtip`, `crowdsec`, and `beszel-hub`. Verify liveness externally from the host over loopback:

```bash
curl -fsS http://127.0.0.1:8428/health && curl -fsS http://127.0.0.1:9428/health
```
