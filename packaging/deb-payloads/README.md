<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# `ops-11x` Manual Launchpad.net `.deb` Payloads

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](README.es.md)

`ops-11x` delivers verified scripts, hardened configuration files, permission tables, and package dependency declarations (`MANIFEST.json`, symmetric `2.1.0-1` with DEP17 `/usr/lib/systemd/system/`) under `packaging/deb-payloads/` without shipping automated `.deb` builders or custom APT publishers. Pre-built signed `.deb` packages are published on Launchpad.net (`ppa:sinfallas/stuff`) for **Ubuntu 24.04 LTS (`noble`)** and **Ubuntu 26.04 LTS (`resolute`)**, and operators can also assemble `.deb` packages manually for **Debian Stable (`12`)** from each directory's `MANIFEST.json`.

## Official Launchpad PPA (`ppa:sinfallas/stuff`, Native DEB822 — Zero `software-properties-common`)

- **PPA Archive:** [launchpad.net/~sinfallas/+archive/ubuntu/stuff](https://launchpad.net/~sinfallas/+archive/ubuntu/stuff)
- **Source Repositories:** [`ops-11x-target-host`](https://code.launchpad.net/~sinfallas/+git/ops-11x-target-host) · [`ops-11x-runner-host`](https://code.launchpad.net/~sinfallas/+git/ops-11x-runner-host)

```bash
# Native DEB822 bootstrap (zero software-properties-common, zero gnupg)
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL "https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x6CBDF4AC1D98F36A67068B77AF4A89A7FBBEBFF2" \
  | sudo tee /etc/apt/keyrings/sinfallas-stuff.asc >/dev/null
cat <<'EOF' | sudo tee /etc/apt/sources.list.d/sinfallas-stuff.sources >/dev/null
Types: deb
URIs: https://ppa.launchpadcontent.net/sinfallas/stuff/ubuntu
Suites: noble
Components: main
Signed-By: /etc/apt/keyrings/sinfallas-stuff.asc
EOF
sudo apt-get update && sudo apt-get install -y --no-install-recommends myapt

# Production target host (declares Conflicts: gitlab-runner)
sudo myapt install --update midocker ops-11x-target-host
ops-11x-deploy-gate --status --json

# Dedicated 1-LXC LAN Runner Hub (GitLab Docker glrt-... + GitHub Actions)
sudo myapt install --update midocker ops-11x-runner-host
```

## Roles Included

| Payload Directory | Role | Conflicts | Key Contents (`2.1.0-1`) |
| :--- | :--- | :--- | :--- |
| `ops-11x-target-host/` | Hardened production target host + SSH forced-command gate (`deploy\|rollback\|deploy-zstd`, fail-closed Cosign) + least-privilege `sudoers` + CIS baseline | `gitlab-runner` | `scripts/deploy-gate`, `scripts/deploy-gate-exec`, `scripts/ops-11x-host-init` (`/etc/ops-11x/apps.d/<slug>.env`), `scripts/ops-11x-restic-backup`, `files/90-ops-11x-deploy-gate.sudoers`, `files/10-ops-11x-cis.conf`, `files/90-ops-11x-deploy-gate.conf`, `files/99-ops-11x-cis.conf`, `files/daemon.json.ops11x`, `files/single-host-runner.compose.yml.template`, `files/ops-11x-restic-backup.{service,timer}`, `files/ops-11x.tmpfiles.conf`, `scripts/postinst.sh`, `MANIFEST.json` |
| `ops-11x-runner-host/` | Dual-forge 1-LXC LAN Runner Hub (outbound HTTPS `443` only, zero `docker.sock`) | `ops-11x-target-host` | `files/config.toml.template` (`CI_SERVER_TOKEN`, `disable_entrypoint_overwrite`), `files/github-runner.compose.yml.template` (digest-pinned `myoung34/github-runner`), `files/ops-11x-github-runner.service`, `scripts/ops-11x-runner-register`, `scripts/postinst.sh`, `MANIFEST.json` |

> **Single-host NAT fallback note:** Keep `ops-11x-target-host` installed (`Conflicts: gitlab-runner`) and run `ops-11x-host-init init-app --emit-runner-fallback` to deploy an isolated containerized runner calling `ops-deploy@host-gateway` via `ops-11x-deploy-gate` without installing the `gitlab-runner` `.deb`.
