<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# `ops-11x` Manual Launchpad.net `.deb` Payloads

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](README.es.md)

`ops-11x` delivers verified scripts, hardened configuration files, permission tables, and package dependency declarations (`MANIFEST.json`) under `packaging/deb-payloads/` without shipping automated `.deb` builders or custom APT publishers. Pre-built signed `.deb` packages are published on Launchpad.net (`ppa:sinfallas/stuff`) for **Ubuntu 24.04 LTS (`noble`)** and **Ubuntu 26.04 LTS (`resolute`)**, and operators can also assemble `.deb` packages manually for **Debian Stable (`12`)** from each directory's `MANIFEST.json`.

## Official Launchpad PPA (`ppa:sinfallas/stuff`)

- **PPA Archive:** [launchpad.net/~sinfallas/+archive/ubuntu/stuff](https://launchpad.net/~sinfallas/+archive/ubuntu/stuff)
- **Source Repositories:** [`ops-11x-target-host`](https://code.launchpad.net/~sinfallas/+git/ops-11x-target-host) · [`ops-11x-runner-host`](https://code.launchpad.net/~sinfallas/+git/ops-11x-runner-host)

```bash
sudo add-apt-repository ppa:sinfallas/stuff
sudo apt update

# Production target host (declares Conflicts: gitlab-runner)
sudo apt install ops-11x-target-host
ops-11x-deploy-gate --status --json

# Dedicated isolated build runner host
sudo apt install ops-11x-runner-host
```

## Roles Included

| Payload Directory | Role | Conflicts | Key Contents |
| :--- | :--- | :--- | :--- |
| `ops-11x-target-host/` | Hardened production target host + SSH forced-command gate | `gitlab-runner` | `scripts/deploy-gate` (`0755`), `files/authorized_keys.template`, `files/90-ops-11x-deploy-gate.conf`, `files/daemon.json.ops11x`, `scripts/postinst.sh`, `MANIFEST.json` |
| `ops-11x-runner-host/` | Isolated GitLab Docker-executor build runner (`BuildKit` + `zstd`) | None | `files/config.toml.template`, `scripts/postinst.sh`, `MANIFEST.json` |

> **Single-host fallback note:** On single-server deployments, install `ops-11x-runner-host` and deploy `ops-11x-target-host/scripts/deploy-gate` + `files/90-ops-11x-deploy-gate.conf` individually without co-locating `ops-11x-target-host` (`Conflicts: gitlab-runner`).
