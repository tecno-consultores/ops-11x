<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# `ops-11x` Manual Launchpad.net `.deb` Payloads

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](README.es.md)

`ops-11x` delivers verified scripts, hardened configuration files, permission tables, and package dependency declarations (`MANIFEST.json`) under `packaging/deb-payloads/` without shipping automated `.deb` builders or custom APT publishers. Operators assemble and sign `.deb` source packages manually on **Launchpad.net** (or Debian Salsa) targeting **Ubuntu LTS (`24.04`)** and **Debian Stable (`12`)**.

## Roles Included

| Payload Directory | Role | Conflicts | Key Contents |
| :--- | :--- | :--- | :--- |
| `ops-11x-target-host/` | Hardened production target host + SSH forced-command gate | `gitlab-runner` | `scripts/deploy-gate` (`0755`), `files/authorized_keys.template`, `files/90-ops-11x-deploy-gate.conf`, `files/daemon.json.ops11x`, `scripts/postinst.sh`, `MANIFEST.json` |
| `ops-11x-runner-host/` | Isolated GitLab Docker-executor build runner (`BuildKit` + `zstd`) | None | `files/config.toml.template`, `scripts/postinst.sh`, `MANIFEST.json` |

> **Single-host fallback note:** On single-server deployments, install `ops-11x-runner-host` and deploy `ops-11x-target-host/scripts/deploy-gate` + `files/90-ops-11x-deploy-gate.conf` individually without co-locating `ops-11x-target-host` (`Conflicts: gitlab-runner`).
