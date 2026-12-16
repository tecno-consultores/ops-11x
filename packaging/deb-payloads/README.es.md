<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Payloads `.deb` Manuales para Launchpad.net — `ops-11x`

> 🌐 **Idioma:** [🇬🇧 Read in English (Canonical)](README.md) · **Español (Espejo 1:1)**

`ops-11x` entrega scripts verificados, archivos de configuración endurecidos, tablas de permisos y declaraciones de dependencias (`MANIFEST.json`) bajo `packaging/deb-payloads/` sin distribuir compiladores automáticos de `.deb` ni repositorios APT propios. Los operadores ensamblan y firman los paquetes fuente `.deb` manualmente en **Launchpad.net** (o Debian Salsa) para **Ubuntu LTS (`24.04`)** y **Debian Stable (`12`)**.

## Roles Incluidos

| Directorio de Payload | Rol | Conflictos | Contenidos Clave |
| :--- | :--- | :--- | :--- |
| `ops-11x-target-host/` | Host productivo destino endurecido + compuerta SSH forced-command | `gitlab-runner` | `scripts/deploy-gate` (`0755`), `files/authorized_keys.template`, `files/90-ops-11x-deploy-gate.conf`, `files/daemon.json.ops11x`, `scripts/postinst.sh`, `MANIFEST.json` |
| `ops-11x-runner-host/` | Runner aislado GitLab con Docker executor (`BuildKit` + `zstd`) | Ninguno | `files/config.toml.template`, `scripts/postinst.sh`, `MANIFEST.json` |

> **Nota de contingencia single-host:** En despliegues de servidor único, instala `ops-11x-runner-host` y despliega `ops-11x-target-host/scripts/deploy-gate` + `files/90-ops-11x-deploy-gate.conf` individualmente sin co-ubicar `ops-11x-target-host` (`Conflicts: gitlab-runner`).
