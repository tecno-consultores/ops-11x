<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Payloads `.deb` Manuales para Launchpad.net — `ops-11x`

> 🌐 **Idioma:** [🇬🇧 Read in English (Canonical)](README.md) · **Español (Espejo 1:1)**

`ops-11x` entrega scripts verificados, archivos de configuración endurecidos, tablas de permisos y declaraciones de dependencias (`MANIFEST.json`) bajo `packaging/deb-payloads/` sin distribuir compiladores automáticos de `.deb` ni repositorios APT propios. Los paquetes `.deb` firmados ya se publican en Launchpad.net (`ppa:sinfallas/stuff`) para **Ubuntu 24.04 LTS (`noble`)** y **Ubuntu 26.04 LTS (`resolute`)**, y los operadores también pueden ensamblarlos manualmente para **Debian Stable (`12`)** usando el `MANIFEST.json` de cada directorio.

## PPA Oficial en Launchpad (`ppa:sinfallas/stuff`)

- **Archivo PPA:** [launchpad.net/~sinfallas/+archive/ubuntu/stuff](https://launchpad.net/~sinfallas/+archive/ubuntu/stuff)
- **Repositorios Fuente:** [`ops-11x-target-host`](https://code.launchpad.net/~sinfallas/+git/ops-11x-target-host) · [`ops-11x-runner-host`](https://code.launchpad.net/~sinfallas/+git/ops-11x-runner-host)

```bash
sudo add-apt-repository ppa:sinfallas/stuff
sudo apt update

# Host productivo destino (declara Conflicts: gitlab-runner)
sudo apt install ops-11x-target-host
ops-11x-deploy-gate --status --json

# Host runner de compilación dedicado y aislado
sudo apt install ops-11x-runner-host
```

## Roles Incluidos

| Directorio de Payload | Rol | Conflictos | Contenidos Clave |
| :--- | :--- | :--- | :--- |
| `ops-11x-target-host/` | Host productivo destino endurecido + compuerta SSH forced-command | `gitlab-runner` | `scripts/deploy-gate` (`0755`), `files/authorized_keys.template`, `files/90-ops-11x-deploy-gate.conf`, `files/daemon.json.ops11x`, `scripts/postinst.sh`, `MANIFEST.json` |
| `ops-11x-runner-host/` | Runner aislado GitLab con Docker executor (`BuildKit` + `zstd`) | Ninguno | `files/config.toml.template`, `scripts/postinst.sh`, `MANIFEST.json` |

> **Nota de contingencia single-host:** En despliegues de servidor único, instala `ops-11x-runner-host` y despliega `ops-11x-target-host/scripts/deploy-gate` + `files/90-ops-11x-deploy-gate.conf` individualmente sin co-ubicar `ops-11x-target-host` (`Conflicts: gitlab-runner`).
