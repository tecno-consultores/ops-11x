<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Payloads `.deb` Manuales para Launchpad.net — `ops-11x`

> 🌐 **Idioma:** [🇬🇧 Read in English (Canonical)](README.md) · **Español (Espejo 1:1)**

`ops-11x` entrega scripts verificados, archivos de configuración endurecidos, tablas de permisos y declaraciones de dependencias (`MANIFEST.json`, simétricos `2.1.2-2` con rutas DEP17 `/usr/lib/systemd/system/`) bajo `packaging/deb-payloads/` sin distribuir compiladores automáticos de `.deb` ni repositorios APT propios. Los paquetes `.deb` firmados se publican en Launchpad.net (`ppa:sinfallas/stuff`) para **Ubuntu 24.04 LTS (`noble`)** y **Ubuntu 26.04 LTS (`resolute`)**, y los operadores también pueden ensamblarlos manualmente para **Debian Stable (`12`)** usando el `MANIFEST.json` de cada directorio.

## PPA Oficial en Launchpad (`ppa:sinfallas/stuff`, DEB822 Nativo — Cero `software-properties-common`)

- **Archivo PPA:** [launchpad.net/~sinfallas/+archive/ubuntu/stuff](https://launchpad.net/~sinfallas/+archive/ubuntu/stuff)
- **Repositorios Fuente:** [`ops-11x-target-host`](https://code.launchpad.net/~sinfallas/+git/ops-11x-target-host) · [`ops-11x-runner-host`](https://code.launchpad.net/~sinfallas/+git/ops-11x-runner-host)

```bash
# Bootstrap DEB822 nativo (cero software-properties-common, cero gnupg)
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

# Host productivo destino (declara Conflicts: gitlab-runner)
sudo myapt install --update midocker ops-11x-target-host
ops-11x-deploy-gate --status --json

# Hub Runner LAN 1-LXC dedicado (GitLab Docker glrt-... + GitHub Actions)
sudo myapt install --update midocker ops-11x-runner-host
```

## Roles Incluidos

| Directorio de Payload | Rol | Conflictos | Contenidos Clave (`2.1.2-2`) |
| :--- | :--- | :--- | :--- |
| `ops-11x-target-host/` | Host productivo destino endurecido + compuerta SSH forced-command (`deploy\|rollback\|deploy-zstd`, Cosign fail-closed) + `sudoers` mínimo privilegio + línea base CIS | `gitlab-runner` | `scripts/deploy-gate`, `scripts/deploy-gate-exec`, `scripts/ops-11x-host-init` (`/etc/ops-11x/apps.d/<slug>.env`), `scripts/ops-11x-restic-backup`, `files/90-ops-11x-deploy-gate.sudoers`, `files/10-ops-11x-cis.conf`, `files/90-ops-11x-deploy-gate.conf`, `files/99-ops-11x-cis.conf`, `files/daemon.json.ops11x`, `files/single-host-runner.compose.yml.template`, `files/ops-11x-restic-backup.{service,timer}`, `files/ops-11x.tmpfiles.conf`, `scripts/postinst.sh`, `MANIFEST.json` |
| `ops-11x-runner-host/` | Hub Runner LAN 1-LXC dual-forge (solo HTTPS `443` saliente, cero `docker.sock`) | `ops-11x-target-host` | `files/config.toml.template` (`CI_SERVER_TOKEN`, `disable_entrypoint_overwrite`), `files/github-runner.compose.yml.template` (`myoung34/github-runner` pineado), `files/ops-11x-github-runner.service`, `scripts/ops-11x-runner-register`, `scripts/postinst.sh`, `MANIFEST.json` |

> **Nota de contingencia single-host NAT:** Mantén instalado `ops-11x-target-host` (`Conflicts: gitlab-runner`) y ejecuta `ops-11x-host-init init-app --emit-runner-fallback` para desplegar un runner contenedorizado aislado que invoque `ops-deploy@host-gateway` vía `ops-11x-deploy-gate` sin instalar el `.deb` de `gitlab-runner`.
