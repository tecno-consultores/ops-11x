<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# `observability-lite/` — Stack Día-2 Endurecido (`< 1 GB RAM`, Cero `docker.sock`)

> 🌐 **Idioma:** [🇬🇧 Read in English (Canonical)](README.md) · **Español (Espejo 1:1)**

`blueprints/observability-lite/` entrega métricas completas, logs, seguimiento de errores compatible con Sentry, IPS colaborativo y telemetría ligera de hosts dentro de un único **Proxmox LXC / VPS pequeño bajo `1 GB RAM`** (`928 MiB` de suma declarada `mem_limit <= 1024 MiB`), construido 100% con componentes open-source MIT / Apache-2.0.

## Presupuesto de Memoria (`928 MiB <= 1024 MiB`)

| Servicio | Licencia | `mem_limit` | Rol y Endurecimiento |
| :--- | :---: | :---: | :--- |
| `victoriametrics` | Apache-2.0 | `128m` | TSDB compatible con Prometheus recolectando `/metrics` sobre `obs_internal` (`127.0.0.1:8428`) |
| `victorialogs` | Apache-2.0 | `128m` | Ingesta estructurada JSON/syslog (`127.0.0.1:9428`) |
| `glitchtip` | MIT | `384m` | Seguimiento de errores compatible con SDK Sentry respaldado por PostgreSQL (`CACHE_URL=locmem://`, **cero Redis**) |
| `crowdsec` | MIT | `192m` | IPS colaborativo leyendo estrictamente logs `:ro` (`crowdsec-acquis.yaml`, **cero `/var/run/docker.sock`**) |
| `beszel-hub` | MIT | `96m` | Hub ligero de telemetría de hosts vía llaves SSH dedicadas (`127.0.0.1:8090`) |
| **Total** | **MIT / Apache-2.0** | **`928 MiB`** | **Estrictamente debajo de `1024 MiB` (`OPS-OBS-002` exigido)** |

## Instrumentación de Aplicaciones

### 1. Seguimiento de Errores (`GlitchTip` vía SDKs Sentry estándar)

Apunta cualquier aplicación (`Python`, `Node.js`, `Go`, `Angular`, `Flutter`) al endpoint de GlitchTip detrás de tu proxy inverso usando `SENTRY_DSN` estándar:

```bash
export SENTRY_DSN="https://<public-key>@errors.<client-domain>/1"
```

Inyecta `GLITCHTIP_DATABASE_URL` y `GLITCHTIP_SECRET_KEY` en tiempo de ejecución desde archivos `0600` en `/etc/ops-11x/secrets/` descifrados con `SOPS + age` — nunca guardes secretos en texto plano en Git (`OPS-ZERO-CLEARTEXT-SECRETS-01`).

### 2. Recolección de Métricas (`VictoriaMetrics` `/metrics`)

1. Copia `prometheus-scrape.yml.template` a `prometheus-scrape.yml` en el host de observabilidad y configura los objetivos internos en `obs_internal` (`traefik.obs_internal:8082` y los endpoints `/metrics` de tus apps).
2. Mantén todos los puertos UI/API de observabilidad ligados estrictamente a `127.0.0.1` (detrás de Traefik/Nginx con TLS + cabeceras OSHP o accesibles por WireGuard/túnel SSH). Escuchar en `0.0.0.0` falla `OPS-OBS-003`.

### 3. Adquisición de Logs Solo Lectura en CrowdSec (`OPS-RULE-ZERO`)

`crowdsec` monta **únicamente** los directorios padre de logs en modo solo lectura (`/var/log/traefik:/var/log/host-traefik:ro` y `/var/log/ops-11x-auth:/var/log/host-auth:ro`) para tolerar rotación `logrotate`. Montar `/var/run/docker.sock` (incluso `:ro`) o configurar `source: docker` en `crowdsec-acquis.yaml` está explícitamente prohibido y bloqueado por `OPS-OBS-001`.

### 4. Sondeo `/health` en Loopback para Servicios `FROM scratch` (Delta `REQ-087`)

`victoriametrics` (`v1.114.0`) y `victorialogs` (`v1.19.0-victorialogs`) son binarios endurecidos `FROM scratch` (sin `/bin/sh` ni `wget`), por lo que se omiten los `healthcheck:` `CMD-SHELL` para mantener superficie mínima mientras `glitchtip`, `crowdsec` y `beszel-hub` conservan sus bloques `healthcheck:` nativos. Verifica salud desde el host vía loopback:

```bash
curl -fsS http://127.0.0.1:8428/health && curl -fsS http://127.0.0.1:9428/health
```
