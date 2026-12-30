<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# `compose-prod/` — Blueprint Endurecido de Docker Compose Productivo (`REQ-010`, `REQ-114`)

> 🌐 **Idioma:** [🇬🇧 Read in English (Canonical)](README.md) · **Español (Espejo 1:1)**

`blueprints/compose-prod/` provee la plantilla de referencia de Docker Compose productivo exigiendo `OPS-ZERO-EXPOSURE-01`, `OPS-ZERO-CLEARTEXT-SECRETS-01`, contenedores non-root de solo lectura y fijación inmutable de imágenes `@sha256:`.

## Plantillas Incluidas

- `docker-compose.prod.template.yml` — Servicios non-root `app` (`1001:1001`), `postgres17` (`999:999`) y `keydb` (`999:999`) con `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, healthchecks fail-closed y red de datos `internal: true` (`ops11x_data_internal`).
- `keydb-users.acl.template` — ACL de mínimo privilegio para KeyDB (`user default off`, usuarios dedicados `app_worker` y `healthcheck` con hashes SHA-256 `#<64-hex>`).

## Requisitos Previos en el Host

1. Pre-crea los directorios de datos non-root y archivos de secretos `0400` (descifrados desde `SOPS + age` fuera de Git) antes de iniciar el stack:
   ```bash
   install -d -o 999 -g 999 -m 0700 /var/lib/ops-11x/pgdata
   install -o 999 -g 999 -m 0400 /ruta/a/pg_pass /etc/ops-11x/secrets/pg_pass
   install -o 999 -g 999 -m 0400 /ruta/a/users.acl /etc/ops-11x/secrets/users.acl
   install -o 999 -g 999 -m 0400 /ruta/a/keydb_health_pass /etc/ops-11x/secrets/keydb_health_pass
   docker network create ops11x_edge
   ```
2. Provee `OPS11X_APP_IMAGE_REPO`, `OPS11X_IMAGE_DIGEST` inmutable (`sha256:<64-hex>`) y las rutas de secretos mediante `/etc/ops-11x/apps.d/<slug>.env` gestionado por `ops-11x-host-init` y `ops-11x-deploy-gate`.
