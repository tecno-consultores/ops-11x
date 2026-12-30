<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# `compose-prod/` — Hardened Production Docker Compose Blueprint (`REQ-010`, `REQ-114`)

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](README.es.md)

`blueprints/compose-prod/` provides the reference production Compose template enforcing `OPS-ZERO-EXPOSURE-01`, `OPS-ZERO-CLEARTEXT-SECRETS-01`, non-root read-only containers, and immutable `@sha256:` image pinning.

## Included Templates

- `docker-compose.prod.template.yml` — Non-root `app` (`1001:1001`), `postgres17` (`999:999`), and `keydb` (`999:999`) with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, fail-closed healthchecks, and an `internal: true` datastore network (`ops11x_data_internal`).
- `keydb-users.acl.template` — Least-privilege KeyDB ACL (`user default off`, dedicated `app_worker` and `healthcheck` users using SHA-256 `#<64-hex>` hashes).

## Host Pre-Boot Requirements

1. Pre-create host-owned non-root data directories and `0400` secret files (decrypted from `SOPS + age` outside Git) before starting the stack:
   ```bash
   install -d -o 999 -g 999 -m 0700 /var/lib/ops-11x/pgdata
   install -o 999 -g 999 -m 0400 /path/to/pg_pass /etc/ops-11x/secrets/pg_pass
   install -o 999 -g 999 -m 0400 /path/to/users.acl /etc/ops-11x/secrets/users.acl
   install -o 999 -g 999 -m 0400 /path/to/keydb_health_pass /etc/ops-11x/secrets/keydb_health_pass
   docker network create ops11x_edge
   ```
2. Supply `OPS11X_APP_IMAGE_REPO`, immutable `OPS11X_IMAGE_DIGEST` (`sha256:<64-hex>`), and secret file paths via `/etc/ops-11x/apps.d/<slug>.env` managed by `ops-11x-host-init` and `ops-11x-deploy-gate`.
