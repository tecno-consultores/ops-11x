<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# `sinfallas/base-ops-11x` Tool Image

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](README.es.md)

Hardened non-root multi-stage Dockerfile assembling the slimmed `ops-11x` `v2.1.0` toolset (zero Ansible/Semaphore):

- **Static Go/Rust CLIs (11):** `opentofu`, `tflint`, `sops`, `age`, `conftest`, `trivy`, `restic`, `cosign`, `squawk`, `gitleaks` (MIT), `greenmask` (Apache-2.0)
- **Runtime OS Packages (via Debian APT):** `zstd`, `openssh-client` (plus `ca-certificates`)
- **Minimal Python Virtualenv (1):** `ops-11x` CLI/engine embedded directly in `PATH` (`uv sync --frozen`, zero `ansible-core`/`ansible-lint`/collections)
- **Security Profile:** Pinned `@sha256:` base image, `UID/GID 10001`, `HOME=/tmp`, zero secrets, compatible with `--read-only --cap-drop=ALL --security-opt=no-new-privileges:true --network none`.

## Usage

Activate the optional profile in `docker-compose.qa.yml` once `sinfallas/base-ops-11x` is pulled or built locally:

```bash
docker compose --profile ops-tools -f docker-compose.qa.yml run --rm -T qa-ops-tools -c 'cat /opt/ops11x/tool-versions.json'
```

## Offline Image Lab (`make qa-lab-image`)

Verify the image contract offline (`--network none`, non-root `UID != 0`, `0` `/var/run/docker.sock`, `Trivy` `0` HIGH/CRITICAL, and all `13` embedded binaries including `ops-11x`):

```bash
make qa-lab-image
# Or with deterministic JSON output for AI agents:
./scripts/run-image-lab.sh --image sinfallas/base-ops-11x:2.1.0 --json
```
