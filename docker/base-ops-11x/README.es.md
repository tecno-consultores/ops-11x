<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Imagen de Herramientas `sinfallas/base-ops-11x`

> 🌐 **Idioma:** [🇬🇧 Read in English (Canonical)](README.md) · **Español (Espejo 1:1)**

Dockerfile multi-etapa non-root endurecido que ensambla la caja de herramientas fijada 2026 de `ops-11x`:

- **CLIs estáticos Go/Rust:** `opentofu`, `tflint`, `sops`, `age`, `conftest`, `trivy`, `restic`, `zstd`, `cosign`, `squawk`, `gitleaks` (MIT), `greenmask` (Apache-2.0)
- **Virtualenv Python mínimo:** `ansible-core`, `ansible-lint`, `ops-11x` (CLI/motor `ops-11x` embebido en `PATH`, más colecciones pre-instaladas `community.general` y `community.docker`)
- **Perfil de Seguridad:** Imagen base fijada por `@sha256:`, `UID/GID 10001`, `HOME=/tmp`, cero secretos, compatible con `--read-only --cap-drop=ALL --security-opt=no-new-privileges:true --network none`.

## Uso

Activa el perfil opcional en `docker-compose.qa.yml` una vez que `sinfallas/base-ops-11x` esté descargada o construida localmente:

```bash
docker compose --profile ops-tools -f docker-compose.qa.yml run --rm -T qa-ops-tools -c 'cat /opt/ops11x/tool-versions.json'
```

## Laboratorio Offline de Imagen (`make qa-lab-image`)

Verifica el contrato de la imagen offline (`--network none`, non-root `UID != 0`, `0` `/var/run/docker.sock`, `Trivy` `0` HIGH/CRITICAL y los `15` binarios embebidos incluyendo `ops-11x`):

```bash
make qa-lab-image
# O con salida JSON determinista para agentes IA:
./scripts/run-image-lab.sh --image sinfallas/base-ops-11x:1.0.2 --json
```
