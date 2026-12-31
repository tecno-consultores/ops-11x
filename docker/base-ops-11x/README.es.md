<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Imagen de Herramientas `sinfallas/base-ops-11x`

> 🌐 **Idioma:** [🇬🇧 Read in English (Canonical)](README.md) · **Español (Espejo 1:1)**

Dockerfile multi-etapa non-root endurecido que ensambla la caja de herramientas aligerada `v2.1.0` de `ops-11x` (cero Ansible/Semaphore):

- **CLIs estáticos Go/Rust (11):** `opentofu`, `tflint`, `sops`, `age`, `conftest`, `trivy`, `restic`, `cosign`, `squawk`, `gitleaks` (MIT), `greenmask` (Apache-2.0)
- **Paquetes OS de Runtime (vía Debian APT):** `zstd`, `openssh-client` (más `ca-certificates`)
- **Virtualenv Python mínimo (1):** CLI/motor `ops-11x` embebido directamente en `PATH` (`uv sync --frozen`, cero `ansible-core`/`ansible-lint`/colecciones)
- **Perfil de Seguridad:** Imagen base fijada por `@sha256:`, `UID/GID 10001`, `HOME=/tmp`, cero secretos, compatible con `--read-only --cap-drop=ALL --security-opt=no-new-privileges:true --network none`.

## Uso

Activa el perfil opcional en `docker-compose.qa.yml` una vez que `sinfallas/base-ops-11x` esté descargada o construida localmente:

```bash
docker compose --profile ops-tools -f docker-compose.qa.yml run --rm -T qa-ops-tools -c 'cat /opt/ops11x/tool-versions.json'
```

## Laboratorio Offline de Imagen (`make qa-lab-image`)

Verifica el contrato de la imagen offline (`--network none`, non-root `UID != 0`, `0` `/var/run/docker.sock`, `Trivy` `0` HIGH/CRITICAL y los `13` binarios embebidos incluyendo `ops-11x`):

```bash
make qa-lab-image
# O con salida JSON determinista para agentes IA:
./scripts/run-image-lab.sh --image sinfallas/base-ops-11x:2.1.1 --json
```

## Compilación y Validación Multi-Arch (`linux/amd64`, `linux/arm64`)

Compila y valida localmente los layouts OCI de `linux/amd64` y `linux/arm64` mediante un builder efímero BuildKit `docker-container` (`buildkit-qemu-aarch64` integrado, cero contenedores privilegiados `binfmt_misc` en el host), escaneos Trivy por arquitectura (`0` CVEs HIGH/CRITICAL corregibles en OS/Python) y sondas locales de runtime sin publicar:

```bash
make build-base-image
# O añade --push explícitamente tras validar para publicar el manifiesto multi-arch:
./scripts/build-base-ops-11x.sh --push
```
