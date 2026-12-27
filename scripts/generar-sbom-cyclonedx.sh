#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
# Propósito: Generación de SBOM / CBOM en formato CycloneDX JSON (ECMA-424)
# y cumplimiento con DISA ASD STIG V6R5 (APSC-DV-001430 / APSC-DV-003140).
# Ejecución 100% en contenedor efímero Trivy (Regla Cero: --read-only, --cap-drop=ALL, QA_OFFLINE=1).

set -euo pipefail

if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
  echo "Uso: ./scripts/generar-sbom-cyclonedx.sh [archivo_salida_relativo]"
  echo "  Por defecto genera sbom.cyclonedx.json en la raíz del repositorio."
  exit 0
fi

REPO_ROOT="${OPS11X_REPO_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
DOCKER_BIN="${OPS11X_DOCKER_BIN:-docker}"
QA_OFFLINE="${QA_OFFLINE:-1}"

if [ $# -gt 1 ]; then
  echo "ERROR: Demasiados argumentos (uso: ./scripts/generar-sbom-cyclonedx.sh [archivo_salida_relativo])." >&2
  exit 1
fi
if [ $# -eq 1 ]; then
  case "$1" in
    -*)
      echo "ERROR: Opción no reconocida en generar-sbom-cyclonedx.sh: $1" >&2
      exit 1
      ;;
  esac
  OUTPUT_FILE="$1"
else
  OUTPUT_FILE="sbom.cyclonedx.json"
fi

if [[ "${OUTPUT_FILE}" == /* ]] || [[ "${OUTPUT_FILE}" == *".."* ]] || [ -z "${OUTPUT_FILE}" ]; then
  echo "ERROR: La ruta de salida debe ser relativa dentro del repositorio (recibido: '${OUTPUT_FILE}')." >&2
  exit 1
fi

REPO_ROOT_REAL="$(cd "${REPO_ROOT}" && pwd -P)"
ABS_OUTPUT_REAL="$(realpath -m "${REPO_ROOT_REAL}/${OUTPUT_FILE}")"
if [ "${ABS_OUTPUT_REAL#"${REPO_ROOT_REAL}/"}" = "${ABS_OUTPUT_REAL}" ]; then
  echo "ERROR: La ruta de salida escapa del repositorio vía enlace simbólico (recibido: '${OUTPUT_FILE}')." >&2
  exit 1
fi
mkdir -p "$(dirname "${ABS_OUTPUT_REAL}")"

TRIVY_IMAGE="${QA_TRIVY_IMAGE:-aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36}"
TRIVY_CACHE_HOST_DIR="${QA11X_TRIVY_CACHE_DIR:-${XDG_CACHE_HOME:-${HOME:-/tmp}/.cache}/qa-11x-trivy}"
mkdir -p "${TRIVY_CACHE_HOST_DIR}" 2>/dev/null || {
  TRIVY_CACHE_HOST_DIR="${TMPDIR:-/tmp}/.qa11x_trivy_cache_$(id -u)"
  mkdir -p "${TRIVY_CACHE_HOST_DIR}"
}
TRIVY_SKIP_DIRS="node_modules,.git,dist,target,graphify-out,vendor,.venv"
TRIVY_CONFIG_ARGS=(--skip-dirs "${TRIVY_SKIP_DIRS}")
if [ -f "${REPO_ROOT}/.trivy.yaml" ]; then
  TRIVY_CONFIG_ARGS=(--config /workspace/.trivy.yaml)
fi

DOCKER_NET_FLAGS=()
TRIVY_OFFLINE_FLAGS=()
if [ "${QA_OFFLINE}" = "1" ]; then
  DOCKER_NET_FLAGS=(--network none)
  TRIVY_OFFLINE_FLAGS=(--skip-db-update --skip-java-db-update --offline-scan)
fi

OUTPUT_DIR_ABS="$(cd "$(dirname "${REPO_ROOT_REAL}/${OUTPUT_FILE}")" && pwd -P)"
OUTPUT_BASENAME="$(basename "${OUTPUT_FILE}")"
"${DOCKER_BIN}" run --rm --restart=no \
  ${DOCKER_NET_FLAGS[@]+"${DOCKER_NET_FLAGS[@]}"} \
  --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev,size=256m \
  --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  -u "$(id -u):$(id -g)" \
  -e HOME=/tmp \
  -e TRIVY_CACHE_DIR=/tmp/trivy-cache \
  -v "${TRIVY_CACHE_HOST_DIR}:/tmp/trivy-cache" \
  -v "${REPO_ROOT}:/workspace:ro" \
  -v "${OUTPUT_DIR_ABS}:/out:rw" \
  -w /workspace \
  "${TRIVY_IMAGE}" fs \
  --quiet \
  "${TRIVY_CONFIG_ARGS[@]}" \
  ${TRIVY_OFFLINE_FLAGS[@]+"${TRIVY_OFFLINE_FLAGS[@]}"} \
  --format cyclonedx \
  --output "/out/${OUTPUT_BASENAME}" \
  /workspace

ABS_OUTPUT="${OUTPUT_DIR_ABS}/${OUTPUT_BASENAME}"
PY_IMAGE_NAME="${QA_PYTHON_IMAGE:-sinfallas/base-python-uv:3.15@sha256:b7b2fe03853e3e26229d3f61bb0a92ccfae3251b450eb402cd5f9c57e0e530f7}"
# shellcheck disable=SC2016
SIDECAR_PY='import hashlib,hmac,os,pathlib;t=pathlib.Path("/out")/os.environ["SBOM_OUTPUT_FILE"];d=t.read_bytes();s=t.with_name(t.name+".sha256");s.write_text(f"{hashlib.sha256(d).hexdigest()}  {t.name}\n",encoding="utf-8");os.chmod(s,0o600);k=os.environ.get("QA11X_ATTESTATION_KEY","");h=t.with_name(t.name+".hmac");k and (h.write_text(f"hmac-sha256:{hmac.new(k.encode(),d,hashlib.sha256).hexdigest()}  {t.name}\n",encoding="utf-8"),os.chmod(h,0o600))'
if [ -f "${ABS_OUTPUT}" ]; then
  DOCKER_ENV_ARGS=()
  if [ -n "${QA11X_ATTESTATION_KEY:-}" ]; then
    export QA11X_ATTESTATION_KEY
    DOCKER_ENV_ARGS+=(-e QA11X_ATTESTATION_KEY)
  fi
  "${DOCKER_BIN}" run --rm --network none --restart=no --read-only \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=32m \
    --cap-drop=ALL \
    --security-opt=no-new-privileges:true \
    -u "$(id -u):$(id -g)" \
    -e HOME=/tmp \
    -e PYTHONDONTWRITEBYTECODE=1 \
    -e SBOM_OUTPUT_FILE="${OUTPUT_BASENAME}" \
    ${DOCKER_ENV_ARGS[@]+"${DOCKER_ENV_ARGS[@]}"} \
    -v "${OUTPUT_DIR_ABS}:/out:rw" \
    -w /out \
    "${PY_IMAGE_NAME}" \
    python3 -c "${SIDECAR_PY}"
fi

echo "✔ [SBOM CycloneDX] Generado exitosamente en: ${OUTPUT_FILE}"
