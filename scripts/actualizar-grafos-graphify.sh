#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
# Propósito: Extracción y actualización canónica e incremental de grafos semánticos AST (Graphify).
# Cumple estrictamente con Regla Cero (no-root, --read-only, --network none, respeta QA_OFFLINE=1).

set -euo pipefail

REPO_ROOT="${OPS11X_REPO_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)}"
DOCKER_BIN="${OPS11X_DOCKER_BIN:-docker}"
IMAGE_NAME="${QA_GRAPHIFY_IMAGE:-sinfallas/remote-graphify@sha256:25519c837d7a772de97928565ea9765ad3b87230a7c2d5160dc3f87e6065692c}"
QA_OFFLINE="${QA_OFFLINE:-1}"
FORCE_ALL=false
TARGET_STACK=""
_OPS11X_GRAPHIFY_LOG=""

usage() {
  echo "Uso: ./scripts/actualizar-grafos-graphify.sh [--all|--force] [stack]"
  echo "  Actualiza incrementalmente los grafos AST Graphify en Docker efímero (Regla Cero)."
}

while [ $# -gt 0 ]; do
  case "$1" in
    --all | --force)
      FORCE_ALL=true
      shift
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    -*)
      echo "❌ Error: Opción no reconocida: $1" >&2
      usage >&2
      exit 1
      ;;
    *)
      if [ -n "${TARGET_STACK}" ]; then
        echo "❌ Error: Demasiados argumentos posicionales: $1" >&2
        exit 1
      fi
      TARGET_STACK="$1"
      shift
      ;;
  esac
done

if ! command -v "${DOCKER_BIN}" >/dev/null 2>&1; then
  echo "❌ Error: Docker no está instalado o no se encuentra en el PATH." >&2
  exit 1
fi

if ! "${DOCKER_BIN}" image inspect "${IMAGE_NAME}" >/dev/null 2>&1; then
  if [ "${QA_OFFLINE}" = "1" ]; then
    echo "❌ [Graphify AST] Imagen ${IMAGE_NAME} ausente en caché local (QA_OFFLINE=1 prohíbe docker pull)." >&2
    exit 1
  fi
  "${DOCKER_BIN}" pull -q "${IMAGE_NAME}" >/dev/null
fi

extract_graph_in_dir() {
  local target_dir="$1"
  _OPS11X_GRAPHIFY_LOG="$(mktemp "${TMPDIR:-/tmp}/graphify_ast.XXXXXX.log")"
  trap '[ -z "${_OPS11X_GRAPHIFY_LOG:-}" ] || rm -f -- "${_OPS11X_GRAPHIFY_LOG}"; _OPS11X_GRAPHIFY_LOG=""' RETURN EXIT INT TERM
  if ! "${DOCKER_BIN}" run --rm --restart=no --network none --read-only \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m \
    --cap-drop=ALL --security-opt=no-new-privileges:true \
    -u "$(id -u):$(id -g)" \
    -e HOME=/tmp \
    -e OLLAMA_BASE_URL="" \
    -v "${target_dir}:/app" \
    -w /app \
    "${IMAGE_NAME}" \
    sh -c "graphify extract . --code-only --allow-dedup-shrink && graphify cluster-only ." >"${_OPS11X_GRAPHIFY_LOG}" 2>&1; then
    echo "❌ [Graphify AST] Error al extraer el grafo en '${target_dir}':" >&2
    cat "${_OPS11X_GRAPHIFY_LOG}" >&2
    return 1
  fi
  "${DOCKER_BIN}" run --rm --restart=no --network none --read-only \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=32m \
    --cap-drop=ALL --security-opt=no-new-privileges:true \
    -u "$(id -u):$(id -g)" \
    -e HOME=/tmp \
    -v "${target_dir}:/work" \
    "${IMAGE_NAME}" \
    sh -c "rm -rf /work/graphify-out/cache /work/graphify-out/20* /work/graphify-out/.graphify_* /work/graphify-out/.cloud-cta-shown 2>/dev/null || true" >/dev/null 2>&1 || true
}

stack_needs_update() {
  local target_dir="$1"
  local rel_name="$2"
  local graph_file="${target_dir}/graphify-out/graph.json"

  if [ "${FORCE_ALL}" = true ] || [ ! -f "${graph_file}" ]; then
    return 0
  fi

  local newer_files
  newer_files=$(find "${target_dir}" -maxdepth 7 \
    \( -name node_modules -o -name .git -o -name dist -o -name coverage -o -name graphify-out -o -name .venv -o -name vendor \) -prune \
    -o -type f \( -name '*.ts' -o -name '*.js' -o -name '*.mjs' -o -name '*.py' -o -name '*.sh' \) \
    -newer "${graph_file}" -print -quit 2>/dev/null || true)
  if [ -n "${newer_files}" ]; then
    return 0
  fi

  if command -v git >/dev/null 2>&1 && [ -e "${REPO_ROOT}/.git" ]; then
    local git_code_changes
    git_code_changes=$(git -c core.quotePath=false -C "${REPO_ROOT}" status --porcelain --untracked-files=all "${rel_name}" 2>/dev/null |
      grep -vE '(\.md$|(^|[ /])(graphify-out|node_modules|dist|coverage|\.venv|vendor)/)' || true)
    if [ -n "${git_code_changes}" ]; then
      return 0
    fi
  fi

  local report_file="${target_dir}/graphify-out/GRAPH_REPORT.md"
  if [ -f "${report_file}" ] && command -v git >/dev/null 2>&1 && [ -e "${REPO_ROOT}/.git" ]; then
    local built_sha head_sha
    built_sha=$(sed -n 's/^- Built from commit: [^0-9a-f]*\([0-9a-f][0-9a-f]*\).*$/\1/p' "${report_file}" | head -n 1)
    head_sha=$(git -C "${REPO_ROOT}" rev-parse HEAD 2>/dev/null || true)
    if [ -n "${built_sha}" ] && [ -n "${head_sha}" ] && [[ "${head_sha}" != "${built_sha}"* ]]; then
      return 0
    fi
  fi

  return 1
}

if [ -n "${TARGET_STACK}" ]; then
  case "${TARGET_STACK}" in
    /* | .. | ../* | */../* | */..)
      echo "❌ Error: TARGET_STACK inválido o fuera de REPO_ROOT: ${TARGET_STACK}" >&2
      exit 1
      ;;
  esac
  if [ ! -d "${REPO_ROOT}/${TARGET_STACK}" ]; then
    echo "❌ Error: Directorio de stack inexistente: ${TARGET_STACK}" >&2
    exit 1
  fi
  RESOLVED_STACK="$(cd "${REPO_ROOT}/${TARGET_STACK}" 2>/dev/null && pwd -P)" || {
    echo "❌ Error: No se pudo resolver TARGET_STACK: ${TARGET_STACK}" >&2
    exit 1
  }
  case "${RESOLVED_STACK}" in
    "${REPO_ROOT}" | "${REPO_ROOT}/"*) ;;
    *)
      echo "❌ Error: Ruta TARGET_STACK escapa de REPO_ROOT: ${TARGET_STACK}" >&2
      exit 1
      ;;
  esac
  extract_graph_in_dir "${RESOLVED_STACK}"
  echo "✔ [Graphify AST] Grafo semántico actualizado para '${TARGET_STACK}' -> ${TARGET_STACK}/graphify-out/graph.json."
  exit 0
fi

is_active_code_stack() {
  local dir="$1"
  [ -d "${dir}" ] || return 1
  if [ -f "${dir}/package.json" ] || [ -f "${dir}/pyproject.toml" ] || [ -d "${dir}/src" ]; then
    return 0
  fi
  return 1
}

STACKS=()
if is_active_code_stack "${REPO_ROOT}/mcp-server"; then
  STACKS+=("mcp-server")
fi

UPDATED=()
SKIPPED=()

if [ -d "${REPO_ROOT}/scripts" ] || [ -d "${REPO_ROOT}/engine" ] || [ ${#STACKS[@]} -eq 0 ]; then
  if stack_needs_update "${REPO_ROOT}" "."; then
    extract_graph_in_dir "${REPO_ROOT}"
    UPDATED+=("root")
  else
    SKIPPED+=("root")
  fi
fi

for s in "${STACKS[@]}"; do
  if stack_needs_update "${REPO_ROOT}/${s}" "${s}"; then
    extract_graph_in_dir "${REPO_ROOT}/${s}"
    UPDATED+=("${s}")
  else
    SKIPPED+=("${s}")
  fi
done

echo "✔ [Graphify AST] Actualizados: ${#UPDATED[@]} (${UPDATED[*]:-ninguno}) | Omitidos sin cambios de código: ${#SKIPPED[@]} (${SKIPPED[*]:-ninguno})."
