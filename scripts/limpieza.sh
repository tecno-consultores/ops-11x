#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
# Propósito: Script universal de limpieza y saneamiento de espacio de trabajo (Estándar QA 11X / REQ-118).
# 100% Rule Zero no-root (cero contenedores Alpine privilegiados/root; compose down acotado a docker-compose.qa.yml).

export LC_ALL=C
set -Eeuo pipefail
shopt -s inherit_errexit

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="${OPS11X_REPO_ROOT:-$(cd "${SCRIPT_DIR}/.." && pwd)}"
DOCKER_BIN="${OPS11X_DOCKER_BIN:-docker}"
cd "${REPO_ROOT}"

QUIET=false
INCLUDE_REPORTS=false
DEEP_CLEAN=false
DOCKER_PRUNE=false
PRUNE_YES=false
for arg in "$@"; do
  case "${arg}" in
    -h | --help)
      echo "Uso: ./scripts/limpieza.sh [-q|--quiet] [--include-reports] [--deep] [--docker-prune] [-y|--yes]"
      echo "  Limpia cachés técnicas (Nivel 1), reportes humanos con --include-reports (Nivel 2) y estado persistente con --deep (Nivel 3)."
      exit 0
      ;;
    -q | --quiet) QUIET=true ;;
    --include-reports) INCLUDE_REPORTS=true ;;
    --deep)
      DEEP_CLEAN=true
      INCLUDE_REPORTS=true
      ;;
    --docker-prune) DOCKER_PRUNE=true ;;
    --yes | -y) PRUNE_YES=true ;;
    *)
      echo "❌ ERROR: Opción no reconocida en limpieza.sh: ${arg}" >&2
      exit 1
      ;;
  esac
done

if [ "${DOCKER_PRUNE}" = true ]; then
  if [ "${PRUNE_YES}" != true ]; then
    echo "❌ [Clean 11X] --docker-prune rechazado: añade --yes para confirmar la poda Docker acotada al proyecto." >&2
    exit 1
  fi
  DEEP_CLEAN=true
  INCLUDE_REPORTS=true
fi

clean_scope_dir() {
  local dir="$1"
  local preserve_dist="${2:-false}"

  # Nivel 1: cachés técnicas efímeras (seguras para purgar sin perder logs ni reportes humanos)
  rm -f \
    "${dir}/.coverage" "${dir}"/.coverage.* \
    "${dir}/.task_scratchpad.md" "${dir}"/.agents/*.scratchpad.md \
    "${dir}"/.agents/.cache/.session_checkpoint.*.tmp "${dir}"/.agents/.active_task.*.tmp \
    "${dir}"/*.tsbuildinfo 2>/dev/null || true

  rm -rf \
    "${dir}/.pnpm-store" "${dir}/.turbo" "${dir}/.pytest_cache" "${dir}/.mypy_cache" "${dir}/.ruff_cache" \
    "${dir}/.hypothesis" "${dir}/.tox" "${dir}/.nox" "${dir}/.uv" "${dir}/.eggs" \
    "${dir}/.bats-battery" "${dir}/mutants" "${dir}/.mutmut-cache" "${dir}/.trivycache" \
    "${dir}/.agents/tmp" "${dir}/.agents/.cache/tmp" "${dir}/.nyc_output" "${dir}/.eslintcache" 2>/dev/null || true

  # Nivel 2: logs y reportes legibles por humanos (preservados por defecto; solo con --include-reports o --deep)
  if [ "${INCLUDE_REPORTS}" = true ]; then
    rm -f \
      "${dir}/coverage.xml" "${dir}/junit.xml" \
      "${dir}"/trivy-results* "${dir}/sbom.cyclonedx.json" "${dir}/sbom.cyclonedx.json.sha256" "${dir}/sbom.cyclonedx.json.hmac" \
      "${dir}/mutmut-stats.json" "${dir}"/mutmut-*.json \
      "${dir}/qa-11x-last-failure.json" "${dir}"/*.log 2>/dev/null || true

    rm -rf \
      "${dir}/htmlcov" "${dir}/coverage_report" "${dir}/coverage" \
      "${dir}/.agents/artifacts" "${dir}/reports" 2>/dev/null || true
  fi

  if [ "${DEEP_CLEAN}" = true ] && [ "${preserve_dist}" != "true" ]; then
    rm -rf "${dir}/dist" 2>/dev/null || true
  fi

  if [ -d "${dir}/graphify-out" ]; then
    find "${dir}/graphify-out" -mindepth 1 -maxdepth 1 \
      ! -name 'GRAPH_REPORT.md' ! -name 'graph.html' ! -name 'graph.json' ! -name 'manifest.json' \
      -exec rm -rf {} + 2>/dev/null || true
  fi
}

# 1. Detener contenedores efímeros acotados estrictamente a docker-compose.qa.yml (nunca blueprints/)
if command -v "${DOCKER_BIN}" >/dev/null 2>&1; then
  compose_down_flags=(--remove-orphans)
  if [ "${DEEP_CLEAN}" = true ]; then
    compose_down_flags+=(-v)
  fi
  if [ -f "${REPO_ROOT}/docker-compose.qa.yml" ]; then
    "${DOCKER_BIN}" compose --project-directory "${REPO_ROOT}" --profile "*" -f "${REPO_ROOT}/docker-compose.qa.yml" down "${compose_down_flags[@]}" >/dev/null 2>&1 ||
      "${DOCKER_BIN}" compose --project-directory "${REPO_ROOT}" -f "${REPO_ROOT}/docker-compose.qa.yml" down "${compose_down_flags[@]}" >/dev/null 2>&1 ||
      true
  fi

  mapfile -t cleanup_cids < <("${DOCKER_BIN}" ps -aq --filter status=restarting --filter status=exited --filter status=created --filter status=dead 2>/dev/null || true)
  for cid in "${cleanup_cids[@]}"; do
    [ -n "${cid}" ] || continue
    meta="$("${DOCKER_BIN}" inspect --format '{{index .Config.Labels "com.docker.compose.project.working_dir"}}|{{index .Config.Labels "com.docker.compose.project"}}|{{.State.Status}}' "${cid}" 2>/dev/null || true)"
    IFS='|' read -r wdir proj cstatus <<EOF
${meta}
EOF
    case "${wdir}" in
      "" | "<no value>") continue ;;
      "${REPO_ROOT}" | "${REPO_ROOT}/"* | /tmp/qa-11x-* | "${TMPDIR:-/tmp}/qa-11x-"* | /tmp/qa11x-* | "${TMPDIR:-/tmp}/qa11x-"*)
        if [ "${cstatus}" = "restarting" ]; then
          "${DOCKER_BIN}" update --restart=no "${cid}" >/dev/null 2>&1 || true
        fi
        "${DOCKER_BIN}" rm -fv "${cid}" >/dev/null 2>&1 || true
        if [ -n "${proj}" ] && [ "${proj}" != "<no value>" ]; then
          "${DOCKER_BIN}" network rm "${proj}_default" >/dev/null 2>&1 || true
          mapfile -t proj_nets < <("${DOCKER_BIN}" network ls -q --filter "label=com.docker.compose.project=${proj}" 2>/dev/null || true)
          for net_id in "${proj_nets[@]}"; do
            [ -n "${net_id}" ] || continue
            "${DOCKER_BIN}" network rm "${net_id}" >/dev/null 2>&1 || true
          done
        fi
        ;;
    esac
  done
fi

# 2. Purga determinista de restos efímeros en directorios temporales
tmp_base="${TMPDIR:-/tmp}"
rm -rf \
  "${tmp_base}/qa-11x-last-failure.json" /tmp/qa-11x-last-failure.json \
  "${tmp_base}/qa11x-certify."* /tmp/qa11x-certify.* \
  "${tmp_base}/graphify_ast."*".log" /tmp/graphify_ast.*.log 2>/dev/null || true

# 3. Purga en raíz y mcp-server (preserva mcp-server/dist, .agents/ACTIVE_TASK.md y graphify-out/)
rm -f ./ACTIVE_TASK.md 2>/dev/null || true
clean_scope_dir "." "false"
if [ -d "mcp-server" ]; then
  clean_scope_dir "mcp-server" "true"
fi

# 4. Barrido recursivo de cachés Python y basura del SO/editores
find . \
  \( -name ".git" -o -name "node_modules" -o -name ".venv" -o -name "venv" -o -name "vendor" \) -prune \
  -o -type d \( -name "__pycache__" -o -name "*.egg-info" \) -prune -exec rm -rf {} + 2>/dev/null || true

find . \
  \( -name ".git" -o -name "node_modules" -o -name ".venv" -o -name "venv" -o -name "vendor" \) -prune \
  -o -type f \( \
  -name "*.py[cod]" -o -name "*\$py.class" -o \
  -name ".DS_Store" -o -name "._*" -o -name "Thumbs.db" -o -name "ehthumbs.db" -o -name "Desktop.ini" -o \
  -name "*.swp" -o -name "*.swo" -o -name "*.swn" -o -name "*~" -o -name ".#*" -o -name "#*#" -o \
  -name "*.orig" -o -name "*.rej" \
  \) -exec rm -f {} + 2>/dev/null || true

if [ "${DEEP_CLEAN}" = true ]; then
  rm -rf .agents/backups .agents/proposals .agents/.qa-evidence.json \
    .agents/.cache/coverage .agents/.cache/tmp .agents/.cache/sarif .agents/artifacts 2>/dev/null || true
  find . \
    \( -name ".git" -o -name "node_modules" -o -name ".venv" -o -name "venv" -o -name "vendor" \) -prune \
    -o -type f \( -name "*.11x-backup" -o -name "*.11x-incoming" \) \
    -exec rm -f {} + 2>/dev/null || true
fi

if [ "${DOCKER_PRUNE}" = true ] && [ "${PRUNE_YES}" = true ] && command -v "${DOCKER_BIN}" >/dev/null 2>&1; then
  if [ -f "${REPO_ROOT}/docker-compose.qa.yml" ]; then
    "${DOCKER_BIN}" compose --project-directory "${REPO_ROOT}" --profile "*" -f "${REPO_ROOT}/docker-compose.qa.yml" down -v --rmi local --remove-orphans >/dev/null 2>&1 ||
      "${DOCKER_BIN}" compose --project-directory "${REPO_ROOT}" -f "${REPO_ROOT}/docker-compose.qa.yml" down -v --rmi local --remove-orphans >/dev/null 2>&1 ||
      true
  fi
fi

if [ -f "${REPO_ROOT}/.agents/limpieza.local.sh" ] && [ ! -L "${REPO_ROOT}/.agents/limpieza.local.sh" ]; then
  # shellcheck source=/dev/null
  . "${REPO_ROOT}/.agents/limpieza.local.sh"
fi

CURRENT_UID="$(id -u)"
CURRENT_GID="$(id -g)"
if [ "${QUIET}" = false ]; then
  echo "✔ [Clean 11X] Contenedores QA, cachés y basura de SO/editores saneados sin root (UID ${CURRENT_UID}:${CURRENT_GID})."
fi
exit 0
