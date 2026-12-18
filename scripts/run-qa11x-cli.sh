#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# OPS-RULE-ZERO / H-01: Thin-Repo wrapper for pinned @sinfallas/mcp-qa-11x@3.23.1 CLI.
# Executes inside serialized non-root ephemeral Docker (--rm --restart=no --cap-drop=ALL).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT_DIR
REPO_ROOT="${OPS11X_REPO_ROOT:-$(cd "${SCRIPT_DIR}/.." && pwd -P)}"
readonly REPO_ROOT
readonly DOCKER_BIN="${OPS11X_DOCKER_BIN:-docker}"
readonly QA_NODE_IMAGE="${QA_NODE_IMAGE:-sinfallas/base-node-ionic:26@sha256:3349056a95914ff0d8ea2373ef21f9519d2350c5fbf14cbc99b5b87b1904ccf9}"
readonly QA11X_CLI_VERSION="${QA11X_CLI_VERSION:-3.23.1}"
readonly QA11X_CLI_PKG="@sinfallas/mcp-qa-11x@${QA11X_CLI_VERSION}"
readonly QA11X_UPSTREAM_DIR="${QA11X_UPSTREAM_DIR:-${REPO_ROOT}/../qa-testing-blueprints}"
readonly QA11X_CLI_CACHE_DIR="${QA11X_CLI_CACHE_DIR:-}"
readonly QA_OFFLINE="${QA_OFFLINE:-1}"
readonly QA_MAX_CONCURRENT_CONTAINERS="${QA_MAX_CONCURRENT_CONTAINERS:-1}"

usage() {
  cat <<'EOF'
Usage:
  run-qa11x-cli.sh <certify|audit|doctor|...> [args...]
  run-qa11x-cli.sh --prefetch-dir <dir>
  run-qa11x-cli.sh --help

Runs pinned @sinfallas/mcp-qa-11x@3.23.1 inside ephemeral non-root Docker
(QA_MAX_CONCURRENT_CONTAINERS=1, --rm --restart=no --cap-drop=ALL).
Resolution order:
  1. Offline local upstream (${QA11X_UPSTREAM_DIR}/mcp-server/dist/index.js)
  2. Pre-fetched offline cache (${QA11X_CLI_CACHE_DIR})
  3. Online pinned npx --ignore-scripts (only when QA_OFFLINE=0)

Examples:
  ./scripts/run-qa11x-cli.sh audit --mode security --project-path /app --fail-on high
  ./scripts/run-qa11x-cli.sh audit --mode calm --project-path /app --architecture-path architecture/ops-11x.calm.json --profile generic
  ./scripts/run-qa11x-cli.sh certify --project-path /app --offline
EOF
}

emit_error() {
  local code="$1"
  local diag="$2"
  local msg="$3"
  local rem="$4"
  printf '{"schema_version":"1.0.0","command":"run-qa11x-cli.sh","status":"ERROR","exit_code":%s,"diagnostic_code":"%s","error":"%s","remediation":"%s"}\n' \
    "${code}" "${diag}" "${msg}" "${rem}" >&2
  exit "${code}"
}

assert_rule_zero_guards() {
  if [ "${QA_MAX_CONCURRENT_CONTAINERS}" != "1" ]; then
    emit_error 2 "OPS-CLI-001" "Rule Zero requires QA_MAX_CONCURRENT_CONTAINERS=1" "Export QA_MAX_CONCURRENT_CONTAINERS=1 and retry."
  fi
  if ! [[ "${QA_NODE_IMAGE}" =~ @sha256:[0-9a-f]{64}$ ]]; then
    emit_error 2 "OPS-CLI-001" "QA_NODE_IMAGE must be pinned by @sha256 digest" "Set QA_NODE_IMAGE with an immutable @sha256:<64-hex> digest."
  fi
  if ! command -v "${DOCKER_BIN}" >/dev/null 2>&1; then
    emit_error 20 "OPS-QA11X-NA-001" "Docker CLI unavailable: ${DOCKER_BIN}" "Install Docker or set OPS11X_DOCKER_BIN."
  fi
}

prefetch_cli_cache() {
  local target_dir="$1"
  if [ -z "${target_dir}" ] || [[ "${target_dir}" == *".."* ]]; then
    emit_error 2 "OPS-CLI-001" "Invalid --prefetch-dir target" "Provide a clean directory path without '..'."
  fi
  mkdir -p "${target_dir}"
  local cache_abs=""
  cache_abs="$(cd "${target_dir}" && pwd -P)"
  "${DOCKER_BIN}" run --rm --restart=no \
    --cap-drop=ALL --security-opt=no-new-privileges:true \
    -u "$(id -u):$(id -g)" \
    -e HOME=/tmp \
    -e npm_config_cache=/tmp/.npm \
    -e npm_config_ignore_scripts=true \
    -v "${cache_abs}:/qa11x-cli:rw" \
    -w /tmp \
    "${QA_NODE_IMAGE}" \
    npm install --prefix /qa11x-cli --ignore-scripts --no-audit --no-fund --no-save "${QA11X_CLI_PKG}"
}

run_offline_mounted_cli() {
  local host_mount="$1"
  local container_mount="$2"
  local entrypoint="$3"
  shift 3
  "${DOCKER_BIN}" run --rm --restart=no --network none \
    --cap-drop=ALL --security-opt=no-new-privileges:true \
    -u "$(id -u):$(id -g)" \
    -e HOME=/tmp \
    -e QA_OFFLINE=1 \
    -e QA_MAX_CONCURRENT_CONTAINERS=1 \
    -e GIT_CONFIG_COUNT=1 \
    -e GIT_CONFIG_KEY_0=safe.directory \
    -e GIT_CONFIG_VALUE_0='*' \
    -v "${REPO_ROOT}:/app:ro" \
    -v "${host_mount}:${container_mount}:ro" \
    -w /app \
    "${QA_NODE_IMAGE}" \
    node "${entrypoint}" "$@"
}

run_online_pinned_cli() {
  "${DOCKER_BIN}" run --rm --restart=no \
    --cap-drop=ALL --security-opt=no-new-privileges:true \
    -u "$(id -u):$(id -g)" \
    -e HOME=/tmp \
    -e npm_config_cache=/tmp/.npm \
    -e npm_config_ignore_scripts=true \
    -e QA_MAX_CONCURRENT_CONTAINERS=1 \
    -e GIT_CONFIG_COUNT=1 \
    -e GIT_CONFIG_KEY_0=safe.directory \
    -e GIT_CONFIG_VALUE_0='*' \
    -v "${REPO_ROOT}:/app:ro" \
    -w /app \
    "${QA_NODE_IMAGE}" \
    npx --yes --ignore-scripts "${QA11X_CLI_PKG}" "$@"
}

main() {
  if [ "$#" -eq 0 ]; then
    emit_error 2 "OPS-CLI-001" "Missing subcommand" "Run ./scripts/run-qa11x-cli.sh --help."
  fi
  case "$1" in
    --help | -h)
      usage
      exit 0
      ;;
    --prefetch-dir)
      if [ "$#" -ne 2 ]; then
        emit_error 2 "OPS-CLI-001" "Expected single directory after --prefetch-dir" "Usage: ./scripts/run-qa11x-cli.sh --prefetch-dir <dir>"
      fi
      assert_rule_zero_guards
      prefetch_cli_cache "$2"
      exit 0
      ;;
  esac

  assert_rule_zero_guards

  if [ -f "${QA11X_UPSTREAM_DIR}/mcp-server/dist/index.js" ]; then
    local upstream_abs=""
    upstream_abs="$(cd "${QA11X_UPSTREAM_DIR}" && pwd -P)"
    run_offline_mounted_cli "${upstream_abs}" "/qa11x-upstream" "/qa11x-upstream/mcp-server/dist/index.js" "$@"
    exit 0
  fi

  if [ -n "${QA11X_CLI_CACHE_DIR}" ] && [ -f "${QA11X_CLI_CACHE_DIR}/node_modules/@sinfallas/mcp-qa-11x/dist/index.js" ]; then
    local cache_abs=""
    cache_abs="$(cd "${QA11X_CLI_CACHE_DIR}" && pwd -P)"
    run_offline_mounted_cli "${cache_abs}" "/qa11x-cli" "/qa11x-cli/node_modules/@sinfallas/mcp-qa-11x/dist/index.js" "$@"
    exit 0
  fi

  if [ "${QA_OFFLINE}" = "0" ]; then
    run_online_pinned_cli "$@"
    exit 0
  fi

  emit_error 20 "OPS-QA11X-NA-001" \
    "Pinned ${QA11X_CLI_PKG} unavailable offline" \
    "Set QA11X_UPSTREAM_DIR, run --prefetch-dir + QA11X_CLI_CACHE_DIR, or re-run with QA_OFFLINE=0."
}

main "$@"
