#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-023 & REQ-024: Host-orchestrated offline trimodal lab + qa-11x-hub dogfooding.
# Enforces QA_MAX_CONCURRENT_CONTAINERS=1, internal: true Docker network, non-root, --read-only, 0 docker.sock.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT_DIR
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
readonly REPO_ROOT
readonly QA_PYTHON_IMAGE="${QA_PYTHON_IMAGE:-sinfallas/base-python-uv:3.15@sha256:b7b2fe03853e3e26229d3f61bb0a92ccfae3251b450eb402cd5f9c57e0e530f7}"
readonly DOCKER_BIN="${OPS11X_DOCKER_BIN:-docker}"
export QA_MAX_CONCURRENT_CONTAINERS=1
export COMPOSE_PARALLEL_LIMIT=1

LAB_NET="ops11x-lab-internal-$$"
JSON_MODE=0

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\r'/\\r}"
  s="${s//$'\t'/\\t}"
  printf '%s' "${s}"
}

usage() {
  cat <<'EOF'
Usage: run-ops-lab.sh [--json] [--help]
Runs the host-orchestrated offline trimodal lab (10 scenarios + qa-11x-hub dogfooding)
on a Docker --internal network (non-root, --read-only, --cap-drop=ALL, 0 docker.sock, 0 live mutations).

Exit codes (QA-CLI-DUAL-UX-01):
  0  PASS (all 10 trimodal lab scenarios verified)
  1  FAIL (lab assertion failed)
  2  CLI usage error (OPS-CLI-001; run with --help)
EOF
}

parse_args() {
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --json)
        JSON_MODE=1
        shift
        ;;
      --help | -h)
        usage
        exit 0
        ;;
      *)
        printf '{"schema_version":"1.0.0","command":"run-ops-lab.sh","status":"ERROR","exit_code":2,"diagnostic_code":"OPS-CLI-001","error":"Unknown argument: %s","remediation":"Run ./scripts/run-ops-lab.sh --help"}\n' "$(json_escape "$1")" >&2
        exit 2
        ;;
    esac
  done
}

cleanup() {
  "${DOCKER_BIN}" rm -f "ops11x-lab-runner-$$" >/dev/null 2>&1 || true
  "${DOCKER_BIN}" network rm "${LAB_NET}" >/dev/null 2>&1 || true
}

main() {
  parse_args "$@"
  trap cleanup EXIT INT TERM
  "${DOCKER_BIN}" network create --driver bridge --internal "${LAB_NET}" >/dev/null

  "${DOCKER_BIN}" run --rm --restart=no --init \
    --name "ops11x-lab-runner-$$" \
    --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m \
    --cpus=2 --memory=2g --pids-limit=256 \
    --cap-drop=ALL --security-opt=no-new-privileges:true \
    --network "${LAB_NET}" \
    -u "$(id -u):$(id -g)" \
    -e HOME=/tmp \
    -e PYTHONDONTWRITEBYTECODE=1 \
    -e PYTHONPATH=/app \
    -e QA_OFFLINE=1 \
    -e NO_COLOR=1 \
    -e OPS11X_LAB_JSON="${JSON_MODE}" \
    -v "${REPO_ROOT}:/app:ro" \
    -w /app \
    "${QA_PYTHON_IMAGE}" \
    python3 /app/scripts/run_ops_lab_scenarios.py
}

main "$@"
