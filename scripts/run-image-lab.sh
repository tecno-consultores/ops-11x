#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# OPS-RULE-ZERO / REQ-117 / REQ-118: Dedicated offline lab for sinfallas/base-ops-11x tool image.
# Verifies Dockerfile + fleet-manifest-entry.json, fail-closed Trivy 0 HIGH/CRITICAL, non-root UID != 0,
# 0 /var/run/docker.sock, --network none, and all 13 embedded tool binaries (12 IaC/Sec + ops-11x).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT_DIR
REPO_ROOT="${OPS11X_REPO_ROOT:-$(cd "${SCRIPT_DIR}/.." && pwd)}"
readonly REPO_ROOT
readonly DOCKER_BIN="${OPS11X_DOCKER_BIN:-docker}"
export QA_MAX_CONCURRENT_CONTAINERS=1

IMAGE_REF="${OPS11X_IMAGE:-sinfallas/base-ops-11x:2.1.0@sha256:c093b7dc406272d95a5a1ce3ec904f253e8b311c2f52e31a859516980f799838}"
TRIVY_IMAGE="${OPS11X_TRIVY_IMAGE:-${QA_TRIVY_IMAGE:-aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36}}"
JSON_MODE=0
DRY_RUN=0
SKIP_TRIVY=0
DOCKERFILE_OK="false"
TRIVY_STATUS="SKIPPED"
TRIVY_OK="false"
_OPS11X_CLEANUP_PATH=""

readonly REQUIRED_BINARIES_COUNT=13
# shellcheck disable=SC2016
readonly RUNTIME_PROBE_CMD='set -euo pipefail; test "$(id -u)" != "0" && test ! -e /var/run/docker.sock && sha256sum -c /opt/ops11x/bin.sha256sums >/dev/null && command -v ssh >/dev/null && tofu version >/dev/null && tflint --version >/dev/null && sops --version >/dev/null && age --version >/dev/null && conftest --version >/dev/null && trivy --version >/dev/null && restic version >/dev/null && zstd --version >/dev/null && cosign version >/dev/null && squawk --version >/dev/null && gitleaks version >/dev/null && greenmask --version >/dev/null && ops-11x version --json >/dev/null && python3 -c "import json; d=json.load(open(\"/opt/ops11x/tool-versions.json\")); assert d[\"schema_version\"]==\"1.0.0\" and d[\"tools\"].get(\"ops-11x\")"'

usage() {
  cat <<'EOF'
Usage: run-image-lab.sh [--image <ref>] [--dry-run] [--skip-trivy] [--json] [--help]

Offline verification lab for sinfallas/base-ops-11x (--network none, non-root,
--read-only, --cap-drop=ALL, 0 /var/run/docker.sock, fail-closed Trivy 0 HIGH/CRITICAL,
bin.sha256sums integrity, and 13 embedded binaries).

Exit codes (QA-CLI-DUAL-UX-01):
  0   PASS (Dockerfile, manifest, Trivy, and 13/13 runtime probes verified)
  1   FAIL (security contract, missing/failing Trivy unless --skip-trivy, root UID, or binary probe failed)
  2   CLI usage error (OPS-CLI-001; run with --help)
  20  NOT_APPLICABLE (OPS-IMG-NA-001; static checks passed, image absent in local offline cache)
EOF
}

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\r'/\\r}"
  s="${s//$'\t'/\\t}"
  printf '%s' "${s}"
}

emit_result() {
  local status="$1"
  local code="$2"
  local diag="$3"
  local trivy_ok="$4"
  local runtime_ok="$5"
  local remediation="$6"
  if [ "${JSON_MODE}" = "1" ]; then
    local rem_field=""
    if [ -n "${remediation}" ]; then
      rem_field=",\"remediation\":\"$(json_escape "${remediation}")\""
    fi
    printf '{"schema_version":"1.0.0","command":"run-image-lab.sh","status":"%s","exit_code":%s,"diagnostic_code":"%s","image":"%s","dockerfile_ok":%s,"trivy_ok":%s,"trivy_status":"%s","runtime_probes_ok":%s,"required_binaries":%s%s}\n' \
      "$(json_escape "${status}")" "${code}" "$(json_escape "${diag}")" "$(json_escape "${IMAGE_REF}")" "${DOCKERFILE_OK}" "${trivy_ok}" "$(json_escape "${TRIVY_STATUS}")" "${runtime_ok}" "${REQUIRED_BINARIES_COUNT}" "${rem_field}"
  else
    printf '[%s] run-image-lab.sh (%s) image=%s dockerfile_ok=%s trivy_ok=%s trivy_status=%s runtime_ok=%s\n' \
      "${status}" "${diag}" "${IMAGE_REF}" "${DOCKERFILE_OK}" "${trivy_ok}" "${TRIVY_STATUS}" "${runtime_ok}"
    if [ -n "${remediation}" ]; then
      printf 'Remediation: %s\n' "${remediation}"
    fi
  fi
}

parse_args() {
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --image)
        if [ "$#" -lt 2 ] || [ -z "$2" ]; then
          emit_result "ERROR" 2 "OPS-CLI-001" "false" "false" "Provide a valid image ref after --image or run --help." >&2
          exit 2
        fi
        IMAGE_REF="$2"
        shift 2
        ;;
      --dry-run)
        DRY_RUN=1
        shift
        ;;
      --skip-trivy)
        SKIP_TRIVY=1
        shift
        ;;
      --json)
        JSON_MODE=1
        shift
        ;;
      --help | -h)
        usage
        exit 0
        ;;
      *)
        emit_result "ERROR" 2 "OPS-CLI-001" "false" "false" "Unknown argument: $1. Run ./scripts/run-image-lab.sh --help." >&2
        exit 2
        ;;
    esac
  done
}

verify_static_contract() {
  DOCKERFILE_OK="false"
  local dockerfile="${REPO_ROOT}/docker/base-ops-11x/Dockerfile"
  local manifest="${REPO_ROOT}/docker/base-ops-11x/fleet-manifest-entry.json"
  if [ ! -f "${dockerfile}" ] || [ ! -f "${manifest}" ]; then
    emit_result "FAIL" 1 "OPS-IMG-LAB-001" "false" "false" "Restore docker/base-ops-11x/Dockerfile and fleet-manifest-entry.json." >&2
    exit 1
  fi
  if ! grep -qE '^(ARG BASE_IMAGE=|FROM ).*@sha256:[a-f0-9]{64}' "${dockerfile}" || ! grep -q '^USER 10001:10001' "${dockerfile}"; then
    emit_result "FAIL" 1 "OPS-IMG-LAB-001" "false" "false" "Pin FROM @sha256 digest and enforce non-root USER 10001:10001 in Dockerfile." >&2
    exit 1
  fi
  if grep -q '/var/run/docker.sock' "${dockerfile}"; then
    emit_result "FAIL" 1 "OPS-IMG-LAB-001" "false" "false" "Remove forbidden /var/run/docker.sock reference from Dockerfile." >&2
    exit 1
  fi
  if ! grep -q '"require_non_root": true' "${manifest}"; then
    emit_result "FAIL" 1 "OPS-IMG-LAB-001" "false" "false" "Set require_non_root: true in fleet-manifest-entry.json." >&2
    exit 1
  fi
  DOCKERFILE_OK="true"
}

run_trivy_dockerfile_and_image_gate() {
  TRIVY_STATUS="SKIPPED"
  TRIVY_OK="false"
  if [ "${SKIP_TRIVY}" = "1" ]; then
    return 0
  fi
  if [[ ! "${TRIVY_IMAGE}" =~ @sha256:[0-9a-f]{64}$ ]]; then
    TRIVY_STATUS="INVALID_REF"
    emit_result "FAIL" 1 "OPS-IMG-TRIVY-001" "false" "false" "TRIVY_IMAGE must be pinned with an immutable @sha256:<64-hex> digest." >&2
    exit 1
  fi
  if ! "${DOCKER_BIN}" image inspect "${TRIVY_IMAGE}" >/dev/null 2>&1; then
    TRIVY_STATUS="UNAVAILABLE"
    emit_result "FAIL" 1 "OPS-IMG-TRIVY-001" "false" "false" "Pull pinned ${TRIVY_IMAGE} image or explicitly pass --skip-trivy for local-only runs." >&2
    exit 1
  fi
  local trivy_ref="${TRIVY_IMAGE}"
  if ! "${DOCKER_BIN}" run --rm --restart=no \
    --cap-drop=ALL --security-opt=no-new-privileges:true \
    --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m \
    --network none \
    -u "$(id -u):$(id -g)" \
    -e HOME=/tmp \
    -v "${REPO_ROOT}/docker/base-ops-11x:/work:ro" \
    -w /work \
    "${trivy_ref}" \
    config --skip-check-update --severity HIGH,CRITICAL --exit-code 1 /work/Dockerfile >/dev/null 2>&1; then
    TRIVY_STATUS="FAILED"
    emit_result "FAIL" 1 "OPS-IMG-TRIVY-001" "false" "false" "Fix HIGH/CRITICAL Trivy Dockerfile findings before release." >&2
    exit 1
  fi
  if ! "${DOCKER_BIN}" image inspect "${IMAGE_REF}" >/dev/null 2>&1; then
    TRIVY_STATUS="CONFIG_ONLY_NO_IMAGE"
    return 0
  fi
  local tmp_scan=""
  tmp_scan="$(mktemp -d "${TMPDIR:-/tmp}/ops11x-trivy-img.XXXXXX")"
  _OPS11X_CLEANUP_PATH="${tmp_scan}"
  trap '[ -z "${_OPS11X_CLEANUP_PATH:-}" ] || rm -rf -- "${_OPS11X_CLEANUP_PATH}"' EXIT INT TERM
  if ! "${DOCKER_BIN}" save -o "${tmp_scan}/image.tar" "${IMAGE_REF}" >/dev/null 2>&1; then
    TRIVY_STATUS="FAILED"
    emit_result "FAIL" 1 "OPS-IMG-TRIVY-001" "false" "false" "Failed to export ${IMAGE_REF} archive for offline Trivy image scan." >&2
    exit 1
  fi
  local trivy_cache="${QA11X_TRIVY_CACHE_DIR:-${XDG_CACHE_HOME:-${HOME:-/tmp}/.cache}/qa-11x-trivy}"
  local cache_mount=()
  if [ -d "${trivy_cache}/db" ]; then
    cache_mount=(
      --tmpfs "/tmp/trivy-cache/fanal:rw,noexec,nosuid,nodev,size=256m,uid=$(id -u),gid=$(id -g)"
      -v "${trivy_cache}/db:/tmp/trivy-cache/db:ro"
    )
    if [ -d "${trivy_cache}/java-db" ]; then
      cache_mount+=(-v "${trivy_cache}/java-db:/tmp/trivy-cache/java-db:ro")
    fi
  elif [ -d "${trivy_cache}" ]; then
    cache_mount=(
      --tmpfs "/tmp/trivy-cache/fanal:rw,noexec,nosuid,nodev,size=256m,uid=$(id -u),gid=$(id -g)"
      -v "${trivy_cache}:/tmp/trivy-cache/db:ro"
    )
  fi
  if ! "${DOCKER_BIN}" run --rm --restart=no \
    --cap-drop=ALL --security-opt=no-new-privileges:true \
    --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev,size=512m \
    --network none \
    -u "$(id -u):$(id -g)" \
    -e HOME=/tmp \
    -e TRIVY_CACHE_DIR=/tmp/trivy-cache \
    -v "${tmp_scan}:/scan:ro" \
    ${cache_mount[@]+"${cache_mount[@]}"} \
    "${trivy_ref}" \
    image --input /scan/image.tar --skip-db-update --skip-java-db-update --offline-scan --ignore-unfixed --skip-dirs /opt/ops11x/bin --severity HIGH,CRITICAL --exit-code 1 >/dev/null 2>&1; then
    TRIVY_STATUS="FAILED"
    emit_result "FAIL" 1 "OPS-IMG-TRIVY-001" "false" "false" "Fix HIGH/CRITICAL Trivy OS/Python image findings before release." >&2
    exit 1
  fi
  rm -rf -- "${tmp_scan}"
  _OPS11X_CLEANUP_PATH=""
  trap - EXIT INT TERM
  TRIVY_STATUS="PASSED"
  TRIVY_OK="true"
}

run_image_runtime_probes() {
  if ! "${DOCKER_BIN}" image inspect "${IMAGE_REF}" >/dev/null 2>&1; then
    emit_result "NOT_APPLICABLE" 20 "OPS-IMG-NA-001" "${TRIVY_OK}" "false" \
      "Image not in local offline cache. Build via: docker build -t ${IMAGE_REF} docker/base-ops-11x"
    exit 20
  fi
  if ! "${DOCKER_BIN}" run --rm --restart=no \
    --cap-drop=ALL --security-opt=no-new-privileges:true \
    --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m \
    --network none \
    --pids-limit=256 \
    -e HOME=/tmp \
    -e QA_OFFLINE=1 \
    --entrypoint bash \
    "${IMAGE_REF}" -c "${RUNTIME_PROBE_CMD}" >/dev/null 2>&1; then
    emit_result "FAIL" 1 "OPS-IMG-LAB-001" "${TRIVY_OK}" "false" \
      "Verify all 13 embedded binaries, bin.sha256sums, non-root UID, 0 docker.sock, and /opt/ops11x/tool-versions.json in ${IMAGE_REF}." >&2
    exit 1
  fi
}

main() {
  parse_args "$@"
  verify_static_contract
  if [ "${DRY_RUN}" = "1" ]; then
    TRIVY_STATUS="SKIPPED"
    TRIVY_OK="false"
    emit_result "PASS" 0 "OPS-IMG-LAB-DRY" "false" "false" ""
    exit 0
  fi
  run_trivy_dockerfile_and_image_gate
  run_image_runtime_probes
  emit_result "PASS" 0 "OPS-IMG-LAB-000" "${TRIVY_OK}" "true" ""
}

main "$@"
