#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# OPS-RULE-ZERO: Multi-arch (linux/amd64,linux/arm64) BuildKit docker-container builder,
# per-architecture Trivy OCI scanner, host runtime lab gate, and opt-in registry publisher
# for sinfallas/base-ops-11x (zero privileged binfmt containers required).
set -euo pipefail

export LC_ALL=C
export QA_MAX_CONCURRENT_CONTAINERS=1

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT_DIR
REPO_ROOT="${OPS11X_REPO_ROOT:-$(cd "${SCRIPT_DIR}/.." && pwd)}"
readonly REPO_ROOT
readonly DOCKER_BIN="${OPS11X_DOCKER_BIN:-docker}"
readonly IMAGE_LAB_BIN="${OPS11X_IMAGE_LAB_BIN:-${REPO_ROOT}/scripts/run-image-lab.sh}"

IMAGE_REPO="${OPS11X_IMAGE_REPO:-sinfallas/base-ops-11x}"
PLATFORMS="${OPS11X_PLATFORMS:-linux/amd64,linux/arm64}"
BUILDER_NAME="${OPS11X_BUILDER_NAME:-ops11x-multiarch-builder}"
TRIVY_IMAGE="${OPS11X_TRIVY_IMAGE:-${QA_TRIVY_IMAGE:-aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36}}"
TRIVY_DB_REPOS="${OPS11X_TRIVY_DB_REPOS:-public.ecr.aws/aquasecurity/trivy-db:2,ghcr.io/aquasecurity/trivy-db:2,mirror.gcr.io/aquasec/trivy-db:2}"
VERSION="${OPS11X_VERSION:-}"

DO_PUSH=0
PUSH_LATEST=1
DRY_RUN=0
JSON_MODE=0
SKIP_TRIVY=0
SKIP_RUNTIME_LAB=0
TRIVY_STATUS="SKIPPED"
RUNTIME_LAB_OK="false"
PUSHED="false"
_CREATED_BUILDER=0
_TMP_OCI_DIR=""
_LOCAL_VALIDATE_TAG=""

usage() {
  cat <<'EOF'
Usage: build-base-ops-11x.sh [options]

Build and validate sinfallas/base-ops-11x for multi-arch (linux/amd64,linux/arm64)
using an ephemeral BuildKit docker-container builder (embedded buildkit-qemu-aarch64;
zero privileged binfmt containers), per-arch Trivy OCI scans, and run-image-lab.sh.
Does NOT push unless --push is passed explicitly.

Options:
  --version <ver>      Image version tag (default: OPS11X_VERSION from Dockerfile)
  --repo <repo>        Target repository (default: sinfallas/base-ops-11x)
  --platforms <csv>    Target platforms CSV (default: linux/amd64,linux/arm64)
  --push               Publish multi-arch manifest (:version + :latest) after all gates pass
  --no-latest          With --push, publish only :<version> without updating :latest
  --skip-trivy         Skip Trivy Dockerfile config and OCI image scans
  --skip-runtime-lab   Skip host-native run-image-lab.sh verification
  --dry-run            Validate inputs and print plan without invoking Docker
  --json               Emit deterministic minified JSON result
  -h, --help           Show this help message

Exit codes (QA-CLI-DUAL-UX-01):
  0  PASS (build, per-arch Trivy, runtime lab, and optional push succeeded)
  1  FAIL (root UID, missing files, buildx, Trivy, or runtime lab error)
  2  CLI usage error (OPS-CLI-001)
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
  local remediation="$4"
  if [ "${JSON_MODE}" = "1" ]; then
    local rem_field=""
    if [ -n "${remediation}" ]; then
      rem_field=",\"remediation\":\"$(json_escape "${remediation}")\""
    fi
    printf '{"schema_version":"1.0.0","command":"build-base-ops-11x.sh","status":"%s","exit_code":%s,"diagnostic_code":"%s","repo":"%s","version":"%s","platforms":"%s","trivy_status":"%s","runtime_lab_ok":%s,"pushed":%s%s}\n' \
      "$(json_escape "${status}")" "${code}" "$(json_escape "${diag}")" \
      "$(json_escape "${IMAGE_REPO}")" "$(json_escape "${VERSION}")" "$(json_escape "${PLATFORMS}")" \
      "$(json_escape "${TRIVY_STATUS}")" "${RUNTIME_LAB_OK}" "${PUSHED}" "${rem_field}"
  else
    printf '[%s] build-base-ops-11x.sh (%s) repo=%s version=%s platforms=%s trivy=%s runtime_lab=%s pushed=%s\n' \
      "${status}" "${diag}" "${IMAGE_REPO}" "${VERSION}" "${PLATFORMS}" "${TRIVY_STATUS}" "${RUNTIME_LAB_OK}" "${PUSHED}"
    if [ -n "${remediation}" ]; then
      printf 'Remediation: %s\n' "${remediation}"
    fi
  fi
}

cleanup() {
  if [ -n "${_LOCAL_VALIDATE_TAG}" ]; then
    "${DOCKER_BIN}" image rm -f "${_LOCAL_VALIDATE_TAG}" >/dev/null 2>&1 || true
    _LOCAL_VALIDATE_TAG=""
  fi
  if [ "${_CREATED_BUILDER}" = "1" ]; then
    "${DOCKER_BIN}" buildx rm -f "${BUILDER_NAME}" >/dev/null 2>&1 || true
    _CREATED_BUILDER=0
  fi
  if [ -n "${_TMP_OCI_DIR}" ] && [ -d "${_TMP_OCI_DIR}" ]; then
    rm -rf -- "${_TMP_OCI_DIR}"
    _TMP_OCI_DIR=""
  fi
}

parse_args() {
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --version)
        if [ "$#" -lt 2 ] || [ -z "$2" ]; then
          emit_result "ERROR" 2 "OPS-CLI-001" "Provide a version after --version." >&2
          exit 2
        fi
        VERSION="$2"
        shift 2
        ;;
      --repo)
        if [ "$#" -lt 2 ] || [ -z "$2" ]; then
          emit_result "ERROR" 2 "OPS-CLI-001" "Provide a repository after --repo." >&2
          exit 2
        fi
        IMAGE_REPO="$2"
        shift 2
        ;;
      --platforms)
        if [ "$#" -lt 2 ] || [ -z "$2" ]; then
          emit_result "ERROR" 2 "OPS-CLI-001" "Provide platforms CSV after --platforms." >&2
          exit 2
        fi
        PLATFORMS="$2"
        shift 2
        ;;
      --push)
        DO_PUSH=1
        shift
        ;;
      --no-latest)
        PUSH_LATEST=0
        shift
        ;;
      --skip-trivy)
        SKIP_TRIVY=1
        shift
        ;;
      --skip-runtime-lab)
        SKIP_RUNTIME_LAB=1
        shift
        ;;
      --dry-run)
        DRY_RUN=1
        shift
        ;;
      --json)
        JSON_MODE=1
        shift
        ;;
      -h | --help)
        usage
        exit 0
        ;;
      *)
        emit_result "ERROR" 2 "OPS-CLI-001" "Unknown argument: $1. Run ./scripts/build-base-ops-11x.sh --help." >&2
        exit 2
        ;;
    esac
  done
}

validate_inputs() {
  local eff_uid="${OPS11X_TEST_EUID:-${EUID}}"
  if [ "${eff_uid}" -eq 0 ]; then
    emit_result "FAIL" 1 "OPS-IMG-BUILD-ROOT" "Do not run build-base-ops-11x.sh as root (Rule Zero)." >&2
    exit 1
  fi
  local ctx="${REPO_ROOT}/docker/base-ops-11x"
  local req_file=""
  for req_file in Dockerfile pyproject.toml uv.lock fleet-manifest-entry.json; do
    if [ ! -f "${ctx}/${req_file}" ]; then
      emit_result "FAIL" 1 "OPS-IMG-BUILD-CTX" "Missing required build context file: docker/base-ops-11x/${req_file}." >&2
      exit 1
    fi
  done
  if [ -z "${VERSION}" ]; then
    VERSION="$(awk -F= '/^ARG OPS11X_VERSION=/{print $2; exit}' "${ctx}/Dockerfile")"
  fi
  if [[ ! "${VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9]+)*$ ]]; then
    emit_result "FAIL" 1 "OPS-IMG-BUILD-VER" "Invalid SemVer version '${VERSION}'." >&2
    exit 1
  fi
  if [[ ! "${PLATFORMS}" =~ ^linux/(amd64|arm64)(,linux/(amd64|arm64))*$ ]]; then
    emit_result "FAIL" 1 "OPS-IMG-BUILD-PLAT" "Supported platforms are linux/amd64 and linux/arm64 (got '${PLATFORMS}')." >&2
    exit 1
  fi
  if [ "${SKIP_TRIVY}" != "1" ] && [[ ! "${TRIVY_IMAGE}" =~ @sha256:[0-9a-f]{64}$ ]]; then
    TRIVY_STATUS="INVALID_REF"
    emit_result "FAIL" 1 "OPS-IMG-TRIVY-001" "TRIVY_IMAGE must be pinned with an immutable @sha256:<64-hex> digest." >&2
    exit 1
  fi
}

ensure_trivy_image() {
  if "${DOCKER_BIN}" image inspect "${TRIVY_IMAGE}" >/dev/null 2>&1; then
    return 0
  fi
  if [ "${QA_OFFLINE:-0}" = "1" ]; then
    TRIVY_STATUS="UNAVAILABLE"
    emit_result "FAIL" 1 "OPS-IMG-TRIVY-001" "Pull ${TRIVY_IMAGE} or unset QA_OFFLINE before running Trivy." >&2
    exit 1
  fi
  if ! "${DOCKER_BIN}" pull "${TRIVY_IMAGE}" >/dev/null; then
    TRIVY_STATUS="UNAVAILABLE"
    emit_result "FAIL" 1 "OPS-IMG-TRIVY-001" "Failed to pull pinned ${TRIVY_IMAGE}." >&2
    exit 1
  fi
}

run_trivy_config_gate() {
  if [ "${SKIP_TRIVY}" = "1" ]; then
    return 0
  fi
  ensure_trivy_image
  if ! "${DOCKER_BIN}" run --rm --restart=no \
    --cap-drop=ALL --security-opt=no-new-privileges:true \
    --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m \
    --network none \
    -u "$(id -u):$(id -g)" \
    -e HOME=/tmp \
    -v "${REPO_ROOT}/docker/base-ops-11x:/work:ro" \
    -w /work \
    "${TRIVY_IMAGE}" \
    config --skip-check-update --severity HIGH,CRITICAL --exit-code 1 /work/Dockerfile >/dev/null; then
    TRIVY_STATUS="FAILED"
    emit_result "FAIL" 1 "OPS-IMG-TRIVY-001" "Fix HIGH/CRITICAL Trivy Dockerfile findings before building." >&2
    exit 1
  fi
}

prepare_builder() {
  "${DOCKER_BIN}" buildx rm -f "${BUILDER_NAME}" >/dev/null 2>&1 || true
  if ! "${DOCKER_BIN}" buildx create --name "${BUILDER_NAME}" --driver docker-container --bootstrap >/dev/null; then
    emit_result "FAIL" 1 "OPS-IMG-BUILD-BUILDER" "Failed to bootstrap ephemeral BuildKit docker-container builder '${BUILDER_NAME}'." >&2
    exit 1
  fi
  _CREATED_BUILDER=1
}

build_oci_layouts() {
  local ctx="${REPO_ROOT}/docker/base-ops-11x"
  local -a plat_list=()
  local plat=""
  local plat_slug=""
  _TMP_OCI_DIR="$(mktemp -d "${TMPDIR:-/tmp}/ops11x-oci-build.XXXXXX")"
  IFS=',' read -r -a plat_list <<<"${PLATFORMS}"
  for plat in "${plat_list[@]}"; do
    plat_slug="${plat//\//-}"
    if ! "${DOCKER_BIN}" buildx build \
      --progress=plain \
      --builder "${BUILDER_NAME}" \
      --platform "${plat}" \
      --build-arg "OPS11X_VERSION=${VERSION}" \
      --output "type=oci,tar=false,dest=${_TMP_OCI_DIR}/${plat_slug}" \
      -f "${ctx}/Dockerfile" \
      "${ctx}" >&2; then
      emit_result "FAIL" 1 "OPS-IMG-BUILD-OCI" "BuildKit multi-arch build failed for ${plat}." >&2
      exit 1
    fi
  done
}

scan_oci_layouts_trivy() {
  if [ "${SKIP_TRIVY}" = "1" ]; then
    return 0
  fi
  local trivy_cache="${QA11X_TRIVY_CACHE_DIR:-${XDG_CACHE_HOME:-${HOME:-/tmp}/.cache}/qa-11x-trivy}"
  local -a net_flags=()
  local -a cache_mounts=()
  local -a db_flags=()
  if [ -f "${trivy_cache}/db/trivy.db" ] && [ "${OPS11X_TRIVY_REFRESH_DB:-0}" != "1" ]; then
    net_flags=(--network none)
    cache_mounts=(
      --tmpfs "/tmp/trivy-cache/fanal:rw,noexec,nosuid,nodev,size=256m,uid=$(id -u),gid=$(id -g)"
      -v "${trivy_cache}/db:/tmp/trivy-cache/db:ro"
    )
    if [ -d "${trivy_cache}/java-db" ]; then
      cache_mounts+=(-v "${trivy_cache}/java-db:/tmp/trivy-cache/java-db:ro")
    fi
    db_flags=(--skip-db-update --skip-java-db-update --offline-scan)
  else
    mkdir -p "${trivy_cache}"
    cache_mounts=(-v "${trivy_cache}:/tmp/trivy-cache")
    db_flags=(--db-repository "${TRIVY_DB_REPOS}")
  fi
  local -a plat_list=()
  local plat=""
  local plat_slug=""
  IFS=',' read -r -a plat_list <<<"${PLATFORMS}"
  for plat in "${plat_list[@]}"; do
    plat_slug="${plat//\//-}"
    if ! "${DOCKER_BIN}" run --rm --restart=no \
      --cap-drop=ALL --security-opt=no-new-privileges:true \
      --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev,size=512m \
      ${net_flags[@]+"${net_flags[@]}"} \
      -u "$(id -u):$(id -g)" \
      -e HOME=/tmp \
      -e TRIVY_CACHE_DIR=/tmp/trivy-cache \
      -v "${_TMP_OCI_DIR}:/scan:ro" \
      ${cache_mounts[@]+"${cache_mounts[@]}"} \
      "${TRIVY_IMAGE}" \
      image --input "/scan/${plat_slug}" "${db_flags[@]}" \
      --ignore-unfixed --skip-dirs /opt/ops11x/bin \
      --severity HIGH,CRITICAL --exit-code 1 >&2; then
      TRIVY_STATUS="FAILED"
      emit_result "FAIL" 1 "OPS-IMG-TRIVY-001" "Trivy found fixable HIGH/CRITICAL OS/Python CVEs in ${plat} OCI layout." >&2
      exit 1
    fi
  done
  TRIVY_STATUS="PASSED"
}

detect_host_platform() {
  local host_arch="${OPS11X_TEST_ARCH:-$(uname -m)}"
  case "${host_arch}" in
    x86_64 | amd64) printf 'linux/amd64\n' ;;
    aarch64 | arm64) printf 'linux/arm64\n' ;;
    *)
      emit_result "FAIL" 1 "OPS-IMG-BUILD-ARCH" "Unsupported host architecture: ${host_arch}." >&2
      exit 1
      ;;
  esac
}

run_host_runtime_lab() {
  if [ "${SKIP_RUNTIME_LAB}" = "1" ]; then
    return 0
  fi
  local host_plat=""
  host_plat="$(detect_host_platform)"
  if [[ ",${PLATFORMS}," != *",${host_plat},"* ]]; then
    return 0
  fi
  local ctx="${REPO_ROOT}/docker/base-ops-11x"
  _LOCAL_VALIDATE_TAG="${IMAGE_REPO}:${VERSION}-validate"
  if ! "${DOCKER_BIN}" buildx build \
    --progress=plain \
    --builder "${BUILDER_NAME}" \
    --platform "${host_plat}" \
    --build-arg "OPS11X_VERSION=${VERSION}" \
    --load \
    -t "${_LOCAL_VALIDATE_TAG}" \
    -f "${ctx}/Dockerfile" \
    "${ctx}" >&2; then
    emit_result "FAIL" 1 "OPS-IMG-BUILD-LOAD" "Failed to load ${host_plat} image for host runtime lab." >&2
    exit 1
  fi
  if ! OPS11X_DOCKER_BIN="${DOCKER_BIN}" OPS11X_TRIVY_IMAGE="${TRIVY_IMAGE}" \
    "${IMAGE_LAB_BIN}" --image "${_LOCAL_VALIDATE_TAG}" --skip-trivy >&2; then
    emit_result "FAIL" 1 "OPS-IMG-LAB-001" "Host runtime lab failed for ${_LOCAL_VALIDATE_TAG}." >&2
    exit 1
  fi
  RUNTIME_LAB_OK="true"
}

publish_multiarch_manifest() {
  if [ "${DO_PUSH}" != "1" ]; then
    return 0
  fi
  local ctx="${REPO_ROOT}/docker/base-ops-11x"
  local -a tag_args=(-t "${IMAGE_REPO}:${VERSION}")
  if [ "${PUSH_LATEST}" = "1" ]; then
    tag_args+=(-t "${IMAGE_REPO}:latest")
  fi
  if ! "${DOCKER_BIN}" buildx build \
    --progress=plain \
    --builder "${BUILDER_NAME}" \
    --platform "${PLATFORMS}" \
    --build-arg "OPS11X_VERSION=${VERSION}" \
    --push \
    "${tag_args[@]}" \
    -f "${ctx}/Dockerfile" \
    "${ctx}" >&2; then
    emit_result "FAIL" 1 "OPS-IMG-BUILD-PUSH" "Failed to push multi-arch manifest for ${IMAGE_REPO}:${VERSION}." >&2
    exit 1
  fi
  PUSHED="true"
}

main() {
  parse_args "$@"
  validate_inputs
  if [ "${DRY_RUN}" = "1" ]; then
    emit_result "PASS" 0 "OPS-IMG-BUILD-DRY" "Pass without --dry-run to build & validate locally, or add --push to publish."
    exit 0
  fi
  trap cleanup EXIT INT TERM
  run_trivy_config_gate
  prepare_builder
  build_oci_layouts
  scan_oci_layouts_trivy
  run_host_runtime_lab
  publish_multiarch_manifest
  local hint=""
  if [ "${PUSHED}" = "false" ]; then
    hint="Local multi-arch validation passed without publishing. Re-run with --push when ready to publish to Docker Hub."
  fi
  emit_result "PASS" 0 "OPS-IMG-BUILD-000" "${hint}"
}

main "$@"
