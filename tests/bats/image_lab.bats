#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# BATS suite for Mandate 2 & REQ-080 (scripts/run-image-lab.sh — sinfallas/base-ops-11x offline Docker image lab)

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  IMG_LAB="${REPO_ROOT}/scripts/run-image-lab.sh"
  TMP_DIR="$(mktemp -d /tmp/ops11x-bats-imglab-XXXXXX)"
  STUB_DOCKER="${TMP_DIR}/fake-docker"
  DOCKER_LOG="${TMP_DIR}/docker.log"
  cat >"${STUB_DOCKER}" <<EOF
#!/usr/bin/env bash
set -euo pipefail
printf 'DOCKER:%s\n' "\$*" >>"${DOCKER_LOG}"
sub="\${1:-}"
shift || true
case "\${sub}" in
  image)
    if [[ "\$*" == *"aquasec/trivy"* ]]; then
      if [ "\${OPS11X_FAKE_NO_TRIVY:-0}" = "1" ]; then
        exit 1
      fi
    elif [ "\${OPS11X_FAKE_MISSING_IMG:-0}" = "1" ]; then
      exit 1
    fi
    echo "{}"
    exit 0
    ;;
  save)
    if [ "\${OPS11X_FAKE_SAVE_FAIL:-0}" = "1" ]; then
      exit 1
    fi
    while [ "\$#" -gt 0 ]; do
      if [ "\$1" = "-o" ] && [ "\$#" -ge 2 ]; then
        printf 'fake-tar' >"\$2"
        exit 0
      fi
      shift
    done
    exit 0
    ;;
  run)
    for req_flag in "--network none" "--cap-drop=ALL" "--security-opt=no-new-privileges:true" "--read-only"; do
      if [[ "\$*" != *"\${req_flag}"* ]]; then
        echo "MISSING_HARDENING_FLAG:\${req_flag}" >&2
        exit 99
      fi
    done
    if [[ "\$*" == *"-v"*"docker.sock"* ]]; then
      echo "FORBIDDEN_DOCKER_SOCK" >&2
      exit 98
    fi
    if [[ "\$*" == *"aquasec/trivy"* ]]; then
      if [ "\${OPS11X_FAKE_TRIVY_FAIL:-0}" = "1" ]; then
        exit 1
      fi
      if [[ "\$*" == *"/scan/image.tar"* ]]; then
        if [[ "\$*" != *"--ignore-unfixed"* ]] || [[ "\$*" != *"--skip-dirs /opt/ops11x/bin"* ]]; then
          echo "MISSING_OS_PYTHON_TRIVY_SCOPE" >&2
          exit 97
        fi
        if [ "\${OPS11X_FAKE_IMG_TRIVY_FAIL:-0}" = "1" ]; then
          exit 1
        fi
      fi
      exit 0
    fi
    if [[ "\$*" != *"command -v ssh >/dev/null"* ]]; then
      echo "MISSING_SSH_RUNTIME_PROBE" >&2
      exit 96
    fi
    if [ "\${OPS11X_FAKE_PROBE_FAIL:-0}" = "1" ]; then
      exit 1
    fi
    exit 0
    ;;
esac
EOF
  chmod 0755 "${STUB_DOCKER}"
}

teardown() {
  rm -rf "${TMP_DIR}"
}

@test "REQ-072: run-image-lab.sh is executable, prints --help, supports --dry-run, and exits 2 on invalid CLI flags" {
  [ -x "${IMG_LAB}" ]

  run bash "${IMG_LAB}" --help
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Usage: run-image-lab.sh"* ]]

  run bash "${IMG_LAB}" --dry-run
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"OPS-IMG-LAB-DRY"* ]]

  run bash "${IMG_LAB}" --dry-run --json
  [ "${status}" -eq 0 ]
  [[ "${output}" == *'"diagnostic_code":"OPS-IMG-LAB-DRY"'* ]]
  [[ "${output}" == *'"trivy_ok":false'* ]]
  [[ "${output}" == *'"trivy_status":"SKIPPED"'* ]]

  run bash "${IMG_LAB}" --image
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"OPS-CLI-001"* ]]

  run bash "${IMG_LAB}" --bogus-flag --json
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"OPS-CLI-001"* ]]
}

@test "Mandate 2: exits 0 on full offline pass (Trivy 0 + 13/13 probes) in human and --json modes" {
  : >"${DOCKER_LOG}"
  OPS11X_DOCKER_BIN="${STUB_DOCKER}" run bash "${IMG_LAB}" --image sinfallas/base-ops-11x:2.1.1
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"[PASS] run-image-lab.sh (OPS-IMG-LAB-000)"* ]]
  grep -qF "DOCKER:image inspect aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36" "${DOCKER_LOG}"

  # AUD3-012: QA_TRIVY_IMAGE pinned override and unpinned rejection
  : >"${DOCKER_LOG}"
  local custom_trivy="registry.internal/aquasec/trivy:0.77.0@sha256:1111111111111111111111111111111111111111111111111111111111111111"
  QA_TRIVY_IMAGE="${custom_trivy}" OPS11X_DOCKER_BIN="${STUB_DOCKER}" run bash "${IMG_LAB}" --json
  [ "${status}" -eq 0 ]
  grep -qF "DOCKER:image inspect ${custom_trivy}" "${DOCKER_LOG}"

  QA_TRIVY_IMAGE="aquasec/trivy:0.77.0" OPS11X_DOCKER_BIN="${STUB_DOCKER}" run bash "${IMG_LAB}" --json
  [ "${status}" -eq 1 ]
  [[ "${output}" == *'"trivy_status":"INVALID_REF"'* ]]
  [[ "${output}" == *'"diagnostic_code":"OPS-IMG-TRIVY-001"'* ]]

  # AUD3-010: Single-quote TMPDIR safe cleanup
  local qtmp="${TMP_DIR}/img'tmp"
  mkdir -p "${qtmp}"
  TMPDIR="${qtmp}" OPS11X_DOCKER_BIN="${STUB_DOCKER}" run bash "${IMG_LAB}" --json
  [ "${status}" -eq 0 ]
  [ -z "$(find "${qtmp}" -maxdepth 1 -name 'ops11x-trivy-img.*' -print)" ]

  local fake_cache="${TMP_DIR}/trivy-cache"
  mkdir -p "${fake_cache}/db" "${fake_cache}/java-db"
  QA11X_TRIVY_CACHE_DIR="${fake_cache}" OPS11X_DOCKER_BIN="${STUB_DOCKER}" run bash "${IMG_LAB}" --image sinfallas/base-ops-11x:2.1.1 --json
  [ "${status}" -eq 0 ]
  [[ "${output}" == *'"status":"PASS"'* ]]
  [[ "${output}" == *'"trivy_ok":true'* ]]
  [[ "${output}" == *'"trivy_status":"PASSED"'* ]]
  [[ "${output}" == *'"required_binaries":13'* ]]

  local flat_cache="${TMP_DIR}/trivy-flat"
  mkdir -p "${flat_cache}"
  QA11X_TRIVY_CACHE_DIR="${flat_cache}" OPS11X_DOCKER_BIN="${STUB_DOCKER}" run bash "${IMG_LAB}" --image sinfallas/base-ops-11x:2.1.1 --json
  [ "${status}" -eq 0 ]

  OPS11X_DOCKER_BIN="${STUB_DOCKER}" run bash "${IMG_LAB}" --skip-trivy --json
  [ "${status}" -eq 0 ]
  [[ "${output}" == *'"diagnostic_code":"OPS-IMG-LAB-000"'* ]]
  [[ "${output}" == *'"trivy_ok":false'* ]]
  [[ "${output}" == *'"trivy_status":"SKIPPED"'* ]]

  OPS11X_FAKE_NO_TRIVY=1 OPS11X_DOCKER_BIN="${STUB_DOCKER}" run bash "${IMG_LAB}" --json
  [ "${status}" -eq 1 ]
  [[ "${output}" == *'"trivy_ok":false'* ]]
  [[ "${output}" == *'"trivy_status":"UNAVAILABLE"'* ]]
  [[ "${output}" == *'"dockerfile_ok":true'* ]]
}

@test "Mandate 2: exits 20 NOT_APPLICABLE when image is absent from offline cache, and exits 1 on Trivy or probe failure" {
  OPS11X_FAKE_MISSING_IMG=1 OPS11X_DOCKER_BIN="${STUB_DOCKER}" run bash "${IMG_LAB}" --json
  [ "${status}" -eq 20 ]
  [[ "${output}" == *'"diagnostic_code":"OPS-IMG-NA-001"'* ]]

  OPS11X_FAKE_MISSING_IMG=1 OPS11X_DOCKER_BIN="${STUB_DOCKER}" run bash "${IMG_LAB}"
  [ "${status}" -eq 20 ]
  [[ "${output}" == *"Remediation:"* ]]

  OPS11X_FAKE_TRIVY_FAIL=1 OPS11X_DOCKER_BIN="${STUB_DOCKER}" run bash "${IMG_LAB}" --json
  [ "${status}" -eq 1 ]
  [[ "${output}" == *'"diagnostic_code":"OPS-IMG-TRIVY-001"'* ]]

  OPS11X_FAKE_SAVE_FAIL=1 OPS11X_DOCKER_BIN="${STUB_DOCKER}" run bash "${IMG_LAB}" --json
  [ "${status}" -eq 1 ]
  [[ "${output}" == *'"diagnostic_code":"OPS-IMG-TRIVY-001"'* ]]

  OPS11X_FAKE_IMG_TRIVY_FAIL=1 OPS11X_DOCKER_BIN="${STUB_DOCKER}" run bash "${IMG_LAB}" --json
  [ "${status}" -eq 1 ]
  [[ "${output}" == *'"diagnostic_code":"OPS-IMG-TRIVY-001"'* ]]

  OPS11X_FAKE_PROBE_FAIL=1 OPS11X_DOCKER_BIN="${STUB_DOCKER}" run bash "${IMG_LAB}" --json
  [ "${status}" -eq 1 ]
  [[ "${output}" == *'"diagnostic_code":"OPS-IMG-LAB-001"'* ]]
}

@test "Mandate 2: fails closed on missing Dockerfile/manifest, unpinned base, docker.sock, or non-root drift" {
  local bad_root="${TMP_DIR}/bad-repo"
  mkdir -p "${bad_root}/docker/base-ops-11x"

  OPS11X_REPO_ROOT="${bad_root}" run bash "${IMG_LAB}" --dry-run --json
  [ "${status}" -eq 1 ]

  printf 'FROM ubuntu:latest\nUSER root\n' >"${bad_root}/docker/base-ops-11x/Dockerfile"
  printf '{"require_non_root": true}\n' >"${bad_root}/docker/base-ops-11x/fleet-manifest-entry.json"
  OPS11X_REPO_ROOT="${bad_root}" run bash "${IMG_LAB}" --dry-run --json
  [ "${status}" -eq 1 ]

  printf 'ARG BASE_IMAGE=x@sha256:%064d\nUSER 10001:10001\n# /var/run/docker.sock\n' 0 >"${bad_root}/docker/base-ops-11x/Dockerfile"
  OPS11X_REPO_ROOT="${bad_root}" run bash "${IMG_LAB}" --dry-run --json
  [ "${status}" -eq 1 ]

  printf 'ARG BASE_IMAGE=x@sha256:%064d\nUSER 10001:10001\n' 0 >"${bad_root}/docker/base-ops-11x/Dockerfile"
  printf '{"require_non_root": false}\n' >"${bad_root}/docker/base-ops-11x/fleet-manifest-entry.json"
  OPS11X_REPO_ROOT="${bad_root}" run bash "${IMG_LAB}" --dry-run --json
  [ "${status}" -eq 1 ]
}
