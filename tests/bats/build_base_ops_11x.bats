#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# BATS suite for scripts/build-base-ops-11x.sh (BuildKit docker-container multi-arch build, Trivy OCI scan, and opt-in push).

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  BUILD_SCRIPT="${REPO_ROOT}/scripts/build-base-ops-11x.sh"
  TMP_DIR="$(mktemp -d /tmp/ops11x-bats-buildimg-XXXXXX)"
  STUB_DOCKER="${TMP_DIR}/fake-docker"
  STUB_LAB="${TMP_DIR}/fake-lab.sh"
  DOCKER_LOG="${TMP_DIR}/docker.log"
  LAB_LOG="${TMP_DIR}/lab.log"
  FAKE_TRIVY_CACHE="${TMP_DIR}/trivy-cache"
  mkdir -p "${FAKE_TRIVY_CACHE}/db" "${FAKE_TRIVY_CACHE}/java-db"
  printf 'fake-db' >"${FAKE_TRIVY_CACHE}/db/trivy.db"

  cat >"${STUB_LAB}" <<EOF
#!/usr/bin/env bash
set -euo pipefail
printf 'LAB:%s\n' "\$*" >>"${LAB_LOG}"
if [ "\${OPS11X_FAKE_LAB_FAIL:-0}" = "1" ]; then
  exit 1
fi
exit 0
EOF
  chmod 0755 "${STUB_LAB}"

  cat >"${STUB_DOCKER}" <<EOF
#!/usr/bin/env bash
set -euo pipefail
printf 'DOCKER:%s\n' "\$*" >>"${DOCKER_LOG}"
sub="\${1:-}"
shift || true
case "\${sub}" in
  image)
    if [[ "\$*" == "inspect "* ]]; then
      if [ "\${OPS11X_FAKE_NO_TRIVY:-0}" = "1" ]; then
        exit 1
      fi
    fi
    exit 0
    ;;
  pull)
    if [ "\${OPS11X_FAKE_PULL_FAIL:-0}" = "1" ]; then
      exit 1
    fi
    exit 0
    ;;
  buildx)
    bsub="\${1:-}"
    shift || true
    case "\${bsub}" in
      rm)
        exit 0
        ;;
      create)
        if [[ "\$*" != *"--driver docker-container"* ]] || [[ "\$*" != *"--bootstrap"* ]]; then
          echo "MISSING_DOCKER_CONTAINER_DRIVER" >&2
          exit 91
        fi
        if [ "\${OPS11X_FAKE_CREATE_FAIL:-0}" = "1" ]; then
          exit 1
        fi
        exit 0
        ;;
      build)
        if [[ "\$*" == *"--output type=oci"* ]]; then
          if [ "\${OPS11X_FAKE_OCI_FAIL:-0}" = "1" ]; then
            exit 1
          fi
          for arg in "\$@"; do
            if [[ "\${arg}" == type=oci,tar=false,dest=* ]]; then
              mkdir -p "\${arg#type=oci,tar=false,dest=}"
            fi
          done
          exit 0
        fi
        if [[ "\$*" == *"--load"* ]]; then
          if [ "\${OPS11X_FAKE_LOAD_FAIL:-0}" = "1" ]; then
            exit 1
          fi
          exit 0
        fi
        if [[ "\$*" == *"--push"* ]]; then
          if [ "\${OPS11X_FAKE_PUSH_FAIL:-0}" = "1" ]; then
            exit 1
          fi
          exit 0
        fi
        exit 0
        ;;
    esac
    ;;
  run)
    if [[ "\$*" == *"--privileged"* ]] || [[ "\$*" == *"binfmt"* ]]; then
      echo "FORBIDDEN_PRIVILEGED_BINFMT" >&2
      exit 99
    fi
    for req_flag in "--cap-drop=ALL" "--security-opt=no-new-privileges:true" "--read-only"; do
      if [[ "\$*" != *"\${req_flag}"* ]]; then
        echo "MISSING_HARDENING_FLAG:\${req_flag}" >&2
        exit 98
      fi
    done
    if [[ "\$*" == *" config "* ]]; then
      if [ "\${OPS11X_FAKE_TRIVY_CFG_FAIL:-0}" = "1" ]; then
        exit 1
      fi
      exit 0
    fi
    if [[ "\$*" == *" image --input "* ]]; then
      if [[ "\$*" != *"--ignore-unfixed"* ]] || [[ "\$*" != *"--skip-dirs /opt/ops11x/bin"* ]]; then
        echo "MISSING_OS_PYTHON_TRIVY_SCOPE" >&2
        exit 97
      fi
      if [ "\${OPS11X_FAKE_TRIVY_IMG_FAIL:-0}" = "1" ]; then
        exit 1
      fi
      exit 0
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

@test "build-base-ops-11x.sh: executable, --help, --dry-run (human + JSON), and exit 2 on CLI errors" {
  [ -x "${BUILD_SCRIPT}" ]

  run bash "${BUILD_SCRIPT}" --help
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Usage: build-base-ops-11x.sh"* ]]

  run bash "${BUILD_SCRIPT}" --dry-run
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"[PASS] build-base-ops-11x.sh (OPS-IMG-BUILD-DRY)"* ]]
  [[ "${output}" == *"platforms=linux/amd64,linux/arm64"* ]]
  [[ "${output}" == *"pushed=false"* ]]

  run bash "${BUILD_SCRIPT}" --dry-run --json --version 2.1.2 --repo sinfallas/base-ops-11x --platforms linux/amd64,linux/arm64
  [ "${status}" -eq 0 ]
  [[ "${output}" == *'"diagnostic_code":"OPS-IMG-BUILD-DRY"'* ]]
  [[ "${output}" == *'"version":"2.1.2"'* ]]
  [[ "${output}" == *'"pushed":false'* ]]

  for bad_flag in --version --repo --platforms --unknown; do
    run bash "${BUILD_SCRIPT}" "${bad_flag}"
    [ "${status}" -eq 2 ]
    [[ "${output}" == *"OPS-CLI-001"* ]]
  done
}

@test "build-base-ops-11x.sh: rejects root UID, missing context, invalid SemVer, invalid platforms, and unpinned Trivy" {
  OPS11X_TEST_EUID=0 run bash "${BUILD_SCRIPT}" --dry-run --json
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"OPS-IMG-BUILD-ROOT"* ]]

  local bad_root="${TMP_DIR}/bad-root"
  mkdir -p "${bad_root}/docker/base-ops-11x"
  OPS11X_REPO_ROOT="${bad_root}" run bash "${BUILD_SCRIPT}" --dry-run
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"OPS-IMG-BUILD-CTX"* ]]

  run bash "${BUILD_SCRIPT}" --dry-run --version "not-semver!"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"OPS-IMG-BUILD-VER"* ]]

  run bash "${BUILD_SCRIPT}" --dry-run --platforms "linux/386"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"OPS-IMG-BUILD-PLAT"* ]]

  OPS11X_TRIVY_IMAGE="aquasec/trivy:latest" run bash "${BUILD_SCRIPT}" --dry-run
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"OPS-IMG-TRIVY-001"* ]]
}

@test "build-base-ops-11x.sh: multi-arch docker-container build, per-arch Trivy OCI scans, host lab, zero push by default" {
  : >"${DOCKER_LOG}"
  : >"${LAB_LOG}"
  OPS11X_DOCKER_BIN="${STUB_DOCKER}" \
    OPS11X_IMAGE_LAB_BIN="${STUB_LAB}" \
    QA11X_TRIVY_CACHE_DIR="${FAKE_TRIVY_CACHE}" \
    run bash "${BUILD_SCRIPT}" --json
  [ "${status}" -eq 0 ]
  [[ "${output}" == *'"diagnostic_code":"OPS-IMG-BUILD-000"'* ]]
  [[ "${output}" == *'"trivy_status":"PASSED"'* ]]
  [[ "${output}" == *'"runtime_lab_ok":true'* ]]
  [[ "${output}" == *'"pushed":false'* ]]

  grep -qF -- "--driver docker-container --bootstrap" "${DOCKER_LOG}"
  grep -qF -- "--platform linux/amd64" "${DOCKER_LOG}"
  grep -qF -- "--platform linux/arm64" "${DOCKER_LOG}"
  grep -qF -- "--input /scan/linux-amd64" "${DOCKER_LOG}"
  grep -qF -- "--input /scan/linux-arm64" "${DOCKER_LOG}"
  grep -qF -- "--offline-scan" "${DOCKER_LOG}"
  grep -qF -- "buildx rm -f ops11x-multiarch-builder" "${DOCKER_LOG}"
  grep -qF -- "image rm -f sinfallas/base-ops-11x:" "${DOCKER_LOG}"
  ! grep -qF -- "--push" "${DOCKER_LOG}"
  grep -qF -- "--skip-trivy" "${LAB_LOG}"
}

@test "build-base-ops-11x.sh: supports opt-in --push, --no-latest, online Trivy DB fallback, --skip-trivy, and arm64 host detection" {
  : >"${DOCKER_LOG}"
  local empty_cache="${TMP_DIR}/empty-trivy-cache"
  OPS11X_DOCKER_BIN="${STUB_DOCKER}" \
    OPS11X_IMAGE_LAB_BIN="${STUB_LAB}" \
    QA11X_TRIVY_CACHE_DIR="${empty_cache}" \
    OPS11X_FAKE_NO_TRIVY=1 \
    QA_OFFLINE=0 \
    run bash "${BUILD_SCRIPT}" --push
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"pushed=true"* ]]
  grep -qF -- "DOCKER:pull " "${DOCKER_LOG}"
  grep -qF -- "--db-repository " "${DOCKER_LOG}"
  grep -qF -- "--push -t sinfallas/base-ops-11x:" "${DOCKER_LOG}"
  grep -qF -- "-t sinfallas/base-ops-11x:latest" "${DOCKER_LOG}"

  : >"${DOCKER_LOG}"
  OPS11X_DOCKER_BIN="${STUB_DOCKER}" \
    OPS11X_IMAGE_LAB_BIN="${STUB_LAB}" \
    OPS11X_TEST_ARCH="aarch64" \
    run bash "${BUILD_SCRIPT}" --push --no-latest --skip-trivy --platforms linux/arm64
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"trivy=SKIPPED"* ]]
  [[ "${output}" == *"runtime_lab=true"* ]]
  [[ "${output}" == *"pushed=true"* ]]
  ! grep -qF -- ":latest" "${DOCKER_LOG}"

  : >"${DOCKER_LOG}"
  OPS11X_DOCKER_BIN="${STUB_DOCKER}" \
    OPS11X_IMAGE_LAB_BIN="${STUB_LAB}" \
    OPS11X_TEST_ARCH="x86_64" \
    run bash "${BUILD_SCRIPT}" --skip-trivy --platforms linux/arm64
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"runtime_lab=false"* ]]

  OPS11X_DOCKER_BIN="${STUB_DOCKER}" \
    OPS11X_IMAGE_LAB_BIN="${STUB_LAB}" \
    run bash "${BUILD_SCRIPT}" --skip-trivy --skip-runtime-lab --platforms linux/amd64
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"runtime_lab=false"* ]]
}

@test "build-base-ops-11x.sh: fails closed on offline missing Trivy, pull/config/scan/build/load/lab/push/arch failures" {
  OPS11X_DOCKER_BIN="${STUB_DOCKER}" OPS11X_FAKE_NO_TRIVY=1 QA_OFFLINE=1 run bash "${BUILD_SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"OPS-IMG-TRIVY-001"* ]]

  OPS11X_DOCKER_BIN="${STUB_DOCKER}" OPS11X_FAKE_NO_TRIVY=1 OPS11X_FAKE_PULL_FAIL=1 QA_OFFLINE=0 run bash "${BUILD_SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"OPS-IMG-TRIVY-001"* ]]

  OPS11X_DOCKER_BIN="${STUB_DOCKER}" OPS11X_FAKE_TRIVY_CFG_FAIL=1 run bash "${BUILD_SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"OPS-IMG-TRIVY-001"* ]]

  OPS11X_DOCKER_BIN="${STUB_DOCKER}" OPS11X_FAKE_CREATE_FAIL=1 run bash "${BUILD_SCRIPT}" --skip-trivy
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"OPS-IMG-BUILD-BUILDER"* ]]

  OPS11X_DOCKER_BIN="${STUB_DOCKER}" OPS11X_FAKE_OCI_FAIL=1 run bash "${BUILD_SCRIPT}" --skip-trivy
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"OPS-IMG-BUILD-OCI"* ]]

  OPS11X_DOCKER_BIN="${STUB_DOCKER}" QA11X_TRIVY_CACHE_DIR="${FAKE_TRIVY_CACHE}" OPS11X_FAKE_TRIVY_IMG_FAIL=1 run bash "${BUILD_SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"OPS-IMG-TRIVY-001"* ]]

  OPS11X_DOCKER_BIN="${STUB_DOCKER}" OPS11X_FAKE_LOAD_FAIL=1 run bash "${BUILD_SCRIPT}" --skip-trivy
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"OPS-IMG-BUILD-LOAD"* ]]

  OPS11X_DOCKER_BIN="${STUB_DOCKER}" OPS11X_IMAGE_LAB_BIN="${STUB_LAB}" OPS11X_FAKE_LAB_FAIL=1 run bash "${BUILD_SCRIPT}" --skip-trivy
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"OPS-IMG-LAB-001"* ]]

  OPS11X_DOCKER_BIN="${STUB_DOCKER}" OPS11X_IMAGE_LAB_BIN="${STUB_LAB}" OPS11X_FAKE_PUSH_FAIL=1 run bash "${BUILD_SCRIPT}" --skip-trivy --skip-runtime-lab --push
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"OPS-IMG-BUILD-PUSH"* ]]

  OPS11X_DOCKER_BIN="${STUB_DOCKER}" OPS11X_TEST_ARCH="s390x" run bash "${BUILD_SCRIPT}" --skip-trivy
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"OPS-IMG-BUILD-ARCH"* ]]
}
