#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# BATS suite for Mandate 2 (scripts/run-image-lab.sh — sinfallas/base-ops-11x offline Docker image lab)

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  IMG_LAB="${REPO_ROOT}/scripts/run-image-lab.sh"
  TMP_DIR="$(mktemp -d /tmp/ops11x-bats-imglab-XXXXXX)"
  STUB_DOCKER="${TMP_DIR}/fake-docker"
  cat >"${STUB_DOCKER}" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
sub="${1:-}"
shift || true
case "${sub}" in
  images)
    if [ "${OPS11X_FAKE_NO_TRIVY:-0}" = "1" ]; then
      exit 0
    fi
    echo "trivy-stub-id"
    exit 0
    ;;
  image)
    if [ "${OPS11X_FAKE_MISSING_IMG:-0}" = "1" ]; then
      exit 1
    fi
    echo "{}"
    exit 0
    ;;
  run)
    if [[ "$*" == *"trivy-stub-id"* ]]; then
      if [ "${OPS11X_FAKE_TRIVY_FAIL:-0}" = "1" ]; then
        exit 1
      fi
      exit 0
    fi
    if [ "${OPS11X_FAKE_PROBE_FAIL:-0}" = "1" ]; then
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

  run bash "${IMG_LAB}" --image
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"OPS-CLI-001"* ]]

  run bash "${IMG_LAB}" --bogus-flag --json
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"OPS-CLI-001"* ]]
}

@test "Mandate 2: exits 0 on full offline pass (Trivy 0 + 15/15 probes) in human and --json modes" {
  OPS11X_DOCKER_BIN="${STUB_DOCKER}" run bash "${IMG_LAB}" --image sinfallas/base-ops-11x:1.0.2
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"[PASS] run-image-lab.sh (OPS-IMG-LAB-000)"* ]]

  OPS11X_DOCKER_BIN="${STUB_DOCKER}" run bash "${IMG_LAB}" --image sinfallas/base-ops-11x:1.0.2 --json
  [ "${status}" -eq 0 ]
  [[ "${output}" == *'"status":"PASS"'* ]]
  [[ "${output}" == *'"required_binaries":15'* ]]

  OPS11X_DOCKER_BIN="${STUB_DOCKER}" run bash "${IMG_LAB}" --skip-trivy --json
  [ "${status}" -eq 0 ]
  [[ "${output}" == *'"diagnostic_code":"OPS-IMG-LAB-000"'* ]]

  OPS11X_FAKE_NO_TRIVY=1 OPS11X_DOCKER_BIN="${STUB_DOCKER}" run bash "${IMG_LAB}" --json
  [ "${status}" -eq 0 ]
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
