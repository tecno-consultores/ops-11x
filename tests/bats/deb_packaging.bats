#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# BATS suite for REQ-005 & REQ-008 (Reproducible offline .deb packaging)

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  BUILD_SCRIPT="${REPO_ROOT}/packaging/deb/build-deb-offline.sh"
  OUT_DIR="$(mktemp -d /tmp/ops11x-bats-deb-XXXXXX)"
}

teardown() {
  rm -rf "${OUT_DIR}"
}

@test "REQ-005: builds 6 reproducible .deb packages (Ubuntu 24.04 + Debian 12) with identical SHA-256" {
  OPS11X_IN_DOCKER=1 SOURCE_DATE_EPOCH=1765800000 run bash "${BUILD_SCRIPT}" --out-dir "${OUT_DIR}" --verify-reproducible
  [ "${status}" -eq 0 ]
  [ "$(find "${OUT_DIR}" -maxdepth 1 -name '*.deb' | wc -l)" -eq 6 ]
  [ -f "${OUT_DIR}/SHA256SUMS" ]
}

@test "REQ-008: ops-11x-target-host enforces Depends ops-11x-deploy-gate, Conflicts gitlab-runner, and hardened Docker daemon" {
  OPS11X_IN_DOCKER=1 SOURCE_DATE_EPOCH=1765800000 run bash "${BUILD_SCRIPT}" --out-dir "${OUT_DIR}"
  [ "${status}" -eq 0 ]

  local target_deb="${OUT_DIR}/ops-11x-target-host_0.1.0-1+debian12_all.deb"
  [ -f "${target_deb}" ]

  run dpkg-deb --info "${target_deb}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Depends: ops-11x-deploy-gate"* ]]
  [[ "${output}" == *"Conflicts: gitlab-runner"* ]]

  local daemon_json="${BATS_TEST_DIRNAME}/../../packaging/deb/ops-11x-target-host/etc/docker/daemon.json.ops11x"
  grep -q '"live-restore": true' "${daemon_json}"
  grep -q '"no-new-privileges": true' "${daemon_json}"
  grep -q '"icc": false' "${daemon_json}"
  ! grep -q 'tcp://' "${daemon_json}"
}

@test "REQ-008: ops-11x-runner-host enforces Docker executor, BuildKit, zstd, and forbids shell executor or docker.sock" {
  local runner_tpl="${BATS_TEST_DIRNAME}/../../packaging/deb/ops-11x-runner-host/etc/ops-11x/runner/config.toml.template"
  grep -q 'executor = "docker"' "${runner_tpl}"
  grep -q 'DOCKER_BUILDKIT=1' "${runner_tpl}"
  grep -q 'zstd' "${runner_tpl}"
  grep -q 'privileged = false' "${runner_tpl}"
  ! grep -Ev '^[[:space:]]*#' "${runner_tpl}" | grep -q 'executor = "shell"'
  ! grep -Ev '^[[:space:]]*#' "${runner_tpl}" | grep -q 'docker\.sock'
}

@test "REQ-005: rejects unknown CLI flag and delegates to hardened non-root Docker from host" {
  OPS11X_IN_DOCKER=1 run bash "${BUILD_SCRIPT}" --unknown-flag
  [ "${status}" -eq 2 ]

  local stub_docker="${OUT_DIR}/stub-docker.sh"
  cat >"${stub_docker}" <<'EOF'
#!/usr/bin/env bash
printf 'DOCKER_ARGS=%s\n' "$*"
EOF
  chmod +x "${stub_docker}"

  OPS11X_IN_DOCKER=0 OPS11X_FORCE_DELEGATE=1 OPS11X_DOCKER_BIN="${stub_docker}" \
    run bash "${BUILD_SCRIPT}" --verify-reproducible
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"--cap-drop=ALL"* ]]
  [[ "${output}" == *"--network none"* ]]
  [[ "${output}" == *"--verify-reproducible"* ]]
}

@test "REQ-005 & REQ-008: validate_deb_policy rejects broken target-host conflicts, world-writable files, and missing conffiles" {
  local bad_stage="${OUT_DIR}/bad-pkg"
  mkdir -p "${bad_stage}/DEBIAN" "${bad_stage}/etc/ops-11x"
  cat >"${bad_stage}/DEBIAN/control" <<'EOF'
Package: ops-11x-target-host
Version: 0.1.0-1
Architecture: all
Maintainer: Test <test@example.invalid>
Description: Broken target package missing conflicts
EOF
  printf 'x\n' >"${bad_stage}/etc/ops-11x/unlisted.conf"
  chmod 0644 "${bad_stage}/etc/ops-11x/unlisted.conf"
  dpkg-deb --root-owner-group --build "${bad_stage}" "${OUT_DIR}/no-conflicts.deb" >/dev/null
  OPS11X_IN_DOCKER=1 run bash "${BUILD_SCRIPT}" --validate-deb "${OUT_DIR}/no-conflicts.deb" "ops-11x-target-host"
  [ "${status}" -eq 1 ]

  printf 'Conflicts: gitlab-runner\n' >>"${bad_stage}/DEBIAN/control"
  dpkg-deb --root-owner-group --build "${bad_stage}" "${OUT_DIR}/no-depends.deb" >/dev/null
  OPS11X_IN_DOCKER=1 run bash "${BUILD_SCRIPT}" --validate-deb "${OUT_DIR}/no-depends.deb" "ops-11x-target-host"
  [ "${status}" -eq 1 ]

  printf 'Depends: ops-11x-deploy-gate\n' >>"${bad_stage}/DEBIAN/control"
  dpkg-deb --root-owner-group --build "${bad_stage}" "${OUT_DIR}/no-conffiles.deb" >/dev/null
  OPS11X_IN_DOCKER=1 run bash "${BUILD_SCRIPT}" --validate-deb "${OUT_DIR}/no-conffiles.deb" "ops-11x-target-host"
  [ "${status}" -eq 1 ]

  chmod 0666 "${bad_stage}/etc/ops-11x/unlisted.conf"
  dpkg-deb --root-owner-group --build "${bad_stage}" "${OUT_DIR}/world-writable.deb" >/dev/null
  OPS11X_IN_DOCKER=1 run bash "${BUILD_SCRIPT}" --validate-deb "${OUT_DIR}/world-writable.deb" "ops-11x-target-host"
  [ "${status}" -eq 1 ]
}
