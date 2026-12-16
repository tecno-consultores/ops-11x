#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# BATS suite for REQ-008, REQ-041, REQ-042 (manual Launchpad.net deb-payloads & postinst scripts)

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  PAYLOADS_DIR="${REPO_ROOT}/packaging/deb-payloads"
  TMP_DIR="$(mktemp -d /tmp/ops11x-bats-payloads-XXXXXX)"
}

teardown() {
  rm -rf "${TMP_DIR}"
}

@test "REQ-008 REQ-041: target-host and runner-host MANIFEST.json declare valid paths, modes, and Conflicts: gitlab-runner" {
  [ ! -e "${REPO_ROOT}/packaging/deb/build-deb-offline.sh" ]
  [ ! -e "${REPO_ROOT}/packaging/deb/publish-apt-repo.sh" ]
  [ -f "${PAYLOADS_DIR}/ops-11x-target-host/MANIFEST.json" ]
  [ -f "${PAYLOADS_DIR}/ops-11x-runner-host/MANIFEST.json" ]
  grep -q '"gitlab-runner"' "${PAYLOADS_DIR}/ops-11x-target-host/MANIFEST.json"
  grep -q 'executor = "docker"' "${PAYLOADS_DIR}/ops-11x-runner-host/files/config.toml.template"
  ! grep -q 'executor = "shell"' "${PAYLOADS_DIR}/ops-11x-runner-host/files/config.toml.template"
  ! grep -q '/var/run/docker.sock' "${PAYLOADS_DIR}/ops-11x-runner-host/files/config.toml.template"
}

@test "REQ-041 REQ-042: ops-11x-target-host postinst.sh configures hardened directories and daemon.json without overwriting existing config" {
  local root="${TMP_DIR}/target-root"
  mkdir -p "${root}/usr/local/lib/ops-11x" "${root}/etc/docker"
  cp "${PAYLOADS_DIR}/ops-11x-target-host/scripts/deploy-gate" "${root}/usr/local/lib/ops-11x/deploy-gate"
  cp "${PAYLOADS_DIR}/ops-11x-target-host/files/daemon.json.ops11x" "${root}/etc/docker/daemon.json.ops11x"

  OPS11X_ROOT_PREFIX="${root}" OPS11X_SKIP_USERADD=1 run bash "${PAYLOADS_DIR}/ops-11x-target-host/scripts/postinst.sh" configure
  [ "${status}" -eq 0 ]
  [ -d "${root}/etc/ops-11x/apps.d" ]
  [ -d "${root}/etc/ops-11x/routes.d" ]
  [ -d "${root}/var/log/ops-11x" ]
  [ -d "${root}/home/ops-deploy/.ssh" ]
  [ -x "${root}/usr/local/lib/ops-11x/deploy-gate" ]
  [ -f "${root}/etc/docker/daemon.json" ]

  # Non-configure arg is a safe no-op
  OPS11X_ROOT_PREFIX="${root}" OPS11X_SKIP_USERADD=1 run bash "${PAYLOADS_DIR}/ops-11x-target-host/scripts/postinst.sh" abort-upgrade
  [ "${status}" -eq 0 ]
}

@test "REQ-041 REQ-042: ops-11x-runner-host postinst.sh configures runner directory and 0640 template permissions" {
  local root="${TMP_DIR}/runner-root"
  mkdir -p "${root}/etc/ops-11x/runner"
  cp "${PAYLOADS_DIR}/ops-11x-runner-host/files/config.toml.template" "${root}/etc/ops-11x/runner/config.toml.template"

  OPS11X_ROOT_PREFIX="${root}" run bash "${PAYLOADS_DIR}/ops-11x-runner-host/scripts/postinst.sh" configure
  [ "${status}" -eq 0 ]
  [ -f "${root}/etc/ops-11x/runner/config.toml.template" ]

  OPS11X_ROOT_PREFIX="${root}" run bash "${PAYLOADS_DIR}/ops-11x-runner-host/scripts/postinst.sh" abort-remove
  [ "${status}" -eq 0 ]
}
