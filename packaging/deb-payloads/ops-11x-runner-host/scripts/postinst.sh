#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# Post-install payload helper for ops-11x-runner-host (manual Launchpad.net .deb v2.1.1).
set -euo pipefail

readonly ROOT_PREFIX="${OPS11X_ROOT_PREFIX:-}"

configure_runner_host() {
  install -d -m 0750 "${ROOT_PREFIX}/etc/ops-11x/runner"
  local tpl=""
  for tpl in \
    "${ROOT_PREFIX}/etc/ops-11x/runner/config.toml.template" \
    "${ROOT_PREFIX}/etc/ops-11x/runner/github-runner.compose.yml.template"; do
    if [ -f "${tpl}" ]; then
      chmod 0640 "${tpl}"
    fi
  done
  if [ -f "${ROOT_PREFIX}/usr/bin/ops-11x-runner-register" ]; then
    chmod 0755 "${ROOT_PREFIX}/usr/bin/ops-11x-runner-register"
  fi
  if [ -z "${ROOT_PREFIX}" ] && [ "$(id -u)" -eq 0 ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload 2>/dev/null || true
  fi
}

main() {
  if [ "${1:-}" = "configure" ]; then
    configure_runner_host
  fi
}

main "$@"
