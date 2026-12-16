#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# Post-install payload helper for ops-11x-runner-host (manual Launchpad.net .deb).
set -euo pipefail

readonly ROOT_PREFIX="${OPS11X_ROOT_PREFIX:-}"

configure_runner_host() {
  install -d -m 0750 "${ROOT_PREFIX}/etc/ops-11x/runner"
  if [ -f "${ROOT_PREFIX}/etc/ops-11x/runner/config.toml.template" ]; then
    chmod 0640 "${ROOT_PREFIX}/etc/ops-11x/runner/config.toml.template"
  fi
}

main() {
  if [ "${1:-}" = "configure" ]; then
    configure_runner_host
  fi
}

main "$@"
