#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# Post-install payload helper for ops-11x-target-host (manual Launchpad.net .deb).
set -euo pipefail

readonly ROOT_PREFIX="${OPS11X_ROOT_PREFIX:-}"
readonly SKIP_USERADD="${OPS11X_SKIP_USERADD:-0}"

configure_target_host() {
  if [ "${SKIP_USERADD}" != "1" ]; then
    if ! id -u ops-deploy >/dev/null 2>&1; then
      useradd --system --create-home --home-dir /home/ops-deploy --shell /bin/bash ops-deploy
      passwd -l ops-deploy >/dev/null 2>&1 || true
    fi
  fi

  install -d -m 0750 "${ROOT_PREFIX}/etc/ops-11x" "${ROOT_PREFIX}/etc/ops-11x/apps.d"
  install -d -m 0750 "${ROOT_PREFIX}/var/log/ops-11x"
  install -d -m 0755 "${ROOT_PREFIX}/etc/docker" "${ROOT_PREFIX}/etc/ops-11x/routes.d"
  install -d -m 0700 "${ROOT_PREFIX}/home/ops-deploy/.ssh"

  if [ "${SKIP_USERADD}" != "1" ]; then
    chown root:ops-deploy "${ROOT_PREFIX}/etc/ops-11x" "${ROOT_PREFIX}/etc/ops-11x/apps.d" "${ROOT_PREFIX}/var/log/ops-11x"
    touch "${ROOT_PREFIX}/var/log/ops-11x/deploy-gate.jsonl"
    chown root:ops-deploy "${ROOT_PREFIX}/var/log/ops-11x/deploy-gate.jsonl"
    chmod 0660 "${ROOT_PREFIX}/var/log/ops-11x/deploy-gate.jsonl"
    chown ops-deploy:ops-deploy "${ROOT_PREFIX}/home/ops-deploy/.ssh"
  fi

  if [ -f "${ROOT_PREFIX}/usr/local/lib/ops-11x/deploy-gate" ]; then
    chmod 0755 "${ROOT_PREFIX}/usr/local/lib/ops-11x/deploy-gate"
  fi

  if [ ! -f "${ROOT_PREFIX}/etc/docker/daemon.json" ] && [ -f "${ROOT_PREFIX}/etc/docker/daemon.json.ops11x" ]; then
    install -m 0644 "${ROOT_PREFIX}/etc/docker/daemon.json.ops11x" "${ROOT_PREFIX}/etc/docker/daemon.json"
  fi
}

main() {
  if [ "${1:-}" = "configure" ]; then
    configure_target_host
  fi
}

main "$@"
