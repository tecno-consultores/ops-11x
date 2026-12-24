#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# Post-install payload helper for ops-11x-target-host (manual Launchpad.net .deb v2.0.0).
set -euo pipefail

readonly ROOT_PREFIX="${OPS11X_ROOT_PREFIX:-}"
readonly SKIP_USERADD="${OPS11X_SKIP_USERADD:-0}"
readonly SKIP_DOCKER_NET="${OPS11X_SKIP_DOCKER_NET:-0}"
readonly DOCKER_BIN="${OPS11X_DOCKER_BIN:-docker}"

ensure_internal_docker_network() {
  [ "${SKIP_DOCKER_NET}" != "1" ] || return 0
  command -v "${DOCKER_BIN}" >/dev/null 2>&1 || return 0
  if ! "${DOCKER_BIN}" network inspect ops11x_data_internal >/dev/null 2>&1; then
    "${DOCKER_BIN}" network create --driver bridge --internal ops11x_data_internal >/dev/null 2>&1 || true
  fi
}

configure_target_host() {
  if [ "${SKIP_USERADD}" != "1" ]; then
    if ! id -u ops-deploy >/dev/null 2>&1; then
      useradd --system --create-home --home-dir /home/ops-deploy --shell /bin/bash ops-deploy
      passwd -l ops-deploy >/dev/null 2>&1 || true
    fi
  fi

  install -d -m 0750 "${ROOT_PREFIX}/etc/ops-11x" "${ROOT_PREFIX}/etc/ops-11x/apps.d" "${ROOT_PREFIX}/var/lib/ops-11x/state"
  install -d -m 0700 "${ROOT_PREFIX}/etc/ops-11x/secrets"
  install -d -m 0750 "${ROOT_PREFIX}/var/log/ops-11x"
  install -d -m 0755 "${ROOT_PREFIX}/etc/docker" "${ROOT_PREFIX}/etc/ops-11x/routes.d"
  install -d -m 0700 "${ROOT_PREFIX}/home/ops-deploy/.ssh"

  if [ "${SKIP_USERADD}" != "1" ]; then
    chown root:ops-deploy "${ROOT_PREFIX}/etc/ops-11x" "${ROOT_PREFIX}/etc/ops-11x/apps.d" "${ROOT_PREFIX}/var/log/ops-11x" "${ROOT_PREFIX}/var/lib/ops-11x/state"
    touch "${ROOT_PREFIX}/var/log/ops-11x/deploy-gate.jsonl"
    chown root:ops-deploy "${ROOT_PREFIX}/var/log/ops-11x/deploy-gate.jsonl"
    chmod 0660 "${ROOT_PREFIX}/var/log/ops-11x/deploy-gate.jsonl"
    chown ops-deploy:ops-deploy "${ROOT_PREFIX}/home/ops-deploy/.ssh"
  fi

  local bin_path=""
  for bin_path in \
    "${ROOT_PREFIX}/usr/local/lib/ops-11x/deploy-gate" \
    "${ROOT_PREFIX}/usr/local/lib/ops-11x/ops-11x-restic-backup" \
    "${ROOT_PREFIX}/usr/bin/ops-11x-host-init"; do
    if [ -f "${bin_path}" ]; then
      chmod 0755 "${bin_path}"
    fi
  done

  if [ ! -f "${ROOT_PREFIX}/etc/docker/daemon.json" ] && [ -f "${ROOT_PREFIX}/etc/docker/daemon.json.ops11x" ]; then
    install -m 0644 "${ROOT_PREFIX}/etc/docker/daemon.json.ops11x" "${ROOT_PREFIX}/etc/docker/daemon.json"
  fi

  ensure_internal_docker_network
}

main() {
  if [ "${1:-}" = "configure" ]; then
    configure_target_host
  fi
}

main "$@"
