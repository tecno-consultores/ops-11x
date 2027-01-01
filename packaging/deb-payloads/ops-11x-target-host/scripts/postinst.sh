#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# Post-install payload helper for ops-11x-target-host (manual Launchpad.net .deb v2.1.2-2).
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

reload_live_host_services() {
  [ -z "${ROOT_PREFIX}" ] || return 0
  [ "$(id -u)" -eq 0 ] || return 0
  if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload 2>/dev/null || true
    if command -v sshd >/dev/null 2>&1 && sshd -t 2>/dev/null; then
      systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
    fi
  fi
  if command -v sysctl >/dev/null 2>&1; then
    sysctl --system >/dev/null 2>&1 || true
  fi
}

configure_target_host() {
  if [ "${SKIP_USERADD}" != "1" ]; then
    if ! id -u ops-deploy >/dev/null 2>&1; then
      useradd --system --home-dir /var/lib/ops-11x --shell /bin/bash ops-deploy
    fi
    # Use '*' (not passwd -l '!') so OpenSSH publickey authentication remains permitted without password login.
    usermod -p '*' ops-deploy >/dev/null 2>&1 || true
  fi

  install -d -m 0750 "${ROOT_PREFIX}/etc/ops-11x" "${ROOT_PREFIX}/etc/ops-11x/apps.d" "${ROOT_PREFIX}/var/lib/ops-11x" "${ROOT_PREFIX}/var/lib/ops-11x/backups" "${ROOT_PREFIX}/var/log/ops-11x"
  install -d -m 0755 "${ROOT_PREFIX}/run/ops-11x" "${ROOT_PREFIX}/etc/docker" "${ROOT_PREFIX}/etc/ops-11x/routes.d" "${ROOT_PREFIX}/usr/bin" "${ROOT_PREFIX}/usr/local/lib/ops-11x"
  install -d -m 0770 "${ROOT_PREFIX}/var/lib/ops-11x/state" "${ROOT_PREFIX}/var/lib/ops-11x/staging" "${ROOT_PREFIX}/run/ops-11x/deploy"
  install -d -m 0700 "${ROOT_PREFIX}/etc/ops-11x/secrets" "${ROOT_PREFIX}/var/cache/ops-11x-restic" "${ROOT_PREFIX}/run/ops-11x/backup"
  chmod 0755 "${ROOT_PREFIX}/run/ops-11x"
  chmod 0770 "${ROOT_PREFIX}/var/lib/ops-11x/state" "${ROOT_PREFIX}/var/lib/ops-11x/staging" "${ROOT_PREFIX}/run/ops-11x/deploy"
  chmod 0700 "${ROOT_PREFIX}/etc/ops-11x/secrets" "${ROOT_PREFIX}/var/cache/ops-11x-restic" "${ROOT_PREFIX}/run/ops-11x/backup"

  # Migrate legacy /home/ops-deploy/.ssh/authorized_keys to /etc/ops-11x/ops-deploy.authorized_keys on upgrade.
  local legacy_auth="${ROOT_PREFIX}/home/ops-deploy/.ssh/authorized_keys"
  local target_auth="${ROOT_PREFIX}/etc/ops-11x/ops-deploy.authorized_keys"
  if [ -f "${legacy_auth}" ] && [ ! -L "${legacy_auth}" ] && [ ! -e "${target_auth}" ] && [ ! -L "${target_auth}" ]; then
    install -m 0640 "${legacy_auth}" "${target_auth}"
  fi

  if [ "${SKIP_USERADD}" != "1" ]; then
    chown root:ops-deploy "${ROOT_PREFIX}/etc/ops-11x" "${ROOT_PREFIX}/etc/ops-11x/apps.d" "${ROOT_PREFIX}/var/log/ops-11x" "${ROOT_PREFIX}/var/lib/ops-11x" "${ROOT_PREFIX}/var/lib/ops-11x/state" "${ROOT_PREFIX}/var/lib/ops-11x/staging" "${ROOT_PREFIX}/var/lib/ops-11x/backups" "${ROOT_PREFIX}/run/ops-11x/deploy"
    if [ -f "${ROOT_PREFIX}/etc/ops-11x/authorized_keys.template" ]; then
      chown root:ops-deploy "${ROOT_PREFIX}/etc/ops-11x/authorized_keys.template"
      chmod 0640 "${ROOT_PREFIX}/etc/ops-11x/authorized_keys.template"
    fi
    if [ -f "${target_auth}" ] && [ ! -L "${target_auth}" ]; then
      chown root:ops-deploy "${target_auth}"
      chmod 0640 "${target_auth}"
    fi
    touch "${ROOT_PREFIX}/var/log/ops-11x/deploy-gate.jsonl"
    chown root:ops-deploy "${ROOT_PREFIX}/var/log/ops-11x/deploy-gate.jsonl"
    chmod 0660 "${ROOT_PREFIX}/var/log/ops-11x/deploy-gate.jsonl"
  fi

  local helper=""
  for helper in deploy-gate deploy-gate-exec ops-11x-restic-backup; do
    if [ -f "${ROOT_PREFIX}/usr/lib/ops-11x/${helper}" ]; then
      chmod 0755 "${ROOT_PREFIX}/usr/lib/ops-11x/${helper}"
      if [ ! -e "${ROOT_PREFIX}/usr/local/lib/ops-11x/${helper}" ] || [ -L "${ROOT_PREFIX}/usr/local/lib/ops-11x/${helper}" ]; then
        ln -snf "/usr/lib/ops-11x/${helper}" "${ROOT_PREFIX}/usr/local/lib/ops-11x/${helper}"
      fi
    fi
  done
  if [ -f "${ROOT_PREFIX}/usr/bin/ops-11x-host-init" ]; then
    chmod 0755 "${ROOT_PREFIX}/usr/bin/ops-11x-host-init"
  fi

  if [ -f "${ROOT_PREFIX}/etc/sudoers.d/90-ops-11x-deploy-gate" ]; then
    chmod 0440 "${ROOT_PREFIX}/etc/sudoers.d/90-ops-11x-deploy-gate"
  fi

  if [ -f "${ROOT_PREFIX}/usr/lib/ops-11x/deploy-gate" ]; then
    if [ ! -e "${ROOT_PREFIX}/usr/bin/ops-11x-deploy-gate" ] || [ -L "${ROOT_PREFIX}/usr/bin/ops-11x-deploy-gate" ]; then
      ln -snf /usr/lib/ops-11x/deploy-gate "${ROOT_PREFIX}/usr/bin/ops-11x-deploy-gate"
    fi
  fi

  if [ ! -f "${ROOT_PREFIX}/etc/docker/daemon.json" ] && [ -f "${ROOT_PREFIX}/etc/docker/daemon.json.ops11x" ]; then
    install -m 0644 "${ROOT_PREFIX}/etc/docker/daemon.json.ops11x" "${ROOT_PREFIX}/etc/docker/daemon.json"
  fi

  ensure_internal_docker_network
  reload_live_host_services
}

main() {
  if [ "${1:-}" = "configure" ]; then
    configure_target_host
  fi
}

main "$@"
