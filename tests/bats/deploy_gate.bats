#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# BATS suite for REQ-006 & REQ-007 (ops-11x-deploy-gate SSH forced-command)

setup() {
  GATE_SCRIPT="${BATS_TEST_DIRNAME}/../../packaging/deb/ops-11x-deploy-gate/usr/local/lib/ops-11x/deploy-gate"
  TMP_DIR="$(mktemp -d /tmp/ops11x-bats-gate-XXXXXX)"
  export OPS11X_APPS_DIR="${TMP_DIR}/apps.d"
  export OPS11X_LOG_FILE="${TMP_DIR}/deploy-gate.jsonl"
  export OPS11X_DRY_RUN="1"
  mkdir -p "${OPS11X_APPS_DIR}"
  cat >"${OPS11X_APPS_DIR}/qa-11x-hub.conf" <<'EOF'
COMPOSE_FILE=/srv/ops-11x/qa-11x-hub/docker-compose.yml
SERVICE_NAME=hub-api
EOF
  VALID_DIGEST="sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
}

teardown() {
  rm -rf "${TMP_DIR}"
}

@test "REQ-006: deploy-gate script is executable (0755) and authorized_keys template enforces all 5 SSH restrictions" {
  [ -x "${GATE_SCRIPT}" ]
  local tpl="${BATS_TEST_DIRNAME}/../../packaging/deb/ops-11x-deploy-gate/etc/ops-11x/authorized_keys.template"
  grep -q 'command="/usr/local/lib/ops-11x/deploy-gate",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding' "${tpl}"
}

@test "REQ-006: accepts valid deploy command for allowlisted app in dry-run mode" {
  SSH_ORIGINAL_COMMAND="deploy qa-11x-hub ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *'"status":"DRY_RUN_ACCEPTED"'* ]]
  [[ "${output}" == *'"action":"deploy"'* ]]
  [[ "${output}" == *'"app":"qa-11x-hub"'* ]]
  [ -f "${OPS11X_LOG_FILE}" ]
}

@test "REQ-006: accepts valid rollback command for allowlisted app in dry-run mode" {
  SSH_ORIGINAL_COMMAND="rollback qa-11x-hub ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *'"action":"rollback"'* ]]
}

@test "REQ-007: rejects empty SSH_ORIGINAL_COMMAND with exit 126" {
  SSH_ORIGINAL_COMMAND="" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"event":"deploy_gate_rejected"'* ]]
}

@test "REQ-007: rejects shell metacharacters and command injection with exit 126" {
  for bad in \
    "deploy qa-11x-hub ${VALID_DIGEST}; id" \
    "deploy qa-11x-hub ${VALID_DIGEST} | cat /etc/passwd" \
    "deploy qa-11x-hub ${VALID_DIGEST} && rm -rf /" \
    "deploy \$(whoami) ${VALID_DIGEST}" \
    "deploy \`id\` ${VALID_DIGEST}" \
    "deploy qa-11x-hub ${VALID_DIGEST} > /tmp/pwn"; do
    SSH_ORIGINAL_COMMAND="${bad}" run bash "${GATE_SCRIPT}"
    [ "${status}" -eq 126 ]
  done
}

@test "REQ-007: rejects path traversal, floating :latest tag, and extra tokens with exit 126" {
  for bad in \
    "deploy ../etc/passwd ${VALID_DIGEST}" \
    "deploy qa-11x-hub latest" \
    "deploy qa-11x-hub sha256:deadbeef" \
    "deploy qa-11x-hub ${VALID_DIGEST} extra-arg" \
    "exec qa-11x-hub ${VALID_DIGEST}"; do
    SSH_ORIGINAL_COMMAND="${bad}" run bash "${GATE_SCRIPT}"
    [ "${status}" -eq 126 ]
  done
}

@test "REQ-007: rejects unregistered application name fail-closed with exit 126" {
  SSH_ORIGINAL_COMMAND="deploy unknown-app ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"detail":"unregistered_app"'* ]]
}

@test "REQ-007: rejects multiline newline-injected command with exit 126" {
  SSH_ORIGINAL_COMMAND=$'deploy qa-11x-hub '"${VALID_DIGEST}"$'\nid' run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"detail":"forbidden_characters"'* ]]
}
