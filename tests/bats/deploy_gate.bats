#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# BATS suite for REQ-006 & REQ-007 (ops-11x-deploy-gate SSH forced-command)

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  GATE_SCRIPT="${REPO_ROOT}/packaging/deb-payloads/ops-11x-target-host/scripts/deploy-gate"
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
  local tpl="${REPO_ROOT}/packaging/deb-payloads/ops-11x-target-host/files/authorized_keys.template"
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

@test "REQ-007: rejects incomplete app config and missing compose file when DRY_RUN=0" {
  printf 'COMPOSE_FILE=\n' >"${OPS11X_APPS_DIR}/broken.conf"
  SSH_ORIGINAL_COMMAND="deploy broken ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"detail":"invalid_app_config"'* ]]

  OPS11X_DRY_RUN=0 SSH_ORIGINAL_COMMAND="deploy qa-11x-hub ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"detail":"missing_compose_file"'* ]]
}

@test "REQ-006: executes allowlisted compose switchover with pinned OPS11X_IMAGE_DIGEST when DRY_RUN=0" {
  local fake_compose="${TMP_DIR}/docker-compose.yml"
  printf 'services:\n  hub-api: {}\n' >"${fake_compose}"
  cat >"${OPS11X_APPS_DIR}/live-app.conf" <<EOF
COMPOSE_FILE=${fake_compose}
SERVICE_NAME=hub-api
EOF
  local stub_docker="${TMP_DIR}/stub-docker.sh"
  cat >"${stub_docker}" <<'EOF'
#!/usr/bin/env bash
printf 'CALLED digest=%s args=%s\n' "${OPS11X_IMAGE_DIGEST}" "$*"
EOF
  chmod +x "${stub_docker}"

  OPS11X_DRY_RUN=0 OPS11X_COMPOSE_BIN="${stub_docker}" \
    SSH_ORIGINAL_COMMAND="deploy live-app ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"CALLED digest=${VALID_DIGEST} args=compose -f ${fake_compose} up -d --no-build --remove-orphans hub-api"* ]]
}

@test "REQ-071 (QA-CLI-DUAL-UX-01): supports --help, --status --json, and exit 2 on invalid flag when SSH_ORIGINAL_COMMAND is empty" {
  SSH_ORIGINAL_COMMAND="" run bash "${GATE_SCRIPT}" --help
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"OPS-DEPLOY-GATE-01"* ]]

  SSH_ORIGINAL_COMMAND="" run bash "${GATE_SCRIPT}" --help --json
  [ "${status}" -eq 0 ]
  [[ "${output}" == *'"diagnostic_code":"OPS-GATE-000"'* ]]

  SSH_ORIGINAL_COMMAND="" run bash "${GATE_SCRIPT}" --status --json
  [ "${status}" -eq 0 ]
  [[ "${output}" == *'"allowed_actions":["deploy","rollback"]'* ]]

  SSH_ORIGINAL_COMMAND="" run bash "${GATE_SCRIPT}" --unknown-opt
  [ "${status}" -eq 2 ]
  [[ "${output}" == *'"diagnostic_code":"OPS-GATE-002"'* ]]
}
