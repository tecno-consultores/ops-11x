#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# BATS suite for REQ-006, REQ-007 & REQ-087 (ops-11x-deploy-gate SSH forced-command)

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  GATE_SCRIPT="${REPO_ROOT}/packaging/deb-payloads/ops-11x-target-host/scripts/deploy-gate"
  TMP_DIR="$(mktemp -d /tmp/ops11x-bats-gate-XXXXXX)"
  export OPS11X_APPS_DIR="${TMP_DIR}/apps.d"
  export OPS11X_LOG_FILE="${TMP_DIR}/deploy-gate.jsonl"
  export OPS11X_COMPOSE_ROOTS="${TMP_DIR}:/srv:/opt:/etc/ops-11x"
  export OPS11X_LOCK_DIR="${TMP_DIR}/locks"
  export OPS11X_DRY_RUN="1"
  mkdir -p "${OPS11X_APPS_DIR}" "${OPS11X_LOCK_DIR}"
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
  [[ "${output}" == *"CALLED digest=${VALID_DIGEST} args=compose -f ${fake_compose} up -d --no-build -- hub-api"* ]]
  [[ "${output}" != *"--remove-orphans"* ]]

  OPS11X_DRY_RUN=0 OPS11X_REMOVE_ORPHANS=1 OPS11X_COMPOSE_BIN="${stub_docker}" \
    SSH_ORIGINAL_COMMAND="deploy live-app ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"--remove-orphans -- hub-api"* ]]

  OPS11X_DRY_RUN="invalid" SSH_ORIGINAL_COMMAND="deploy live-app ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"detail":"invalid_dry_run_value"'* ]]

  OPS11X_COMPOSE_ROOTS="/srv" SSH_ORIGINAL_COMMAND="deploy live-app ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"detail":"compose_path_outside_allowed_roots"'* ]]

  SSH_ORIGINAL_COMMAND="" run bash "${GATE_SCRIPT}" '--bad"flag'
  [ "${status}" -eq 2 ]
  [[ "${output}" == *'Unknown option: --bad\"flag'* ]]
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
  [[ "${output}" == *'"allowed_actions":["deploy","rollback","deploy-zstd"]'* ]]

  SSH_ORIGINAL_COMMAND="" run bash "${GATE_SCRIPT}" --unknown-opt
  [ "${status}" -eq 2 ]
  [[ "${output}" == *'"diagnostic_code":"OPS-GATE-002"'* ]]
}

@test "M-03: sshd drop-in 90-ops-11x-deploy-gate.conf enforces PermitUserEnvironment no and AllowStreamLocalForwarding no" {
  local sshd_conf="${REPO_ROOT}/packaging/deb-payloads/ops-11x-target-host/files/90-ops-11x-deploy-gate.conf"
  grep -q 'PermitUserEnvironment no' "${sshd_conf}"
  grep -q 'PermitUserRC no' "${sshd_conf}"
  grep -q 'AllowStreamLocalForwarding no' "${sshd_conf}"
  grep -q 'AllowTcpForwarding no' "${sshd_conf}"
  grep -q 'PermitTTY no' "${sshd_conf}"
}

@test "REQ-111: deploy-gate reads .env app config, passes --env-file, updates state, streams Profile C deploy-zstd, and enforces deploy-gate-exec" {
  local exec_helper="${REPO_ROOT}/packaging/deb-payloads/ops-11x-target-host/scripts/deploy-gate-exec"
  [ -x "${exec_helper}" ]

  local fake_compose="${TMP_DIR}/docker-compose.yml"
  local fake_secrets="${TMP_DIR}/app-secrets.env"
  local state_file="${TMP_DIR}/app.state"
  printf 'services:\n  web: {}\n' >"${fake_compose}"
  printf 'APP_MODE=prod\n' >"${fake_secrets}"
  cat >"${OPS11X_APPS_DIR}/env-app.env" <<EOF
COMPOSE_FILE=${fake_compose}
SERVICE_NAME=web
IMAGE_REPO=ghcr.io/acme/web
SECRETS_FILE=${fake_secrets}
STATE_FILE=${state_file}
EOF
  local stub_docker="${TMP_DIR}/stub-docker.sh"
  cat >"${stub_docker}" <<'EOF'
#!/usr/bin/env bash
if [ "${1:-}" = "load" ]; then
  cat >/dev/null
  printf 'Loaded image\n'
  exit 0
fi
printf 'REPO=%s IMG=%s DIG=%s ARGS=%s\n' "${OPS11X_APP_IMAGE_REPO:-}" "${OPS11X_APP_IMAGE:-}" "${OPS11X_IMAGE_DIGEST:-}" "$*"
EOF
  chmod 0755 "${stub_docker}"

  local stub_zstd="${TMP_DIR}/stub-zstd.sh"
  cat >"${stub_zstd}" <<'EOF'
#!/usr/bin/env bash
cat "${2}"
EOF
  chmod 0755 "${stub_zstd}"

  # 1. .env app config exports IMAGE_REPO, APP_IMAGE, passes --env-file, writes STATE_FILE
  OPS11X_DRY_RUN=0 OPS11X_COMPOSE_BIN="${stub_docker}" \
    SSH_ORIGINAL_COMMAND="deploy env-app ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"REPO=ghcr.io/acme/web"* ]]
  [[ "${output}" == *"IMG=ghcr.io/acme/web@${VALID_DIGEST}"* ]]
  [[ "${output}" == *"--env-file ${fake_secrets}"* ]]
  grep -q "CURRENT_DIGEST=${VALID_DIGEST}" "${state_file}"

  # 2. Profile C deploy-zstd validates stdin SHA-256 and rejects tampered or oversized archive
  local payload_file="${TMP_DIR}/img.tar.zst"
  printf 'fake-zstd-oci-payload-bytes' >"${payload_file}"
  local payload_sha="sha256:$(sha256sum "${payload_file}" | awk '{print $1}')"
  local wrong_sha="sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

  run bash -c "OPS11X_DRY_RUN=0 OPS11X_APPS_DIR='${OPS11X_APPS_DIR}' OPS11X_COMPOSE_ROOTS='${TMP_DIR}' OPS11X_COMPOSE_BIN='${stub_docker}' OPS11X_ZSTD_BIN='${stub_zstd}' SSH_ORIGINAL_COMMAND='deploy-zstd env-app ${VALID_DIGEST} ${payload_sha}' bash '${GATE_SCRIPT}' < '${payload_file}'"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"IMG=ghcr.io/acme/web@${VALID_DIGEST}"* ]]

  run bash -c "OPS11X_DRY_RUN=0 OPS11X_APPS_DIR='${OPS11X_APPS_DIR}' OPS11X_COMPOSE_ROOTS='${TMP_DIR}' OPS11X_COMPOSE_BIN='${stub_docker}' OPS11X_ZSTD_BIN='${stub_zstd}' SSH_ORIGINAL_COMMAND='deploy-zstd env-app ${VALID_DIGEST} ${wrong_sha}' bash '${GATE_SCRIPT}' < '${payload_file}'"
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"detail":"zstd_archive_sha256_mismatch"'* ]]

  run bash -c "OPS11X_DRY_RUN=0 OPS11X_MAX_ARCHIVE_BYTES=5 OPS11X_APPS_DIR='${OPS11X_APPS_DIR}' OPS11X_COMPOSE_ROOTS='${TMP_DIR}' OPS11X_COMPOSE_BIN='${stub_docker}' OPS11X_ZSTD_BIN='${stub_zstd}' SSH_ORIGINAL_COMMAND='deploy-zstd env-app ${VALID_DIGEST} ${payload_sha}' bash '${GATE_SCRIPT}' < '${payload_file}'"
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"detail":"zstd_archive_exceeds_limit"'* ]]

  # 3. Direct deploy-gate-exec helper validates inputs & executes compose
  OPS11X_APPS_DIR="${OPS11X_APPS_DIR}" OPS11X_COMPOSE_ROOTS="${TMP_DIR}" OPS11X_COMPOSE_BIN="${stub_docker}" \
    OPS11X_IMAGE_DIGEST="${VALID_DIGEST}" run bash "${exec_helper}" deploy env-app
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"--env-file ${fake_secrets}"* ]]

  OPS11X_APPS_DIR="${OPS11X_APPS_DIR}" OPS11X_IMAGE_DIGEST="bad" run bash "${exec_helper}" deploy env-app
  [ "${status}" -eq 126 ]
}

@test "M-03: validates service_name strictly against ^[a-z0-9][a-z0-9_.-]*$ and rejects option injection with exit 126" {
  for bad_svc in "--privileged" "-f" "BadService" "svc/evil" ".hidden"; do
    cat >"${OPS11X_APPS_DIR}/bad-svc.conf" <<EOF
COMPOSE_FILE=/srv/ops-11x/bad-svc/docker-compose.yml
SERVICE_NAME=${bad_svc}
EOF
    SSH_ORIGINAL_COMMAND="deploy bad-svc ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
    [ "${status}" -eq 126 ]
    [[ "${output}" == *'"detail":"invalid_service_name"'* ]]
  done

  cat >"${OPS11X_APPS_DIR}/good-svc.conf" <<'EOF'
COMPOSE_FILE=/srv/ops-11x/good-svc/docker-compose.yml
SERVICE_NAME=hub_api-v2.0
EOF
  SSH_ORIGINAL_COMMAND="deploy good-svc ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *'"service":"hub_api-v2.0"'* ]]
}

@test "M-03: rejects symlink compose_file, symlink parent dir, symlink APPS_DIR, and unsafe compose paths with exit 126" {
  local real_dir="${TMP_DIR}/real-app"
  mkdir -p "${real_dir}"
  printf 'services:\n  hub-api: {}\n' >"${real_dir}/docker-compose.yml"

  # Symlink compose_file rejected
  ln -s "${real_dir}/docker-compose.yml" "${TMP_DIR}/link-compose.yml"
  cat >"${OPS11X_APPS_DIR}/sym-file.conf" <<EOF
COMPOSE_FILE=${TMP_DIR}/link-compose.yml
SERVICE_NAME=hub-api
EOF
  OPS11X_DRY_RUN=0 SSH_ORIGINAL_COMMAND="deploy sym-file ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"detail":"symlink_compose_path"'* ]]

  # Symlink parent dir rejected
  ln -s "${real_dir}" "${TMP_DIR}/link-dir"
  cat >"${OPS11X_APPS_DIR}/sym-dir.conf" <<EOF
COMPOSE_FILE=${TMP_DIR}/link-dir/docker-compose.yml
SERVICE_NAME=hub-api
EOF
  OPS11X_DRY_RUN=0 SSH_ORIGINAL_COMMAND="deploy sym-dir ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"detail":"symlink_compose_path"'* ]]

  # Relative and path-traversal compose paths rejected
  for bad_path in "relative/docker-compose.yml" "/srv/ops-11x/../etc/docker-compose.yml"; do
    cat >"${OPS11X_APPS_DIR}/bad-path.conf" <<EOF
COMPOSE_FILE=${bad_path}
SERVICE_NAME=hub-api
EOF
    SSH_ORIGINAL_COMMAND="deploy bad-path ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
    [ "${status}" -eq 126 ]
    [[ "${output}" == *'"detail":"invalid_compose_path"'* ]]
  done

  # Symlink APPS_DIR rejected
  ln -s "${OPS11X_APPS_DIR}" "${TMP_DIR}/apps-link"
  OPS11X_APPS_DIR="${TMP_DIR}/apps-link" SSH_ORIGINAL_COMMAND="deploy qa-11x-hub ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"detail":"unregistered_app"'* ]]
}

@test "M-03: OPS11X_FLEET_LOCK_PATH verifies certified digest and optional .sha256 sidecar before live switchover" {
  local fake_compose="${TMP_DIR}/docker-compose.yml"
  printf 'services:\n  hub-api: {}\n' >"${fake_compose}"
  cat >"${OPS11X_APPS_DIR}/fleet-app.conf" <<EOF
COMPOSE_FILE=${fake_compose}
SERVICE_NAME=hub-api
EOF
  local stub_docker="${TMP_DIR}/stub-docker.sh"
  cat >"${stub_docker}" <<'EOF'
#!/usr/bin/env bash
printf 'CALLED digest=%s args=%s\n' "${OPS11X_IMAGE_DIGEST}" "$*"
EOF
  chmod +x "${stub_docker}"

  local lock_file="${TMP_DIR}/fleet.lock.json"
  cat >"${lock_file}" <<EOF
{"schema_version":"1.0","images":[{"id":"fleet-app","repo":"registry.internal/fleet-app","digest":"${VALID_DIGEST}","certified":true}]}
EOF

  # Valid certified lockfile without sidecar
  OPS11X_DRY_RUN=0 OPS11X_COMPOSE_BIN="${stub_docker}" OPS11X_FLEET_LOCK_PATH="${lock_file}" \
    SSH_ORIGINAL_COMMAND="deploy fleet-app ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"CALLED digest=${VALID_DIGEST}"*"-- hub-api"* ]]

  # Valid certified lockfile with matching .sha256 sidecar
  local lock_sha
  lock_sha="$(sha256sum "${lock_file}" | awk '{print $1}')"
  printf '%s  fleet.lock.json\n' "${lock_sha}" >"${lock_file}.sha256"
  OPS11X_DRY_RUN=0 OPS11X_COMPOSE_BIN="${stub_docker}" OPS11X_FLEET_LOCK_PATH="${lock_file}" \
    SSH_ORIGINAL_COMMAND="deploy fleet-app ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"CALLED digest=${VALID_DIGEST}"*"-- hub-api"* ]]
}

@test "M-03: OPS11X_FLEET_LOCK_PATH rejects uncertified, missing, tampered .sha256, duplicate keys, and symlinks with exit 126" {
  local fake_compose="${TMP_DIR}/docker-compose.yml"
  printf 'services:\n  hub-api: {}\n' >"${fake_compose}"
  cat >"${OPS11X_APPS_DIR}/fleet-app.conf" <<EOF
COMPOSE_FILE=${fake_compose}
SERVICE_NAME=hub-api
EOF
  local stub_docker="${TMP_DIR}/stub-docker.sh"
  cat >"${stub_docker}" <<'EOF'
#!/usr/bin/env bash
printf 'SHOULD_NOT_RUN\n'
EOF
  chmod +x "${stub_docker}"

  local other_digest="sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
  local lock_file="${TMP_DIR}/fleet.lock.json"

  # 1. Missing lockfile
  OPS11X_DRY_RUN=0 OPS11X_COMPOSE_BIN="${stub_docker}" OPS11X_FLEET_LOCK_PATH="${TMP_DIR}/missing.lock.json" \
    SSH_ORIGINAL_COMMAND="deploy fleet-app ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"detail":"invalid_fleet_lock_path"'* ]]
  [[ "${output}" != *"SHOULD_NOT_RUN"* ]]

  # 2. Target digest absent
  cat >"${lock_file}" <<EOF
{"schema_version":"1.0","images":[{"id":"fleet-app","digest":"${other_digest}","certified":true}]}
EOF
  OPS11X_DRY_RUN=0 OPS11X_COMPOSE_BIN="${stub_docker}" OPS11X_FLEET_LOCK_PATH="${lock_file}" \
    SSH_ORIGINAL_COMMAND="deploy fleet-app ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"detail":"uncertified_fleet_digest"'* ]]

  # 3. Digest present with certified: false
  cat >"${lock_file}" <<EOF
{"schema_version":"1.0","images":[{"id":"fleet-app","digest":"${VALID_DIGEST}","certified":false}]}
EOF
  OPS11X_DRY_RUN=0 OPS11X_COMPOSE_BIN="${stub_docker}" OPS11X_FLEET_LOCK_PATH="${lock_file}" \
    SSH_ORIGINAL_COMMAND="deploy fleet-app ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"detail":"uncertified_fleet_digest"'* ]]

  # 4. Duplicate JSON key smuggling rejected
  cat >"${lock_file}" <<EOF
{"schema_version":"1.0","images":[{"id":"fleet-app","digest":"${VALID_DIGEST}","certified":false,"certified":true}]}
EOF
  OPS11X_DRY_RUN=0 OPS11X_COMPOSE_BIN="${stub_docker}" OPS11X_FLEET_LOCK_PATH="${lock_file}" \
    SSH_ORIGINAL_COMMAND="deploy fleet-app ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"detail":"invalid_fleet_lock_json"'* ]]

  # 5. Tampered .sha256 sidecar rejected
  cat >"${lock_file}" <<EOF
{"schema_version":"1.0","images":[{"id":"fleet-app","digest":"${VALID_DIGEST}","certified":true}]}
EOF
  printf '0000000000000000000000000000000000000000000000000000000000000000  fleet.lock.json\n' >"${lock_file}.sha256"
  OPS11X_DRY_RUN=0 OPS11X_COMPOSE_BIN="${stub_docker}" OPS11X_FLEET_LOCK_PATH="${lock_file}" \
    SSH_ORIGINAL_COMMAND="deploy fleet-app ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"detail":"fleet_lock_sha256_mismatch"'* ]]

  # 6. Symlink .sha256 sidecar rejected
  rm -f "${lock_file}.sha256"
  printf '0000000000000000000000000000000000000000000000000000000000000000  fleet.lock.json\n' >"${TMP_DIR}/real.sha256"
  ln -s "${TMP_DIR}/real.sha256" "${lock_file}.sha256"
  OPS11X_DRY_RUN=0 OPS11X_COMPOSE_BIN="${stub_docker}" OPS11X_FLEET_LOCK_PATH="${lock_file}" \
    SSH_ORIGINAL_COMMAND="deploy fleet-app ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"detail":"invalid_fleet_lock_sidecar"'* ]]
  rm -f "${lock_file}.sha256"

  # 7. Symlink fleet.lock.json rejected
  ln -s "${lock_file}" "${TMP_DIR}/link.lock.json"
  OPS11X_DRY_RUN=0 OPS11X_COMPOSE_BIN="${stub_docker}" OPS11X_FLEET_LOCK_PATH="${TMP_DIR}/link.lock.json" \
    SSH_ORIGINAL_COMMAND="deploy fleet-app ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"detail":"invalid_fleet_lock_path"'* ]]
}
