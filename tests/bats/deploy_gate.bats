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
  chmod -R u+rwx "${TMP_DIR}" 2>/dev/null || true
  rm -rf "${TMP_DIR}"
}

@test "REQ-006: deploy-gate script is executable (0755) and authorized_keys template enforces all 5 SSH restrictions" {
  [ -x "${GATE_SCRIPT}" ]
  local tpl="${REPO_ROOT}/packaging/deb-payloads/ops-11x-target-host/files/authorized_keys.template"
  grep -q 'command="/usr/lib/ops-11x/deploy-gate",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding' "${tpl}"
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
[ "${1:-}" = "-dc" ] && [ "${2:-}" = "--" ] || { echo "MISSING_ZSTD_END_OF_OPTS" >&2; exit 97; }
cat "${3}"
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

  # AUD3-010 + R2B-M02: single-quote TMPDIR cleanup and timeout around docker load in direct mode
  local qtmp="${TMP_DIR}/dg'tmp"
  local tbin="${TMP_DIR}/dg-tbin"
  local tlog="${TMP_DIR}/dg-timeout.log"
  mkdir -p "${qtmp}" "${tbin}"
  cat >"${tbin}/timeout" <<EOF
#!/usr/bin/env bash
printf 'TIMEOUT:%s\n' "\$*" >>"${tlog}"
shift
exec "\$@"
EOF
  chmod 0755 "${tbin}/timeout"
  run bash -c 'PATH="$1:$PATH" TMPDIR="$2" OPS11X_DRY_RUN=0 OPS11X_LOCK_DIR="$3/no-such-lockdir" OPS11X_APPS_DIR="$4" OPS11X_COMPOSE_ROOTS="$3" OPS11X_COMPOSE_BIN="$5" OPS11X_ZSTD_BIN="$6" SSH_ORIGINAL_COMMAND="deploy-zstd env-app $7 $8" bash "$9" < "${10}"' \
    _ "${tbin}" "${qtmp}" "${TMP_DIR}" "${OPS11X_APPS_DIR}" "${stub_docker}" "${stub_zstd}" "${VALID_DIGEST}" "${payload_sha}" "${GATE_SCRIPT}" "${payload_file}"
  [ "${status}" -eq 0 ]
  [ -z "$(find "${qtmp}" -name 'ops11x-zstd-*' -print)" ]
  grep -qF "TIMEOUT:300 ${stub_docker} load" "${tlog}"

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

  # Invalid IMAGE_REPO rejected fail-closed by deploy-gate-exec
  cat >"${OPS11X_APPS_DIR}/bad-repo.env" <<EOF
COMPOSE_FILE=${fake_compose}
SERVICE_NAME=web
IMAGE_REPO=INVALID REPO!
EOF
  OPS11X_APPS_DIR="${OPS11X_APPS_DIR}" OPS11X_COMPOSE_ROOTS="${TMP_DIR}" OPS11X_COMPOSE_BIN="${stub_docker}" \
    OPS11X_IMAGE_DIGEST="${VALID_DIGEST}" run bash "${exec_helper}" deploy bad-repo
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"reason":"invalid_image_repo"'* ]]

  # Disk-backed OPS11X_STAGING_DIR accepted for deploy-zstd in both deploy-gate and deploy-gate-exec
  local disk_stage="${TMP_DIR}/disk-staging"
  mkdir -p "${disk_stage}"
  local payload_bytes="fake-zstd-tar-bytes"
  local archive_sha=""
  archive_sha="sha256:$(printf '%s' "${payload_bytes}" | sha256sum | awk '{print $1}')"
  local stub_zstd="${TMP_DIR}/stub-zstd.sh"
  cat >"${stub_zstd}" <<'EOF'
#!/usr/bin/env bash
printf 'ZSTD_DECOMPRESS\n'
EOF
  chmod 0755 "${stub_zstd}"
  OPS11X_DRY_RUN=0 OPS11X_USE_SUDO_EXEC=0 OPS11X_STAGING_DIR="${disk_stage}" \
    OPS11X_COMPOSE_BIN="${stub_docker}" OPS11X_ZSTD_BIN="${stub_zstd}" \
    SSH_ORIGINAL_COMMAND="deploy-zstd env-app ${VALID_DIGEST} ${archive_sha}" \
    run bash -c 'printf "%s" "$1" | bash "$2"' _ "${payload_bytes}" "${GATE_SCRIPT}"
  [ "${status}" -eq 0 ]

  local staged_file="${disk_stage}/ops11x-zstd-env-app.test"
  printf '%s' "${payload_bytes}" >"${staged_file}"
  OPS11X_APPS_DIR="${OPS11X_APPS_DIR}" OPS11X_COMPOSE_ROOTS="${TMP_DIR}" OPS11X_LOCK_DIR="${OPS11X_LOCK_DIR}" \
    OPS11X_STAGING_DIR="${disk_stage}" OPS11X_ZSTD_ARCHIVE="${staged_file}" \
    OPS11X_COMPOSE_BIN="${stub_docker}" OPS11X_ZSTD_BIN="${stub_zstd}" \
    OPS11X_IMAGE_DIGEST="${VALID_DIGEST}" run bash "${exec_helper}" deploy-zstd env-app
  [ "${status}" -eq 0 ]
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

@test "AUD3-001: USE_SUDO_EXEC=auto routes non-root docker deploys via sudo -n deploy-gate-exec, honors 0/1, and rejects invalid values" {
  local exec_helper="${REPO_ROOT}/packaging/deb-payloads/ops-11x-target-host/scripts/deploy-gate-exec"
  local fake_compose="${TMP_DIR}/docker-compose.yml"
  printf 'services:\n  web: {}\n' >"${fake_compose}"
  cat >"${OPS11X_APPS_DIR}/auto-app.env" <<EOF
COMPOSE_FILE=${fake_compose}
SERVICE_NAME=web
IMAGE_REPO=ghcr.io/acme/web
EOF
  local stub_bin="${TMP_DIR}/bin"
  mkdir -p "${stub_bin}"
  local stub_docker="${TMP_DIR}/stub-docker.sh"
  cat >"${stub_docker}" <<'EOF'
#!/usr/bin/env bash
printf 'DIRECT_DOCKER digest=%s img=%s args=%s\n' "${OPS11X_IMAGE_DIGEST:-}" "${OPS11X_APP_IMAGE:-}" "$*"
EOF
  chmod 0755 "${stub_docker}"

  local sudo_log="${TMP_DIR}/sudo.log"
  cat >"${stub_bin}/sudo" <<EOF
#!/usr/bin/env bash
printf 'SUDO_ARGV=%s|DIGEST=%s|IMG=%s\n' "\$*" "\${OPS11X_IMAGE_DIGEST:-}" "\${OPS11X_APP_IMAGE:-}" >>"${sudo_log}"
[ "\${1:-}" = "-n" ] || exit 91
shift
OPS11X_COMPOSE_BIN="${stub_docker}" exec "\$@"
EOF
  chmod 0755 "${stub_bin}/sudo"

  cat >"${stub_bin}/docker" <<'EOF'
#!/usr/bin/env bash
printf 'PATH_DOCKER digest=%s args=%s\n' "${OPS11X_IMAGE_DIGEST:-}" "$*"
EOF
  chmod 0755 "${stub_bin}/docker"

  # Default OPS11X_USE_SUDO_EXEC (auto) + COMPOSE_BIN=docker as non-root routes via sudo -n deploy-gate-exec
  PATH="${stub_bin}:${PATH}" OPS11X_DRY_RUN=0 OPS11X_COMPOSE_BIN="docker" OPS11X_DEPLOY_EXEC_HELPER="${exec_helper}" \
    SSH_ORIGINAL_COMMAND="deploy auto-app ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 0 ]
  grep -qF "SUDO_ARGV=-n ${exec_helper} deploy auto-app|DIGEST=${VALID_DIGEST}|IMG=ghcr.io/acme/web@${VALID_DIGEST}" "${sudo_log}"
  [[ "${output}" == *"DIRECT_DOCKER digest=${VALID_DIGEST}"*"-- web"* ]]

  # Explicit OPS11X_USE_SUDO_EXEC=1 routes through sudo -n even with custom COMPOSE_BIN
  : >"${sudo_log}"
  PATH="${stub_bin}:${PATH}" OPS11X_DRY_RUN=0 OPS11X_USE_SUDO_EXEC=1 OPS11X_COMPOSE_BIN="${stub_docker}" OPS11X_DEPLOY_EXEC_HELPER="${exec_helper}" \
    SSH_ORIGINAL_COMMAND="deploy auto-app ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 0 ]
  grep -qF "SUDO_ARGV=-n ${exec_helper} deploy auto-app|" "${sudo_log}"

  # Explicit OPS11X_USE_SUDO_EXEC=0 bypasses sudo even with COMPOSE_BIN=docker
  : >"${sudo_log}"
  PATH="${stub_bin}:${PATH}" OPS11X_DRY_RUN=0 OPS11X_USE_SUDO_EXEC=0 OPS11X_COMPOSE_BIN="docker" OPS11X_DEPLOY_EXEC_HELPER="${exec_helper}" \
    SSH_ORIGINAL_COMMAND="deploy auto-app ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 0 ]
  [ ! -s "${sudo_log}" ]
  [[ "${output}" == *"PATH_DOCKER digest=${VALID_DIGEST}"* ]]

  # Invalid OPS11X_USE_SUDO_EXEC fails closed
  OPS11X_USE_SUDO_EXEC="maybe" SSH_ORIGINAL_COMMAND="deploy auto-app ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"detail":"invalid_use_sudo_exec_value"'* ]]
}

@test "AUD3-002: chmod 0000 secrets dir defers leaf check to root deploy-gate-exec while rejecting symlink ancestors and bad paths" {
  local exec_helper="${REPO_ROOT}/packaging/deb-payloads/ops-11x-target-host/scripts/deploy-gate-exec"
  local fake_compose="${TMP_DIR}/docker-compose.yml"
  local etc_dir="${TMP_DIR}/etc/ops-11x"
  local sec_dir="${etc_dir}/secrets"
  mkdir -p "${sec_dir}" "${TMP_DIR}/bin"
  printf 'services:\n  web: {}\n' >"${fake_compose}"
  printf 'APP_MODE=prod\n' >"${sec_dir}/sec-app.env"
  chmod 0600 "${sec_dir}/sec-app.env"
  cat >"${OPS11X_APPS_DIR}/sec-app.env" <<EOF
COMPOSE_FILE=${fake_compose}
SERVICE_NAME=web
SECRETS_FILE=${sec_dir}/sec-app.env
EOF

  local stub_docker="${TMP_DIR}/stub-docker.sh"
  cat >"${stub_docker}" <<'EOF'
#!/usr/bin/env bash
printf 'EXEC_DOCKER args=%s\n' "$*"
EOF
  chmod 0755 "${stub_docker}"

  local sudo_log="${TMP_DIR}/sudo-sec.log"
  cat >"${TMP_DIR}/bin/sudo" <<EOF
#!/usr/bin/env bash
printf 'SUDO_CALLED:%s\n' "\$*" >>"${sudo_log}"
shift
chmod 0700 "${sec_dir}"
rc=0
OPS11X_COMPOSE_BIN="${stub_docker}" "\$@" || rc=\$?
chmod 0000 "${sec_dir}"
exit "\${rc}"
EOF
  chmod 0755 "${TMP_DIR}/bin/sudo"

  # Lock secrets dir to 0000 (simulating 0700 root:root EACCES for unprivileged ops-deploy)
  chmod 0000 "${sec_dir}"
  [ ! -f "${sec_dir}/sec-app.env" ]

  # Under USE_SUDO_EXEC=auto + COMPOSE_BIN=docker, deploy-gate hands off to deploy-gate-exec cleanly
  PATH="${TMP_DIR}/bin:${PATH}" OPS11X_DRY_RUN=0 OPS11X_COMPOSE_BIN="docker" OPS11X_DEPLOY_EXEC_HELPER="${exec_helper}" \
    SSH_ORIGINAL_COMMAND="deploy sec-app ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 0 ]
  grep -qF "SUDO_CALLED:-n ${exec_helper} deploy sec-app" "${sudo_log}"
  [[ "${output}" == *"EXEC_DOCKER args=compose -f ${fake_compose} --env-file ${sec_dir}/sec-app.env up -d --no-build -- web"* ]]

  # Readable ancestor symlink MUST fail closed BEFORE invoking sudo
  : >"${sudo_log}"
  ln -s "${etc_dir}" "${TMP_DIR}/sym-etc"
  cat >"${OPS11X_APPS_DIR}/sym-sec.env" <<EOF
COMPOSE_FILE=${fake_compose}
SERVICE_NAME=web
SECRETS_FILE=${TMP_DIR}/sym-etc/secrets/sec-app.env
EOF
  PATH="${TMP_DIR}/bin:${PATH}" OPS11X_DRY_RUN=0 OPS11X_COMPOSE_BIN="docker" OPS11X_DEPLOY_EXEC_HELPER="${exec_helper}" \
    SSH_ORIGINAL_COMMAND="deploy sym-sec ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"detail":"invalid_secrets_file"'* ]]
  [ ! -s "${sudo_log}" ]

  # Unsafe characters / traversal in SECRETS_FILE MUST fail closed BEFORE invoking sudo
  for bad_sec in "/etc/ops-11x/secrets/bad;id.env" "/etc/ops-11x/../shadow"; do
    cat >"${OPS11X_APPS_DIR}/bad-sec.env" <<EOF
COMPOSE_FILE=${fake_compose}
SERVICE_NAME=web
SECRETS_FILE=${bad_sec}
EOF
    PATH="${TMP_DIR}/bin:${PATH}" OPS11X_DRY_RUN=0 OPS11X_COMPOSE_BIN="docker" OPS11X_DEPLOY_EXEC_HELPER="${exec_helper}" \
      SSH_ORIGINAL_COMMAND="deploy bad-sec ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
    [ "${status}" -eq 126 ]
    [[ "${output}" == *'"detail":"invalid_secrets_file"'* ]]
    [ ! -s "${sudo_log}" ]
  done

  # Restore permissions and verify readable secrets dir + direct mode missing file rejection
  chmod 0700 "${sec_dir}"
  PATH="${TMP_DIR}/bin:${PATH}" OPS11X_DRY_RUN=1 OPS11X_COMPOSE_BIN="docker" OPS11X_DEPLOY_EXEC_HELPER="${exec_helper}" \
    SSH_ORIGINAL_COMMAND="deploy sec-app ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 0 ]

  cat >"${OPS11X_APPS_DIR}/missing-sec.env" <<EOF
COMPOSE_FILE=${fake_compose}
SERVICE_NAME=web
SECRETS_FILE=${sec_dir}/does-not-exist.env
EOF
  OPS11X_DRY_RUN=0 OPS11X_USE_SUDO_EXEC=0 OPS11X_COMPOSE_BIN="${stub_docker}" \
    SSH_ORIGINAL_COMMAND="deploy missing-sec ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"detail":"invalid_secrets_file"'* ]]
}

@test "AUD3-003: real flock contention rejects concurrent deploy and symlink lock_file fails closed" {
  local fake_compose="${TMP_DIR}/docker-compose.yml"
  printf 'services:\n  web: {}\n' >"${fake_compose}"
  cat >"${OPS11X_APPS_DIR}/lock-app.env" <<EOF
COMPOSE_FILE=${fake_compose}
SERVICE_NAME=web
EOF
  local stub_docker="${TMP_DIR}/stub-docker.sh"
  cat >"${stub_docker}" <<'EOF'
#!/usr/bin/env bash
printf 'SHOULD_NOT_EXECUTE\n'
EOF
  chmod 0755 "${stub_docker}"

  # Hold real exclusive flock on app lock file
  run bash -c '
    exec 9>"$1/ops-11x-deploy-lock-app.lock"
    flock -n 9
    OPS11X_DRY_RUN=0 OPS11X_USE_SUDO_EXEC=0 OPS11X_APPS_DIR="$2" OPS11X_COMPOSE_ROOTS="$3" \
      OPS11X_LOCK_DIR="$1" OPS11X_COMPOSE_BIN="$4" \
      SSH_ORIGINAL_COMMAND="deploy lock-app $5" bash "$6"
  ' _ "${OPS11X_LOCK_DIR}" "${OPS11X_APPS_DIR}" "${TMP_DIR}" "${stub_docker}" "${VALID_DIGEST}" "${GATE_SCRIPT}"
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"detail":"deploy_already_in_progress"'* ]]
  [[ "${output}" != *"SHOULD_NOT_EXECUTE"* ]]

  # Symlink lock_file fails closed before opening redirection
  rm -f "${OPS11X_LOCK_DIR}/ops-11x-deploy-lock-app.lock"
  ln -s "${TMP_DIR}/pwned-lock" "${OPS11X_LOCK_DIR}/ops-11x-deploy-lock-app.lock"
  OPS11X_DRY_RUN=0 OPS11X_USE_SUDO_EXEC=0 OPS11X_COMPOSE_BIN="${stub_docker}" \
    SSH_ORIGINAL_COMMAND="deploy lock-app ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"detail":"symlink_lock_file"'* ]]
  [ ! -e "${TMP_DIR}/pwned-lock" ]
  rm -f "${OPS11X_LOCK_DIR}/ops-11x-deploy-lock-app.lock"

  # R2B-M03: Symlink LOCK_DIR fails closed immediately without unlocked fallback
  ln -s "${OPS11X_LOCK_DIR}" "${TMP_DIR}/sym-locks"
  OPS11X_DRY_RUN=0 OPS11X_USE_SUDO_EXEC=0 OPS11X_LOCK_DIR="${TMP_DIR}/sym-locks" OPS11X_COMPOSE_BIN="${stub_docker}" \
    SSH_ORIGINAL_COMMAND="deploy lock-app ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"detail":"symlink_lock_dir"'* ]]
  [[ "${output}" != *"SHOULD_NOT_EXECUTE"* ]]

  # R2B-M03: record_state_file executes inside flock critical section
  local state_file="${TMP_DIR}/lock-app.state"
  cat >"${OPS11X_APPS_DIR}/lock-state.env" <<EOF
COMPOSE_FILE=${fake_compose}
SERVICE_NAME=web
STATE_FILE=${state_file}
EOF
  local lock_ok_docker="${TMP_DIR}/lock-ok-docker.sh"
  cat >"${lock_ok_docker}" <<EOF
#!/usr/bin/env bash
flock -n "${OPS11X_LOCK_DIR}/ops-11x-deploy-lock-state.lock" true && exit 95
exit 0
EOF
  chmod 0755 "${lock_ok_docker}"
  OPS11X_DRY_RUN=0 OPS11X_USE_SUDO_EXEC=0 OPS11X_COMPOSE_BIN="${lock_ok_docker}" \
    SSH_ORIGINAL_COMMAND="deploy lock-state ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 0 ]
  grep -qF "CURRENT_DIGEST=${VALID_DIGEST}" "${state_file}"
}

@test "AUD3-008: OPS11X_FLEET_LOCK_PATH verifies inline Python .hmac and .cosign.bundle pass and fail-closed paths" {
  local fake_compose="${TMP_DIR}/docker-compose.yml"
  printf 'services:\n  web: {}\n' >"${fake_compose}"
  cat >"${OPS11X_APPS_DIR}/crypto-app.env" <<EOF
COMPOSE_FILE=${fake_compose}
SERVICE_NAME=web
EOF
  local stub_docker="${TMP_DIR}/stub-docker.sh"
  cat >"${stub_docker}" <<'EOF'
#!/usr/bin/env bash
printf 'DEPLOYED digest=%s\n' "${OPS11X_IMAGE_DIGEST:-}"
EOF
  chmod 0755 "${stub_docker}"

  local lock_file="${TMP_DIR}/fleet.lock.json"
  cat >"${lock_file}" <<EOF
{"schema_version":"1.0","images":[{"id":"crypto-app","digest":"${VALID_DIGEST}","certified":true}]}
EOF

  # 1. HMAC-SHA256 pass and fail-closed branches
  local hmac_key="fake-bats-hmac-signing-key-012345" # qa-secret-fixture-ok
  local good_hmac=""
  good_hmac="$(python3 -c 'import hashlib,hmac,pathlib,sys; print(hmac.new(sys.argv[1].encode(), pathlib.Path(sys.argv[2]).read_bytes(), hashlib.sha256).hexdigest())' "${hmac_key}" "${lock_file}")"

  # Missing .hmac when FLEET_SIGNING_KEY is set -> fail closed
  FLEET_SIGNING_KEY="${hmac_key}" OPS11X_DRY_RUN=0 OPS11X_USE_SUDO_EXEC=0 OPS11X_COMPOSE_BIN="${stub_docker}" \
    OPS11X_FLEET_LOCK_PATH="${lock_file}" SSH_ORIGINAL_COMMAND="deploy crypto-app ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"detail":"missing_fleet_lock_hmac"'* ]]

  # Valid .hmac + FLEET_SIGNING_KEY -> pass
  printf 'hmac-sha256:%s  fleet.lock.json\n' "${good_hmac}" >"${lock_file}.hmac"
  FLEET_SIGNING_KEY="${hmac_key}" OPS11X_DRY_RUN=0 OPS11X_USE_SUDO_EXEC=0 OPS11X_COMPOSE_BIN="${stub_docker}" \
    OPS11X_FLEET_LOCK_PATH="${lock_file}" SSH_ORIGINAL_COMMAND="deploy crypto-app ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"DEPLOYED digest=${VALID_DIGEST}"* ]]

  # .hmac present without FLEET_SIGNING_KEY -> fail closed
  FLEET_SIGNING_KEY="" OPS11X_DRY_RUN=0 OPS11X_USE_SUDO_EXEC=0 OPS11X_COMPOSE_BIN="${stub_docker}" \
    OPS11X_FLEET_LOCK_PATH="${lock_file}" SSH_ORIGINAL_COMMAND="deploy crypto-app ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"detail":"invalid_fleet_lock_hmac"'* ]]

  # Tampered .hmac -> fail closed
  printf 'hmac-sha256:0000000000000000000000000000000000000000000000000000000000000000  fleet.lock.json\n' >"${lock_file}.hmac"
  FLEET_SIGNING_KEY="${hmac_key}" OPS11X_DRY_RUN=0 OPS11X_USE_SUDO_EXEC=0 OPS11X_COMPOSE_BIN="${stub_docker}" \
    OPS11X_FLEET_LOCK_PATH="${lock_file}" SSH_ORIGINAL_COMMAND="deploy crypto-app ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"detail":"fleet_lock_hmac_mismatch"'* ]]

  # AUD3-009: Non-UTF-8 .hmac fails closed cleanly without Python traceback
  printf '\xff\xfe\x80\n' >"${lock_file}.hmac"
  FLEET_SIGNING_KEY="${hmac_key}" OPS11X_DRY_RUN=0 OPS11X_USE_SUDO_EXEC=0 OPS11X_COMPOSE_BIN="${stub_docker}" \
    OPS11X_FLEET_LOCK_PATH="${lock_file}" SSH_ORIGINAL_COMMAND="deploy crypto-app ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"detail":"invalid_fleet_lock_hmac"'* ]]
  [[ "${output}" != *"Traceback"* ]]
  rm -f "${lock_file}.hmac"

  # 2. Cosign bundle pass (key + keyless) and fail-closed branches
  local cosign_log="${TMP_DIR}/cosign.log"
  local stub_cosign="${TMP_DIR}/cosign-stub"
  cat >"${stub_cosign}" <<EOF
#!/usr/bin/env bash
printf 'COSIGN:%s\n' "\$*" >>"${cosign_log}"
exit "\${COSIGN_STUB_RC:-0}"
EOF
  chmod 0755 "${stub_cosign}"

  python3 - "${lock_file}" "${lock_file}.cosign.bundle" <<'PY'
import base64, hashlib, json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_bytes()
bundle = {
    "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
    "verificationMaterial": {"publicKey": {"hint": "bats-key"}},
    "messageSignature": {
        "messageDigest": {
            "algorithm": "SHA2_256",
            "digest": base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii"),
        },
        "signature": base64.b64encode(b"bats-signature-bytes").decode("ascii"),
    },
}
pathlib.Path(sys.argv[2]).write_text(json.dumps(bundle), encoding="utf-8")
PY

  # Unconfigured verifier -> fail closed
  OPS11X_DRY_RUN=0 OPS11X_USE_SUDO_EXEC=0 OPS11X_COMPOSE_BIN="${stub_docker}" \
    OPS11X_FLEET_LOCK_PATH="${lock_file}" OPS11X_COSIGN_BIN="${stub_cosign}" \
    SSH_ORIGINAL_COMMAND="deploy crypto-app ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"detail":"cosign_verifier_unconfigured"'* ]]

  # Public key verification -> pass and verify cosign argv (with -- end-of-options, no tlog bypass by default)
  : >"${cosign_log}"
  OPS11X_DRY_RUN=0 OPS11X_USE_SUDO_EXEC=0 OPS11X_COMPOSE_BIN="${stub_docker}" \
    OPS11X_FLEET_LOCK_PATH="${lock_file}" OPS11X_COSIGN_BIN="${stub_cosign}" \
    OPS11X_COSIGN_PUBLIC_KEY="${TMP_DIR}/cosign.pub" \
    SSH_ORIGINAL_COMMAND="deploy crypto-app ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 0 ]
  grep -qF "COSIGN:verify-blob --key ${TMP_DIR}/cosign.pub --bundle ${lock_file}.cosign.bundle -- ${lock_file}" "${cosign_log}"
  ! grep -qF -- "--insecure-ignore-tlog" "${cosign_log}"

  # AUD3-009: Explicit opt-in OPS11X_COSIGN_INSECURE_IGNORE_TLOG=1 passes --insecure-ignore-tlog
  : >"${cosign_log}"
  OPS11X_DRY_RUN=0 OPS11X_USE_SUDO_EXEC=0 OPS11X_COMPOSE_BIN="${stub_docker}" \
    OPS11X_FLEET_LOCK_PATH="${lock_file}" OPS11X_COSIGN_BIN="${stub_cosign}" \
    OPS11X_COSIGN_PUBLIC_KEY="${TMP_DIR}/cosign.pub" OPS11X_COSIGN_INSECURE_IGNORE_TLOG=1 \
    SSH_ORIGINAL_COMMAND="deploy crypto-app ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 0 ]
  grep -qF "COSIGN:verify-blob --insecure-ignore-tlog --key ${TMP_DIR}/cosign.pub --bundle ${lock_file}.cosign.bundle -- ${lock_file}" "${cosign_log}"

  # AUD3-009: Leading-dash fleet lock filename rejected fail-closed before invoking cosign
  local dash_lock="${TMP_DIR}/-fleet.lock.json"
  cp -- "${lock_file}" "${dash_lock}"
  cp -- "${lock_file}.cosign.bundle" "${dash_lock}.cosign.bundle"
  : >"${cosign_log}"
  OPS11X_DRY_RUN=0 OPS11X_USE_SUDO_EXEC=0 OPS11X_COMPOSE_BIN="${stub_docker}" \
    OPS11X_FLEET_LOCK_PATH="${dash_lock}" OPS11X_COSIGN_BIN="${stub_cosign}" \
    OPS11X_COSIGN_PUBLIC_KEY="${TMP_DIR}/cosign.pub" \
    SSH_ORIGINAL_COMMAND="deploy crypto-app ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"detail":"invalid_cosign_verifier"'* ]]
  [ ! -s "${cosign_log}" ]

  run bash -c 'cd "$1" && OPS11X_DRY_RUN=0 OPS11X_USE_SUDO_EXEC=0 OPS11X_APPS_DIR="$2" OPS11X_COMPOSE_ROOTS="$1" OPS11X_LOCK_DIR="$3" OPS11X_COMPOSE_BIN="$4" OPS11X_FLEET_LOCK_PATH="-fleet.lock.json" OPS11X_COSIGN_BIN="$5" OPS11X_COSIGN_PUBLIC_KEY="$1/cosign.pub" SSH_ORIGINAL_COMMAND="deploy crypto-app $6" bash "$7"' \
    _ "${TMP_DIR}" "${OPS11X_APPS_DIR}" "${OPS11X_LOCK_DIR}" "${stub_docker}" "${stub_cosign}" "${VALID_DIGEST}" "${GATE_SCRIPT}"
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"detail":"invalid_cosign_verifier"'* ]]
  [ ! -s "${cosign_log}" ]

  # Keyless OIDC verification -> pass and verify cosign argv
  : >"${cosign_log}"
  OPS11X_DRY_RUN=0 OPS11X_USE_SUDO_EXEC=0 OPS11X_COMPOSE_BIN="${stub_docker}" \
    OPS11X_FLEET_LOCK_PATH="${lock_file}" OPS11X_COSIGN_BIN="${stub_cosign}" \
    OPS11X_COSIGN_CERT_IDENTITY="https://github.com/acme/app/.github/workflows/cd.yml@refs/heads/main" \
    OPS11X_COSIGN_CERT_OIDC_ISSUER="https://token.actions.githubusercontent.com" \
    SSH_ORIGINAL_COMMAND="deploy crypto-app ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 0 ]
  grep -q -- "--certificate-identity https://github.com/acme/app/.github/workflows/cd.yml@refs/heads/main" "${cosign_log}"
  grep -q -- "--certificate-oidc-issuer https://token.actions.githubusercontent.com" "${cosign_log}"

  # Cosign non-zero exit -> fail closed
  COSIGN_STUB_RC=1 OPS11X_DRY_RUN=0 OPS11X_USE_SUDO_EXEC=0 OPS11X_COMPOSE_BIN="${stub_docker}" \
    OPS11X_FLEET_LOCK_PATH="${lock_file}" OPS11X_COSIGN_BIN="${stub_cosign}" \
    OPS11X_COSIGN_PUBLIC_KEY="${TMP_DIR}/cosign.pub" \
    SSH_ORIGINAL_COMMAND="deploy crypto-app ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"detail":"fleet_lock_cosign_verify_failed"'* ]]

  # Invalid OPS11X_COSIGN_BIN name -> fail closed
  OPS11X_DRY_RUN=0 OPS11X_USE_SUDO_EXEC=0 OPS11X_COMPOSE_BIN="${stub_docker}" \
    OPS11X_FLEET_LOCK_PATH="${lock_file}" OPS11X_COSIGN_BIN="${TMP_DIR}/evil-bin" \
    OPS11X_COSIGN_PUBLIC_KEY="${TMP_DIR}/cosign.pub" \
    SSH_ORIGINAL_COMMAND="deploy crypto-app ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"detail":"invalid_cosign_bin"'* ]]

  # Mismatched bundle digest -> fail closed
  python3 - "${lock_file}.cosign.bundle" <<'PY'
import base64, hashlib, json, pathlib, sys
p = pathlib.Path(sys.argv[1])
b = json.loads(p.read_text(encoding="utf-8"))
b["messageSignature"]["messageDigest"]["digest"] = base64.b64encode(hashlib.sha256(b"tampered").digest()).decode("ascii")
p.write_text(json.dumps(b), encoding="utf-8")
PY
  OPS11X_DRY_RUN=0 OPS11X_USE_SUDO_EXEC=0 OPS11X_COMPOSE_BIN="${stub_docker}" \
    OPS11X_FLEET_LOCK_PATH="${lock_file}" OPS11X_COSIGN_BIN="${stub_cosign}" \
    OPS11X_COSIGN_PUBLIC_KEY="${TMP_DIR}/cosign.pub" \
    SSH_ORIGINAL_COMMAND="deploy crypto-app ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"detail":"fleet_lock_cosign_mismatch"'* ]]

  # Malformed JSON bundle -> fail closed
  printf 'not-json\n' >"${lock_file}.cosign.bundle"
  OPS11X_DRY_RUN=0 OPS11X_USE_SUDO_EXEC=0 OPS11X_COMPOSE_BIN="${stub_docker}" \
    OPS11X_FLEET_LOCK_PATH="${lock_file}" OPS11X_COSIGN_BIN="${stub_cosign}" \
    OPS11X_COSIGN_PUBLIC_KEY="${TMP_DIR}/cosign.pub" \
    SSH_ORIGINAL_COMMAND="deploy crypto-app ${VALID_DIGEST}" run bash "${GATE_SCRIPT}"
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"detail":"invalid_fleet_lock_cosign_bundle"'* ]]
}
