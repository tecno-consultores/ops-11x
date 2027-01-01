#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# BATS suite for REQ-008, REQ-041, REQ-042, REQ-097, REQ-098 (Launchpad .deb payloads & CLI helpers)

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  PAYLOADS_DIR="${REPO_ROOT}/packaging/deb-payloads"
  TMP_DIR="$(mktemp -d /tmp/ops11x-bats-payloads-XXXXXX)"
}

teardown() {
  rm -rf "${TMP_DIR}"
}

@test "REQ-008 REQ-041 REQ-097 REQ-098 REQ-111: target-host and runner-host MANIFEST.json declare valid 2.1.2-2 paths, static root owner/group, tmpfiles.d, DEP17 systemd, sudoers, and Conflicts" {
  [ ! -e "${REPO_ROOT}/packaging/deb/build-deb-offline.sh" ]
  [ ! -e "${REPO_ROOT}/packaging/deb/publish-apt-repo.sh" ]
  [ -f "${PAYLOADS_DIR}/ops-11x-target-host/MANIFEST.json" ]
  [ -f "${PAYLOADS_DIR}/ops-11x-runner-host/MANIFEST.json" ]
  grep -q '"2.1.2-2"' "${PAYLOADS_DIR}/ops-11x-target-host/MANIFEST.json"
  grep -q '"2.1.2-2"' "${PAYLOADS_DIR}/ops-11x-runner-host/MANIFEST.json"
  grep -q '"python3"' "${PAYLOADS_DIR}/ops-11x-target-host/MANIFEST.json"
  grep -q '"gitlab-runner"' "${PAYLOADS_DIR}/ops-11x-target-host/MANIFEST.json"
  grep -q '"ops-11x-target-host"' "${PAYLOADS_DIR}/ops-11x-runner-host/MANIFEST.json"
  grep -q '/usr/lib/systemd/system/' "${PAYLOADS_DIR}/ops-11x-target-host/MANIFEST.json"
  grep -q '/usr/lib/systemd/system/' "${PAYLOADS_DIR}/ops-11x-runner-host/MANIFEST.json"
  grep -q '/etc/sudoers.d/90-ops-11x-deploy-gate' "${PAYLOADS_DIR}/ops-11x-target-host/MANIFEST.json"
  grep -q '/usr/lib/tmpfiles.d/ops-11x.conf' "${PAYLOADS_DIR}/ops-11x-target-host/MANIFEST.json"
  python3 - "${PAYLOADS_DIR}" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
for pkg in ("ops-11x-target-host", "ops-11x-runner-host"):
    pkg_dir = root / pkg
    doc = json.loads((pkg_dir / "MANIFEST.json").read_text(encoding="utf-8"))
    for entry in doc["files"]:
        assert entry["owner"] == "root", f"{pkg}:{entry['source']} owner={entry['owner']}"
        assert entry["group"] == "root", f"{pkg}:{entry['source']} group={entry['group']}"
        assert (pkg_dir / entry["source"]).is_file(), f"Missing {pkg}/{entry['source']}"
t_doc = json.loads((root / "ops-11x-target-host/MANIFEST.json").read_text(encoding="utf-8"))
tmpf = [e for e in t_doc["files"] if e["destination"] == "/usr/lib/tmpfiles.d/ops-11x.conf"]
assert len(tmpf) == 1 and tmpf[0]["source"] == "files/ops-11x.tmpfiles.conf" and tmpf[0]["mode"] == "0644"
PY
  grep -q '^d /run/ops-11x 0755 root root -$' "${PAYLOADS_DIR}/ops-11x-target-host/files/ops-11x.tmpfiles.conf"
  grep -q '^d /run/ops-11x/deploy 0770 root ops-deploy -$' "${PAYLOADS_DIR}/ops-11x-target-host/files/ops-11x.tmpfiles.conf"
  grep -q '^d /run/ops-11x/backup 0700 root root -$' "${PAYLOADS_DIR}/ops-11x-target-host/files/ops-11x.tmpfiles.conf"
  grep -q '^RuntimeDirectory=ops-11x/backup$' "${PAYLOADS_DIR}/ops-11x-target-host/files/ops-11x-restic-backup.service"
  grep -q '^RuntimeDirectoryMode=0700$' "${PAYLOADS_DIR}/ops-11x-target-host/files/ops-11x-restic-backup.service"
  grep -q '^RuntimeDirectoryPreserve=yes$' "${PAYLOADS_DIR}/ops-11x-target-host/files/ops-11x-restic-backup.service"
  ! grep -q '"hosts"' "${PAYLOADS_DIR}/ops-11x-target-host/files/daemon.json.ops11x"
  grep -q 'executor = "docker"' "${PAYLOADS_DIR}/ops-11x-runner-host/files/config.toml.template"
  grep -q 'CI_SERVER_TOKEN' "${PAYLOADS_DIR}/ops-11x-runner-host/files/config.toml.template"
  grep -q 'myoung34/github-runner' "${PAYLOADS_DIR}/ops-11x-runner-host/files/github-runner.compose.yml.template"
  ! grep -qE '^[[:space:]]*LABELS:' "${PAYLOADS_DIR}/ops-11x-runner-host/files/github-runner.compose.yml.template"
  grep -q 'myoung34/github-runner' "${PAYLOADS_DIR}/ops-11x-target-host/files/single-host-runner.compose.yml.template"
  ! grep -q 'executor = "shell"' "${PAYLOADS_DIR}/ops-11x-runner-host/files/config.toml.template"
  ! grep -q '/var/run/docker.sock' "${PAYLOADS_DIR}/ops-11x-runner-host/files/config.toml.template"
}

@test "REQ-041 REQ-042 REQ-097: ops-11x-target-host postinst.sh enforces modes (0770/0700/0640), deploy-gate symlink, daemon.json, and ops11x_data_internal" {
  local root="${TMP_DIR}/target-root"
  mkdir -p "${root}/usr/lib/ops-11x" "${root}/usr/bin" "${root}/etc/docker" "${root}/etc/sudoers.d" "${root}/etc/ops-11x" "${root}/home/ops-deploy/.ssh"
  cp "${PAYLOADS_DIR}/ops-11x-target-host/scripts/deploy-gate" "${root}/usr/lib/ops-11x/deploy-gate"
  cp "${PAYLOADS_DIR}/ops-11x-target-host/scripts/deploy-gate-exec" "${root}/usr/lib/ops-11x/deploy-gate-exec"
  cp "${PAYLOADS_DIR}/ops-11x-target-host/scripts/ops-11x-restic-backup" "${root}/usr/lib/ops-11x/ops-11x-restic-backup"
  cp "${PAYLOADS_DIR}/ops-11x-target-host/scripts/ops-11x-host-init" "${root}/usr/bin/ops-11x-host-init"
  cp "${PAYLOADS_DIR}/ops-11x-target-host/files/daemon.json.ops11x" "${root}/etc/docker/daemon.json.ops11x"
  cp "${PAYLOADS_DIR}/ops-11x-target-host/files/90-ops-11x-deploy-gate.sudoers" "${root}/etc/sudoers.d/90-ops-11x-deploy-gate"
  cp "${PAYLOADS_DIR}/ops-11x-target-host/files/authorized_keys.template" "${root}/etc/ops-11x/authorized_keys.template"
  printf 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyForMigrationTest0123456789abcdef migrated\n' >"${root}/home/ops-deploy/.ssh/authorized_keys"

  local docker_log="${TMP_DIR}/postinst-docker.log"
  local stub_docker="${TMP_DIR}/fake-docker"
  cat >"${stub_docker}" <<EOF
#!/usr/bin/env bash
printf 'DOCKER:%s\n' "\$*" >>"${docker_log}"
if [ "\${1:-}" = "network" ] && [ "\${2:-}" = "inspect" ]; then
  exit 1
fi
exit 0
EOF
  chmod 0755 "${stub_docker}"

  OPS11X_ROOT_PREFIX="${root}" OPS11X_SKIP_USERADD=1 OPS11X_DOCKER_BIN="${stub_docker}" run bash "${PAYLOADS_DIR}/ops-11x-target-host/scripts/postinst.sh" configure
  [ "${status}" -eq 0 ]
  [ "$(stat -c '%a' "${root}/var/lib/ops-11x/state")" = "770" ]
  [ "$(stat -c '%a' "${root}/var/lib/ops-11x/staging")" = "770" ]
  [ "$(stat -c '%a' "${root}/run/ops-11x")" = "755" ]
  [ "$(stat -c '%a' "${root}/run/ops-11x/deploy")" = "770" ]
  [ "$(stat -c '%a' "${root}/run/ops-11x/backup")" = "700" ]
  [ "$(stat -c '%a' "${root}/etc/ops-11x/secrets")" = "700" ]
  [ "$(stat -c '%a' "${root}/etc/ops-11x/apps.d")" = "750" ]
  [ "$(stat -c '%a' "${root}/var/cache/ops-11x-restic")" = "700" ]
  [ "$(stat -c '%a' "${root}/etc/sudoers.d/90-ops-11x-deploy-gate")" = "440" ]
  [ -f "${root}/etc/ops-11x/ops-deploy.authorized_keys" ]
  [ -L "${root}/usr/bin/ops-11x-deploy-gate" ]
  [ "$(readlink "${root}/usr/bin/ops-11x-deploy-gate")" = "/usr/lib/ops-11x/deploy-gate" ]
  [ "$(readlink "${root}/usr/local/lib/ops-11x/deploy-gate")" = "/usr/lib/ops-11x/deploy-gate" ]
  [ -x "${root}/usr/lib/ops-11x/deploy-gate" ]
  [ -x "${root}/usr/lib/ops-11x/deploy-gate-exec" ]
  [ -x "${root}/usr/bin/ops-11x-host-init" ]
  [ -f "${root}/etc/docker/daemon.json" ]
  grep -qF "DOCKER:network inspect ops11x_data_internal" "${docker_log}"
  grep -qF "DOCKER:network create --driver bridge --internal ops11x_data_internal" "${docker_log}"

  # Verify SKIP_USERADD=0 applies root:ops-deploy ownership and 0640 on authorized_keys.template
  local pf_bin="${TMP_DIR}/pf-bin"
  local chown_log="${TMP_DIR}/chown.log"
  mkdir -p "${pf_bin}"
  cat >"${pf_bin}/chown" <<EOF
#!/usr/bin/env bash
printf 'CHOWN:%s\n' "\$*" >>"${chown_log}"
exit 0
EOF
  cat >"${pf_bin}/useradd" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
  cat >"${pf_bin}/usermod" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
  cat >"${pf_bin}/id" <<'EOF'
#!/usr/bin/env bash
if [ "${1:-}" = "-u" ] && [ "${2:-}" = "ops-deploy" ]; then
  exit 1
fi
echo 0
EOF
  chmod 0755 "${pf_bin}/"*
  chmod 0644 "${root}/etc/ops-11x/authorized_keys.template"

  PATH="${pf_bin}:${PATH}" OPS11X_ROOT_PREFIX="${root}" OPS11X_SKIP_USERADD=0 OPS11X_SKIP_DOCKER_NET=1 \
    run bash "${PAYLOADS_DIR}/ops-11x-target-host/scripts/postinst.sh" configure
  [ "${status}" -eq 0 ]
  [ "$(stat -c '%a' "${root}/etc/ops-11x/authorized_keys.template")" = "640" ]
  [ "$(stat -c '%a' "${root}/var/log/ops-11x/deploy-gate.jsonl")" = "660" ]
  grep -qF "CHOWN:root:ops-deploy ${root}/etc/ops-11x/authorized_keys.template" "${chown_log}"
  grep -q "${root}/run/ops-11x/deploy" "${chown_log}"
  grep -q "${root}/var/lib/ops-11x/state" "${chown_log}"

  # Non-configure arg is a no-op
  OPS11X_ROOT_PREFIX="${root}" OPS11X_SKIP_USERADD=1 run bash "${PAYLOADS_DIR}/ops-11x-target-host/scripts/postinst.sh" abort-upgrade
  [ "${status}" -eq 0 ]
}

@test "REQ-097: ops-11x-host-init verifies UFW rules, 0770 state, 0600 secrets, newline rejection & atomic failure cleanup" {
  local script="${PAYLOADS_DIR}/ops-11x-target-host/scripts/ops-11x-host-init"
  local root="${TMP_DIR}/init-root"
  mkdir -p "${root}/etc/ops-11x"
  cp "${PAYLOADS_DIR}/ops-11x-target-host/files/single-host-runner.compose.yml.template" "${root}/etc/ops-11x/single-host-runner.compose.yml.template"

  local pubkey="${TMP_DIR}/deploy.pub"
  printf 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ci@test\n' >"${pubkey}"
  local sec_src="${TMP_DIR}/app.secrets"
  printf 'APP_ENV=test_fixture_only\n' >"${sec_src}" # qa-secret-fixture-ok
  local ufw_log="${TMP_DIR}/ufw.log"
  local stub_ufw="${TMP_DIR}/fake-ufw"
  cat >"${stub_ufw}" <<EOF
#!/usr/bin/env bash
printf 'UFW:%s\n' "\$*" >>"${ufw_log}"
exit 0
EOF
  chmod 0755 "${stub_ufw}"

  run bash "${script}" --help
  [ "${status}" -eq 0 ]
  run bash "${script}"
  [ "${status}" -eq 0 ]
  run bash "${script}" init-app --help
  [ "${status}" -eq 0 ]

  OPS11X_ROOT_PREFIX="${root}" OPS11X_UFW_BIN="${stub_ufw}" run bash "${script}" init-app \
    --app acme-web --compose-file /srv/acme/docker-compose.yml --service web \
    --deploy-key-file "${pubkey}" --secrets-file "${sec_src}" --ufw --ssh-port 2222 --allow-http80 --lock-root --emit-runner-fallback --json
  [ "${status}" -eq 0 ]
  [[ "${output}" == *'"diagnostic_code":"OPS-INIT-000"'* ]]
  grep -q 'COMPOSE_FILE=/srv/acme/docker-compose.yml' "${root}/etc/ops-11x/apps.d/acme-web.env"
  [ "$(stat -c '%a' "${root}/etc/ops-11x/apps.d/acme-web.env")" = "640" ]
  [ "$(stat -c '%a' "${root}/var/lib/ops-11x/state")" = "770" ]
  [ "$(stat -c '%a' "${root}/etc/ops-11x/secrets/acme-web.env")" = "600" ]
  grep -q 'command="/usr/lib/ops-11x/deploy-gate"' "${root}/etc/ops-11x/ops-deploy.authorized_keys"
  grep -q 'PermitRootLogin no' "${root}/etc/ssh/sshd_config.d/20-ops-11x-lock-root.conf"
  [ -f "${root}/etc/ops-11x/runner-fallback/acme-web.compose.yml" ]
  grep -qF "UFW:default deny incoming" "${ufw_log}"
  grep -qF "UFW:default allow outgoing" "${ufw_log}"
  grep -qF "UFW:allow 2222/tcp" "${ufw_log}"
  grep -qF "UFW:allow 443/tcp" "${ufw_log}"
  grep -qF "UFW:allow 80/tcp" "${ufw_log}"
  grep -qF "UFW:--force enable" "${ufw_log}"

  # Idempotent second run + stdin secrets + human output
  OPS11X_ROOT_PREFIX="${root}" run bash -c "printf 'K=V\n' | bash '${script}' init-app --app acme-web --compose-file /opt/acme/compose.yml --service web --deploy-key-file '${pubkey}' --secrets-stdin"
  [ "${status}" -eq 0 ]
  [ "$(wc -l <"${root}/etc/ops-11x/ops-deploy.authorized_keys")" -eq 1 ]

  # Newline injection in --compose-file rejected fail-closed before touching apps.d
  OPS11X_ROOT_PREFIX="${root}" run bash "${script}" init-app \
    --app nl-inject --compose-file $'/srv/acme/compose.yml\nSECRETS_FILE=/etc/shadow' --service web
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"OPS-INIT-003"* ]]
  [ ! -e "${root}/etc/ops-11x/apps.d/nl-inject.env" ]

  # Pre-validation prevents partial apps.d/<slug>.env writes on key, secrets, or fallback template errors
  local bad_key="${TMP_DIR}/bad.pub"
  printf 'not-a-valid-key\n' >"${bad_key}"
  OPS11X_ROOT_PREFIX="${root}" run bash "${script}" init-app --app atomic-bad-key --compose-file /srv/a.yml --service web --deploy-key-file "${bad_key}"
  [ "${status}" -eq 1 ]
  [ ! -e "${root}/etc/ops-11x/apps.d/atomic-bad-key.env" ]

  OPS11X_ROOT_PREFIX="${root}" run bash "${script}" init-app --app atomic-miss-key --compose-file /srv/a.yml --service web --deploy-key-file "${TMP_DIR}/missing.pub"
  [ "${status}" -eq 1 ]
  [ ! -e "${root}/etc/ops-11x/apps.d/atomic-miss-key.env" ]

  OPS11X_ROOT_PREFIX="${root}" run bash "${script}" init-app --app atomic-miss-sec --compose-file /srv/a.yml --service web --secrets-file "${TMP_DIR}/missing.sec"
  [ "${status}" -eq 1 ]
  [ ! -e "${root}/etc/ops-11x/apps.d/atomic-miss-sec.env" ]

  local sym_root="${TMP_DIR}/sym-fb-root"
  mkdir -p "${sym_root}/etc/ops-11x"
  OPS11X_ROOT_PREFIX="${sym_root}" run bash "${script}" init-app --app atomic-miss-fb --compose-file /srv/a.yml --service web --emit-runner-fallback
  [ "${status}" -eq 1 ]
  [ ! -e "${sym_root}/etc/ops-11x/apps.d/atomic-miss-fb.env" ]

  ln -s /tmp/does-not-exist "${sym_root}/etc/ops-11x/single-host-runner.compose.yml.template"
  OPS11X_ROOT_PREFIX="${sym_root}" run bash "${script}" init-app --app atomic-sym-fb --compose-file /srv/a.yml --service web --emit-runner-fallback
  [ "${status}" -eq 1 ]
  [ ! -e "${sym_root}/etc/ops-11x/apps.d/atomic-sym-fb.env" ]

  # No leaked temp files under apps.d or secrets
  [ -z "$(find "${root}/etc/ops-11x/apps.d" -name '.*.env.*' -print)" ]
  [ -z "$(find "${root}/etc/ops-11x/secrets" -name '.*.env.*' -print)" ]

  # R2B-M10: --lock-root symlink pre-validation prevents partial apps.d write
  local lock_root_ws="${TMP_DIR}/lock-root-ws"
  mkdir -p "${lock_root_ws}/etc/ssh/sshd_config.d"
  ln -s /tmp/pwn-sshd "${lock_root_ws}/etc/ssh/sshd_config.d/20-ops-11x-lock-root.conf"
  OPS11X_ROOT_PREFIX="${lock_root_ws}" run bash "${script}" init-app --app atomic-sym-lock --compose-file /srv/a.yml --service web --lock-root
  [ "${status}" -eq 1 ]
  [ ! -e "${lock_root_ws}/etc/ops-11x/apps.d/atomic-sym-lock.env" ]

  # Fail-closed CLI validation & symlink guard
  run bash "${script}" badcmd
  [ "${status}" -eq 2 ]
  run bash "${script}" init-app --bogus
  [ "${status}" -eq 2 ]
  run bash "${script}" init-app --app BAD! --compose-file /srv/a.yml --service web
  [ "${status}" -eq 2 ]
  run bash "${script}" init-app --app acme-web --compose-file /srv/a.yml --service BAD!
  [ "${status}" -eq 2 ]
  run bash "${script}" init-app --app acme-web --compose-file /tmp/evil.yml --service web
  [ "${status}" -eq 2 ]

  local sym_env="${root}/etc/ops-11x/apps.d/sym-app.env"
  ln -s /tmp/nope "${sym_env}"
  OPS11X_ROOT_PREFIX="${root}" run bash "${script}" init-app --app sym-app --compose-file /srv/a.yml --service web
  [ "${status}" -eq 1 ]
}

@test "REQ-097: ops-11x-restic-backup verifies restic/pg_dump args, cloud env vars, dump SHA-256 receipt, and symlink lock guard" {
  local script="${PAYLOADS_DIR}/ops-11x-target-host/scripts/ops-11x-restic-backup"
  local root="${TMP_DIR}/restic-root"
  mkdir -p "${root}/etc/ops-11x" "${root}/srv/data" "${root}/run/ops-11x/backup"

  local pg_log="${TMP_DIR}/pgdump.log"
  local restic_log="${TMP_DIR}/restic.log"
  local stub_pg="${TMP_DIR}/stub-pg-dump"
  local stub_restic="${TMP_DIR}/stub-restic"
  cat >"${stub_pg}" <<EOF
#!/usr/bin/env bash
printf 'PGDUMP:%s\n' "\$*" >>"${pg_log}"
for a in "\$@"; do
  case "\$a" in
    --file=*) printf 'ops11x-deterministic-pg-dump-bytes\n' >"\${a#--file=}" ;;
  esac
done
exit 0
EOF
  cat >"${stub_restic}" <<EOF
#!/usr/bin/env bash
printf 'RESTIC:%s|REPO=%s|PW=%s|AWS_ID=%s|AWS_SEC=%s|AWS_REG=%s\n' \
  "\$*" "\${RESTIC_REPOSITORY:-}" "\${RESTIC_PASSWORD_FILE:-}" \
  "\${AWS_ACCESS_KEY_ID:-}" "\${AWS_SECRET_ACCESS_KEY:-}" "\${AWS_DEFAULT_REGION:-}" >>"${restic_log}"
printf 'snapshot abc12345 saved\n'
exit 0
EOF
  chmod 0755 "${stub_pg}" "${stub_restic}"

  run bash "${script}" --help
  [ "${status}" -eq 0 ]
  run bash "${script}" --unknown
  [ "${status}" -eq 2 ]
  OPS11X_ROOT_PREFIX="${root}" run bash "${script}" --json
  [ "${status}" -eq 1 ]

  printf 'bats-restic-pass\n' >"${TMP_DIR}/pw"
  cat >"${root}/etc/ops-11x/restic.env" <<EOF
# comment
RESTIC_REPOSITORY=s3:https://s3.internal/ops11x-repo
RESTIC_PASSWORD_FILE=${TMP_DIR}/pw
OPS11X_BACKUP_PATHS=${root}/srv/data
OPS11X_PG_DUMP_URI=postgresql://ro@127.0.0.1/app
AWS_ACCESS_KEY_ID=fake_bats_key_id
AWS_SECRET_ACCESS_KEY=fake_bats_secret_val
AWS_DEFAULT_REGION=us-east-1
EOF

  OPS11X_ROOT_PREFIX="${root}" OPS11X_RESTIC_BIN="${stub_restic}" OPS11X_PG_DUMP_BIN="${stub_pg}" run bash "${script}" --dry-run --json
  [ "${status}" -eq 0 ]
  [[ "${output}" == *'"status":"DRY_RUN"'* ]]
  [[ "${output}" == *'"receipt_overwritten":false'* ]]
  [ ! -e "${root}/var/lib/ops-11x/backups/last-backup-receipt.json" ]
  [ ! -s "${restic_log}" ]

  OPS11X_ROOT_PREFIX="${root}" OPS11X_RESTIC_BIN="${stub_restic}" OPS11X_PG_DUMP_BIN="${stub_pg}" run bash "${script}"
  [ "${status}" -eq 0 ]
  local rec="${root}/var/lib/ops-11x/backups/last-backup-receipt.json"
  [ -f "${rec}" ]
  local expected_dump_sha=""
  expected_dump_sha="$(printf 'ops11x-deterministic-pg-dump-bytes\n' | sha256sum | awk '{print $1}')"
  grep -q '"status":"PASSED"' "${rec}"
  grep -q "\"backup_sha256\":\"${expected_dump_sha}\"" "${rec}"
  grep -q '"snapshot_sha256":"[0-9a-f]\{64\}"' "${rec}"
  grep -qF "PGDUMP:--format=custom" "${pg_log}"
  grep -qF "postgresql://ro@127.0.0.1/app" "${pg_log}"
  grep -q "RESTIC:backup --tag ops-11x ${root}/srv/data" "${restic_log}"
  grep -q "RESTIC:forget --tag ops-11x --keep-daily 7 --keep-weekly 4 --keep-monthly 6 --prune" "${restic_log}"
  grep -q "REPO=s3:https://s3.internal/ops11x-repo|PW=${TMP_DIR}/pw|AWS_ID=fake_bats_key_id|AWS_SEC=fake_bats_secret_val|AWS_REG=us-east-1" "${restic_log}"

  # Second --dry-run MUST preserve live receipt untouched
  local before_sha
  before_sha="$(sha256sum "${rec}" | awk '{print $1}')"
  OPS11X_ROOT_PREFIX="${root}" OPS11X_RESTIC_BIN="${stub_restic}" OPS11X_PG_DUMP_BIN="${stub_pg}" run bash "${script}" --dry-run --json
  [ "${status}" -eq 0 ]
  [ "$(sha256sum "${rec}" | awk '{print $1}')" = "${before_sha}" ]

  # Symlink lock file under /run/ops-11x/backup rejected fail-closed
  rm -f "${root}/run/ops-11x/backup/ops-11x-restic-backup.lock"
  ln -s "${TMP_DIR}/pwn-bk-lock" "${root}/run/ops-11x/backup/ops-11x-restic-backup.lock"
  OPS11X_ROOT_PREFIX="${root}" OPS11X_RESTIC_BIN="${stub_restic}" OPS11X_PG_DUMP_BIN="${stub_pg}" run bash "${script}" --dry-run
  [ "${status}" -eq 1 ]
  [ ! -e "${TMP_DIR}/pwn-bk-lock" ]
  rm -f "${root}/run/ops-11x/backup/ops-11x-restic-backup.lock"

  # Symlink lock dir fails closed without fallback to unlocked execution (R2B-M03)
  : >"${restic_log}"
  ln -s "${root}/run/ops-11x/backup" "${TMP_DIR}/sym-lock-dir"
  OPS11X_ROOT_PREFIX="${root}" OPS11X_LOCK_DIR="${TMP_DIR}/sym-lock-dir" OPS11X_RESTIC_BIN="${stub_restic}" OPS11X_PG_DUMP_BIN="${stub_pg}" \
    run bash "${script}" --dry-run
  [ "${status}" -eq 1 ]
  [ ! -s "${restic_log}" ]

  # Symlinked and missing RESTIC_PASSWORD_FILE fail closed (AUD3-011)
  ln -s "${TMP_DIR}/pw" "${TMP_DIR}/pw-link"
  printf 'RESTIC_REPOSITORY=sftp://b\nRESTIC_PASSWORD_FILE=%s/pw-link\nOPS11X_BACKUP_PATHS=%s/srv/data\n' "${TMP_DIR}" "${root}" >"${root}/etc/ops-11x/restic-sympw.env"
  OPS11X_ROOT_PREFIX="${root}" OPS11X_RESTIC_ENV="${root}/etc/ops-11x/restic-sympw.env" run bash "${script}" --dry-run
  [ "${status}" -eq 1 ]

  printf 'RESTIC_REPOSITORY=sftp://b\nRESTIC_PASSWORD_FILE=%s/missing-pw\nOPS11X_BACKUP_PATHS=%s/srv/data\n' "${TMP_DIR}" "${root}" >"${root}/etc/ops-11x/restic-misspw.env"
  OPS11X_ROOT_PREFIX="${root}" OPS11X_RESTIC_ENV="${root}/etc/ops-11x/restic-misspw.env" run bash "${script}" --dry-run
  [ "${status}" -eq 1 ]

  # Dual-DB deduped dump_dir + deterministic combined dump_sha + single-quote TMPDIR + root:ops-deploy chown & failure cleanup (AUD3-010, AUD3-011)
  local stub_mysql="${TMP_DIR}/stub-mysqldump"
  cat >"${stub_mysql}" <<'EOF'
#!/usr/bin/env bash
printf 'ops11x-deterministic-mysql-dump-bytes\n'
exit 0
EOF
  chmod 0755 "${stub_mysql}"

  cat >"${root}/etc/ops-11x/restic-dual.env" <<EOF
RESTIC_REPOSITORY=s3:https://s3.internal/ops11x-repo
RESTIC_PASSWORD_FILE=${TMP_DIR}/pw
OPS11X_BACKUP_PATHS=${root}/srv/data
OPS11X_PG_DUMP_URI=postgresql://ro@127.0.0.1/app
OPS11X_MYSQL_DB=appdb
EOF
  local qtmp="${TMP_DIR}/bk'tmp"
  mkdir -p "${qtmp}"
  local chown_bin="${TMP_DIR}/bk-bin"
  local chown_log="${TMP_DIR}/bk-chown.log"
  mkdir -p "${chown_bin}"
  cat >"${chown_bin}/id" <<'EOF'
#!/usr/bin/env bash
if [ "${1:-}" = "-u" ]; then
  echo 0
  exit 0
fi
if [ "${1:-}" = "-g" ] && [ "${2:-}" = "ops-deploy" ]; then
  echo 999
  exit 0
fi
exec /usr/bin/id "$@"
EOF
  cat >"${chown_bin}/chown" <<EOF
#!/usr/bin/env bash
printf 'CHOWN:%s\n' "\$*" >>"${chown_log}"
if [ "\${OPS11X_FAIL_CHOWN:-0}" = "1" ]; then
  exit 1
fi
exit 0
EOF
  chmod 0755 "${chown_bin}/id" "${chown_bin}/chown"

  : >"${restic_log}"
  : >"${chown_log}"
  local dual_rec="${root}/var/lib/ops-11x/backups/dual-receipt.json"
  PATH="${chown_bin}:${PATH}" TMPDIR="${qtmp}" OPS11X_ROOT_PREFIX="${root}" \
    OPS11X_RESTIC_ENV="${root}/etc/ops-11x/restic-dual.env" OPS11X_BACKUP_RECEIPT="${dual_rec}" \
    OPS11X_RESTIC_BIN="${stub_restic}" OPS11X_PG_DUMP_BIN="${stub_pg}" OPS11X_MYSQLDUMP_BIN="${stub_mysql}" \
    run bash "${script}"
  [ "${status}" -eq 0 ]
  local mysql_sha="" pg_sha="" expected_dual_sha=""
  mysql_sha="$(printf 'ops11x-deterministic-mysql-dump-bytes\n' | sha256sum | awk '{print $1}')"
  pg_sha="$(printf 'ops11x-deterministic-pg-dump-bytes\n' | sha256sum | awk '{print $1}')"
  expected_dual_sha="$(printf '%s  mysql-logical.sql\n%s  pg-logical.dump\n' "${mysql_sha}" "${pg_sha}" | sha256sum | awk '{print $1}')"
  grep -q "\"backup_sha256\":\"${expected_dual_sha}\"" "${dual_rec}"
  grep -qF "CHOWN:root:ops-deploy ${root}/var/lib/ops-11x/backups/.ops11x-receipt." "${chown_log}"
  # dump_dir passed exactly once to restic backup
  local backup_line="" dump_dir_hits=""
  backup_line="$(grep '^RESTIC:backup ' "${restic_log}" | head -n 1)"
  dump_dir_hits="$(printf '%s\n' "${backup_line}" | grep -o 'ops11x-restic\.' | wc -l | tr -d '[:space:]')"
  [ "${dump_dir_hits}" -eq 1 ]
  [ -z "$(find "${qtmp}" -maxdepth 1 -name 'ops11x-restic.*' -print)" ]
  [ -z "$(find "${root}/var/lib/ops-11x/backups" -name '.ops11x-receipt.*' -print)" ]

  # Failure during chown cleans up tmp_rec via trap
  PATH="${chown_bin}:${PATH}" OPS11X_FAIL_CHOWN=1 OPS11X_ROOT_PREFIX="${root}" \
    OPS11X_RESTIC_ENV="${root}/etc/ops-11x/restic-dual.env" OPS11X_BACKUP_RECEIPT="${root}/var/lib/ops-11x/backups/fail-receipt.json" \
    OPS11X_RESTIC_BIN="${stub_restic}" OPS11X_PG_DUMP_BIN="${stub_pg}" OPS11X_MYSQLDUMP_BIN="${stub_mysql}" \
    run bash "${script}"
  [ "${status}" -ne 0 ]
  [ -z "$(find "${root}/var/lib/ops-11x/backups" -name '.ops11x-receipt.*' -print)" ]

  printf 'RESTIC_REPOSITORY=only\n' >"${root}/etc/ops-11x/restic.env"
  OPS11X_ROOT_PREFIX="${root}" run bash "${script}"
  [ "${status}" -eq 1 ]

  printf 'RESTIC_REPOSITORY=sftp://b\nRESTIC_PASSWORD_FILE=%s/pw\nOPS11X_BACKUP_PATHS=/srv\n' "${TMP_DIR}" >"${root}/etc/ops-11x/restic.env"
  ln -sf /tmp/x "${root}/var/lib/ops-11x/sym-receipt.json"
  OPS11X_ROOT_PREFIX="${root}" OPS11X_BACKUP_RECEIPT="${root}/var/lib/ops-11x/sym-receipt.json" run bash "${script}" --dry-run
  [ "${status}" -eq 1 ]

  # Embedded password in OPS11X_PG_DUMP_URI and symlinked OPS11X_MYSQL_DEFAULTS_FILE rejected fail-closed
  printf 'RESTIC_REPOSITORY=sftp://b\nRESTIC_PASSWORD_FILE=%s/pw\nOPS11X_BACKUP_PATHS=%s/srv/data\nOPS11X_PG_DUMP_URI=postgresql://ro:fake-embedded-pass@127.0.0.1/app\n' "${TMP_DIR}" "${root}" >"${root}/etc/ops-11x/restic-uri-pass.env"
  OPS11X_ROOT_PREFIX="${root}" OPS11X_RESTIC_ENV="${root}/etc/ops-11x/restic-uri-pass.env" OPS11X_RESTIC_BIN="${stub_restic}" OPS11X_PG_DUMP_BIN="${stub_pg}" run bash "${script}" --dry-run
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"Refusing embedded password in OPS11X_PG_DUMP_URI"* ]]

  printf '[client]\nuser=ro\n' >"${TMP_DIR}/my.cnf"
  ln -sf "${TMP_DIR}/my.cnf" "${TMP_DIR}/my-link.cnf"
  printf 'RESTIC_REPOSITORY=sftp://b\nRESTIC_PASSWORD_FILE=%s/pw\nOPS11X_BACKUP_PATHS=%s/srv/data\nOPS11X_MYSQL_DB=appdb\nOPS11X_MYSQL_DEFAULTS_FILE=%s/my-link.cnf\n' "${TMP_DIR}" "${root}" "${TMP_DIR}" >"${root}/etc/ops-11x/restic-sym-mycnf.env"
  OPS11X_ROOT_PREFIX="${root}" OPS11X_RESTIC_ENV="${root}/etc/ops-11x/restic-sym-mycnf.env" OPS11X_RESTIC_BIN="${stub_restic}" OPS11X_MYSQLDUMP_BIN="${stub_mysql}" run bash "${script}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"Refusing symlinked OPS11X_MYSQL_DEFAULTS_FILE"* ]]
}

@test "REQ-041 REQ-042 REQ-098: ops-11x-runner-host postinst.sh and ops-11x-runner-register pass CI_SERVER_TOKEN via env (not argv) and emit non-clobbered LABELS" {
  local root="${TMP_DIR}/runner-root"
  mkdir -p "${root}/etc/ops-11x/runner" "${root}/usr/bin"
  cp "${PAYLOADS_DIR}/ops-11x-runner-host/files/config.toml.template" "${root}/etc/ops-11x/runner/config.toml.template"
  cp "${PAYLOADS_DIR}/ops-11x-runner-host/files/github-runner.compose.yml.template" "${root}/etc/ops-11x/runner/github-runner.compose.yml.template"
  cp "${PAYLOADS_DIR}/ops-11x-runner-host/scripts/ops-11x-runner-register" "${root}/usr/bin/ops-11x-runner-register"

  OPS11X_ROOT_PREFIX="${root}" run bash "${PAYLOADS_DIR}/ops-11x-runner-host/scripts/postinst.sh" configure
  [ "${status}" -eq 0 ]
  [ -x "${root}/usr/bin/ops-11x-runner-register" ]
  OPS11X_ROOT_PREFIX="${root}" run bash "${PAYLOADS_DIR}/ops-11x-runner-host/scripts/postinst.sh" abort-remove
  [ "${status}" -eq 0 ]

  local reg="${PAYLOADS_DIR}/ops-11x-runner-host/scripts/ops-11x-runner-register"
  local gl_tok="${TMP_DIR}/gl.tok"
  printf '%s-%s\n' 'glrt' 'fake-token-for-bats-test' >"${gl_tok}" # qa-secret-fixture-ok
  local gh_tok="${TMP_DIR}/gh.tok"
  printf 'gh-runner-fake-token-bats\n' >"${gh_tok}" # qa-secret-fixture-ok
  local runner_log="${TMP_DIR}/gitlab-runner.log"
  local stub_runner="${TMP_DIR}/fake-gitlab-runner"
  cat >"${stub_runner}" <<EOF
#!/usr/bin/env bash
if [ -z "\${CI_SERVER_TOKEN:-}" ]; then
  echo "MISSING_CI_SERVER_TOKEN_ENV" >&2
  exit 91
fi
case "\$*" in
  *"\${CI_SERVER_TOKEN}"*)
    echo "TOKEN_LEAKED_IN_ARGV" >&2
    exit 92
    ;;
esac
printf 'ENV_TOK=%s|ARGV=%s\n' "\${CI_SERVER_TOKEN}" "\$*" >>"${runner_log}"
exit 0
EOF
  chmod 0755 "${stub_runner}"

  run bash "${reg}"
  [ "${status}" -eq 0 ]
  run bash "${reg}" --help
  [ "${status}" -eq 0 ]

  # Reject legacy --registration-token
  run bash "${reg}" --json --registration-token old-bad
  [ "${status}" -eq 2 ]
  [[ "${output}" == *'"diagnostic_code":"OPS-RUNNER-LEGACY"'* ]]

  # GitLab dry-run & apply (verifies CI_SERVER_TOKEN in env and absent from argv)
  OPS11X_ROOT_PREFIX="${root}" OPS11X_GITLAB_RUNNER_BIN="${stub_runner}" run bash "${reg}" --forge gitlab --url https://gitlab.internal --token-file "${gl_tok}" --client acme --json
  [ "${status}" -eq 0 ]
  [[ "${output}" == *'"diagnostic_code":"OPS-RUNNER-DRY"'* ]]
  [ ! -s "${runner_log}" ]
  OPS11X_ROOT_PREFIX="${root}" OPS11X_GITLAB_RUNNER_BIN="${stub_runner}" run bash "${reg}" --forge gitlab --url https://gitlab.internal --token-file "${gl_tok}" --client acme --apply
  [ "${status}" -eq 0 ]
  grep -qF "ENV_TOK=glrt-fake-token-for-bats-test|" "${runner_log}" # qa-secret-fixture-ok
  grep -qF "register --non-interactive --executor docker" "${runner_log}"
  grep -qF -- "--description ops-11x-acme-lan" "${runner_log}"
  grep -qF -- "--url https://gitlab.internal" "${runner_log}"
  grep -qF -- "--template-config ${root}/etc/ops-11x/runner/config.toml.template" "${runner_log}"
  ! grep -q "ARGV=.*glrt-" "${runner_log}"

  # GitLab rejects non-glrt token
  run bash "${reg}" --forge gitlab --url https://gitlab.internal --token-file "${gh_tok}"
  [ "${status}" -eq 1 ]

  # GitHub dry-run & apply for repo URL (0600 atomic env + RUNNER_SCOPE=repo + LABELS not clobbered)
  OPS11X_ROOT_PREFIX="${root}" run bash "${reg}" --forge github --url https://github.com/acme/app --token-file "${gh_tok}" --client acme --json
  [ "${status}" -eq 0 ]
  OPS11X_ROOT_PREFIX="${root}" run bash "${reg}" --forge github --url https://github.com/acme/app --token-file "${gh_tok}" --client acme --apply --json
  [ "${status}" -eq 0 ]
  [ -f "${root}/etc/ops-11x/runner/github-runner.env" ]
  [ "$(stat -c '%a' "${root}/etc/ops-11x/runner/github-runner.env")" = "600" ]
  grep -q '^RUNNER_SCOPE=repo$' "${root}/etc/ops-11x/runner/github-runner.env"
  grep -q '^REPO_URL=https://github.com/acme/app$' "${root}/etc/ops-11x/runner/github-runner.env"
  grep -q '^LABELS=self-hosted,linux,x64,acme-lan$' "${root}/etc/ops-11x/runner/github-runner.env"
  [ -z "$(find "${root}/etc/ops-11x/runner" -name '.github-runner.env.*' -print)" ]
  [ -f "${root}/etc/ops-11x/runner/github-runner.compose.yml" ]
  ! grep -qE '^[[:space:]]*LABELS:' "${root}/etc/ops-11x/runner/github-runner.compose.yml"

  # R2B-M11: GitHub org URL auto-detection (RUNNER_SCOPE=org + ORG_NAME), arm64 arch label, and malformed URL rejection
  OPS11X_ROOT_PREFIX="${root}" OPS11X_RUNNER_ARCH=aarch64 run bash "${reg}" --forge github --url https://github.com/acme --token-file "${gh_tok}" --client acme --apply --json
  [ "${status}" -eq 0 ]
  grep -q '^RUNNER_SCOPE=org$' "${root}/etc/ops-11x/runner/github-runner.env"
  grep -q '^ORG_NAME=acme$' "${root}/etc/ops-11x/runner/github-runner.env"
  grep -q '^LABELS=self-hosted,linux,arm64,acme-lan$' "${root}/etc/ops-11x/runner/github-runner.env"
  ! grep -q '^REPO_URL=' "${root}/etc/ops-11x/runner/github-runner.env"

  OPS11X_ROOT_PREFIX="${root}" run bash "${reg}" --forge github --url https://github.com/acme/.. --token-file "${gh_tok}" --client acme
  [ "${status}" -eq 2 ]

  OPS11X_ROOT_PREFIX="${root}" run bash "${reg}" --forge github --url https://github.com --token-file "${gh_tok}" --client acme
  [ "${status}" -eq 2 ]

  # Unreadable token-file rejected fail-closed
  local unread_tok="${TMP_DIR}/unread.tok"
  printf 'gh-secret\n' >"${unread_tok}"
  chmod 0000 "${unread_tok}"
  run bash "${reg}" --forge github --url https://github.com/acme/app --token-file "${unread_tok}" --client acme
  chmod 0600 "${unread_tok}"
  [ "${status}" -eq 1 ]

  # Validation & symlink fail-closed checks (runner_dir, env_file, compose_tpl)
  run bash "${reg}" --bogus
  [ "${status}" -eq 2 ]
  run bash "${reg}" --forge svn --url https://gitlab.internal --token-file "${gl_tok}"
  [ "${status}" -eq 2 ]
  run bash "${reg}" --forge gitlab --url http://insecure.local --token-file "${gl_tok}"
  [ "${status}" -eq 2 ]
  run bash "${reg}" --forge gitlab --url https://gitlab.internal --token-file "${gl_tok}" --client BAD!
  [ "${status}" -eq 2 ]
  run bash "${reg}" --forge gitlab --url https://gitlab.internal --token-file "${TMP_DIR}/missing.tok"
  [ "${status}" -eq 1 ]
  local empty_tok="${TMP_DIR}/empty.tok"
  : >"${empty_tok}"
  run bash "${reg}" --forge gitlab --url https://gitlab.internal --token-file "${empty_tok}"
  [ "${status}" -eq 1 ]

  local sym_rdir_root="${TMP_DIR}/sym-rdir-root"
  mkdir -p "${sym_rdir_root}/etc/ops-11x"
  ln -s "${root}/etc/ops-11x/runner" "${sym_rdir_root}/etc/ops-11x/runner"
  OPS11X_ROOT_PREFIX="${sym_rdir_root}" run bash "${reg}" --forge github --url https://github.com/acme/app --token-file "${gh_tok}" --client acme --apply
  [ "${status}" -eq 1 ]

  ln -sf /tmp/nope "${root}/etc/ops-11x/runner/github-runner.compose.yml.template"
  OPS11X_ROOT_PREFIX="${root}" run bash "${reg}" --forge github --url https://github.com/acme/app --token-file "${gh_tok}" --client acme --apply
  [ "${status}" -eq 1 ]
  rm -f "${root}/etc/ops-11x/runner/github-runner.compose.yml.template"
  cp "${PAYLOADS_DIR}/ops-11x-runner-host/files/github-runner.compose.yml.template" "${root}/etc/ops-11x/runner/github-runner.compose.yml.template"

  ln -sf /tmp/nope "${root}/etc/ops-11x/runner/github-runner.env"
  OPS11X_ROOT_PREFIX="${root}" run bash "${reg}" --forge github --url https://github.com/acme/app --token-file "${gh_tok}" --client acme --apply
  [ "${status}" -eq 1 ]
}
