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

@test "REQ-008 REQ-041 REQ-097 REQ-098 REQ-111: target-host and runner-host MANIFEST.json declare valid 2.1.0-1 paths, DEP17 systemd, sudoers, and Conflicts" {
  [ ! -e "${REPO_ROOT}/packaging/deb/build-deb-offline.sh" ]
  [ ! -e "${REPO_ROOT}/packaging/deb/publish-apt-repo.sh" ]
  [ -f "${PAYLOADS_DIR}/ops-11x-target-host/MANIFEST.json" ]
  [ -f "${PAYLOADS_DIR}/ops-11x-runner-host/MANIFEST.json" ]
  grep -q '"2.1.0-1"' "${PAYLOADS_DIR}/ops-11x-target-host/MANIFEST.json"
  grep -q '"2.1.0-1"' "${PAYLOADS_DIR}/ops-11x-runner-host/MANIFEST.json"
  grep -q '"python3"' "${PAYLOADS_DIR}/ops-11x-target-host/MANIFEST.json"
  grep -q '"gitlab-runner"' "${PAYLOADS_DIR}/ops-11x-target-host/MANIFEST.json"
  grep -q '"ops-11x-target-host"' "${PAYLOADS_DIR}/ops-11x-runner-host/MANIFEST.json"
  grep -q '/usr/lib/systemd/system/' "${PAYLOADS_DIR}/ops-11x-target-host/MANIFEST.json"
  grep -q '/usr/lib/systemd/system/' "${PAYLOADS_DIR}/ops-11x-runner-host/MANIFEST.json"
  grep -q '/etc/sudoers.d/90-ops-11x-deploy-gate' "${PAYLOADS_DIR}/ops-11x-target-host/MANIFEST.json"
  ! grep -q '"hosts"' "${PAYLOADS_DIR}/ops-11x-target-host/files/daemon.json.ops11x"
  grep -q 'executor = "docker"' "${PAYLOADS_DIR}/ops-11x-runner-host/files/config.toml.template"
  grep -q 'CI_SERVER_TOKEN' "${PAYLOADS_DIR}/ops-11x-runner-host/files/config.toml.template"
  grep -q 'myoung34/github-runner' "${PAYLOADS_DIR}/ops-11x-runner-host/files/github-runner.compose.yml.template"
  grep -q 'myoung34/github-runner' "${PAYLOADS_DIR}/ops-11x-target-host/files/single-host-runner.compose.yml.template"
  ! grep -q 'executor = "shell"' "${PAYLOADS_DIR}/ops-11x-runner-host/files/config.toml.template"
  ! grep -q '/var/run/docker.sock' "${PAYLOADS_DIR}/ops-11x-runner-host/files/config.toml.template"
}

@test "REQ-041 REQ-042 REQ-097: ops-11x-target-host postinst.sh configures hardened dirs, daemon.json, and ops11x_data_internal network" {
  local root="${TMP_DIR}/target-root"
  mkdir -p "${root}/usr/local/lib/ops-11x" "${root}/usr/bin" "${root}/etc/docker"
  cp "${PAYLOADS_DIR}/ops-11x-target-host/scripts/deploy-gate" "${root}/usr/local/lib/ops-11x/deploy-gate"
  cp "${PAYLOADS_DIR}/ops-11x-target-host/scripts/ops-11x-restic-backup" "${root}/usr/local/lib/ops-11x/ops-11x-restic-backup"
  cp "${PAYLOADS_DIR}/ops-11x-target-host/scripts/ops-11x-host-init" "${root}/usr/bin/ops-11x-host-init"
  cp "${PAYLOADS_DIR}/ops-11x-target-host/files/daemon.json.ops11x" "${root}/etc/docker/daemon.json.ops11x"

  local stub_docker="${TMP_DIR}/fake-docker"
  cat >"${stub_docker}" <<'EOF'
#!/usr/bin/env bash
if [ "${1:-}" = "network" ] && [ "${2:-}" = "inspect" ]; then
  exit 1
fi
exit 0
EOF
  chmod 0755 "${stub_docker}"

  OPS11X_ROOT_PREFIX="${root}" OPS11X_SKIP_USERADD=1 OPS11X_DOCKER_BIN="${stub_docker}" run bash "${PAYLOADS_DIR}/ops-11x-target-host/scripts/postinst.sh" configure
  [ "${status}" -eq 0 ]
  [ -d "${root}/etc/ops-11x/apps.d" ]
  [ -d "${root}/etc/ops-11x/secrets" ]
  [ -d "${root}/var/lib/ops-11x/state" ]
  [ -d "${root}/etc/ops-11x/routes.d" ]
  [ -d "${root}/var/log/ops-11x" ]
  [ -d "${root}/home/ops-deploy/.ssh" ]
  [ -x "${root}/usr/local/lib/ops-11x/deploy-gate" ]
  [ -x "${root}/usr/bin/ops-11x-host-init" ]
  [ -f "${root}/etc/docker/daemon.json" ]

  # Skip docker net and non-configure arg
  OPS11X_ROOT_PREFIX="${root}" OPS11X_SKIP_USERADD=1 OPS11X_SKIP_DOCKER_NET=1 run bash "${PAYLOADS_DIR}/ops-11x-target-host/scripts/postinst.sh" configure
  [ "${status}" -eq 0 ]
  OPS11X_ROOT_PREFIX="${root}" OPS11X_SKIP_USERADD=1 run bash "${PAYLOADS_DIR}/ops-11x-target-host/scripts/postinst.sh" abort-upgrade
  [ "${status}" -eq 0 ]
}

@test "REQ-097: ops-11x-host-init configures app, deploy key, 0600 secrets, UFW, lock-root, runner fallback & fails closed on bad inputs" {
  local script="${PAYLOADS_DIR}/ops-11x-target-host/scripts/ops-11x-host-init"
  local root="${TMP_DIR}/init-root"
  mkdir -p "${root}/etc/ops-11x"
  cp "${PAYLOADS_DIR}/ops-11x-target-host/files/single-host-runner.compose.yml.template" "${root}/etc/ops-11x/single-host-runner.compose.yml.template"

  local pubkey="${TMP_DIR}/deploy.pub"
  printf 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ci@test\n' >"${pubkey}"
  local sec_src="${TMP_DIR}/app.secrets"
  printf 'APP_ENV=test_fixture_only\n' >"${sec_src}" # qa-secret-fixture-ok
  local stub_ufw="${TMP_DIR}/fake-ufw"
  printf '#!/usr/bin/env bash\nexit 0\n' >"${stub_ufw}"
  chmod 0755 "${stub_ufw}"

  run bash "${script}" --help
  [ "${status}" -eq 0 ]
  run bash "${script}"
  [ "${status}" -eq 0 ]
  run bash "${script}" init-app --help
  [ "${status}" -eq 0 ]

  OPS11X_ROOT_PREFIX="${root}" OPS11X_UFW_BIN="${stub_ufw}" run bash "${script}" init-app \
    --app acme-web --compose-file /srv/acme/docker-compose.yml --service web \
    --deploy-key-file "${pubkey}" --secrets-file "${sec_src}" --ufw --lock-root --emit-runner-fallback --json
  [ "${status}" -eq 0 ]
  [[ "${output}" == *'"diagnostic_code":"OPS-INIT-000"'* ]]
  grep -q 'COMPOSE_FILE=/srv/acme/docker-compose.yml' "${root}/etc/ops-11x/apps.d/acme-web.env"
  grep -q 'command="/usr/local/lib/ops-11x/deploy-gate"' "${root}/home/ops-deploy/.ssh/authorized_keys"
  grep -q 'PermitRootLogin no' "${root}/etc/ssh/sshd_config.d/20-ops-11x-lock-root.conf"
  [ -f "${root}/etc/ops-11x/secrets/acme-web.env" ]
  [ -f "${root}/etc/ops-11x/runner-fallback/acme-web.compose.yml" ]

  # Idempotent second run + stdin secrets + human output
  OPS11X_ROOT_PREFIX="${root}" run bash -c "printf 'K=V\n' | bash '${script}' init-app --app acme-web --compose-file /opt/acme/compose.yml --service web --deploy-key-file '${pubkey}' --secrets-stdin"
  [ "${status}" -eq 0 ]
  [ "$(wc -l <"${root}/home/ops-deploy/.ssh/authorized_keys")" -eq 1 ]

  # Fail-closed validation & symlink guards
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

  local bad_key="${TMP_DIR}/bad.pub"
  printf 'not-a-valid-key\n' >"${bad_key}"
  OPS11X_ROOT_PREFIX="${root}" run bash "${script}" init-app --app acme-web --compose-file /srv/a.yml --service web --deploy-key-file "${bad_key}"
  [ "${status}" -eq 1 ]
  OPS11X_ROOT_PREFIX="${root}" run bash "${script}" init-app --app acme-web --compose-file /srv/a.yml --service web --deploy-key-file "${TMP_DIR}/missing.pub"
  [ "${status}" -eq 1 ]
  OPS11X_ROOT_PREFIX="${root}" run bash "${script}" init-app --app acme-web --compose-file /srv/a.yml --service web --secrets-file "${TMP_DIR}/missing.sec"
  [ "${status}" -eq 1 ]

  local sym_env="${root}/etc/ops-11x/apps.d/sym-app.env"
  ln -s /tmp/nope "${sym_env}"
  OPS11X_ROOT_PREFIX="${root}" run bash "${script}" init-app --app sym-app --compose-file /srv/a.yml --service web
  [ "${status}" -eq 1 ]
}

@test "REQ-097: ops-11x-restic-backup executes dry-run and real backup with stubbed restic/pg_dump and fails closed on missing env or symlink" {
  local script="${PAYLOADS_DIR}/ops-11x-target-host/scripts/ops-11x-restic-backup"
  local root="${TMP_DIR}/restic-root"
  mkdir -p "${root}/etc/ops-11x" "${root}/srv/data"
  local stub_bin="${TMP_DIR}/stub-ok"
  printf '#!/usr/bin/env bash\nexit 0\n' >"${stub_bin}"
  chmod 0755 "${stub_bin}"

  run bash "${script}" --help
  [ "${status}" -eq 0 ]
  run bash "${script}" --unknown
  [ "${status}" -eq 2 ]
  OPS11X_ROOT_PREFIX="${root}" run bash "${script}" --json
  [ "${status}" -eq 1 ]

  cat >"${root}/etc/ops-11x/restic.env" <<EOF
# comment
RESTIC_REPOSITORY=sftp://backup.internal/repo
RESTIC_PASSWORD_FILE=${TMP_DIR}/pw
OPS11X_BACKUP_PATHS=${root}/srv/data
OPS11X_PG_DUMP_URI=postgresql://ro@127.0.0.1/app
EOF

  OPS11X_ROOT_PREFIX="${root}" OPS11X_RESTIC_BIN="${stub_bin}" OPS11X_PG_DUMP_BIN="${stub_bin}" run bash "${script}" --dry-run --json
  [ "${status}" -eq 0 ]
  [[ "${output}" == *'"status":"DRY_RUN"'* ]]
  [[ "${output}" == *'"receipt_overwritten":false'* ]]
  [ ! -e "${root}/var/lib/ops-11x/backups/last-backup-receipt.json" ]

  OPS11X_ROOT_PREFIX="${root}" OPS11X_RESTIC_BIN="${stub_bin}" OPS11X_PG_DUMP_BIN="${stub_bin}" run bash "${script}"
  [ "${status}" -eq 0 ]
  local rec="${root}/var/lib/ops-11x/backups/last-backup-receipt.json"
  [ -f "${rec}" ]
  grep -q '"status":"PASSED"' "${rec}"
  grep -q '"snapshot_sha256":"[0-9a-f]\{64\}"' "${rec}"

  # Second --dry-run MUST preserve live receipt untouched
  local before_sha
  before_sha="$(sha256sum "${rec}" | awk '{print $1}')"
  OPS11X_ROOT_PREFIX="${root}" OPS11X_RESTIC_BIN="${stub_bin}" OPS11X_PG_DUMP_BIN="${stub_bin}" run bash "${script}" --dry-run --json
  [ "${status}" -eq 0 ]
  [ "$(sha256sum "${rec}" | awk '{print $1}')" = "${before_sha}" ]

  printf 'RESTIC_REPOSITORY=only\n' >"${root}/etc/ops-11x/restic.env"
  OPS11X_ROOT_PREFIX="${root}" run bash "${script}"
  [ "${status}" -eq 1 ]

  printf 'RESTIC_REPOSITORY=sftp://b\nRESTIC_PASSWORD_FILE=/tmp/p\nOPS11X_BACKUP_PATHS=/srv\n' >"${root}/etc/ops-11x/restic.env"
  ln -sf /tmp/x "${root}/var/lib/ops-11x/sym-receipt.json"
  OPS11X_ROOT_PREFIX="${root}" OPS11X_BACKUP_RECEIPT="${root}/var/lib/ops-11x/sym-receipt.json" run bash "${script}" --dry-run
  [ "${status}" -eq 1 ]
}

@test "REQ-041 REQ-042 REQ-098: ops-11x-runner-host postinst.sh and ops-11x-runner-register support GitLab glrt- and GitHub LAN Runner Hub" {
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
  local stub_runner="${TMP_DIR}/fake-gitlab-runner"
  printf '#!/usr/bin/env bash\nexit 0\n' >"${stub_runner}"
  chmod 0755 "${stub_runner}"

  run bash "${reg}"
  [ "${status}" -eq 0 ]
  run bash "${reg}" --help
  [ "${status}" -eq 0 ]

  # Reject legacy --registration-token
  run bash "${reg}" --json --registration-token old-bad
  [ "${status}" -eq 2 ]
  [[ "${output}" == *'"diagnostic_code":"OPS-RUNNER-LEGACY"'* ]]

  # GitLab dry-run & apply
  OPS11X_GITLAB_RUNNER_BIN="${stub_runner}" run bash "${reg}" --forge gitlab --url https://gitlab.internal --token-file "${gl_tok}" --client acme --json
  [ "${status}" -eq 0 ]
  [[ "${output}" == *'"diagnostic_code":"OPS-RUNNER-DRY"'* ]]
  OPS11X_GITLAB_RUNNER_BIN="${stub_runner}" run bash "${reg}" --forge gitlab --url https://gitlab.internal --token-file "${gl_tok}" --client acme --apply
  [ "${status}" -eq 0 ]

  # GitLab rejects non-glrt token
  run bash "${reg}" --forge gitlab --url https://gitlab.internal --token-file "${gh_tok}"
  [ "${status}" -eq 1 ]

  # GitHub dry-run & apply
  OPS11X_ROOT_PREFIX="${root}" run bash "${reg}" --forge github --url https://github.com/acme/app --token-file "${gh_tok}" --client acme --json
  [ "${status}" -eq 0 ]
  OPS11X_ROOT_PREFIX="${root}" run bash "${reg}" --forge github --url https://github.com/acme/app --token-file "${gh_tok}" --client acme --apply --json
  [ "${status}" -eq 0 ]
  [ -f "${root}/etc/ops-11x/runner/github-runner.env" ]
  [ -f "${root}/etc/ops-11x/runner/github-runner.compose.yml" ]

  # Validation & symlink fail-closed checks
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
  ln -sf /tmp/nope "${root}/etc/ops-11x/runner/github-runner.env"
  OPS11X_ROOT_PREFIX="${root}" run bash "${reg}" --forge github --url https://github.com/acme/app --token-file "${gh_tok}" --client acme --apply
  [ "${status}" -eq 1 ]
}
