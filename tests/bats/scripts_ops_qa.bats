#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-117 / REQ-118: Behavioral BATS & kcov coverage across deploy-gate-exec and all 9 scripts/*.sh.

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  TMP_DIR="$(mktemp -d /tmp/ops11x-bats-scripts-XXXXXX)"
  EXEC_HELPER="${REPO_ROOT}/packaging/deb-payloads/ops-11x-target-host/scripts/deploy-gate-exec"
  DIGEST_OK="sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
}

teardown() {
  rm -rf "${TMP_DIR}"
}

@test "REQ-111: deploy-gate-exec enforces allowlisted configs, symlinks, roots, deploy, and deploy-zstd" {
  [ -x "${EXEC_HELPER}" ]

  local apps_dir="${TMP_DIR}/apps.d"
  local srv_dir="${TMP_DIR}/srv/demo"
  local sec_dir="${TMP_DIR}/secrets"
  mkdir -p "${apps_dir}" "${srv_dir}" "${sec_dir}"
  printf 'services: {}\n' >"${srv_dir}/docker-compose.yml"
  printf 'APP_ENV=prod\n' >"${sec_dir}/demo.env"

  local stub_docker="${TMP_DIR}/fake-docker"
  local stub_zstd="${TMP_DIR}/fake-zstd"
  cat >"${stub_docker}" <<'EOF'
#!/usr/bin/env bash
if [ "${1:-}" = "load" ]; then
  cat >/dev/null
fi
printf 'DOCKER:%s|DIGEST=%s|IMG=%s\n' "$*" "${OPS11X_IMAGE_DIGEST:-}" "${OPS11X_APP_IMAGE:-}"
exit 0
EOF
  cat >"${stub_zstd}" <<'EOF'
#!/usr/bin/env bash
[ "${1:-}" = "-dc" ] && [ "${2:-}" = "--" ] || { echo "MISSING_ZSTD_END_OF_OPTS" >&2; exit 97; }
printf 'TAR_STREAM\n'
exit 0
EOF
  chmod 0755 "${stub_docker}" "${stub_zstd}"

  # Validation rejections
  run bash "${EXEC_HELPER}"
  [ "${status}" -eq 126 ]
  run bash "${EXEC_HELPER}" bogus demo
  [ "${status}" -eq 126 ]
  run bash "${EXEC_HELPER}" deploy "BAD_APP"
  [ "${status}" -eq 126 ]
  OPS11X_IMAGE_DIGEST="bad" run bash "${EXEC_HELPER}" deploy demo
  [ "${status}" -eq 126 ]
  OPS11X_APPS_DIR="${apps_dir}" OPS11X_IMAGE_DIGEST="${DIGEST_OK}" run bash "${EXEC_HELPER}" deploy missing-app
  [ "${status}" -eq 126 ]

  # Bad config fields
  printf 'COMPOSE_FILE=\nSERVICE_NAME=\n' >"${apps_dir}/bad1.env"
  OPS11X_APPS_DIR="${apps_dir}" OPS11X_IMAGE_DIGEST="${DIGEST_OK}" run bash "${EXEC_HELPER}" deploy bad1
  [ "${status}" -eq 126 ]

  printf 'COMPOSE_FILE=%s/docker-compose.yml\nSERVICE_NAME=BAD SERVICE\n' "${srv_dir}" >"${apps_dir}/bad2.env"
  OPS11X_APPS_DIR="${apps_dir}" OPS11X_IMAGE_DIGEST="${DIGEST_OK}" run bash "${EXEC_HELPER}" deploy bad2
  [ "${status}" -eq 126 ]

  printf 'COMPOSE_FILE=relative.yml\nSERVICE_NAME=app\n' >"${apps_dir}/bad3.env"
  OPS11X_APPS_DIR="${apps_dir}" OPS11X_IMAGE_DIGEST="${DIGEST_OK}" run bash "${EXEC_HELPER}" deploy bad3
  [ "${status}" -eq 126 ]

  printf 'COMPOSE_FILE=%s/docker-compose.yml\nSERVICE_NAME=app\n' "${srv_dir}" >"${apps_dir}/outside.env"
  OPS11X_APPS_DIR="${apps_dir}" OPS11X_COMPOSE_ROOTS="/only-this-root" OPS11X_IMAGE_DIGEST="${DIGEST_OK}" run bash "${EXEC_HELPER}" deploy outside
  [ "${status}" -eq 126 ]

  printf 'COMPOSE_FILE=%s/docker-compose.yml\nSERVICE_NAME=app\nSECRETS_FILE=%s/missing.env\n' "${srv_dir}" "${sec_dir}" >"${apps_dir}/badsec.env"
  OPS11X_APPS_DIR="${apps_dir}" OPS11X_COMPOSE_ROOTS="${TMP_DIR}/srv" OPS11X_IMAGE_DIGEST="${DIGEST_OK}" run bash "${EXEC_HELPER}" deploy badsec
  [ "${status}" -eq 126 ]

  # Symlink check on ancestor
  ln -s "${srv_dir}" "${TMP_DIR}/srv-link"
  printf 'COMPOSE_FILE=%s/srv-link/docker-compose.yml\nSERVICE_NAME=app\n' "${TMP_DIR}" >"${apps_dir}/symlink.env"
  OPS11X_APPS_DIR="${apps_dir}" OPS11X_COMPOSE_ROOTS="${TMP_DIR}" OPS11X_IMAGE_DIGEST="${DIGEST_OK}" run bash "${EXEC_HELPER}" deploy symlink
  [ "${status}" -eq 126 ]

  # Happy deploy (.env + --env-file + --remove-orphans)
  cat >"${apps_dir}/demo.env" <<EOF
COMPOSE_FILE=${srv_dir}/docker-compose.yml
SERVICE_NAME=app
IMAGE_REPO=ghcr.io/example/demo
SECRETS_FILE=${sec_dir}/demo.env
EOF
  OPS11X_APPS_DIR="${apps_dir}" OPS11X_COMPOSE_ROOTS="${TMP_DIR}/srv" \
    OPS11X_COMPOSE_BIN="${stub_docker}" OPS11X_IMAGE_DIGEST="${DIGEST_OK}" OPS11X_REMOVE_ORPHANS=1 \
    run bash "${EXEC_HELPER}" deploy demo
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"--env-file ${sec_dir}/demo.env"* ]]
  [[ "${output}" == *"--remove-orphans"* ]]
  [[ "${output}" == *"IMG=ghcr.io/example/demo@${DIGEST_OK}"* ]]

  # Happy rollback via legacy .conf fallback
  cat >"${apps_dir}/legacy.conf" <<EOF
COMPOSE_FILE=${srv_dir}/docker-compose.yml
SERVICE_NAME=app
EOF
  OPS11X_APPS_DIR="${apps_dir}" OPS11X_COMPOSE_ROOTS="${TMP_DIR}/srv" \
    OPS11X_COMPOSE_BIN="${stub_docker}" OPS11X_IMAGE_DIGEST="${DIGEST_OK}" \
    run bash "${EXEC_HELPER}" rollback legacy
  [ "${status}" -eq 0 ]

  # deploy-zstd confinement (R2B-H01) and bounded DEPLOY_TIMEOUT (R2B-M02)
  local stage_dir="${TMP_DIR}/stage"
  local outside_arch="${TMP_DIR}/outside.tar.zst"
  mkdir -p "${stage_dir}"
  printf 'zstd-data' >"${outside_arch}"

  OPS11X_APPS_DIR="${apps_dir}" OPS11X_COMPOSE_ROOTS="${TMP_DIR}/srv" OPS11X_LOCK_DIR="${stage_dir}" \
    OPS11X_COMPOSE_BIN="${stub_docker}" OPS11X_ZSTD_BIN="${stub_zstd}" OPS11X_IMAGE_DIGEST="${DIGEST_OK}" \
    run bash "${EXEC_HELPER}" deploy-zstd demo
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"reason":"invalid_zstd_archive"'* ]]

  OPS11X_APPS_DIR="${apps_dir}" OPS11X_COMPOSE_ROOTS="${TMP_DIR}/srv" OPS11X_LOCK_DIR="${stage_dir}" \
    OPS11X_COMPOSE_BIN="${stub_docker}" OPS11X_ZSTD_BIN="${stub_zstd}" OPS11X_IMAGE_DIGEST="${DIGEST_OK}" \
    OPS11X_ZSTD_ARCHIVE="-fo/etc/cron.d/pwn" \
    run bash "${EXEC_HELPER}" deploy-zstd demo
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"reason":"invalid_zstd_archive"'* ]]

  OPS11X_APPS_DIR="${apps_dir}" OPS11X_COMPOSE_ROOTS="${TMP_DIR}/srv" OPS11X_LOCK_DIR="${stage_dir}" \
    OPS11X_COMPOSE_BIN="${stub_docker}" OPS11X_ZSTD_BIN="${stub_zstd}" OPS11X_IMAGE_DIGEST="${DIGEST_OK}" \
    OPS11X_ZSTD_ARCHIVE="${stage_dir}/../outside.tar.zst" \
    run bash "${EXEC_HELPER}" deploy-zstd demo
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"reason":"invalid_zstd_archive"'* ]]

  OPS11X_APPS_DIR="${apps_dir}" OPS11X_COMPOSE_ROOTS="${TMP_DIR}/srv" OPS11X_LOCK_DIR="${stage_dir}" \
    OPS11X_COMPOSE_BIN="${stub_docker}" OPS11X_ZSTD_BIN="${stub_zstd}" OPS11X_IMAGE_DIGEST="${DIGEST_OK}" \
    OPS11X_ZSTD_ARCHIVE="${outside_arch}" \
    run bash "${EXEC_HELPER}" deploy-zstd demo
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"reason":"zstd_archive_outside_staging"'* ]]

  ln -s "${outside_arch}" "${stage_dir}/sym.tar.zst"
  OPS11X_APPS_DIR="${apps_dir}" OPS11X_COMPOSE_ROOTS="${TMP_DIR}/srv" OPS11X_LOCK_DIR="${stage_dir}" \
    OPS11X_COMPOSE_BIN="${stub_docker}" OPS11X_ZSTD_BIN="${stub_zstd}" OPS11X_IMAGE_DIGEST="${DIGEST_OK}" \
    OPS11X_ZSTD_ARCHIVE="${stage_dir}/sym.tar.zst" \
    run bash "${EXEC_HELPER}" deploy-zstd demo
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"reason":"symlink_zstd_archive"'* ]]

  ln -s "${stage_dir}" "${TMP_DIR}/stage-link"
  OPS11X_APPS_DIR="${apps_dir}" OPS11X_COMPOSE_ROOTS="${TMP_DIR}/srv" OPS11X_LOCK_DIR="${TMP_DIR}/stage-link" \
    OPS11X_COMPOSE_BIN="${stub_docker}" OPS11X_ZSTD_BIN="${stub_zstd}" OPS11X_IMAGE_DIGEST="${DIGEST_OK}" \
    OPS11X_ZSTD_ARCHIVE="${TMP_DIR}/stage-link/img.tar.zst" \
    run bash "${EXEC_HELPER}" deploy-zstd demo
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"reason":"symlink_lock_dir"'* ]]

  OPS11X_APPS_DIR="${apps_dir}" OPS11X_COMPOSE_ROOTS="${TMP_DIR}/srv" OPS11X_LOCK_DIR="/" \
    OPS11X_COMPOSE_BIN="${stub_docker}" OPS11X_ZSTD_BIN="${stub_zstd}" OPS11X_IMAGE_DIGEST="${DIGEST_OK}" \
    OPS11X_ZSTD_ARCHIVE="${outside_arch}" \
    run bash "${EXEC_HELPER}" deploy-zstd demo
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"reason":"invalid_lock_dir"'* ]]

  OPS11X_APPS_DIR="${apps_dir}" OPS11X_COMPOSE_ROOTS="${TMP_DIR}/srv" OPS11X_LOCK_DIR="${stage_dir}" \
    OPS11X_COMPOSE_BIN="${stub_docker}" OPS11X_ZSTD_BIN="${stub_zstd}" OPS11X_IMAGE_DIGEST="${DIGEST_OK}" \
    OPS11X_ZSTD_ARCHIVE="${stage_dir}/missing.tar.zst" \
    run bash "${EXEC_HELPER}" deploy-zstd demo
  [ "${status}" -eq 126 ]
  [[ "${output}" == *'"reason":"missing_zstd_archive"'* ]]

  local fake_arch="${stage_dir}/img.tar.zst"
  printf 'zstd-data' >"${fake_arch}"
  local tbin="${TMP_DIR}/timeout-bin"
  local tlog="${TMP_DIR}/timeout.log"
  mkdir -p "${tbin}"
  cat >"${tbin}/timeout" <<EOF
#!/usr/bin/env bash
printf 'TIMEOUT:%s\n' "\$*" >>"${tlog}"
shift
exec "\$@"
EOF
  chmod 0755 "${tbin}/timeout"

  PATH="${tbin}:${PATH}" OPS11X_APPS_DIR="${apps_dir}" OPS11X_COMPOSE_ROOTS="${TMP_DIR}/srv" OPS11X_LOCK_DIR="${stage_dir}" \
    OPS11X_COMPOSE_BIN="${stub_docker}" OPS11X_ZSTD_BIN="${stub_zstd}" OPS11X_IMAGE_DIGEST="${DIGEST_OK}" \
    OPS11X_ZSTD_ARCHIVE="${fake_arch}" \
    run bash "${EXEC_HELPER}" deploy-zstd demo
  [ "${status}" -eq 0 ]
  grep -qF "TIMEOUT:180 ${stub_zstd} -dc -- ${fake_arch}" "${tlog}"
  grep -qF "TIMEOUT:180 ${stub_docker} load" "${tlog}"
  grep -qF "TIMEOUT:180 ${stub_docker} compose -f ${srv_dir}/docker-compose.yml" "${tlog}"

  # Verify bounded DEPLOY_TIMEOUT clamping (0 -> 1, 9999 -> 3600, bad -> 180)
  : >"${tlog}"
  PATH="${tbin}:${PATH}" OPS11X_DEPLOY_TIMEOUT=0 OPS11X_APPS_DIR="${apps_dir}" OPS11X_COMPOSE_ROOTS="${TMP_DIR}/srv" \
    OPS11X_COMPOSE_BIN="${stub_docker}" OPS11X_IMAGE_DIGEST="${DIGEST_OK}" \
    run bash "${EXEC_HELPER}" deploy demo
  [ "${status}" -eq 0 ]
  grep -qF "TIMEOUT:1 ${stub_docker}" "${tlog}"

  : >"${tlog}"
  PATH="${tbin}:${PATH}" OPS11X_DEPLOY_TIMEOUT=9999 OPS11X_APPS_DIR="${apps_dir}" OPS11X_COMPOSE_ROOTS="${TMP_DIR}/srv" \
    OPS11X_COMPOSE_BIN="${stub_docker}" OPS11X_IMAGE_DIGEST="${DIGEST_OK}" \
    run bash "${EXEC_HELPER}" deploy demo
  [ "${status}" -eq 0 ]
  grep -qF "TIMEOUT:3600 ${stub_docker}" "${tlog}"

  : >"${tlog}"
  PATH="${tbin}:${PATH}" OPS11X_DEPLOY_TIMEOUT=not-a-num OPS11X_APPS_DIR="${apps_dir}" OPS11X_COMPOSE_ROOTS="${TMP_DIR}/srv" \
    OPS11X_COMPOSE_BIN="${stub_docker}" OPS11X_IMAGE_DIGEST="${DIGEST_OK}" \
    run bash "${EXEC_HELPER}" deploy demo
  [ "${status}" -eq 0 ]
  grep -qF "TIMEOUT:180 ${stub_docker}" "${tlog}"
}

@test "REQ-118: limpieza.sh cleans caches without root alpine and scopes docker compose down to docker-compose.qa.yml" {
  local ws="${TMP_DIR}/clean-ws"
  mkdir -p "${ws}/.pytest_cache" "${ws}/mcp-server/dist" "${ws}/graphify-out/cache" "${ws}/.agents"
  printf 'services: {}\n' >"${ws}/docker-compose.qa.yml"
  printf 'ok\n' >"${ws}/mcp-server/dist/index.js"
  printf 'ok\n' >"${ws}/graphify-out/graph.json"
  printf 'junk\n' >"${ws}/graphify-out/cache/tmp"
  printf 'junk\n' >"${ws}/.coverage"
  printf 'junk\n' >"${ws}/coverage.xml"
  printf 'echo local-hook-ok\n' >"${ws}/.agents/limpieza.local.sh"

  local stub_docker="${TMP_DIR}/docker-clean"
  cat >"${stub_docker}" <<EOF
#!/usr/bin/env bash
printf 'DOCKER:%s\n' "\$*" >>"${TMP_DIR}/clean-docker.log"
case "\${1:-}" in
  ps)
    printf 'cid-1\ncid-2\n'
    ;;
  inspect)
    if [ "\${4:-}" = "cid-1" ]; then
      printf '%s|ops11x_qa|restarting\n' "${ws}"
    else
      printf '<no value>|<no value>|exited\n'
    fi
    ;;
  network)
    if [ "\${2:-}" = "ls" ]; then
      printf 'net-1\n'
    fi
    ;;
esac
exit 0
EOF
  chmod 0755 "${stub_docker}"

  ! grep -q "alpine:" "${REPO_ROOT}/scripts/limpieza.sh"

  run bash "${REPO_ROOT}/scripts/limpieza.sh" --help
  [ "${status}" -eq 0 ]
  run bash "${REPO_ROOT}/scripts/limpieza.sh" --unknown-flag
  [ "${status}" -eq 1 ]
  run bash "${REPO_ROOT}/scripts/limpieza.sh" --docker-prune
  [ "${status}" -eq 1 ]

  OPS11X_REPO_ROOT="${ws}" OPS11X_DOCKER_BIN="${stub_docker}" run bash "${REPO_ROOT}/scripts/limpieza.sh" --include-reports
  [ "${status}" -eq 0 ]
  [ ! -e "${ws}/.coverage" ]
  [ ! -e "${ws}/coverage.xml" ]
  [ -f "${ws}/mcp-server/dist/index.js" ]
  [ -f "${ws}/graphify-out/graph.json" ]
  [ ! -e "${ws}/graphify-out/cache" ]

  mkdir -p "${ws}/dist"
  OPS11X_REPO_ROOT="${ws}" OPS11X_DOCKER_BIN="${stub_docker}" run bash "${REPO_ROOT}/scripts/limpieza.sh" --docker-prune --yes --quiet
  [ "${status}" -eq 0 ]
  [ ! -e "${ws}/dist" ]
  grep -q "docker-compose.qa.yml" "${TMP_DIR}/clean-docker.log"
  grep -q "update --restart=no cid-1" "${TMP_DIR}/clean-docker.log"
}

@test "REQ-117 REQ-118: auditar-infra.sh enforces static guards, offline Trivy 0.77.0, and SHA-256 cache incl. Helm/gitops/compose templates" {
  local ws="${TMP_DIR}/audit-ws"
  mkdir -p "${ws}/.github/workflows" "${ws}/sub" "${ws}/charts/demo/templates" "${ws}/gitops" "${ws}/pkg"
  printf 'name: ok\non: push\n' >"${ws}/.github/workflows/ci.yml"
  printf 'all:\n\techo $(CURDIR)\n' >"${ws}/sub/Makefile"
  printf 'services:\n  qa:\n    restart: "no"\n' >"${ws}/docker-compose.qa.yml"
  printf 'apiVersion: v1\nkind: ConfigMap\n' >"${ws}/charts/demo/templates/deployment.yaml"
  printf 'apiVersion: argoproj.io/v1alpha1\n' >"${ws}/gitops/app.yaml"
  printf 'services:\n  runner: {}\n' >"${ws}/pkg/demo.compose.yml.template"
  printf 'severity: HIGH\n' >"${ws}/.trivy.yaml"
  printf '{}\n' >"${ws}/.openvex.json"

  local trivy_log="${TMP_DIR}/trivy-calls.log"
  local stub_docker="${TMP_DIR}/docker-trivy"
  cat >"${stub_docker}" <<EOF
#!/usr/bin/env bash
printf 'TRIVY:%s\n' "\$*" >>"${trivy_log}"
if [ "\${FAIL_CFG:-0}" = "1" ] && [[ "\$*" == *" config "* ]]; then
  echo "CFG_FAIL" >&2
  exit 1
fi
if [ "\${FAIL_FS:-0}" = "1" ] && [[ "\$*" == *" fs "* ]]; then
  echo "FS_FAIL" >&2
  exit 1
fi
printf 'TRIVY:%s\n' "\$*"
exit 0
EOF
  chmod 0755 "${stub_docker}"

  run bash "${REPO_ROOT}/scripts/auditar-infra.sh" --help
  [ "${status}" -eq 0 ]
  run bash "${REPO_ROOT}/scripts/auditar-infra.sh" --bogus
  [ "${status}" -eq 1 ]

  OPS11X_REPO_ROOT="${ws}" run bash "${REPO_ROOT}/scripts/auditar-infra.sh" --static-only
  [ "${status}" -eq 0 ]

  # Full offline scan + cache hit
  OPS11X_REPO_ROOT="${ws}" OPS11X_DOCKER_BIN="${stub_docker}" QA_OFFLINE=1 run bash "${REPO_ROOT}/scripts/auditar-infra.sh"
  [ "${status}" -eq 0 ]
  local calls_after_first=""
  calls_after_first="$(wc -l <"${trivy_log}")"
  [ "${calls_after_first}" -eq 2 ]

  OPS11X_REPO_ROOT="${ws}" OPS11X_DOCKER_BIN="${stub_docker}" QA_OFFLINE=1 run bash "${REPO_ROOT}/scripts/auditar-infra.sh"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"caché SHA-256"* ]]
  [ "$(wc -l <"${trivy_log}")" -eq "${calls_after_first}" ]

  # AUD3-007: Modifying Helm template, GitOps manifest, or .compose.yml.template MUST invalidate SHA-256 cache
  printf '# changed template\n' >>"${ws}/charts/demo/templates/deployment.yaml"
  OPS11X_REPO_ROOT="${ws}" OPS11X_DOCKER_BIN="${stub_docker}" QA_OFFLINE=1 run bash "${REPO_ROOT}/scripts/auditar-infra.sh"
  [ "${status}" -eq 0 ]
  [[ "${output}" != *"caché SHA-256"* ]]
  [ "$(wc -l <"${trivy_log}")" -eq 4 ]

  printf '# changed gitops\n' >>"${ws}/gitops/app.yaml"
  OPS11X_REPO_ROOT="${ws}" OPS11X_DOCKER_BIN="${stub_docker}" QA_OFFLINE=1 run bash "${REPO_ROOT}/scripts/auditar-infra.sh"
  [ "${status}" -eq 0 ]
  [[ "${output}" != *"caché SHA-256"* ]]
  [ "$(wc -l <"${trivy_log}")" -eq 6 ]

  printf '# changed compose template\n' >>"${ws}/pkg/demo.compose.yml.template"
  OPS11X_REPO_ROOT="${ws}" OPS11X_DOCKER_BIN="${stub_docker}" QA_OFFLINE=1 run bash "${REPO_ROOT}/scripts/auditar-infra.sh"
  [ "${status}" -eq 0 ]
  [[ "${output}" != *"caché SHA-256"* ]]
  [ "$(wc -l <"${trivy_log}")" -eq 8 ]

  OPS11X_REPO_ROOT="${ws}" OPS11X_DOCKER_BIN="${stub_docker}" QA_OFFLINE=0 run bash "${REPO_ROOT}/scripts/auditar-infra.sh" --force
  [ "${status}" -eq 0 ]

  FAIL_CFG=1 OPS11X_REPO_ROOT="${ws}" OPS11X_DOCKER_BIN="${stub_docker}" run bash "${REPO_ROOT}/scripts/auditar-infra.sh" --force
  [ "${status}" -eq 1 ]
  FAIL_FS=1 OPS11X_REPO_ROOT="${ws}" OPS11X_DOCKER_BIN="${stub_docker}" run bash "${REPO_ROOT}/scripts/auditar-infra.sh" --force
  [ "${status}" -eq 1 ]

  OPS11X_REPO_ROOT="${ws}" OPS11X_DOCKER_BIN="/nonexistent/docker" run bash "${REPO_ROOT}/scripts/auditar-infra.sh" --force
  [ "${status}" -eq 1 ]

  # Static violation checks
  printf 'run: echo $${FOO}\n' >"${ws}/.github/workflows/bad.yml"
  printf 'all:\n\techo $(PWD)\n' >"${ws}/sub/Makefile"
  printf 'services:\n  qa:\n    restart: always\n' >"${ws}/docker-compose.qa.yml"
  printf '#!/usr/bin/env bash\ndocker compose up --wait\n' >"${ws}/deploy-bad.sh"
  OPS11X_REPO_ROOT="${ws}" run bash "${REPO_ROOT}/scripts/auditar-infra.sh" --static-only
  [ "${status}" -eq 1 ]
}

@test "REQ-117 REQ-118: generar-sbom-cyclonedx.sh guards paths and enforces hardened SIDECAR_PY Docker flags" {
  local ws="${TMP_DIR}/sbom-ws"
  mkdir -p "${ws}/out"
  printf 'severity: HIGH\n' >"${ws}/.trivy.yaml"

  local sbom_log="${TMP_DIR}/sbom-docker.log"
  local stub_docker="${TMP_DIR}/docker-sbom"
  cat >"${stub_docker}" <<EOF
#!/usr/bin/env bash
printf 'DOCKER:%s\n' "\$*" >>"${sbom_log}"
if [[ "\$*" == *"--format cyclonedx"* ]]; then
  printf '{"bomFormat":"CycloneDX"}\n' >"${ws}/sbom.cyclonedx.json"
  printf '{"bomFormat":"CycloneDX"}\n' >"${ws}/out/custom.json"
fi
exit 0
EOF
  chmod 0755 "${stub_docker}"

  run bash "${REPO_ROOT}/scripts/generar-sbom-cyclonedx.sh" --help
  [ "${status}" -eq 0 ]
  run bash "${REPO_ROOT}/scripts/generar-sbom-cyclonedx.sh" a b
  [ "${status}" -eq 1 ]
  run bash "${REPO_ROOT}/scripts/generar-sbom-cyclonedx.sh" --bad
  [ "${status}" -eq 1 ]
  OPS11X_REPO_ROOT="${ws}" run bash "${REPO_ROOT}/scripts/generar-sbom-cyclonedx.sh" "/abs.json"
  [ "${status}" -eq 1 ]
  OPS11X_REPO_ROOT="${ws}" run bash "${REPO_ROOT}/scripts/generar-sbom-cyclonedx.sh" "../escape.json"
  [ "${status}" -eq 1 ]

  ln -s /tmp "${ws}/escape-link"
  OPS11X_REPO_ROOT="${ws}" run bash "${REPO_ROOT}/scripts/generar-sbom-cyclonedx.sh" "escape-link/sbom.json"
  [ "${status}" -eq 1 ]

  : >"${sbom_log}"
  OPS11X_REPO_ROOT="${ws}" OPS11X_DOCKER_BIN="${stub_docker}" QA_OFFLINE=1 QA11X_ATTESTATION_KEY="fake-bats-attest-key" \
    run bash "${REPO_ROOT}/scripts/generar-sbom-cyclonedx.sh"
  [ "${status}" -eq 0 ]
  local sidecar_line=""
  sidecar_line="$(grep 'python3 -c' "${sbom_log}")"
  [ -n "${sidecar_line}" ]
  [[ "${sidecar_line}" == *"--network none"* ]]
  [[ "${sidecar_line}" == *"--read-only"* ]]
  [[ "${sidecar_line}" == *"--cap-drop=ALL"* ]]
  [[ "${sidecar_line}" == *"--security-opt=no-new-privileges:true"* ]]
  [[ "${sidecar_line}" == *"-e SBOM_OUTPUT_FILE=sbom.cyclonedx.json"* ]]
  [[ "${sidecar_line}" == *"-e QA11X_ATTESTATION_KEY"* ]]
  [[ "${sidecar_line}" == *"hashlib.sha256"* ]]
  [[ "${sidecar_line}" == *"hmac.new"* ]]
  [[ "${sidecar_line}" == *"0o600"* ]]

  : >"${sbom_log}"
  OPS11X_REPO_ROOT="${ws}" OPS11X_DOCKER_BIN="${stub_docker}" QA_OFFLINE=0 \
    run bash "${REPO_ROOT}/scripts/generar-sbom-cyclonedx.sh" "out/custom.json"
  [ "${status}" -eq 0 ]
  sidecar_line="$(grep 'python3 -c' "${sbom_log}")"
  [ -n "${sidecar_line}" ]
  [[ "${sidecar_line}" == *"-e SBOM_OUTPUT_FILE=custom.json"* ]]
  [[ "${sidecar_line}" != *"-e QA11X_ATTESTATION_KEY"* ]]
}

@test "REQ-117 REQ-118: actualizar-grafos-graphify.sh respects QA_OFFLINE=1, guards stack paths, and runs incremental updates" {
  local ws="${TMP_DIR}/graph-ws"
  mkdir -p "${ws}/engine" "${ws}/mcp-server/src" "${ws}/graphify-out" "${ws}/mcp-server/graphify-out"
  printf 'print(1)\n' >"${ws}/engine/a.py"
  printf 'export const x = 1;\n' >"${ws}/mcp-server/src/a.ts"

  local stub_docker="${TMP_DIR}/docker-graph"
  cat >"${stub_docker}" <<'EOF'
#!/usr/bin/env bash
case "${1:-}" in
  image)
    [ "${MISSING_IMG:-0}" = "1" ] && exit 1
    exit 0
    ;;
  pull)
    exit 0
    ;;
  run)
    [ "${FAIL_EXTRACT:-0}" = "1" ] && exit 1
    exit 0
    ;;
esac
exit 0
EOF
  chmod 0755 "${stub_docker}"

  run bash "${REPO_ROOT}/scripts/actualizar-grafos-graphify.sh" --help
  [ "${status}" -eq 0 ]
  run bash "${REPO_ROOT}/scripts/actualizar-grafos-graphify.sh" --bad-opt
  [ "${status}" -eq 1 ]
  run bash "${REPO_ROOT}/scripts/actualizar-grafos-graphify.sh" a b
  [ "${status}" -eq 1 ]
  OPS11X_REPO_ROOT="${ws}" OPS11X_DOCKER_BIN="/nonexistent/docker" run bash "${REPO_ROOT}/scripts/actualizar-grafos-graphify.sh"
  [ "${status}" -eq 1 ]

  MISSING_IMG=1 QA_OFFLINE=1 OPS11X_REPO_ROOT="${ws}" OPS11X_DOCKER_BIN="${stub_docker}" \
    run bash "${REPO_ROOT}/scripts/actualizar-grafos-graphify.sh"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"QA_OFFLINE=1"* ]]

  MISSING_IMG=1 QA_OFFLINE=0 OPS11X_REPO_ROOT="${ws}" OPS11X_DOCKER_BIN="${stub_docker}" \
    run bash "${REPO_ROOT}/scripts/actualizar-grafos-graphify.sh" --force
  [ "${status}" -eq 0 ]

  # Target stack checks
  OPS11X_REPO_ROOT="${ws}" OPS11X_DOCKER_BIN="${stub_docker}" run bash "${REPO_ROOT}/scripts/actualizar-grafos-graphify.sh" "../bad"
  [ "${status}" -eq 1 ]
  OPS11X_REPO_ROOT="${ws}" OPS11X_DOCKER_BIN="${stub_docker}" run bash "${REPO_ROOT}/scripts/actualizar-grafos-graphify.sh" "missing-stack"
  [ "${status}" -eq 1 ]
  OPS11X_REPO_ROOT="${ws}" OPS11X_DOCKER_BIN="${stub_docker}" run bash "${REPO_ROOT}/scripts/actualizar-grafos-graphify.sh" "mcp-server"
  [ "${status}" -eq 0 ]

  # Incremental skip when graph.json is newer
  touch -d "+1 minute" "${ws}/graphify-out/graph.json" "${ws}/mcp-server/graphify-out/graph.json"
  OPS11X_REPO_ROOT="${ws}" OPS11X_DOCKER_BIN="${stub_docker}" run bash "${REPO_ROOT}/scripts/actualizar-grafos-graphify.sh"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Omitidos"* ]]

  # Extract failure + single-quote TMPDIR cleanup (AUD3-010)
  local qtmp="${TMP_DIR}/graph'tmp"
  mkdir -p "${qtmp}"
  TMPDIR="${qtmp}" FAIL_EXTRACT=1 OPS11X_REPO_ROOT="${ws}" OPS11X_DOCKER_BIN="${stub_docker}" run bash "${REPO_ROOT}/scripts/actualizar-grafos-graphify.sh" --force
  [ "${status}" -eq 1 ]
  [ -z "$(find "${qtmp}" -name 'graphify_ast.*.log' -print)" ]
}

@test "REQ-117: verificar-secretos.sh exercises CLI guards, Docker re-exec, directory scan, and .env protection" {
  local ws="${TMP_DIR}/sec-ws"
  mkdir -p "${ws}/sub"
  printf 'clean content\n' >"${ws}/sub/ok.txt"
  printf 'binary\n' >"${ws}/sub/logo.png"

  local stub_docker="${TMP_DIR}/docker-sec"
  cat >"${stub_docker}" <<'EOF'
#!/usr/bin/env bash
printf 'REEXEC:%s\n' "$*"
exit 0
EOF
  chmod 0755 "${stub_docker}"

  run bash "${REPO_ROOT}/scripts/verificar-secretos.sh" --help
  [ "${status}" -eq 0 ]
  run bash "${REPO_ROOT}/scripts/verificar-secretos.sh" --unknown-flag
  [ "${status}" -eq 1 ]

  (
    cd "${ws}"
    QA11X_INSIDE_DOCKER=1 run bash "${REPO_ROOT}/scripts/verificar-secretos.sh" "../outside"
    [ "${status}" -eq 1 ]
    QA11X_INSIDE_DOCKER=1 run bash "${REPO_ROOT}/scripts/verificar-secretos.sh" "/etc/passwd"
    [ "${status}" -eq 1 ]
    QA11X_INSIDE_DOCKER=1 run bash "${REPO_ROOT}/scripts/verificar-secretos.sh" "missing.txt"
    [ "${status}" -eq 1 ]
    QA11X_INSIDE_DOCKER=1 run bash "${REPO_ROOT}/scripts/verificar-secretos.sh" "sub"
    [ "${status}" -eq 0 ]
    QA11X_INSIDE_DOCKER=1 run bash "${REPO_ROOT}/scripts/verificar-secretos.sh" "sub/logo.png"
    [ "${status}" -eq 0 ]
    QA11X_INSIDE_DOCKER=1 run bash "${REPO_ROOT}/scripts/verificar-secretos.sh" "${ws}/sub/ok.txt"
    [ "${status}" -eq 0 ]
    QA11X_INSIDE_DOCKER=1 run bash "${REPO_ROOT}/scripts/verificar-secretos.sh"
    [ "${status}" -eq 0 ]
    QA11X_DOCKERENV_PATH="${TMP_DIR}/no-dockerenv" QA11X_INSIDE_DOCKER=0 OPS11X_DOCKER_BIN="${stub_docker}" \
      run bash "${REPO_ROOT}/scripts/verificar-secretos.sh" "sub/ok.txt"
    [ "${status}" -eq 0 ]
    [[ "${output}" == *"--read-only"* ]]
    QA11X_DOCKERENV_PATH="${TMP_DIR}/no-dockerenv" QA11X_INSIDE_DOCKER=0 OPS11X_DOCKER_BIN="/nonexistent/docker" \
      run bash "${REPO_ROOT}/scripts/verificar-secretos.sh" "sub/ok.txt"
    [ "${status}" -eq 1 ]

    printf 'FOO=bar\n' >"${ws}/.env"
    QA11X_INSIDE_DOCKER=1 run bash "${REPO_ROOT}/scripts/verificar-secretos.sh" ".env"
    [ "${status}" -eq 1 ]
    rm -f "${ws}/.env"

    # Git repo dirty, clean, -- separator, and tracked .env paths
    git init -q
    git config user.email "qa@example.invalid"
    git config user.name "QA"
    git add sub/ok.txt
    git commit -qm "init"
    QA11X_INSIDE_DOCKER=1 run bash "${REPO_ROOT}/scripts/verificar-secretos.sh"
    [ "${status}" -eq 0 ]
    printf 'dirty\n' >>sub/ok.txt
    QA11X_INSIDE_DOCKER=1 run bash "${REPO_ROOT}/scripts/verificar-secretos.sh" -- "sub/ok.txt"
    [ "${status}" -eq 0 ]
    QA11X_INSIDE_DOCKER=1 run bash "${REPO_ROOT}/scripts/verificar-secretos.sh"
    [ "${status}" -eq 0 ]
    mkdir -p scripts
    cp "${REPO_ROOT}/scripts/verificar-secretos.sh" scripts/verificar-secretos.sh
    QA11X_INSIDE_DOCKER=1 run bash "${REPO_ROOT}/scripts/verificar-secretos.sh"
    [ "${status}" -eq 0 ]
    printf 'SECRET=1\n' >.env
    git add -f .env
    QA11X_INSIDE_DOCKER=1 run bash "${REPO_ROOT}/scripts/verificar-secretos.sh"
    [ "${status}" -eq 1 ]
  )
}

@test "REQ-111 REQ-112 REQ-117: postinst, restic mysqldump/PGDATABASE, and graphify git-status branches reach >=95% kcov" {
  # 1. ops-11x-restic-backup: PGDATABASE + mysqldump + defaults-extra-file + cloud vars
  local bk_dir="${TMP_DIR}/bk"
  mkdir -p "${bk_dir}/bin" "${bk_dir}/data"
  printf 'x\n' >"${bk_dir}/data/file.txt"
  cat >"${bk_dir}/bin/pg_dump" <<'EOF'
#!/usr/bin/env bash
for a in "$@"; do
  case "$a" in
    --file=*) printf 'pgdump' >"${a#--file=}" ;;
  esac
done
exit 0
EOF
  cat >"${bk_dir}/bin/mysqldump" <<'EOF'
#!/usr/bin/env bash
printf '-- mysql dump\n'
exit 0
EOF
  cat >"${bk_dir}/bin/restic" <<'EOF'
#!/usr/bin/env bash
printf 'snapshot abcdef01 saved\n'
exit 0
EOF
  chmod 0755 "${bk_dir}/bin/"*
  printf 'pw\n' >"${bk_dir}/restic.pw"
  printf '[client]\n' >"${bk_dir}/my.cnf"
  cat >"${bk_dir}/restic.env" <<EOF
RESTIC_REPOSITORY=s3:https://s3.internal/bucket
RESTIC_PASSWORD_FILE=${bk_dir}/restic.pw
OPS11X_BACKUP_PATHS=${bk_dir}/data
PGDATABASE=appdb
OPS11X_MYSQL_DB=mydb
OPS11X_MYSQL_DEFAULTS_FILE=${bk_dir}/my.cnf
AWS_ACCESS_KEY_ID=fake_key
AWS_DEFAULT_REGION=us-east-1
EOF
  OPS11X_RESTIC_ENV="${bk_dir}/restic.env" OPS11X_BACKUP_RECEIPT="${bk_dir}/receipt.json" \
    OPS11X_LOCK_DIR="${bk_dir}" OPS11X_BACKUP_TIMEOUT=0 OPS11X_PG_DUMP_BIN="${bk_dir}/bin/pg_dump" \
    OPS11X_MYSQLDUMP_BIN="${bk_dir}/bin/mysqldump" OPS11X_RESTIC_BIN="${bk_dir}/bin/restic" \
    run bash "${REPO_ROOT}/packaging/deb-payloads/ops-11x-target-host/scripts/ops-11x-restic-backup"
  [ "${status}" -eq 0 ]
  grep -q '"status":"PASSED"' "${bk_dir}/receipt.json"

  printf 'RESTIC_REPOSITORY=\n' >"${bk_dir}/bad.env"
  OPS11X_RESTIC_ENV="${bk_dir}/bad.env" OPS11X_LOCK_DIR="/nonexistent/lockdir" \
    run bash "${REPO_ROOT}/packaging/deb-payloads/ops-11x-target-host/scripts/ops-11x-restic-backup"
  [ "${status}" -eq 1 ]

  # Verify flock contention fails closed on concurrent backup
  run bash -c '
    exec 9>"$1/ops-11x-restic-backup.lock"
    flock -n 9
    OPS11X_RESTIC_ENV="$1/restic.env" OPS11X_BACKUP_RECEIPT="$1/receipt.json" \
      OPS11X_LOCK_DIR="$1" OPS11X_RESTIC_BIN="$1/bin/restic" \
      bash "$2" --dry-run
  ' _ "${bk_dir}" "${REPO_ROOT}/packaging/deb-payloads/ops-11x-target-host/scripts/ops-11x-restic-backup"
  [ "${status}" -eq 1 ]

  # 2. target-host postinst.sh with stubbed useradd/usermod/chown/id (SKIP_USERADD=0)
  local pf_root="${TMP_DIR}/pf-root"
  local pf_bin="${TMP_DIR}/pf-bin"
  mkdir -p "${pf_bin}" "${pf_root}/etc/sudoers.d" "${pf_root}/usr/local/lib/ops-11x" "${pf_root}/etc/docker" "${pf_root}/etc/ops-11x"
  printf 'x\n' >"${pf_root}/etc/sudoers.d/90-ops-11x-deploy-gate"
  printf 'x\n' >"${pf_root}/usr/local/lib/ops-11x/deploy-gate"
  printf '{}\n' >"${pf_root}/etc/docker/daemon.json.ops11x"
  printf 'template\n' >"${pf_root}/etc/ops-11x/authorized_keys.template"
  for tool in useradd usermod chown systemctl sshd sysctl; do
    printf '#!/usr/bin/env bash\nexit 0\n' >"${pf_bin}/${tool}"
    chmod 0755 "${pf_bin}/${tool}"
  done
  cat >"${pf_bin}/id" <<'EOF'
#!/usr/bin/env bash
if [ "${1:-}" = "-u" ] && [ "${2:-}" = "ops-deploy" ]; then
  exit 1
fi
echo 0
EOF
  chmod 0755 "${pf_bin}/id"
  PATH="${pf_bin}:${PATH}" OPS11X_ROOT_PREFIX="${pf_root}" OPS11X_SKIP_USERADD=0 OPS11X_SKIP_DOCKER_NET=1 \
    run bash "${REPO_ROOT}/packaging/deb-payloads/ops-11x-target-host/scripts/postinst.sh" configure
  [ "${status}" -eq 0 ]

  # 3. actualizar-grafos-graphify.sh git-status & built-commit freshness checks
  local gws="${TMP_DIR}/graph-git"
  mkdir -p "${gws}/engine" "${gws}/graphify-out"
  printf 'print(1)\n' >"${gws}/engine/a.py"
  git -C "${gws}" init -q
  git -C "${gws}" config user.email "qa@example.invalid"
  git -C "${gws}" config user.name "QA"
  git -C "${gws}" add engine/a.py
  git -C "${gws}" commit -qm "init"
  printf '{}\n' >"${gws}/graphify-out/graph.json"
  printf -- '- Built from commit: 000000000000\n' >"${gws}/graphify-out/GRAPH_REPORT.md"
  touch -d "+2 minutes" "${gws}/graphify-out/graph.json"
  local gd="${TMP_DIR}/gd"
  printf '#!/usr/bin/env bash\nexit 0\n' >"${gd}"
  chmod 0755 "${gd}"
  OPS11X_REPO_ROOT="${gws}" OPS11X_DOCKER_BIN="${gd}" run bash "${REPO_ROOT}/scripts/actualizar-grafos-graphify.sh"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Actualizados: 1"* ]]
  OPS11X_REPO_ROOT="${gws}" OPS11X_DOCKER_BIN="${gd}" run bash "${REPO_ROOT}/scripts/actualizar-grafos-graphify.sh" "engine"
  [ "${status}" -eq 0 ]
  # Verify git-dirty trigger and clean-git secret check + tracked .env rejection
  printf 'print(2)\n' >>"${gws}/engine/a.py"
  touch -d "+5 minutes" "${gws}/graphify-out/graph.json"
  OPS11X_REPO_ROOT="${gws}" OPS11X_DOCKER_BIN="${gd}" run bash "${REPO_ROOT}/scripts/actualizar-grafos-graphify.sh"
  [ "${status}" -eq 0 ]
  (
    cd "${gws}"
    QA11X_INSIDE_DOCKER=1 run bash "${REPO_ROOT}/scripts/verificar-secretos.sh"
    [ "${status}" -eq 0 ]
    git checkout -- engine/a.py
    QA11X_INSIDE_DOCKER=1 run bash "${REPO_ROOT}/scripts/verificar-secretos.sh"
    [ "${status}" -eq 0 ]
    printf 'API_KEY=ghp_1234567890abcdef1234567890abcdef1234\n' >leak.txt # qa-secret-fixture-ok
    QA11X_INSIDE_DOCKER=1 run bash "${REPO_ROOT}/scripts/verificar-secretos.sh" "leak.txt"
    [ "${status}" -eq 1 ]
    rm -f leak.txt
    printf 'SECRET=1\n' >.env
    git add -f .env
    QA11X_INSIDE_DOCKER=1 run bash "${REPO_ROOT}/scripts/verificar-secretos.sh"
    [ "${status}" -eq 1 ]
  )

  # 4. Extra branch coverage across deploy-gate, verificar-secretos, limpieza, and run-image-lab
  local dg_dir="${TMP_DIR}/dg-extra"
  mkdir -p "${dg_dir}/apps.d" "${dg_dir}/srv" "${dg_dir}/state"
  printf 'services: {}\n' >"${dg_dir}/srv/docker-compose.yml"
  cat >"${dg_dir}/apps.d/demo.env" <<EOF
COMPOSE_FILE=${dg_dir}/srv/docker-compose.yml
SERVICE_NAME=app
IMAGE_REPO=ghcr.io/example/demo
STATE_FILE=${dg_dir}/state/demo.state
EOF
  local dg_script="${REPO_ROOT}/packaging/deb-payloads/ops-11x-target-host/scripts/deploy-gate"
  OPS11X_DRY_RUN=2 run bash "${dg_script}"
  [ "${status}" -eq 126 ]
  OPS11X_REMOVE_ORPHANS=2 run bash "${dg_script}"
  [ "${status}" -eq 126 ]
  OPS11X_APPS_DIR="${dg_dir}/apps.d" OPS11X_COMPOSE_ROOTS="${dg_dir}/srv" OPS11X_LOCK_DIR="${dg_dir}" \
    OPS11X_MAX_ARCHIVE_BYTES=bad SSH_ORIGINAL_COMMAND="deploy-zstd demo ${DIGEST_OK} ${DIGEST_OK}" \
    run bash -c 'printf "abc" | bash "$1"' _ "${dg_script}"
  [ "${status}" -eq 126 ]
  OPS11X_APPS_DIR="${dg_dir}/apps.d" OPS11X_COMPOSE_ROOTS="${dg_dir}/srv" OPS11X_LOCK_DIR="${dg_dir}" \
    SSH_ORIGINAL_COMMAND="deploy-zstd demo ${DIGEST_OK} ${DIGEST_OK}" \
    run bash -c 'bash "$1" </dev/null' _ "${dg_script}"
  [ "${status}" -eq 126 ]
  OPS11X_APPS_DIR="${dg_dir}/apps.d" OPS11X_COMPOSE_ROOTS="${dg_dir}/srv" OPS11X_LOCK_DIR="${dg_dir}" \
    OPS11X_MAX_ARCHIVE_BYTES=2 SSH_ORIGINAL_COMMAND="deploy-zstd demo ${DIGEST_OK} ${DIGEST_OK}" \
    run bash -c 'printf "12345" | bash "$1"' _ "${dg_script}"
  [ "${status}" -eq 126 ]
  OPS11X_APPS_DIR="${dg_dir}/apps.d" OPS11X_COMPOSE_ROOTS="${dg_dir}/srv" OPS11X_LOCK_DIR="${dg_dir}" \
    SSH_ORIGINAL_COMMAND="deploy-zstd demo ${DIGEST_OK} ${DIGEST_OK}" \
    run bash -c 'printf "wrong-bytes" | bash "$1"' _ "${dg_script}"
  [ "${status}" -eq 126 ]

  local empty_ws="${TMP_DIR}/empty-sec"
  mkdir -p "${empty_ws}/dirwith"
  (
    cd "${empty_ws}"
    QA11X_INSIDE_DOCKER=1 run bash "${REPO_ROOT}/scripts/verificar-secretos.sh"
    [ "${status}" -eq 0 ]
    printf 'SAFE=1\n' >.env.example
    printf 'SECRET=1\n' >dirwith/.env
    QA11X_INSIDE_DOCKER=1 run bash "${REPO_ROOT}/scripts/verificar-secretos.sh" "dirwith"
    [ "${status}" -eq 1 ]
    rm -f dirwith/.env
    QA11X_INSIDE_DOCKER=1 run bash "${REPO_ROOT}/scripts/verificar-secretos.sh" "${empty_ws}"
    [ "${status}" -eq 0 ]
  )

  mkdir -p "${TMP_DIR}/deep-clean"
  printf 'x\n' >"${TMP_DIR}/deep-clean/foo.11x-backup"
  OPS11X_REPO_ROOT="${TMP_DIR}/deep-clean" OPS11X_DOCKER_BIN="/nonexistent/docker" \
    run bash "${REPO_ROOT}/scripts/limpieza.sh" --deep --quiet
  [ "${status}" -eq 0 ]
  [ ! -e "${TMP_DIR}/deep-clean/foo.11x-backup" ]

  OPS11X_TRIVY_IMAGE="aquasec/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36" \
    OPS11X_DOCKER_BIN="${gd}" run bash "${REPO_ROOT}/scripts/run-image-lab.sh" --json
  [ "${status}" -eq 0 ]

  # 5. Cover is_test_file, secret-scan-ignore, host-init --ssh-port/--allow-http80/--image-repo, restic --help/bad-flag/symlink, deploy-gate --help --json & state transition
  local tsec="${TMP_DIR}/tsec"
  mkdir -p "${tsec}/sub"
  printf 'token = "sk_live_1234567890abcdef1234"  # secret-scan-ignore\n' >"${tsec}/sub/a.txt"
  printf 'token = "sk_live_1234567890abcdef1234"  # qa-secret-fixture-ok\n' >"${tsec}/sub/test_sample.py"
  printf 'token = "sk_live_1234567890abcdef1234"  # qa-secret-fixture-ok\n' >"${tsec}/sub/sample.bats"
  printf 'token = "sk_live_1234567890abcdef1234"  # qa-secret-fixture-ok\n' >"${tsec}/sub/sample.feature"
  (
    cd "${tsec}"
    QA11X_INSIDE_DOCKER=1 run bash "${REPO_ROOT}/scripts/verificar-secretos.sh" \
      "sub/a.txt" "sub/test_sample.py" "sub/sample.bats" "sub/sample.feature"
    [ "${status}" -eq 0 ]
  )

  local hi_root="${TMP_DIR}/hi-extra"
  mkdir -p "${hi_root}/srv/demo" "${hi_root}/bin"
  printf 'services: {}\n' >"${hi_root}/srv/demo/docker-compose.yml"
  for t in ufw sshd systemctl chown; do
    printf '#!/usr/bin/env bash\nexit 0\n' >"${hi_root}/bin/${t}"
    chmod 0755 "${hi_root}/bin/${t}"
  done
  PATH="${hi_root}/bin:${PATH}" OPS11X_ROOT_PREFIX="${hi_root}" \
    run bash "${REPO_ROOT}/packaging/deb-payloads/ops-11x-target-host/scripts/ops-11x-host-init" \
    init-app --app demo --compose-file /srv/demo/docker-compose.yml --service web \
    --image-repo ghcr.io/acme/demo --ssh-port 2222 --allow-http80 --ufw --json
  [ "${status}" -eq 0 ]

  run bash "${REPO_ROOT}/packaging/deb-payloads/ops-11x-target-host/scripts/ops-11x-restic-backup" --help
  [ "${status}" -eq 0 ]
  run bash "${REPO_ROOT}/packaging/deb-payloads/ops-11x-target-host/scripts/ops-11x-restic-backup" --bogus
  [ "${status}" -eq 2 ]
  ln -s "${TMP_DIR}/nofile" "${TMP_DIR}/sym-receipt.json"
  OPS11X_RESTIC_ENV="${bk_dir}/restic.env" OPS11X_BACKUP_RECEIPT="${TMP_DIR}/sym-receipt.json" \
    run bash "${REPO_ROOT}/packaging/deb-payloads/ops-11x-target-host/scripts/ops-11x-restic-backup" --dry-run
  [ "${status}" -eq 1 ]

  run bash "${dg_script}" --help --json
  [ "${status}" -eq 0 ]
  local stub_c="${dg_dir}/fake-docker"
  printf '#!/usr/bin/env bash\nexit 0\n' >"${stub_c}"
  chmod 0755 "${stub_c}"
  printf 'CURRENT_DIGEST=sha256:%064d\n' 1 >"${dg_dir}/state/demo.state"
  OPS11X_APPS_DIR="${dg_dir}/apps.d" OPS11X_COMPOSE_ROOTS="${dg_dir}/srv" OPS11X_LOCK_DIR="${dg_dir}" \
    OPS11X_COMPOSE_BIN="${stub_c}" OPS11X_DEPLOY_TIMEOUT=0 \
    SSH_ORIGINAL_COMMAND="deploy demo ${DIGEST_OK}" run bash "${dg_script}"
  [ "${status}" -eq 0 ]
  grep -q "PREVIOUS_DIGEST=" "${dg_dir}/state/demo.state"
}
