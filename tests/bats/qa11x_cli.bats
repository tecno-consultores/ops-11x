#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# BATS suite for H-01 Thin-Repo CLI wrapper (scripts/run-qa11x-cli.sh)

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  QA_CLI="${REPO_ROOT}/scripts/run-qa11x-cli.sh"
  TMP_DIR="$(mktemp -d /tmp/ops11x-bats-qa11x-cli-XXXXXX)"
  STUB_DOCKER="${TMP_DIR}/fake-docker"
  cat >"${STUB_DOCKER}" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'DOCKER_ARGS:%s\n' "$*"
exit 0
EOF
  chmod 0755 "${STUB_DOCKER}"
}

teardown() {
  rm -rf "${TMP_DIR}"
}

@test "H-01: run-qa11x-cli.sh is executable, prints --help, and fails closed on usage/Rule-Zero errors" {
  [ -x "${QA_CLI}" ]

  run bash "${QA_CLI}" --help
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"@sinfallas/mcp-qa-11x@3.23.2"* ]]

  run bash "${QA_CLI}"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"OPS-CLI-001"* ]]

  run bash "${QA_CLI}" --prefetch-dir
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"OPS-CLI-001"* ]]

  OPS11X_DOCKER_BIN="${STUB_DOCKER}" run bash "${QA_CLI}" --prefetch-dir "../escape"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"OPS-CLI-001"* ]]

  QA_MAX_CONCURRENT_CONTAINERS=2 OPS11X_DOCKER_BIN="${STUB_DOCKER}" run bash "${QA_CLI}" audit
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"QA_MAX_CONCURRENT_CONTAINERS=1"* ]]

  QA_NODE_IMAGE="sinfallas/base-node-ionic:latest" OPS11X_DOCKER_BIN="${STUB_DOCKER}" run bash "${QA_CLI}" audit
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"@sha256"* ]]

  OPS11X_DOCKER_BIN="/nonexistent/docker-bin" run bash "${QA_CLI}" audit
  [ "${status}" -eq 20 ]
  [[ "${output}" == *"OPS-QA11X-NA-001"* ]]
}

@test "H-01: resolves offline QA11X_UPSTREAM_DIR, QA11X_CLI_CACHE_DIR, --prefetch-dir, online pnpm dlx, and offline fail-closed" {
  local upstream="${TMP_DIR}/upstream"
  mkdir -p "${upstream}/mcp-server/dist"
  printf '// stub\n' >"${upstream}/mcp-server/dist/index.js"

  QA11X_UPSTREAM_DIR="${upstream}" OPS11X_DOCKER_BIN="${STUB_DOCKER}" \
    run bash "${QA_CLI}" audit --mode calm --project-path /app
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"--network none"* ]]
  [[ "${output}" == *"--read-only"* ]]
  [[ "${output}" == *"--pids-limit=256"* ]]
  [[ "${output}" == *"--cap-drop=ALL"* ]]
  [[ "${output}" == *"/qa11x-upstream/mcp-server/dist/index.js audit --mode calm --project-path /app"* ]]

  local cache_dir="${TMP_DIR}/cli-cache"
  mkdir -p "${cache_dir}/node_modules/@sinfallas/mcp-qa-11x/dist"
  printf '// stub\n' >"${cache_dir}/node_modules/@sinfallas/mcp-qa-11x/dist/index.js"

  QA11X_UPSTREAM_DIR="${TMP_DIR}/absent" QA11X_CLI_CACHE_DIR="${cache_dir}" \
    OPS11X_DOCKER_BIN="${STUB_DOCKER}" run bash "${QA_CLI}" certify --project-path /app --offline
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"--network none"* ]]
  [[ "${output}" == *"--pids-limit=256"* ]]
  [[ "${output}" == *"/qa11x-cli/node_modules/@sinfallas/mcp-qa-11x/dist/index.js certify --project-path /app --offline"* ]]

  local prefetch_dir="${TMP_DIR}/prefetch-out"
  OPS11X_DOCKER_BIN="${STUB_DOCKER}" run bash "${QA_CLI}" --prefetch-dir "${prefetch_dir}"
  [ "${status}" -eq 0 ]
  [[ "${output}" != *"npm install"* ]]
  [[ "${output}" == *"--read-only"* ]]
  [[ "${output}" == *"--tmpfs /tmp:rw,noexec,nosuid,nodev,size=256m"* ]]
  [[ "${output}" == *"--pids-limit=256"* ]]
  [[ "${output}" == *"pnpm_config_ignore_scripts=true"* ]]
  [[ "${output}" == *"pnpm add --dir /qa11x-cli --ignore-scripts --config.lockfile=false --config.package-import-method=copy @sinfallas/mcp-qa-11x@3.23.2"* ]]

  QA11X_UPSTREAM_DIR="${TMP_DIR}/absent" QA11X_CLI_CACHE_DIR="" QA_OFFLINE=0 \
    OPS11X_DOCKER_BIN="${STUB_DOCKER}" run bash "${QA_CLI}" audit --mode security
  [ "${status}" -eq 0 ]
  [[ "${output}" != *"npx "* ]]
  [[ "${output}" == *"--read-only"* ]]
  [[ "${output}" == *"--tmpfs /tmp:rw,noexec,nosuid,nodev,size=256m"* ]]
  [[ "${output}" == *"--pids-limit=256"* ]]
  [[ "${output}" == *"pnpm_config_ignore_scripts=true"* ]]
  [[ "${output}" == *"pnpm dlx --yes @sinfallas/mcp-qa-11x@3.23.2 audit --mode security"* ]]

  QA11X_UPSTREAM_DIR="${TMP_DIR}/absent" QA11X_CLI_CACHE_DIR="" QA_OFFLINE=1 \
    OPS11X_DOCKER_BIN="${STUB_DOCKER}" run bash "${QA_CLI}" certify --project-path /app
  [ "${status}" -eq 20 ]
  [[ "${output}" == *"OPS-QA11X-NA-001"* ]]
}
