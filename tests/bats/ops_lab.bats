#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-082 / QA-10: BATS coverage for scripts/run-ops-lab.sh and SEG-01 secret mode guard.

setup() {
  TEST_TMP="$(mktemp -d /tmp/ops11x-opslab-bats.XXXXXX)"
}

teardown() {
  rm -rf "${TEST_TMP}"
}

@test "run-ops-lab.sh --help exits 0, documents 10 scenarios + Dual-UX exit codes, and does not invoke docker cleanup" {
  local dlog="${TEST_TMP}/help-docker.log"
  local stub_d="${TEST_TMP}/stub-docker"
  cat >"${stub_d}" <<EOF
#!/usr/bin/env bash
printf 'CALLED:%s\n' "\$*" >>"${dlog}"
exit 0
EOF
  chmod 0755 "${stub_d}"
  run env OPS11X_DOCKER_BIN="${stub_d}" bash scripts/run-ops-lab.sh --help
  [ "$status" -eq 0 ]
  [[ "$output" == *"run-ops-lab.sh"* ]]
  [[ "$output" == *"10 scenarios"* ]]
  [[ "$output" == *"all 10 trimodal lab scenarios verified"* ]]
  [[ "$output" == *"QA-CLI-DUAL-UX-01"* ]]
  [ ! -e "${dlog}" ]
}

@test "run-ops-lab.sh rejects unknown argument with escaped OPS-CLI-001 JSON, exit 2, and no docker cleanup" {
  local dlog="${TEST_TMP}/err-docker.log"
  local stub_d="${TEST_TMP}/stub-docker"
  cat >"${stub_d}" <<EOF
#!/usr/bin/env bash
printf 'CALLED:%s\n' "\$*" >>"${dlog}"
exit 0
EOF
  chmod 0755 "${stub_d}"
  run env OPS11X_DOCKER_BIN="${stub_d}" bash scripts/run-ops-lab.sh $'--bogus"flag\ninjected'
  [ "$status" -eq 2 ]
  [[ "$output" == *"OPS-CLI-001"* ]]
  python3 -c 'import json, sys; d = json.loads(sys.stdin.read()); assert d["diagnostic_code"] == "OPS-CLI-001" and d["exit_code"] == 2' <<<"${output}"
  [ ! -e "${dlog}" ]
}

@test "run-ops-lab.sh orchestrates internal Docker network and non-root container via OPS11X_DOCKER_BIN" {
  local stub_d="${TEST_TMP}/custom-docker"
  cat >"${stub_d}" <<EOF
#!/usr/bin/env bash
printf 'DOCKER_CALL: %s\n' "\$*" >>"${TEST_TMP}/docker.log"
exit 0
EOF
  chmod 0755 "${stub_d}"
  run env OPS11X_DOCKER_BIN="${stub_d}" bash scripts/run-ops-lab.sh --json
  [ "$status" -eq 0 ]
  local calls
  calls="$(cat "${TEST_TMP}/docker.log")"
  [[ "$calls" == *"network create --driver bridge --internal"* ]]
  [[ "$calls" == *"--cap-drop=ALL"* ]]
  [[ "$calls" == *"network rm"* ]]
}

@test "verificar-secretos.sh fails closed on world/group-readable .env file (SEG-01)" {
  mkdir -p "${TEST_TMP}/ws"
  printf '.env.*\n' >"${TEST_TMP}/ws/.gitignore"
  printf 'ok\n' >"${TEST_TMP}/ws/README.md"
  printf 'KEY=val\n' >"${TEST_TMP}/ws/.env.prod"
  chmod 0644 "${TEST_TMP}/ws/.env.prod"
  git -C "${TEST_TMP}/ws" init -q
  git -C "${TEST_TMP}/ws" add .gitignore README.md
  pushd "${TEST_TMP}/ws" >/dev/null
  run env QA11X_INSIDE_DOCKER=1 bash "${OLDPWD}/scripts/verificar-secretos.sh"
  popd >/dev/null
  [ "$status" -eq 1 ]
  [[ "$output" == *"permisos inseguros"* ]]
}
