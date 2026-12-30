#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# BATS regression tests for REQ-086 (limpieza.sh cross-repo safety, verificar-secretos.sh) & REQ-087 (Greenmask strict env parser).

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  TMP_DIR="$(mktemp -d /tmp/ops11x-bats-sec-XXXXXX)"
}

teardown() {
  rm -rf "${TMP_DIR}"
}

@test "REQ-086: limpieza.sh removes own project containers while preserving mocked ops-11x-website sibling container" {
  local pattern_line
  pattern_line="$(grep -F '"${REPO_ROOT}" | "${REPO_ROOT}/"*' "${REPO_ROOT}/scripts/limpieza.sh")"
  [ -n "${pattern_line}" ]
  ! grep -qF '"${REPO_ROOT}"*' "${REPO_ROOT}/scripts/limpieza.sh"

  local repo_a="${TMP_DIR}/ops-11x"
  local repo_b="${TMP_DIR}/ops-11x-website"
  mkdir -p "${repo_a}" "${repo_b}"
  local docker_log="${TMP_DIR}/limpieza-sibling.log"
  local stub_docker="${TMP_DIR}/stub-docker"
  cat >"${stub_docker}" <<EOF
#!/usr/bin/env bash
printf 'DOCKER:%s\n' "\$*" >>"${docker_log}"
case "\${1:-}" in
  ps)
    printf 'cid-self\ncid-sibling\n'
    ;;
  inspect)
    if [ "\${4:-}" = "cid-self" ]; then
      printf '%s|ops11x_qa|exited\n' "${repo_a}"
    elif [ "\${4:-}" = "cid-sibling" ]; then
      printf '%s|ops11x_website|exited\n' "${repo_b}"
    fi
    ;;
  network)
    if [ "\${2:-}" = "ls" ]; then
      printf 'net-self\n'
    fi
    ;;
esac
exit 0
EOF
  chmod 0755 "${stub_docker}"

  OPS11X_REPO_ROOT="${repo_a}" OPS11X_DOCKER_BIN="${stub_docker}" run bash "${REPO_ROOT}/scripts/limpieza.sh" --quiet
  [ "${status}" -eq 0 ]
  grep -qF "DOCKER:rm -fv cid-self" "${docker_log}"
  grep -qF "DOCKER:network rm ops11x_qa_default" "${docker_log}"
  ! grep -q "rm -fv cid-sibling" "${docker_log}"
  ! grep -q "ops11x_website" "${docker_log}"
}

@test "REQ-086: verificar-secretos.sh detects modern token prefixes and separator-wrapped fake secrets" {
  grep -q '^export LC_ALL=C$' "${REPO_ROOT}/scripts/verificar-secretos.sh"
  local sample="${TMP_DIR}/leak.txt"
  local samples=(
    "pypi-AgEIcHlwaS5vcmcCJDEyMzQ1Njc4OTAxMjM0NTY3ODkw"  # qa-secret-fixture-ok
    "AGE-SECRET-KEY-1ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"  # qa-secret-fixture-ok
    "ASIAIOSFODNN7EXAMPLE"  # qa-secret-fixture-ok
    "glft-abcdef1234567890abcdef"  # qa-secret-fixture-ok
    "glrt-abc123def456ghi789jkl0"  # qa-secret-fixture-ok
    "hf_AbCdEfGhIjKlMnOpQrStUvWxYz"  # qa-secret-fixture-ok
    "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.abc"  # qa-secret-fixture-ok
    "api_key=secret-fake-prod-9876543210"  # qa-secret-fixture-ok
  )
  for secret_line in "${samples[@]}"; do
    printf '%s\n' "${secret_line}" >"${sample}"
    QA11X_INSIDE_DOCKER=1 run bash "${REPO_ROOT}/scripts/verificar-secretos.sh" "${sample}"
    [ "${status}" -eq 1 ]
  done

  # Verify previously failing repo fixtures pass cleanly under tightened PLACEHOLDER_REGEX
  (
    cd "${REPO_ROOT}"
    QA11X_INSIDE_DOCKER=1 bash "${REPO_ROOT}/scripts/verificar-secretos.sh" \
      tests/engine/test_yaml_and_topology.unit.py \
      tests/lab/degraded/bifrost-config.bad.json
  )
}

@test "REQ-086: scripts enforce --cap-drop=ALL and audit-edge.sh is removed" {
  [ ! -e "${REPO_ROOT}/scripts/audit-edge.sh" ]
  grep -q -- '--cap-drop=ALL' "${REPO_ROOT}/scripts/verificar-secretos.sh"
  grep -q -- '--cap-drop=ALL' "${REPO_ROOT}/scripts/auditar-infra.sh"
  grep -q -- '--cap-drop=ALL' "${REPO_ROOT}/scripts/generar-sbom-cyclonedx.sh"
  grep -q ':/workspace:ro' "${REPO_ROOT}/scripts/generar-sbom-cyclonedx.sh"
}

@test "REQ-087: Ansible/Semaphore retired in v2.0.0 and ops-11x-restic-backup enforces strict allowlisted env keys" {
  [ ! -d "${REPO_ROOT}/blueprints/ansible-semaphore" ]
  local env_file="${TMP_DIR}/restic.env"
  printf 'PGHOSTADDR=10.0.0.1\n' >"${env_file}"
  OPS11X_RESTIC_ENV="${env_file}" run bash "${REPO_ROOT}/packaging/deb-payloads/ops-11x-target-host/scripts/ops-11x-restic-backup" --dry-run
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"RESTIC_REPOSITORY"* ]]
}
