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

@test "REQ-086: limpieza.sh prefix match never matches sibling repo (ops-11x vs ops-11x-website)" {
  local pattern_line
  pattern_line="$(grep -F '"${REPO_ROOT}" | "${REPO_ROOT}/"*' "${REPO_ROOT}/scripts/limpieza.sh")"
  [ -n "${pattern_line}" ]
  ! grep -qF '"${REPO_ROOT}"*' "${REPO_ROOT}/scripts/limpieza.sh"

  local repo_a="${TMP_DIR}/ops-11x"
  local repo_b="${TMP_DIR}/ops-11x-website"
  mkdir -p "${repo_a}" "${repo_b}"
  local matched_a=0 matched_b=0
  case "${repo_a}" in "${repo_a}" | "${repo_a}/"*) matched_a=1 ;; esac
  case "${repo_b}" in "${repo_a}" | "${repo_a}/"*) matched_b=1 ;; esac
  [ "${matched_a}" -eq 1 ]
  [ "${matched_b}" -eq 0 ]
}

@test "REQ-086: verificar-secretos.sh detects modern token prefixes and separator-wrapped fake secrets" {
  local sample="${TMP_DIR}/leak.txt"
  local samples=(
    "pypi-AgEIcHlwaS5vcmcCJDEyMzQ1Njc4OTAxMjM0NTY3ODkw"  # qa-secret-fixture-ok
    "AGE-SECRET-KEY-1ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"  # qa-secret-fixture-ok
    "ASIAIOSFODNN7EXAMPLE"  # qa-secret-fixture-ok
    "glft-abcdef1234567890abcdef"  # qa-secret-fixture-ok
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

@test "REQ-087: greenmask template rejects PGHOSTADDR in env file, shell metacharacters, and missing sslmode" {
  local cfg_dir="${TMP_DIR}/gm"
  mkdir -p "${cfg_dir}"
  local rendered="${TMP_DIR}/gm-run.sh"
  sed \
    -e "s|{{ greenmask_config_dir }}|${cfg_dir}|g" \
    -e "s|{{ greenmask_bin }}|/bin/true|g" \
    -e "s|{{ greenmask_target_env }}|staging|g" \
    -e "s|{{ greenmask_ops11x_root }}|${REPO_ROOT}|g" \
    -e "s|{{ greenmask_pii_verifier_bin }}|/usr/bin/python3|g" \
    -e "s|{{ greenmask_pii_verifier_module }}|engine.audit_hardening|g" \
    "${REPO_ROOT}/blueprints/ansible-semaphore/roles/pg_anonymize/templates/greenmask-prod-to-staging.sh.j2" >"${rendered}"

  printf 'PGHOSTADDR=10.0.0.1\n' >"${cfg_dir}/greenmask.env"
  run bash "${rendered}"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"Disallowed key"* ]]

  printf 'PROD_READONLY_DSN=$(id)\n' >"${cfg_dir}/greenmask.env"
  run bash "${rendered}"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"Forbidden shell metacharacter"* ]]

  cat >"${cfg_dir}/greenmask.env" <<'EOF'
PROD_READONLY_DSN=postgresql://ro:pass@prod.invalid:5432/app
STAGING_TARGET_DSN=postgresql://rw:pass@stg.invalid:5432/app
GREENMASK_SOPS_HASH_SEED=seedvalue123456
EOF
  run bash "${rendered}"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"sslmode=require|verify-ca|verify-full"* ]]
}
