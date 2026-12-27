#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# BATS suite for REQ-040 & REQ-042 (scripts/run-dr-restore-drill.sh with stubbed offline Docker)

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  DRILL_SCRIPT="${REPO_ROOT}/scripts/run-dr-restore-drill.sh"
  TMP_DIR="$(mktemp -d /tmp/ops11x-bats-dr-XXXXXX)"
  STUB_DOCKER="${TMP_DIR}/fake-docker"
  cat >"${STUB_DOCKER}" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
sub="${1:-}"
shift || true
case "${sub}" in
  network)
    exit 0
    ;;
  run)
    for req_flag in "--cap-drop=ALL" "--security-opt=no-new-privileges:true" "--read-only" "--user 999:999" "internal"; do
      if [[ "$*" != *"${req_flag}"* ]]; then
        echo "MISSING_DR_FLAG:${req_flag}" >&2
        exit 99
      fi
    done
    echo "fake-container-id"
    exit 0
    ;;
  rm)
    exit 0
    ;;
  exec)
    if [[ "$*" == *"pg_isready"* ]]; then
      if [ "${OPS11X_FAKE_NOT_READY:-0}" = "1" ]; then
        exit 1
      fi
      exit 0
    fi
    if [[ "$*" == *"pg_dump"* ]]; then
      echo "-- Fake SQL Dump"
      echo "CREATE TABLE ops_dr_records (id INT);"
      exit 0
    fi
    if [[ "$*" == *"COALESCE(SUM"* ]]; then
      if [ "${OPS11X_FAKE_MISMATCH:-0}" = "1" ] && [[ "$*" == *"-dst"* ]]; then
        printf '1\n'
      else
        printf '3\n'
      fi
      exit 0
    fi
    if [[ "$*" == *"pg_tables"* ]]; then
      if [ "${OPS11X_FAKE_MISMATCH:-0}" = "1" ] && [[ "$*" == *"-dst"* ]]; then
        printf 'public.ops_dr_records=1\n'
      else
        printf 'public.ops_dr_records=3\n'
      fi
      exit 0
    fi
    cat >/dev/null
    exit 0
    ;;
esac
EOF
  chmod 0755 "${STUB_DOCKER}"
}

teardown() {
  rm -rf "${TMP_DIR}"
}

@test "REQ-040 REQ-042: prints usage on --help and supports --dry-run without running Docker" {
  [ -x "${DRILL_SCRIPT}" ]
  run bash "${DRILL_SCRIPT}" --help
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Usage: run-dr-restore-drill.sh"* ]]

  run bash "${DRILL_SCRIPT}" --dry-run --output "${TMP_DIR}/dry.json"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *'"status":"DRY_RUN"'* ]]
}

@test "REQ-040 REQ-042: rejects invalid flags, missing arguments, path traversal, and missing dump file" {
  run bash "${DRILL_SCRIPT}" --unknown-flag
  [ "${status}" -eq 2 ]

  run bash "${DRILL_SCRIPT}" --unknown-flag --json
  [ "${status}" -eq 2 ]
  [[ "${output}" == *'"status":"ERROR"'* ]]
  [[ "${output}" == *'"diagnostic_code":"OPS-DR-001"'* ]]

  ln -s "${TMP_DIR}/missing-target.json" "${TMP_DIR}/sym-out.json"
  run bash "${DRILL_SCRIPT}" --dry-run --output "${TMP_DIR}/sym-out.json" --json
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"Symlink"* ]]

  run bash "${DRILL_SCRIPT}" --output
  [ "${status}" -eq 2 ]

  run bash "${DRILL_SCRIPT}" --dump-file
  [ "${status}" -eq 2 ]

  run bash "${DRILL_SCRIPT}" --dry-run --output "../escape.json"
  [ "${status}" -eq 2 ]

  OPS11X_DOCKER_BIN="${STUB_DOCKER}" run bash "${DRILL_SCRIPT}" --dump-file "${TMP_DIR}/missing.sql" --output "${TMP_DIR}/out.json"
  [ "${status}" -eq 2 ]
}

@test "REQ-040 REQ-042: executes full serialized PG17 drill lifecycle and emits schema-valid dr_restore_report.json" {
  local report="${TMP_DIR}/dr_restore_report.json"
  OPS11X_DOCKER_BIN="${STUB_DOCKER}" run bash "${DRILL_SCRIPT}" --output "${report}"
  [ "${status}" -eq 0 ]
  [ -f "${report}" ]
  grep -q '"schema_version": "1.0.0"' "${report}"
  grep -q '"status": "PASSED"' "${report}"
  grep -q '"backup_sha256":' "${report}"
  grep -q '"checksum_match": true' "${report}"
  grep -q '"container_destroyed": true' "${report}"
  grep -q '"row_count_source": 3' "${report}"
}

@test "REQ-040 REQ-042: supports custom --dump-file input and fails closed on checksum mismatch" {
  local sql="${TMP_DIR}/custom.sql"
  printf 'CREATE TABLE ops_dr_records(id INT);\n' >"${sql}"
  local report_ok="${TMP_DIR}/ok-custom.json"
  OPS11X_DOCKER_BIN="${STUB_DOCKER}" run bash "${DRILL_SCRIPT}" --dump-file "${sql}" --output "${report_ok}"
  [ "${status}" -eq 0 ]
  grep -q '"checksum_match": true' "${report_ok}"

  local report_bad="${TMP_DIR}/bad-mismatch.json"
  OPS11X_FAKE_MISMATCH=1 OPS11X_DOCKER_BIN="${STUB_DOCKER}" run bash "${DRILL_SCRIPT}" --output "${report_bad}"
  [ "${status}" -eq 1 ]
  grep -q '"checksum_match": false' "${report_bad}"

  OPS11X_FAKE_NOT_READY=1 OPS11X_MAX_READY_ATTEMPTS=2 OPS11X_READY_SLEEP_SECS=0 \
    OPS11X_DOCKER_BIN="${STUB_DOCKER}" run bash "${DRILL_SCRIPT}" --output "${TMP_DIR}/timeout.json"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"failed readiness check"* ]]

  local report_json="${TMP_DIR}/dr-json.json"
  OPS11X_DOCKER_BIN="${STUB_DOCKER}" run bash "${DRILL_SCRIPT}" --output "${report_json}" --json
  [ "${status}" -eq 0 ]
  [[ "${output}" == *'"checksum_match": true'* ]]
}
