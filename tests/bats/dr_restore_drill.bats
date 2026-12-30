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
      if [ "${OPS11X_FAKE_BAD_COUNT:-0}" = "1" ]; then
        printf 'not-a-number\n'
      elif [ "${OPS11X_FAKE_MISMATCH:-0}" = "1" ] && [[ "$*" == *"-dst"* ]]; then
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

  # AUD3-013: json_escape handles quotes, backslashes, newlines, and tabs in --json errors
  run bash "${DRILL_SCRIPT}" $'--bad"arg\\x\n\tval' --json
  [ "${status}" -eq 2 ]
  python3 -c 'import json, sys; d = json.loads(sys.stdin.read()); assert d["status"] == "ERROR" and d["exit_code"] == 2' <<<"${output}"

  ln -s "${TMP_DIR}/missing-target.json" "${TMP_DIR}/sym-out.json"
  run bash "${DRILL_SCRIPT}" --dry-run --output "${TMP_DIR}/sym-out.json" --json
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"Symlink"* ]]

  # R2B-M09: Walk ALL ancestor segments (grandparent symlink) for --output and reject symlink/traversal --dump-file
  mkdir -p "${TMP_DIR}/real-parent/nested"
  ln -s "${TMP_DIR}/real-parent" "${TMP_DIR}/sym-grandparent"
  run bash "${DRILL_SCRIPT}" --dry-run --output "${TMP_DIR}/sym-grandparent/nested/out.json" --json
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"Symlink"* ]]

  printf 'SELECT 1;\n' >"${TMP_DIR}/real.sql"
  ln -s "${TMP_DIR}/real.sql" "${TMP_DIR}/sym.sql"
  run bash "${DRILL_SCRIPT}" --dry-run --dump-file "${TMP_DIR}/sym.sql" --output "${TMP_DIR}/ok.json" --json
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"Symlink"* ]]

  run bash "${DRILL_SCRIPT}" --dry-run --dump-file "../escape.sql" --output "${TMP_DIR}/ok.json" --json
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"traversal"* ]]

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
  [ -z "$(find "${TMP_DIR}" -name '.ops11x-dr-report.*' -print)" ]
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

  # AUD3-013: Non-numeric src_rows/dst_rows default to 0 and emit valid JSON report
  local report_nonnum="${TMP_DIR}/bad-count.json"
  OPS11X_FAKE_BAD_COUNT=1 OPS11X_DOCKER_BIN="${STUB_DOCKER}" run bash "${DRILL_SCRIPT}" --output "${report_nonnum}"
  [ "${status}" -eq 1 ]
  python3 - "${report_nonnum}" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
assert d["status"] == "FAILED"
assert d["checksum_match"] is False
assert d["row_count_source"] == 0
assert d["row_count_restored"] == 0
PY

  OPS11X_FAKE_NOT_READY=1 OPS11X_MAX_READY_ATTEMPTS=2 OPS11X_READY_SLEEP_SECS=0 \
    OPS11X_DOCKER_BIN="${STUB_DOCKER}" run bash "${DRILL_SCRIPT}" --output "${TMP_DIR}/timeout.json"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"failed readiness check"* ]]

  local report_json="${TMP_DIR}/dr-json.json"
  OPS11X_DOCKER_BIN="${STUB_DOCKER}" run bash "${DRILL_SCRIPT}" --output "${report_json}" --json
  [ "${status}" -eq 0 ]
  [[ "${output}" == *'"checksum_match": true'* ]]
}
