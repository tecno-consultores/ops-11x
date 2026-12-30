#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-040 / REQ-112 / OPS-RULE-ZERO / OPS-BACKUP-BEFORE-MUTATE-01:
# Host-orchestrated disposable PostgreSQL 17 DR backup restore drill on a Docker --internal network.
# Serialized (QA_MAX_CONCURRENT_CONTAINERS=1), non-root UID 999:999, --read-only, --cap-drop=ALL, 0 docker.sock.
set -euo pipefail

readonly PG_IMAGE="${OPS11X_PG_IMAGE:-postgres@sha256:d3244e8ce3f165ee3c93d9c4a4b1d0fe48b3a89e2287b717fdcbbde92d405065}"
readonly DOCKER_BIN="${OPS11X_DOCKER_BIN:-docker}"
readonly MAX_READY_ATTEMPTS="${OPS11X_MAX_READY_ATTEMPTS:-30}"
readonly READY_SLEEP_SECS="${OPS11X_READY_SLEEP_SECS:-1}"
readonly SUMMARY_SQL="SELECT schemaname || '.' || tablename || '=' || COALESCE((xpath('/row/h/text()', query_to_xml(format('SELECT md5(COALESCE(string_agg(t::text, E''\\n'' ORDER BY t::text), '''')) AS h FROM %I.%I AS t', schemaname, tablename), false, true, '')))[1]::text, 'empty') FROM pg_tables WHERE schemaname NOT IN ('pg_catalog', 'information_schema') ORDER BY 1;"
readonly ROW_SUM_SQL="SELECT COALESCE(SUM((xpath('/row/cnt/text()', query_to_xml(format('SELECT count(*) AS cnt FROM %I.%I', schemaname, tablename), false, true, '')))[1]::text::bigint), 0) FROM pg_tables WHERE schemaname NOT IN ('pg_catalog', 'information_schema');"
readonly SEED_SQL="CREATE TABLE ops_dr_records (id INTEGER PRIMARY KEY, slug TEXT NOT NULL, payload_hash TEXT NOT NULL); INSERT INTO ops_dr_records (id, slug, payload_hash) VALUES (1, 'qa-11x-hub', 'a1b2c3d4e5f60718293a4b5c6d7e8f90'), (2, 'ops-11x-core', '09f8e7d6c5b4a39281706f5e4d3c2b1a'), (3, 'restic-vault', '11223344556677889900aabbccddeeff');"
readonly DRILL_ID="ops11x-dr-$$"
readonly NET_NAME="${DRILL_ID}-internal"
readonly SRC_CTR="${DRILL_ID}-src"
readonly DST_CTR="${DRILL_ID}-dst"

OUTPUT_PATH="dr_restore_report.json"
DUMP_FILE_IN=""
DRY_RUN=0
JSON_MODE=0
WORK_DIR=""
TMP_REPORT=""

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\r'/\\r}"
  s="${s//$'\t'/\\t}"
  printf '%s' "${s}"
}

usage() {
  cat <<'EOF'
Usage: run-dr-restore-drill.sh [--output <path>] [--dump-file <sql>] [--dry-run] [--json] [--help]
Runs a serialized non-root ephemeral PG17 backup restore drill over a Docker --internal network,
verifying actual row-content SHA-256 parity and emitting a unified schema-compatible DR receipt.

Exit codes (QA-CLI-DUAL-UX-01):
  0  PASS (SHA-256 row-content restore parity verified or dry-run emitted)
  1  FAIL (PG17 readiness failure or checksum/row mismatch)
  2  CLI usage or path-guard error (OPS-CLI-001; run with --help)
EOF
}

cleanup() {
  if [ "${DRY_RUN}" != "1" ]; then
    "${DOCKER_BIN}" rm -f "${SRC_CTR}" >/dev/null 2>&1 || true
    "${DOCKER_BIN}" rm -f "${DST_CTR}" >/dev/null 2>&1 || true
    "${DOCKER_BIN}" network rm "${NET_NAME}" >/dev/null 2>&1 || true
  fi
  if [ -n "${WORK_DIR}" ] && [ -d "${WORK_DIR}" ]; then
    rm -rf -- "${WORK_DIR}"
  fi
  [ -z "${TMP_REPORT}" ] || rm -f -- "${TMP_REPORT}"
}

emit_drill_error() {
  local code="$1"
  local msg="$2"
  if [ "${JSON_MODE}" = "1" ]; then
    printf '{"status":"ERROR","exit_code":%s,"diagnostic_code":"OPS-DR-001","error":"%s"}\n' "${code}" "$(json_escape "${msg}")" >&2
  else
    echo "${msg}" >&2
  fi
  exit "${code}"
}

parse_args() {
  local arg
  for arg in "$@"; do
    if [ "${arg}" = "--json" ]; then
      JSON_MODE=1
    fi
  done
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --output)
        [ "$#" -ge 2 ] || emit_drill_error 2 "Missing argument for --output"
        OUTPUT_PATH="$2"
        shift 2
        ;;
      --dump-file)
        [ "$#" -ge 2 ] || emit_drill_error 2 "Missing argument for --dump-file"
        DUMP_FILE_IN="$2"
        shift 2
        ;;
      --dry-run)
        DRY_RUN=1
        shift
        ;;
      --json)
        JSON_MODE=1
        shift
        ;;
      --help | -h)
        usage
        exit 0
        ;;
      *)
        emit_drill_error 2 "Unknown argument: $1"
        ;;
    esac
  done
}

check_no_symlink_segments() {
  local target="$1"
  local probe=""
  local part=""
  local -a parts=()
  if [[ "${target}" != /* ]]; then
    probe="."
  fi
  IFS='/' read -r -a parts <<<"${target}"
  for part in "${parts[@]}"; do
    if [ -z "${part}" ] || [ "${part}" = "." ]; then
      continue
    fi
    probe="${probe}/${part}"
    if [ -L "${probe}" ]; then
      return 1
    fi
  done
  return 0
}

validate_output_path() {
  case "${OUTPUT_PATH}" in
    "" | *'..'*)
      emit_drill_error 2 "BLOCKED: Path traversal forbidden in --output"
      ;;
  esac
  if ! check_no_symlink_segments "${OUTPUT_PATH}"; then
    emit_drill_error 2 "BLOCKED: Symlink forbidden in --output"
  fi
  if [ -n "${DUMP_FILE_IN}" ]; then
    case "${DUMP_FILE_IN}" in
      *'..'*)
        emit_drill_error 2 "BLOCKED: Path traversal forbidden in --dump-file"
        ;;
    esac
    if ! check_no_symlink_segments "${DUMP_FILE_IN}"; then
      emit_drill_error 2 "BLOCKED: Symlink forbidden in --dump-file"
    fi
  fi
}

start_pg_container() {
  local ctr_name="$1"
  "${DOCKER_BIN}" run -d --rm --restart=no \
    --name "${ctr_name}" \
    --network "${NET_NAME}" \
    --read-only \
    --user "999:999" \
    --cap-drop=ALL \
    --security-opt=no-new-privileges:true \
    --memory=512m \
    --pids-limit=128 \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m \
    --tmpfs /var/run/postgresql:rw,noexec,nosuid,nodev,size=16m \
    -e PGDATA=/tmp/pgdata \
    -e POSTGRES_USER=ops11x \
    -e POSTGRES_DB=ops11x_dr \
    -e POSTGRES_HOST_AUTH_METHOD=trust \
    "${PG_IMAGE}" >/dev/null
}

wait_pg_ready() {
  local ctr_name="$1"
  local attempt=0
  while [ "${attempt}" -lt "${MAX_READY_ATTEMPTS}" ]; do
    if "${DOCKER_BIN}" exec -u 999:999 "${ctr_name}" pg_isready -U ops11x -d ops11x_dr </dev/null >/dev/null 2>&1 &&
      "${DOCKER_BIN}" exec -u 999:999 "${ctr_name}" psql -U ops11x -d ops11x_dr -At -c "SELECT 1" </dev/null >/dev/null 2>&1; then
      return 0
    fi
    attempt=$((attempt + 1))
    sleep "${READY_SLEEP_SECS}"
  done
  emit_drill_error 1 "BLOCKED: Disposable PG17 container ${ctr_name} failed readiness check"
}

compute_dataset_summary() {
  local ctr_name="$1"
  local summary_out="$2"
  local count_out="$3"
  "${DOCKER_BIN}" exec -u 999:999 "${ctr_name}" \
    psql -U ops11x -d ops11x_dr -At -c "${SUMMARY_SQL}" >"${summary_out}"
  "${DOCKER_BIN}" exec -u 999:999 "${ctr_name}" \
    psql -U ops11x -d ops11x_dr -At -c "${ROW_SUM_SQL}" >"${count_out}"
}

seed_source_db() {
  local ctr_name="$1"
  if [ -n "${DUMP_FILE_IN}" ]; then
    "${DOCKER_BIN}" exec -i -u 999:999 "${ctr_name}" \
      psql -v ON_ERROR_STOP=1 -U ops11x -d ops11x_dr <"${DUMP_FILE_IN}" >/dev/null
    return 0
  fi
  printf '%s\n' "${SEED_SQL}" | "${DOCKER_BIN}" exec -i -u 999:999 "${ctr_name}" \
    psql -v ON_ERROR_STOP=1 -U ops11x -d ops11x_dr >/dev/null
}

write_report() {
  local dump_sha="$1"
  local src_sha="$2"
  local dst_sha="$3"
  local src_rows="$4"
  local dst_rows="$5"
  local dur_secs="$6"
  local matched="false"
  local status_str="FAILED"
  if [ "${src_sha}" = "${dst_sha}" ] && [ "${src_rows}" = "${dst_rows}" ] && [ "${src_rows}" -ge 1 ]; then
    matched="true"
    status_str="PASSED"
  fi
  local img_digest="${PG_IMAGE#*@}"
  local now_utc
  now_utc="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  local out_dir=""
  out_dir="$(dirname -- "${OUTPUT_PATH}")"
  mkdir -p "${out_dir}"
  TMP_REPORT="$(mktemp "${out_dir}/.ops11x-dr-report.XXXXXX")"
  cat >"${TMP_REPORT}" <<EOF
{
  "schema_version": "1.0.0",
  "status": "${status_str}",
  "engine": "postgres17",
  "image_digest": "$(json_escape "${img_digest}")",
  "backup_sha256": "${dump_sha}",
  "dump_sha256": "${dump_sha}",
  "source_dataset_sha256": "${src_sha}",
  "restored_dataset_sha256": "${dst_sha}",
  "checksum_match": ${matched},
  "row_count_source": ${src_rows},
  "row_count_restored": ${dst_rows},
  "restore_duration_seconds": ${dur_secs},
  "container_destroyed": true,
  "verified_at_utc": "${now_utc}"
}
EOF
  mv -f -- "${TMP_REPORT}" "${OUTPUT_PATH}"
  TMP_REPORT=""
}

run_drill() {
  if [ -n "${DUMP_FILE_IN}" ] && [ ! -f "${DUMP_FILE_IN}" ]; then
    emit_drill_error 2 "BLOCKED: Dump file not found: ${DUMP_FILE_IN}"
  fi
  WORK_DIR="$(mktemp -d)"
  "${DOCKER_BIN}" network create --internal "${NET_NAME}" >/dev/null

  # Step 1: Seed source disposable PG17, hash actual row contents, execute logical pg_dump, then destroy (QA_MAX_CONCURRENT_CONTAINERS=1).
  start_pg_container "${SRC_CTR}"
  wait_pg_ready "${SRC_CTR}"
  seed_source_db "${SRC_CTR}"
  compute_dataset_summary "${SRC_CTR}" "${WORK_DIR}/src.rows" "${WORK_DIR}/src.count"
  "${DOCKER_BIN}" exec -u 999:999 "${SRC_CTR}" pg_dump -U ops11x -d ops11x_dr >"${WORK_DIR}/backup.sql"
  "${DOCKER_BIN}" rm -f "${SRC_CTR}" >/dev/null

  # Step 2: Launch fresh empty disposable PG17, restore dump, measure RTO, verify SHA-256 row-content parity, then destroy.
  local start_ts end_ts dur_secs
  start_ts="$(date +%s)"
  start_pg_container "${DST_CTR}"
  wait_pg_ready "${DST_CTR}"
  "${DOCKER_BIN}" exec -i -u 999:999 "${DST_CTR}" \
    psql -v ON_ERROR_STOP=1 -U ops11x -d ops11x_dr <"${WORK_DIR}/backup.sql" >/dev/null
  compute_dataset_summary "${DST_CTR}" "${WORK_DIR}/dst.rows" "${WORK_DIR}/dst.count"
  end_ts="$(date +%s)"
  dur_secs="$((end_ts - start_ts))"
  "${DOCKER_BIN}" rm -f "${DST_CTR}" >/dev/null
  "${DOCKER_BIN}" network rm "${NET_NAME}" >/dev/null

  local dump_sha src_sha dst_sha src_rows dst_rows
  dump_sha="$(sha256sum "${WORK_DIR}/backup.sql" | awk '{print $1}')"
  src_sha="$(sha256sum "${WORK_DIR}/src.rows" | awk '{print $1}')"
  dst_sha="$(sha256sum "${WORK_DIR}/dst.rows" | awk '{print $1}')"
  src_rows="$(tr -d '[:space:]' <"${WORK_DIR}/src.count")"
  dst_rows="$(tr -d '[:space:]' <"${WORK_DIR}/dst.count")"
  if [[ ! "${src_rows}" =~ ^[0-9]+$ ]]; then
    src_rows=0
  fi
  if [[ ! "${dst_rows}" =~ ^[0-9]+$ ]]; then
    dst_rows=0
  fi

  write_report "${dump_sha}" "${src_sha}" "${dst_sha}" "${src_rows}" "${dst_rows}" "${dur_secs}"
  if [ "${src_sha}" != "${dst_sha}" ] || [ "${src_rows}" != "${dst_rows}" ] || [ "${src_rows}" -lt 1 ]; then
    emit_drill_error 1 "BLOCKED: DR restore verification mismatch"
  fi
  if [ "${JSON_MODE}" = "1" ]; then
    cat "${OUTPUT_PATH}"
  else
    echo "✅ Disposable PG17 DR restore drill verified (${src_rows} rows, SHA-256=${dst_sha}, ${dur_secs}s) -> ${OUTPUT_PATH}"
  fi
}

main() {
  parse_args "$@"
  validate_output_path
  trap cleanup EXIT INT TERM
  if [ "${DRY_RUN}" = "1" ]; then
    printf '{"status":"DRY_RUN","image":"%s","output":"%s","network":"internal"}\n' \
      "$(json_escape "${PG_IMAGE}")" "$(json_escape "${OUTPUT_PATH}")"
    exit 0
  fi
  run_drill
}

main "$@"
