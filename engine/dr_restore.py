# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-026, REQ-033, REQ-036: Offline DR backup restore verification engine (zero docker.sock)."""

from __future__ import annotations

import argparse
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from engine._cli_ux import (
    EXIT_CODES_HELP,
    add_dual_ux_flags,
    build_envelope,
    emit_dual_output,
    outcome_for,
)
from engine._deploy_sidecars import strict_json_loads
from engine._fs_safe import read_regular_nofollow_bytes
from engine._sarif_rules import redact_sec06_text
from engine._topology_schema import TopologyValidationError
from engine.inspect_topology import load_topology

_HEX64_RE = re.compile(r"^[a-f0-9]{64}$")
_DIGEST_RE = re.compile(r"^sha256:[a-f0-9]{64}$")
_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_DR_ENGINES = frozenset({"postgres17", "mysql"})
_DUMP_TO_ENGINE: dict[str, str] = {
    "pg_dump": "postgres17",
    "mysqldump": "mysql",
}
_MAX_DR_REPORT_BYTES = 2 * 1024 * 1024
_REQUIRED_REPORT_KEYS = frozenset(
    {
        "schema_version",
        "engine",
        "dump_sha256",
        "source_dataset_sha256",
        "restored_dataset_sha256",
        "checksum_match",
        "row_count_source",
        "row_count_restored",
        "restore_duration_seconds",
        "container_destroyed",
        "verified_at_utc",
    }
)
_OPTIONAL_REPORT_KEYS = frozenset(
    {"image_digest", "status", "backup_sha256", "snapshot_sha256"}
)
OPERATOR_DRILL_CMD = "./scripts/run-dr-restore-drill.sh --output dr_restore_report.json"


@dataclass(frozen=True)
class DrVerifyOptions:
    """Bounded parameter object for offline DR restore verification."""

    report_path: Path | None = None
    max_age_hours: int = 168
    max_rto_seconds: float = 300.0
    now_utc: datetime | None = None


def _is_hex64(val: Any) -> bool:
    return isinstance(val, str) and bool(_HEX64_RE.fullmatch(val))


def _is_strict_int(val: Any) -> bool:
    return type(val) is int


def _is_number(val: Any) -> bool:
    return type(val) in (int, float) and float(val) >= 0.0


def _parse_utc(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not _UTC_RE.fullmatch(raw):
        return None
    try:
        return datetime.strptime(raw, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError:
        return None


def _is_valid_optional_digest(data: dict[str, Any]) -> bool:
    if "image_digest" not in data:
        return True
    val = data["image_digest"]
    return isinstance(val, str) and bool(_DIGEST_RE.fullmatch(val))


def _check_report_schema(data: Any) -> list[str]:
    if not isinstance(data, dict):
        return ["DR report root must be a JSON object"]
    allowed = _REQUIRED_REPORT_KEYS | _OPTIONAL_REPORT_KEYS
    extra = sorted(set(data.keys()) - allowed)
    missing = sorted(_REQUIRED_REPORT_KEYS - set(data.keys()))
    checks: tuple[tuple[bool, str], ...] = (
        (bool(extra), f"Unknown keys in DR report: {', '.join(extra)}"),
        (bool(missing), f"Missing required keys in DR report: {', '.join(missing)}"),
        (
            data.get("schema_version") != "1.0.0",
            "DR report schema_version must equal '1.0.0'",
        ),
        (
            data.get("engine") not in _DR_ENGINES,
            "DR report engine must be 'postgres17' or 'mysql'",
        ),
        (
            not _is_valid_optional_digest(data),
            "DR report image_digest must match sha256:<64-hex>",
        ),
    )
    return [msg for failed, msg in checks if failed]


def _check_row_counts(src: Any, dst: Any) -> list[str]:
    if not _is_strict_int(src) or src < 1:
        return ["row_count_source must be an integer >= 1"]
    if not _is_strict_int(dst) or dst != src:
        return ["row_count_restored must equal row_count_source"]
    return []


def _invalid_optional_hash(data: dict[str, Any], key: str) -> bool:
    return key in data and not _is_hex64(data[key])


def _check_optional_unified_fields(data: dict[str, Any]) -> list[str]:
    errs = [
        f"Invalid 64-hex SHA-256 in {key}"
        for key in ("backup_sha256", "snapshot_sha256")
        if _invalid_optional_hash(data, key)
    ]
    if "status" in data and data["status"] != "PASSED":
        errs.append("DR report status must equal 'PASSED'")
    return errs


def _check_integrity_fields(data: dict[str, Any]) -> list[str]:
    hash_errs = [
        f"Invalid 64-hex SHA-256 in {key}"
        for key in ("dump_sha256", "source_dataset_sha256", "restored_dataset_sha256")
        if not _is_hex64(data.get(key))
    ]
    checks: tuple[tuple[bool, str], ...] = (
        (
            data.get("checksum_match") is not True,
            "DR restore checksum_match must be true",
        ),
        (
            data.get("source_dataset_sha256") != data.get("restored_dataset_sha256"),
            "source_dataset_sha256 and restored_dataset_sha256 mismatch",
        ),
        (
            data.get("container_destroyed") is not True,
            "Disposable DR container was not confirmed destroyed",
        ),
    )
    return [
        *hash_errs,
        *_check_optional_unified_fields(data),
        *(msg for failed, msg in checks if failed),
        *_check_row_counts(
            data.get("row_count_source"), data.get("row_count_restored")
        ),
    ]


def _check_rto_duration(dur: Any, max_rto_seconds: float) -> list[str]:
    if not _is_number(dur):
        return ["restore_duration_seconds must be a non-negative number"]
    if float(dur) > max_rto_seconds:
        return [f"Restore duration {dur}s exceeds RTO bound {max_rto_seconds}s"]
    return []


def _check_sla_fields(
    data: dict[str, Any], opts: DrVerifyOptions, now: datetime
) -> list[str]:
    errs = _check_rto_duration(
        data.get("restore_duration_seconds"), opts.max_rto_seconds
    )
    verified_dt = _parse_utc(data.get("verified_at_utc"))
    if verified_dt is None:
        return [*errs, "verified_at_utc must be valid UTC RFC-3339 timestamp"]
    age_seconds = (now - verified_dt).total_seconds()
    if age_seconds < -300:
        errs.append("verified_at_utc is unexpectedly in the future")
    elif age_seconds > opts.max_age_hours * 3600:
        errs.append(f"DR restore report is stale (> {opts.max_age_hours}h SLA)")
    return errs


def _check_no_secrets(raw_text: str) -> list[str]:
    if redact_sec06_text(raw_text) != raw_text:
        return ["DR report contains cleartext secret material (SEC-06)"]
    return []


def _read_report_text(report_path: Path) -> tuple[str | None, list[str]]:
    try:
        raw = read_regular_nofollow_bytes(report_path, max_bytes=_MAX_DR_REPORT_BYTES)
        return raw.decode("utf-8"), []
    except FileNotFoundError:
        return None, [f"DR restore report not found: {report_path}"]
    except (ValueError, OSError, UnicodeDecodeError) as exc:
        if "SEC-PATH-01 symlink" in str(exc):
            return None, [f"SEC-PATH-01 symlink DR report rejected: {report_path.name}"]
        return None, [str(exc)]


def _load_report(report_path: Path) -> tuple[dict[str, Any] | None, list[str]]:
    raw, read_errs = _read_report_text(report_path)
    if raw is None:
        return None, read_errs
    secret_errs = _check_no_secrets(raw)
    try:
        parsed: Any = strict_json_loads(raw)
    except ValueError as exc:
        return None, [*secret_errs, f"Malformed DR report JSON: {exc}"]
    schema_errs = _check_report_schema(parsed)
    if schema_errs or not isinstance(parsed, dict):
        return None, [*secret_errs, *schema_errs]
    return parsed, secret_errs


def _evaluate_report(
    opts: DrVerifyOptions, now: datetime
) -> tuple[list[str], dict[str, Any] | None]:
    if opts.report_path is None:
        return ["No dr_restore_report.json provided; run host PG17 DR drill"], None
    data, load_errs = _load_report(opts.report_path)
    if data is None:
        return load_errs, None
    errs = [
        *load_errs,
        *_check_integrity_fields(data),
        *_check_sla_fields(data, opts, now),
    ]
    return errs, data


def _node_db_roles(node: Any) -> set[str]:
    if not isinstance(node, dict):
        return set()
    return {str(r) for r in node.get("roles", []) if r in _DR_ENGINES}


def _collect_db_node_roles(topo: dict[str, Any]) -> set[str]:
    roles: set[str] = set()
    for node in topo.get("nodes", []):
        roles.update(_node_db_roles(node))
    return roles


def _check_dump_engine_parity(topo: dict[str, Any], rep_engine: str) -> list[str]:
    dump = str(topo.get("backup", {}).get("logical_dump") or "")
    expected = _DUMP_TO_ENGINE.get(dump)
    if expected is None or rep_engine == expected:
        return []
    return [
        f"DR report engine '{rep_engine}' mismatches topology backup.logical_dump "
        f"'{dump}' (expected '{expected}')"
    ]


def _check_role_engine_parity(topo: dict[str, Any], rep_engine: str) -> list[str]:
    db_roles = _collect_db_node_roles(topo)
    if not db_roles or rep_engine in db_roles:
        return []
    return [
        f"DR report engine '{rep_engine}' not present in topology database node "
        f"roles {sorted(db_roles)}"
    ]


def _check_topology_engine_parity(
    topo: dict[str, Any] | None, report_data: dict[str, Any] | None
) -> list[str]:
    if topo is None or report_data is None:
        return []
    rep_engine = str(report_data.get("engine") or "")
    return [
        *_check_dump_engine_parity(topo, rep_engine),
        *_check_role_engine_parity(topo, rep_engine),
    ]


def verify_dr_restore(
    topology_path: Path, opts: DrVerifyOptions | None = None
) -> dict[str, Any]:
    """Verify backup topology and dr_restore_report.json offline (REQ-036)."""
    eff = opts or DrVerifyOptions()
    now = eff.now_utc or datetime.now(UTC)
    blockers: list[str] = []
    client = "unknown"
    topo: dict[str, Any] | None = None
    try:
        topo = load_topology(topology_path)
        client = str(topo["client"])
    except TopologyValidationError as exc:
        blockers.append(f"Topology invalid: {exc}")
    rep_errs, report_data = _evaluate_report(eff, now)
    blockers.extend(rep_errs)
    blockers.extend(_check_topology_engine_parity(topo, report_data))
    verdict = "VERIFIED" if not blockers else "UNVERIFIED"
    return {
        "schema_version": "1.0.0",
        "client": client,
        "verdict": verdict,
        "max_age_hours": eff.max_age_hours,
        "max_rto_seconds": eff.max_rto_seconds,
        "blockers": blockers,
        "operator_drill_command": OPERATOR_DRILL_CMD,
        "report_summary": report_data,
        "evaluated_at_utc": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Verify DR backup restore offline",
        epilog=EXIT_CODES_HELP,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--topology", required=True)
    parser.add_argument("--report", default=None)
    parser.add_argument("--max-age-hours", type=int, default=168)
    parser.add_argument("--max-rto-seconds", type=float, default=300.0)
    parser.add_argument("--allow-stateless-na", action="store_true")
    add_dual_ux_flags(parser)
    return parser


def _maybe_stateless_na(args: argparse.Namespace) -> int | None:
    if not (args.allow_stateless_na and args.report is None):
        return None
    topo = load_topology(Path(args.topology))
    from engine.inspect_topology import is_topology_stateful

    if is_topology_stateful(topo):
        return None
    out = {"schema_version": "1.0.0", "client": topo["client"], "stateful": False}
    from engine._cli_ux import EXIT_NOT_APPLICABLE, CliOutcome

    outcome = CliOutcome(
        "NOT_APPLICABLE",
        EXIT_NOT_APPLICABLE,
        "OPS-DR-NA-001",
        "Topology is stateless; stateful PG17 DR drill is optional.",
    )
    env = build_envelope("engine.dr_restore", outcome, out)
    emit_dual_output(human_mode=args.human, envelope=env, raw_payload=out)
    return EXIT_NOT_APPLICABLE


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for offline DR restore verification."""
    args = _build_parser().parse_args(argv)
    try:
        na_code = _maybe_stateless_na(args)
        if na_code is not None:
            return na_code
    except (TopologyValidationError, OSError):
        pass
    opts = DrVerifyOptions(
        report_path=Path(args.report) if args.report else None,
        max_age_hours=args.max_age_hours,
        max_rto_seconds=args.max_rto_seconds,
    )
    out = verify_dr_restore(Path(args.topology), opts)
    outcome = outcome_for(
        out["verdict"] == "VERIFIED",
        "OPS-DR-000",
        (1, "OPS-DR-001", f"Run `{out['operator_drill_command']}` and re-verify."),
    )
    env = build_envelope("engine.dr_restore", outcome, out)
    emit_dual_output(human_mode=args.human, envelope=env, raw_payload=out)
    return outcome.exit_code


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
