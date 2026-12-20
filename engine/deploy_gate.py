# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-003, REQ-004, REQ-019: Offline deployment gate evaluator emitting ops_deploy_verdict.json."""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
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
from engine._deploy_crypto import (
    DIGEST_RE,
    HEX64_RE,
    is_hmac_required,
    read_strict_json_file,
    resolve_attestation_hmac_key,
    resolve_fleet_hmac_key,
    validate_attestation_fields,
    validate_fleet_lock_data,
    verify_attestation_sidecars,
    verify_fleet_lock_sidecars,
)
from engine.inspect_topology import (
    TopologyValidationError,
    is_topology_stateful,
    load_topology,
)

_APP_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")


@dataclass(frozen=True)
class DeployGateRequest:
    """Inputs for offline OPS-DEPLOY-GATE-01 evaluation."""

    topology_path: Path
    target_app: str
    image_digest: str
    rollback_digest: str | None = None
    attestation_path: Path | None = None
    fleet_lock_path: Path | None = None
    backup_verified: bool = False
    hmac_key: str | None = None
    fleet_hmac_key: str | None = None


@dataclass
class _EvalAccumulator:
    checks: list[dict[str, str]]
    blockers: list[str]


def _record(acc: _EvalAccumulator, check_id: str, status: str, detail: str) -> None:
    acc.checks.append({"id": check_id, "status": status, "detail": detail})
    if status == "FAILED":
        acc.blockers.append(f"{check_id}: {detail}")


def _check_release_identifiers(req: DeployGateRequest, acc: _EvalAccumulator) -> None:
    if not _APP_SLUG_RE.fullmatch(req.target_app):
        _record(acc, "TARGET_APP_SLUG", "FAILED", "target_app must be a lowercase slug")
    else:
        _record(acc, "TARGET_APP_SLUG", "PASSED", f"Valid app slug '{req.target_app}'")
    if not DIGEST_RE.fullmatch(req.image_digest):
        _record(
            acc,
            "IMAGE_DIGEST_PINNED",
            "FAILED",
            "image_digest must match sha256:<64-hex>",
        )
    else:
        _record(
            acc,
            "IMAGE_DIGEST_PINNED",
            "PASSED",
            "Immutable @sha256 image digest verified",
        )


def _exists_file_or_symlink(path: Path) -> bool:
    return path.is_file() or path.is_symlink()


def _evaluate_qa11x_attestation(
    require_verdict: bool, req: DeployGateRequest, acc: _EvalAccumulator
) -> dict[str, Any]:
    if not require_verdict:
        _record(
            acc,
            "QA11X_ATTESTATION",
            "SKIPPED",
            "Standalone mode (require_qa11x_verdict=false)",
        )
        return {
            "required": False,
            "status": "SKIPPED_STANDALONE",
            "manifest_sha256": None,
        }
    att_path = req.attestation_path
    if att_path is None or not _exists_file_or_symlink(att_path):
        _record(
            acc, "QA11X_ATTESTATION", "FAILED", "Missing pr_verdict_attestation.json"
        )
        return {"required": True, "status": "FAILED", "manifest_sha256": None}
    return _validate_attestation_file(att_path, req.hmac_key, acc)


def _valid_manifest_or_none(data: Any) -> str | None:
    manifest = data.get("manifest_sha256") if isinstance(data, dict) else None
    if isinstance(manifest, str) and HEX64_RE.fullmatch(manifest):
        return manifest
    return None


def _check_attestation_payload_and_sidecars(
    att_path: Path,
    raw_bytes: bytes,
    data: Any,
    explicit_hmac_key: str | None,
) -> str | None:
    field_err = validate_attestation_fields(data)
    if field_err is not None:
        return field_err
    hmac_key = resolve_attestation_hmac_key(explicit_hmac_key)
    if hmac_key is None and is_hmac_required():
        return "OPS11X_REQUIRE_HMAC=1 requires an attestation HMAC key"
    return verify_attestation_sidecars(att_path, raw_bytes, data, hmac_key)


def _validate_attestation_file(
    att_path: Path, explicit_hmac_key: str | None, acc: _EvalAccumulator
) -> dict[str, Any]:
    try:
        raw_bytes, data = read_strict_json_file(att_path)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        _record(acc, "QA11X_ATTESTATION", "FAILED", f"Invalid attestation JSON: {exc}")
        return {"required": True, "status": "FAILED", "manifest_sha256": None}
    valid_manifest = _valid_manifest_or_none(data)
    err = _check_attestation_payload_and_sidecars(
        att_path, raw_bytes, data, explicit_hmac_key
    )
    if err is not None:
        _record(acc, "QA11X_ATTESTATION", "FAILED", err)
        return {"required": True, "status": "FAILED", "manifest_sha256": valid_manifest}
    _record(
        acc,
        "QA11X_ATTESTATION",
        "PASSED",
        f"QA-11X verdict '{data['verdict']}' and SHA-256 seal verified",
    )
    return {"required": True, "status": "PASSED", "manifest_sha256": valid_manifest}


def _evaluate_fleet_lock(
    req: DeployGateRequest, acc: _EvalAccumulator
) -> dict[str, Any]:
    lock_path = req.fleet_lock_path
    if lock_path is None:
        _record(acc, "FLEET_LOCK_PARITY", "SKIPPED", "No fleet.lock.json provided")
        return {"evaluated": False, "status": "SKIPPED"}
    if not _exists_file_or_symlink(lock_path):
        _record(
            acc,
            "FLEET_LOCK_PARITY",
            "FAILED",
            f"fleet.lock.json not found: {lock_path}",
        )
        return {"evaluated": True, "status": "FAILED"}
    return _validate_fleet_lock_file(lock_path, req, acc)


def _check_fleet_payload_and_sidecars(
    lock_path: Path,
    raw_bytes: bytes,
    data: Any,
    req: DeployGateRequest,
) -> str | None:
    data_err = validate_fleet_lock_data(data, req.image_digest)
    if data_err is not None:
        return data_err
    fleet_key, require_hmac = resolve_fleet_hmac_key(req.fleet_hmac_key, req.hmac_key)
    if is_hmac_required():
        if fleet_key is None:
            return "OPS11X_REQUIRE_HMAC=1 requires a fleet HMAC signing key"
        require_hmac = True
    return verify_fleet_lock_sidecars(lock_path, raw_bytes, fleet_key, require_hmac)


def _validate_fleet_lock_file(
    lock_path: Path, req: DeployGateRequest, acc: _EvalAccumulator
) -> dict[str, Any]:
    try:
        raw_bytes, data = read_strict_json_file(lock_path)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        _record(acc, "FLEET_LOCK_PARITY", "FAILED", f"Invalid fleet.lock.json: {exc}")
        return {"evaluated": True, "status": "FAILED"}
    err = _check_fleet_payload_and_sidecars(lock_path, raw_bytes, data, req)
    if err is not None:
        _record(acc, "FLEET_LOCK_PARITY", "FAILED", err)
        return {"evaluated": True, "status": "FAILED"}
    _record(
        acc,
        "FLEET_LOCK_PARITY",
        "PASSED",
        "fleet.lock.json v1.0 certified digest parity verified",
    )
    return {"evaluated": True, "status": "PASSED"}


def _evaluate_backup_and_rollback(
    topology: dict[str, Any],
    req: DeployGateRequest,
    stateful: bool,
    acc: _EvalAccumulator,
) -> None:
    if not stateful:
        _record(
            acc,
            "RESTIC_BACKUP_POLICY",
            "SKIPPED",
            "Stateless workload; Restic dump optional",
        )
        _check_optional_rollback(req.rollback_digest, acc)
        return
    backup = topology["backup"]
    has_logical_dump = backup.get("logical_dump") in ("pg_dump", "mysqldump")
    if backup.get("engine") == "restic" and has_logical_dump and req.backup_verified:
        _record(
            acc,
            "RESTIC_BACKUP_POLICY",
            "PASSED",
            "Encrypted Restic backup + logical dump verified",
        )
    else:
        _record(
            acc,
            "RESTIC_BACKUP_POLICY",
            "FAILED",
            "OPS-BACKUP-BEFORE-MUTATE-01 requires verified Restic backup + logical dump",
        )
    _check_stateful_rollback(req.rollback_digest, req.image_digest, acc)


def _check_optional_rollback(
    rollback_digest: str | None, acc: _EvalAccumulator
) -> None:
    if rollback_digest is None:
        _record(
            acc,
            "ROLLBACK_N_MINUS_1",
            "SKIPPED",
            "Stateless release without prior N-1 digest",
        )
    elif DIGEST_RE.fullmatch(rollback_digest):
        _record(
            acc,
            "ROLLBACK_N_MINUS_1",
            "PASSED",
            "Retained N-1 @sha256 rollback digest valid",
        )
    else:
        _record(
            acc,
            "ROLLBACK_N_MINUS_1",
            "FAILED",
            "rollback_digest must match sha256:<64-hex>",
        )


def _check_stateful_rollback(
    rollback_digest: str | None, image_digest: str, acc: _EvalAccumulator
) -> None:
    if rollback_digest is None or not DIGEST_RE.fullmatch(rollback_digest):
        _record(
            acc,
            "ROLLBACK_N_MINUS_1",
            "FAILED",
            "Stateful deploy requires retained N-1 sha256 rollback_digest",
        )
        return
    if rollback_digest == image_digest:
        _record(
            acc,
            "ROLLBACK_N_MINUS_1",
            "FAILED",
            "rollback_digest must differ from target image_digest",
        )
        return
    _record(
        acc,
        "ROLLBACK_N_MINUS_1",
        "PASSED",
        "Retained N-1 @sha256 rollback digest verified (<15s switchover)",
    )


def evaluate_deploy_gate(req: DeployGateRequest) -> dict[str, Any]:
    """Evaluate offline deployment gate and emit ops_deploy_verdict.json v1.0.0."""
    acc = _EvalAccumulator(checks=[], blockers=[])
    topology = load_topology(req.topology_path)
    _record(
        acc,
        "TOPOLOGY_SCHEMA",
        "PASSED",
        f"Topology validated for provider '{topology['provider']}'",
    )
    _check_release_identifiers(req, acc)
    stateful = is_topology_stateful(topology)
    require_qa = bool(topology["artifact_delivery"]["require_qa11x_verdict"])
    qa_meta = _evaluate_qa11x_attestation(require_qa, req, acc)
    fleet_meta = _evaluate_fleet_lock(req, acc)
    _evaluate_backup_and_rollback(topology, req, stateful, acc)
    verdict = "GO" if not acc.blockers else "NO_GO"
    return {
        "schema_version": "1.0.0",
        "verdict": verdict,
        "target_app": req.target_app,
        "environment": topology["environment"],
        "provider": topology["provider"],
        "stateful": stateful,
        "image_digest": req.image_digest,
        "rollback_digest": req.rollback_digest,
        "qa11x_attestation": qa_meta,
        "fleet_lock": fleet_meta,
        "checks": acc.checks,
        "blockers": acc.blockers,
        "generated_at_utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Evaluate ops-11x deployment gate (read-only).",
        epilog=EXIT_CODES_HELP,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,
    )
    parser.add_argument("--topology", required=True)
    parser.add_argument("--target-app", required=True)
    parser.add_argument("--image-digest", required=True)
    parser.add_argument("--rollback-digest", default=None)
    parser.add_argument("--attestation", default=None)
    parser.add_argument("--fleet-lock", default=None)
    parser.add_argument("--hmac-key-file", default=None)
    parser.add_argument("--fleet-hmac-key-file", default=None)
    parser.add_argument("--backup-verified", action="store_true")
    parser.add_argument("--output", default=None)
    add_dual_ux_flags(parser)
    return parser.parse_args(argv)


def _is_unsafe_key_raw_path(raw_path: str) -> bool:
    return "\x00" in raw_path or ".." in Path(raw_path).parts


def _validate_secret_key_path(raw_path: str) -> Path:
    if _is_unsafe_key_raw_path(raw_path):
        raise ValueError(f"SEC-PATH-01 unsafe key file path: {raw_path}")
    key_path = Path(raw_path)
    if key_path.is_symlink() or not key_path.is_file():
        raise ValueError(
            f"SEC-PATH-01 key file must be a regular non-symlink file: {raw_path}"
        )
    if stat.S_IMODE(key_path.stat().st_mode) & 0o077:
        raise ValueError(f"Key file permissions must be 0600 or stricter: {raw_path}")
    return key_path


def read_secret_key_file(raw_path: str | None) -> str | None:
    if not raw_path:
        return None
    key_path = _validate_secret_key_path(raw_path)
    secret = key_path.read_text(encoding="utf-8").strip()
    if not secret:
        raise ValueError(f"Key file is empty: {raw_path}")
    return secret


def _validate_safe_output_path(raw_output: str) -> Path:
    cleaned = raw_output.strip()
    if not cleaned or "\x00" in cleaned:
        raise ValueError("SEC-PATH-01 empty or NUL output path rejected")
    out_path = Path(cleaned)
    if ".." in out_path.parts:
        raise ValueError(f"SEC-PATH-01 path traversal rejected: {raw_output}")
    if out_path.is_symlink():
        raise ValueError(f"SEC-PATH-01 symlink output rejected: {out_path.name}")
    return out_path


def _opt_path(raw: str | None) -> Path | None:
    return Path(raw).resolve() if raw else None


def _emit_json_output(
    result: dict[str, Any], out_path: str | None, human_mode: bool = False
) -> None:
    if out_path:
        target = _validate_safe_output_path(out_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        rendered = json.dumps(result, indent=2, sort_keys=True) + "\n"
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW
        fd = os.open(target, flags, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(rendered)
        return
    outcome = outcome_for(
        result["verdict"] == "GO",
        "OPS-GATE-000",
        (1, "OPS-DEPLOY-GATE-01", "Fix blockers in verdict before promoting."),
    )
    env = build_envelope("engine.deploy_gate", outcome, result)
    emit_dual_output(human_mode=human_mode, envelope=env, raw_payload=result)


def _emit_cli_error(exc: Exception) -> int:
    print(
        json.dumps(
            {
                "verdict": "NO_GO",
                "diagnostic_code": "OPS-DEPLOY-GATE-01",
                "error": str(exc),
                "remediation": "Validate inputs, key file permissions (0600), and output path.",
            }
        ),
        file=sys.stderr,
    )
    return 1


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for offline deploy gate evaluation."""
    args = _parse_args(argv)
    try:
        req = DeployGateRequest(
            topology_path=Path(args.topology).resolve(),
            target_app=args.target_app,
            image_digest=args.image_digest,
            rollback_digest=args.rollback_digest,
            attestation_path=_opt_path(args.attestation),
            fleet_lock_path=_opt_path(args.fleet_lock),
            backup_verified=bool(args.backup_verified),
            hmac_key=read_secret_key_file(args.hmac_key_file),
            fleet_hmac_key=read_secret_key_file(args.fleet_hmac_key_file),
        )
        result = evaluate_deploy_gate(req)
        _emit_json_output(result, args.output, human_mode=args.human)
    except (TopologyValidationError, ValueError, OSError) as exc:
        return _emit_cli_error(exc)
    return 0 if result["verdict"] == "GO" else 1


if __name__ == "__main__":
    raise SystemExit(main())
