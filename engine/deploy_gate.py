# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-003, REQ-004, REQ-019: Offline deployment gate evaluator emitting ops_deploy_verdict.json."""

from __future__ import annotations

import argparse
import json
import re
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
from engine.inspect_topology import (
    TopologyValidationError,
    is_topology_stateful,
    load_topology,
)

_APP_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
_DIGEST_RE = re.compile(r"^sha256:[a-f0-9]{64}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_ACCEPTED_QA11X_VERDICTS = frozenset({"APTO PARA MERGE", "CERTIFIED_CLEAN"})


@dataclass(frozen=True)
class DeployGateRequest:
    """Inputs for offline OPS-DEPLOY-GATE-01 evaluation."""

    topology_path: Path
    target_app: str
    image_digest: str
    rollback_digest: str | None = None
    attestation_path: Path | None = None
    fleet_lock_path: Path | None = None
    backup_verified: bool = True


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
    if not _DIGEST_RE.fullmatch(req.image_digest):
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


def _evaluate_qa11x_attestation(
    require_verdict: bool, att_path: Path | None, acc: _EvalAccumulator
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
    if att_path is None or not att_path.is_file():
        _record(
            acc, "QA11X_ATTESTATION", "FAILED", "Missing pr_verdict_attestation.json"
        )
        return {"required": True, "status": "FAILED", "manifest_sha256": None}
    return _validate_attestation_file(att_path, acc)


def _valid_manifest_or_none(data: Any) -> str | None:
    manifest = data.get("manifest_sha256") if isinstance(data, dict) else None
    if isinstance(manifest, str) and _HEX64_RE.fullmatch(manifest):
        return manifest
    return None


def _validate_attestation_file(att_path: Path, acc: _EvalAccumulator) -> dict[str, Any]:
    try:
        data = json.loads(att_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        _record(
            acc, "QA11X_ATTESTATION", "FAILED", f"Malformed attestation JSON: {exc}"
        )
        return {"required": True, "status": "FAILED", "manifest_sha256": None}
    err = _check_attestation_fields(data)
    valid_manifest = _valid_manifest_or_none(data)
    if err:
        _record(acc, "QA11X_ATTESTATION", "FAILED", err)
        return {"required": True, "status": "FAILED", "manifest_sha256": valid_manifest}
    _record(
        acc,
        "QA11X_ATTESTATION",
        "PASSED",
        f"QA-11X verdict '{data['verdict']}' verified",
    )
    return {"required": True, "status": "PASSED", "manifest_sha256": valid_manifest}


def _is_valid_manifest_field(manifest: Any) -> bool:
    if manifest is None:
        return True
    return isinstance(manifest, str) and bool(_HEX64_RE.fullmatch(manifest))


def _check_attestation_fields(data: Any) -> str | None:
    if not isinstance(data, dict):
        return "Attestation root must be a JSON object"
    if type(data.get("schema_version")) is not int or data.get("schema_version") != 1:
        return "schema_version must equal integer 1"
    if not _is_valid_manifest_field(data.get("manifest_sha256")):
        return "manifest_sha256 must be 64-hex string or null (R1)"
    return _check_attestation_verdict(data)


def _check_attestation_verdict(data: dict[str, Any]) -> str | None:
    breaker = data.get("breaker_health")
    gate = data.get("release_gate")
    checks: tuple[tuple[bool, str], ...] = (
        (
            data.get("verdict") not in _ACCEPTED_QA11X_VERDICTS,
            f"QA-11X verdict '{data.get('verdict')}' is not approved",
        ),
        (
            bool(data.get("blocking_reasons")),
            "QA-11X attestation reports non-empty blocking_reasons",
        ),
        (
            isinstance(breaker, dict) and breaker.get("blocked") is True,
            "QA-11X circuit breaker is blocked",
        ),
        (
            isinstance(gate, dict) and gate.get("decision") == "NO_GO",
            "QA-11X release_gate decision is NO_GO",
        ),
    )
    for failed, message in checks:
        if failed:
            return message
    return None


def _evaluate_fleet_lock(
    lock_path: Path | None, image_digest: str, acc: _EvalAccumulator
) -> dict[str, Any]:
    if lock_path is None:
        _record(acc, "FLEET_LOCK_PARITY", "SKIPPED", "No fleet.lock.json provided")
        return {"evaluated": False, "status": "SKIPPED"}
    if not lock_path.is_file():
        _record(
            acc,
            "FLEET_LOCK_PARITY",
            "FAILED",
            f"fleet.lock.json not found: {lock_path}",
        )
        return {"evaluated": True, "status": "FAILED"}
    return _validate_fleet_lock_file(lock_path, image_digest, acc)


def _is_fleet_v1_dict(data: Any) -> bool:
    return isinstance(data, dict) and data.get("schema_version") == "1.0"


def _validate_fleet_lock_file(
    lock_path: Path, image_digest: str, acc: _EvalAccumulator
) -> dict[str, Any]:
    try:
        data = json.loads(lock_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        _record(acc, "FLEET_LOCK_PARITY", "FAILED", f"Malformed fleet.lock.json: {exc}")
        return {"evaluated": True, "status": "FAILED"}
    if not _is_fleet_v1_dict(data):
        _record(
            acc,
            "FLEET_LOCK_PARITY",
            "FAILED",
            "fleet.lock.json schema_version must be '1.0' (R2)",
        )
        return {"evaluated": True, "status": "FAILED"}
    digests = _collect_fleet_digests(data)
    if not digests or image_digest not in digests:
        _record(
            acc,
            "FLEET_LOCK_PARITY",
            "FAILED",
            "image_digest not present in certified fleet.lock.json (fail-closed on empty/missing)",
        )
        return {"evaluated": True, "status": "FAILED"}
    _record(
        acc,
        "FLEET_LOCK_PARITY",
        "PASSED",
        "fleet.lock.json v1.0 digest parity verified",
    )
    return {"evaluated": True, "status": "PASSED"}


def _extract_digest_value(entry: Any) -> str | None:
    if isinstance(entry, str):
        return entry
    if isinstance(entry, dict) and isinstance(entry.get("digest"), str):
        return str(entry["digest"])
    return None


def _collect_fleet_digests(data: dict[str, Any]) -> set[str]:
    images = data.get("images")
    entries = (
        images
        if isinstance(images, list)
        else (list(images.values()) if isinstance(images, dict) else [])
    )
    return {d for item in entries if (d := _extract_digest_value(item)) is not None}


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
    elif _DIGEST_RE.fullmatch(rollback_digest):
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
    if rollback_digest is None or not _DIGEST_RE.fullmatch(rollback_digest):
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
    qa_meta = _evaluate_qa11x_attestation(require_qa, req.attestation_path, acc)
    fleet_meta = _evaluate_fleet_lock(req.fleet_lock_path, req.image_digest, acc)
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
    )
    parser.add_argument("--topology", required=True)
    parser.add_argument("--target-app", required=True)
    parser.add_argument("--image-digest", required=True)
    parser.add_argument("--rollback-digest", default=None)
    parser.add_argument("--attestation", default=None)
    parser.add_argument("--fleet-lock", default=None)
    parser.add_argument("--backup-unverified", action="store_true")
    parser.add_argument("--output", default=None)
    add_dual_ux_flags(parser)
    return parser.parse_args(argv)


def _opt_path(raw: str | None) -> Path | None:
    return Path(raw).resolve() if raw else None


def _emit_json_output(
    result: dict[str, Any], out_path: str | None, human_mode: bool = False
) -> None:
    if out_path:
        rendered = json.dumps(result, indent=2, sort_keys=True)
        Path(out_path).write_text(rendered + "\n", encoding="utf-8")
        return
    outcome = outcome_for(
        result["verdict"] == "GO",
        "OPS-GATE-000",
        (1, "OPS-DEPLOY-GATE-01", "Fix blockers in verdict before promoting."),
    )
    env = build_envelope("engine.deploy_gate", outcome, result)
    emit_dual_output(human_mode=human_mode, envelope=env, raw_payload=result)


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for offline deploy gate evaluation."""
    args = _parse_args(argv)
    req = DeployGateRequest(
        topology_path=Path(args.topology).resolve(),
        target_app=args.target_app,
        image_digest=args.image_digest,
        rollback_digest=args.rollback_digest,
        attestation_path=_opt_path(args.attestation),
        fleet_lock_path=_opt_path(args.fleet_lock),
        backup_verified=not args.backup_unverified,
    )
    try:
        result = evaluate_deploy_gate(req)
    except TopologyValidationError as exc:
        print(
            json.dumps(
                {
                    "verdict": "NO_GO",
                    "diagnostic_code": "OPS-DEPLOY-GATE-01",
                    "error": str(exc),
                    "remediation": "Validate client-topology against schemas/client-topology.schema.json.",
                }
            ),
            file=sys.stderr,
        )
        return 1
    _emit_json_output(result, args.output, human_mode=args.human)
    return 0 if result["verdict"] == "GO" else 1


if __name__ == "__main__":
    raise SystemExit(main())
