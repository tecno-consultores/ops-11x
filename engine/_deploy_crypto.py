# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""C-01: Pure-stdlib cryptographic verification for QA-11X attestations and fleet.lock.json."""

from __future__ import annotations

import hmac
from pathlib import Path
from typing import Any

from engine._deploy_sidecars import (
    DIGEST_RE,
    HEX64_RE,
    canonical_attestation_core,
    compute_attestation_hmac,
    compute_attestation_sha256,
    is_hex64,
    is_hmac_required,
    is_non_empty_str,
    is_valid_digest,
    read_strict_json_file,
    resolve_attestation_hmac_key,
    resolve_fleet_hmac_key,
    strict_json_loads,
    verify_attestation_hmac,
    verify_fleet_hmac_sidecar,
    verify_optional_cosign_bundle,
    verify_optional_sha256_sidecar,
)

APPROVED_QA11X_VERDICT = "APTO PARA MERGE"
CANONICAL_QA11X_VERDICTS = frozenset({"APTO PARA MERGE", "BLOQUEADO"})

__all__ = [
    "APPROVED_QA11X_VERDICT",
    "CANONICAL_QA11X_VERDICTS",
    "DIGEST_RE",
    "HEX64_RE",
    "canonical_attestation_core",
    "compute_attestation_hmac",
    "compute_attestation_sha256",
    "is_hmac_required",
    "read_strict_json_file",
    "resolve_attestation_hmac_key",
    "resolve_fleet_hmac_key",
    "strict_json_loads",
    "validate_attestation_fields",
    "validate_fleet_lock_data",
    "verify_attestation_hmac",
    "verify_attestation_sidecars",
    "verify_fleet_hmac_sidecar",
    "verify_fleet_lock_sidecars",
    "verify_optional_cosign_bundle",
    "verify_optional_sha256_sidecar",
]


def _is_valid_manifest_field(manifest: Any) -> bool:
    if manifest is None:
        return True
    return is_hex64(manifest)


def _is_schema_v1(data: dict[str, Any]) -> bool:
    raw_ver = data.get("schema_version")
    return type(raw_ver) is int and raw_ver == 1


def _check_verdict_enum(verdict: Any) -> str | None:
    if not isinstance(verdict, str) or verdict not in CANONICAL_QA11X_VERDICTS:
        return (
            f"Non-canonical QA-11X verdict {verdict!r}; "
            "expected 'APTO PARA MERGE' or 'BLOQUEADO'"
        )
    if verdict != APPROVED_QA11X_VERDICT:
        return f"QA-11X verdict {verdict!r} is not approved"
    return None


def _has_blocking_reasons(data: dict[str, Any]) -> bool:
    if "blocking_reasons" not in data:
        return False
    reasons = data["blocking_reasons"]
    return not isinstance(reasons, list) or len(reasons) > 0


def _is_breaker_blocked(data: dict[str, Any]) -> bool:
    if "breaker_health" not in data:
        return False
    breaker = data["breaker_health"]
    return not isinstance(breaker, dict) or breaker.get("blocked") is not False


def _is_release_gate_no_go(data: dict[str, Any]) -> bool:
    if "release_gate" not in data:
        return False
    gate = data["release_gate"]
    return not isinstance(gate, dict) or gate.get("decision") != "GO"


def _check_attestation_gates(data: dict[str, Any]) -> str | None:
    checks: tuple[tuple[bool, str], ...] = (
        (
            data.get("worktree_clean") is not True,
            "QA-11X attestation requires worktree_clean=true",
        ),
        (
            _has_blocking_reasons(data),
            "QA-11X attestation reports non-empty blocking_reasons",
        ),
        (_is_breaker_blocked(data), "QA-11X circuit breaker is blocked"),
        (_is_release_gate_no_go(data), "QA-11X release_gate decision is NO_GO"),
    )
    for failed, message in checks:
        if failed:
            return message
    return None


def _check_attestation_sha256(data: dict[str, Any]) -> str | None:
    stored = data.get("attestation_sha256")
    if not is_hex64(stored):
        return "attestation_sha256 missing or not a 64-hex lowercase digest"
    expected = compute_attestation_sha256(data)
    if not hmac.compare_digest(str(stored), expected):
        return "attestation_sha256 cryptographic digest mismatch"
    return None


def _check_attestation_policy_and_digest(data: dict[str, Any]) -> str | None:
    for err in (
        _check_verdict_enum(data.get("verdict")),
        _check_attestation_gates(data),
        _check_attestation_sha256(data),
    ):
        if err is not None:
            return err
    return None


def validate_attestation_fields(data: Any) -> str | None:
    """Validate canonical pr_verdict_attestation.json v1 fields and SHA-256 seal."""
    if not isinstance(data, dict):
        return "Attestation root must be a JSON object"
    if not _is_schema_v1(data):
        return "schema_version must equal integer 1"
    if not _is_valid_manifest_field(data.get("manifest_sha256")):
        return "manifest_sha256 must be 64-hex string or null (R1)"
    return _check_attestation_policy_and_digest(data)


def verify_attestation_sidecars(
    att_path: Path,
    raw_bytes: bytes,
    data: dict[str, Any],
    hmac_key: str | None,
) -> str | None:
    """Verify optional .sha256, HMAC (embedded/.hmac), and .cosign.bundle sidecars."""
    for err in (
        verify_optional_sha256_sidecar(att_path, raw_bytes),
        verify_attestation_hmac(att_path, raw_bytes, data, hmac_key),
        verify_optional_cosign_bundle(att_path, raw_bytes),
    ):
        if err is not None:
            return err
    return None


def _is_fleet_v1(data: Any) -> bool:
    return isinstance(data, dict) and data.get("schema_version") == "1.0"


def _has_bad_optional_manifest(data: dict[str, Any]) -> bool:
    return "manifest_sha256" in data and not is_valid_digest(
        data.get("manifest_sha256")
    )


def _has_bad_top_certified(data: dict[str, Any]) -> bool:
    return "certified" in data and data.get("certified") is not True


def _validate_fleet_root(data: Any) -> str | None:
    if not _is_fleet_v1(data):
        return "fleet.lock.json schema_version must be '1.0' (R2)"
    if _has_bad_optional_manifest(data):
        return "fleet.lock.json manifest_sha256 must match sha256:<64-hex>"
    if _has_bad_top_certified(data):
        return "fleet.lock.json certified flag must be true"
    return None


def _is_valid_fleet_entry(item: Any) -> bool:
    if not isinstance(item, dict):
        return False
    return all(
        (
            is_non_empty_str(item.get("id")),
            is_non_empty_str(item.get("repo")),
            is_valid_digest(item.get("digest")),
        )
    )


def _all_entries_valid(images: list[Any]) -> bool:
    return all(_is_valid_fleet_entry(item) for item in images)


def _find_matching_fleet_entries(images: list[Any], image_digest: str) -> list[Any]:
    return [item for item in images if item["digest"] == image_digest]


def _all_entries_certified(matches: list[Any]) -> bool:
    return all(item.get("certified") is True for item in matches)


def _validate_matched_fleet_entries(images: list[Any], image_digest: str) -> str | None:
    matches = _find_matching_fleet_entries(images, image_digest)
    if not matches:
        return "image_digest not present in certified fleet.lock.json (fail-closed)"
    if not _all_entries_certified(matches):
        return "Matched fleet.lock.json image must declare certified=true"
    return None


def _validate_fleet_images(images: Any, image_digest: str) -> str | None:
    if not isinstance(images, list) or not images:
        return "fleet.lock.json images must be a non-empty list (R2)"
    if not _all_entries_valid(images):
        return (
            "fleet.lock.json images entries must declare canonical id, repo, and digest"
        )
    return _validate_matched_fleet_entries(images, image_digest)


def validate_fleet_lock_data(data: Any, image_digest: str) -> str | None:
    """Validate canonical fleet.lock.json v1.0 schema and certified target digest."""
    root_err = _validate_fleet_root(data)
    if root_err is not None:
        return root_err
    return _validate_fleet_images(data.get("images"), image_digest)


def verify_fleet_lock_sidecars(
    lock_path: Path,
    raw_bytes: bytes,
    hmac_key: str | None,
    require_hmac: bool,
) -> str | None:
    """Verify optional .sha256, .hmac, and .cosign.bundle sidecars on fleet.lock.json."""
    for err in (
        verify_optional_sha256_sidecar(lock_path, raw_bytes),
        verify_fleet_hmac_sidecar(lock_path, raw_bytes, hmac_key, require_hmac),
        verify_optional_cosign_bundle(lock_path, raw_bytes),
    ):
        if err is not None:
            return err
    return None
