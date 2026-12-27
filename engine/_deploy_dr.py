# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-082 & SEC-PATH-01: DR receipt validation and safe secret/output path helpers."""

from __future__ import annotations

import stat
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from engine._deploy_crypto import HEX64_RE, read_strict_json_file

_DR_RECEIPT_MAX_AGE_S = 24 * 60 * 60


def exists_file_or_symlink(path: Path) -> bool:
    """Return True when path is an existing regular file or symlink."""
    return path.is_file() or path.is_symlink()


def _has_iso_datetime_sep(text: str) -> bool:
    return "T" in text or " " in text


def _try_parse_iso_aware(cleaned: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def _parse_receipt_utc(raw_ts: Any) -> datetime | None:
    if not isinstance(raw_ts, str):
        return None
    cleaned = raw_ts.strip()
    if not cleaned or not _has_iso_datetime_sep(cleaned):
        return None
    return _try_parse_iso_aware(cleaned)


def _validate_dr_receipt_timestamp(data: dict[str, Any]) -> str | None:
    ts = _parse_receipt_utc(data.get("generated_at_utc") or data.get("verified_at_utc"))
    if ts is None:
        return "DR receipt missing valid ISO-8601 UTC timestamp"
    age = (datetime.now(UTC) - ts).total_seconds()
    if age < -300 or age > _DR_RECEIPT_MAX_AGE_S:
        return "DR receipt timestamp is stale (>24h) or in the future"
    return None


def _validate_dr_receipt_digest(data: dict[str, Any]) -> str | None:
    digest = (
        data.get("backup_sha256")
        or data.get("snapshot_sha256")
        or data.get("dump_sha256")
    )
    if not isinstance(digest, str) or not HEX64_RE.fullmatch(digest):
        return "DR receipt missing valid 64-hex backup_sha256/snapshot_sha256"
    return _validate_dr_receipt_timestamp(data)


def _validate_dr_receipt_fields(data: Any) -> str | None:
    if not isinstance(data, dict):
        return "DR receipt must be a JSON object"
    if data.get("dry_run") is True:
        return "DR receipt marked dry_run=true cannot authorize stateful deploy"
    if data.get("status") != "PASSED":
        return f"DR receipt status must be 'PASSED' (got {data.get('status')!r})"
    return _validate_dr_receipt_digest(data)


def validate_dr_receipt(receipt_path: Path | None) -> str | None:
    """Verify a fresh, PASSED DR/Restic JSON receipt fail-closed."""
    if receipt_path is None or not exists_file_or_symlink(receipt_path):
        return (
            "Stateful deploy requires a verifiable DR/Restic receipt (--dr-receipt); "
            "bare backup_verified=true is rejected fail-closed"
        )
    try:
        _, data = read_strict_json_file(receipt_path)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        return f"Invalid DR receipt JSON: {exc}"
    return _validate_dr_receipt_fields(data)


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
    """Read an HMAC secret key file enforcing regular non-symlink file and mode <= 0600."""
    if not raw_path:
        return None
    key_path = _validate_secret_key_path(raw_path)
    secret = key_path.read_text(encoding="utf-8").strip()
    if not secret:
        raise ValueError(f"Key file is empty: {raw_path}")
    return secret


def _assert_no_symlink_ancestors(target: Path) -> None:
    probe = Path(target.anchor) if target.is_absolute() else Path(".")
    for part in target.parts[1:] if target.is_absolute() else target.parts:
        probe = probe / part
        if probe.is_symlink():
            raise ValueError(f"SEC-PATH-01 symlink in path rejected: {part}")


def validate_safe_output_path(raw_output: str) -> Path:
    """Validate an output path against traversal, NUL bytes, and ancestor symlinks."""
    cleaned = raw_output.strip()
    if not cleaned or "\x00" in cleaned:
        raise ValueError("SEC-PATH-01 empty or NUL output path rejected")
    out_path = Path(cleaned)
    if ".." in out_path.parts:
        raise ValueError(f"SEC-PATH-01 path traversal rejected: {raw_output}")
    _assert_no_symlink_ancestors(out_path)
    return out_path
