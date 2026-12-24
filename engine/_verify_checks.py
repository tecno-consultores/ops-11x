# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-101: Pure-stdlib post-deploy verification checks (containers, HTTP/TLS/OSHP, ports, backups)."""

from __future__ import annotations

import re
from typing import Any

_DIGEST_RE = re.compile(r"^sha256:[a-f0-9]{64}$")
_VALID_TLS = frozenset({"TLSv1.2", "TLSv1.3"})
_SENSITIVE_PORTS = frozenset({5432, 3306, 6379, 27017, 9200, 2375, 2376})
_WILDCARD_IPV4 = ".".join(("0", "0", "0", "0"))
_WILDCARD_HOSTS = frozenset({"", _WILDCARD_IPV4, "::", "*", "[::]"})
_BACKUP_PASS_STATUSES = frozenset({"VERIFIED", "COVERED", "PASS", "PASSED"})
_MIN_CERT_DAYS = 14


def is_valid_digest(value: Any) -> bool:
    """Return True when value is a strict sha256:<64-lowercase-hex> digest."""
    return isinstance(value, str) and bool(_DIGEST_RE.fullmatch(value))


def _is_zero_restarts(value: Any) -> bool:
    return type(value) is int and value == 0


def _container_field_errors(
    item: dict[str, Any], name: str, expected_digest: str
) -> list[str]:
    checks = (
        (
            item.get("status") == "running",
            f"OPS-VERIFY-CONTAINER: {name} status != running",
        ),
        (
            item.get("health") == "healthy",
            f"OPS-VERIFY-CONTAINER: {name} health != healthy",
        ),
        (
            _is_zero_restarts(item.get("restart_count")),
            f"OPS-VERIFY-CONTAINER: {name} restart_count != 0",
        ),
        (
            item.get("image_digest") == expected_digest,
            f"OPS-VERIFY-DIGEST: {name} digest mismatch",
        ),
    )
    return [msg for ok, msg in checks if not ok]


def _check_single_container(item: Any, expected_digest: str) -> list[str]:
    if not isinstance(item, dict):
        return ["OPS-VERIFY-CONTAINER: container entry must be a JSON object"]
    name = str(item.get("name") or "unknown")
    return _container_field_errors(item, name, expected_digest)


def check_containers(
    observed: dict[str, Any], expected_digest: str
) -> tuple[bool, list[str]]:
    """Verify running/healthy/0-restart containers, active digest, and retained N-1 rollback digest."""
    raw = observed.get("containers")
    if not isinstance(raw, list) or not raw:
        return False, ["OPS-VERIFY-CONTAINER: no observed containers reported"]
    errors: list[str] = []
    for item in raw:
        errors.extend(_check_single_container(item, expected_digest))
    rollback = observed.get("rollback_digest")
    if not is_valid_digest(rollback):
        errors.append("OPS-VERIFY-ROLLBACK: missing valid N-1 rollback_digest")
    return not errors, errors


def _normalize_headers(raw: Any) -> dict[str, str]:
    if not isinstance(raw, dict):
        return {}
    return {str(k).lower(): str(v).strip() for k, v in raw.items()}


def _has_frame_guard(headers: dict[str, str]) -> bool:
    if headers.get("x-frame-options"):
        return True
    return "frame-ancestors" in headers.get("content-security-policy", "").lower()


def _check_oshp_headers(headers: dict[str, str]) -> list[str]:
    errors: list[str] = []
    if not headers.get("strict-transport-security"):
        errors.append("OPS-VERIFY-OSHP: missing Strict-Transport-Security")
    if headers.get("x-content-type-options", "").lower() != "nosniff":
        errors.append("OPS-VERIFY-OSHP: missing X-Content-Type-Options: nosniff")
    if not _has_frame_guard(headers):
        errors.append("OPS-VERIFY-OSHP: missing X-Frame-Options or CSP frame-ancestors")
    return errors


def _check_tls_meta(http_obs: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if str(http_obs.get("tls_version") or "") not in _VALID_TLS:
        errors.append("OPS-VERIFY-TLS: TLS version below TLSv1.2")
    days = http_obs.get("cert_days_remaining")
    if type(days) is not int or days < _MIN_CERT_DAYS:
        errors.append("OPS-VERIFY-TLS: certificate < 14 days remaining or missing")
    return errors


def check_http_observation(http_obs: dict[str, Any]) -> tuple[bool, list[str]]:
    """Verify HTTP 200 status, TLS >= 1.2 with >= 14d validity, and required OWASP OSHP headers."""
    errors: list[str] = []
    if http_obs.get("status_code") != 200:
        errors.append(
            f"OPS-VERIFY-HTTP: status_code={http_obs.get('status_code')!r} != 200"
        )
    errors.extend(_check_tls_meta(http_obs))
    errors.extend(_check_oshp_headers(_normalize_headers(http_obs.get("headers"))))
    return not errors, errors


def _parse_port_string(raw: str) -> tuple[str, int] | None:
    text = raw.strip()
    if ":" not in text:
        return None
    host_part, port_part = text.rsplit(":", 1)
    if not port_part.isdigit():
        return None
    return host_part.strip(), int(port_part)


def _parse_port_entry(entry: Any) -> tuple[str, int] | None:
    if isinstance(entry, str):
        return _parse_port_string(entry)
    if isinstance(entry, dict) and type(entry.get("port")) is int:
        return str(entry.get("host") or "").strip(), int(entry["port"])
    return None


def _is_exposed_sensitive_port(entry: Any) -> str | None:
    parsed = _parse_port_entry(entry)
    if parsed is None:
        return None
    host, port = parsed
    if port in _SENSITIVE_PORTS and host in _WILDCARD_HOSTS:
        return f"OPS-VERIFY-PORT: sensitive port {port} bound publicly on {host or '*'}"
    return None


def check_listening_ports(observed: dict[str, Any]) -> tuple[bool, list[str]]:
    """Reject wildcard 0.0.0.0/:: binds on datastore or Docker daemon ports (OPS-ZERO-EXPOSURE-01)."""
    raw = observed.get("listening_ports", [])
    if not isinstance(raw, list):
        return False, ["OPS-VERIFY-PORT: listening_ports must be a list"]
    errors = [err for entry in raw if (err := _is_exposed_sensitive_port(entry))]
    return not errors, errors


def _is_pbs_evidence_valid(doc: dict[str, Any]) -> bool:
    cov = doc.get("pbs_backup_coverage")
    target = cov if isinstance(cov, dict) else doc
    if target.get("covered") is True:
        return True
    status = str(target.get("status") or "").upper()
    return target.get("engine") == "pbs" and status in _BACKUP_PASS_STATUSES


def _is_restic_evidence_valid(doc: dict[str, Any]) -> bool:
    status = str(doc.get("status") or "").upper()
    if status not in _BACKUP_PASS_STATUSES:
        return False
    has_engine = doc.get("engine") == "restic"
    has_sha = isinstance(doc.get("backup_sha256"), str) and bool(
        doc["backup_sha256"].strip()
    )
    return has_engine or has_sha


def check_backup_evidence(evidence: Any) -> tuple[bool, list[str]]:
    """Verify either PBS coverage receipt or Restic snapshot receipt is present and passing."""
    if not isinstance(evidence, dict):
        return False, ["OPS-VERIFY-BACKUP: missing PBS or Restic backup evidence"]
    if _is_pbs_evidence_valid(evidence) or _is_restic_evidence_valid(evidence):
        return True, []
    return False, ["OPS-VERIFY-BACKUP: backup policy evidence not verified/covered"]
