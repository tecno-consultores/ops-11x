# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-101: Pure-stdlib post-deploy verification checks (containers, HTTP/TLS/OSHP, ports, backups)."""

from __future__ import annotations

import ipaddress
import re
from datetime import UTC, datetime, timedelta
from typing import Any

_DIGEST_RE = re.compile(r"^sha256:[a-f0-9]{64}$")
_HEX64_RE = re.compile(r"^[a-f0-9]{64}$")
_HSTS_MAX_AGE_RE = re.compile(r'(?i)(?:^|;\s*)max-age\s*=\s*"?([0-9]+)"?(?:\s*;|$)')
_VALID_XFO = frozenset({"DENY", "SAMEORIGIN"})
_TIMESTAMP_KEYS = (
    "verified_at_utc",
    "timestamp_utc",
    "created_at_utc",
    "generated_at_utc",
)
_VALID_TLS = frozenset({"TLSv1.2", "TLSv1.3"})
_VALID_HTTP_STATUSES = frozenset({200, 204})
_SENSITIVE_PORTS = frozenset({5432, 3306, 6379, 27017, 9200, 2375, 2376})
_WILDCARD_IPV4 = ".".join(("0", "0", "0", "0"))
_WILDCARD_HOSTS = frozenset({"", _WILDCARD_IPV4, "::", "*", "[::]"})
_INTERNAL_BIND_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)
_BACKUP_PASS_STATUSES = frozenset({"VERIFIED", "COVERED", "PASS", "PASSED"})
_MIN_CERT_DAYS = 14
_DEFAULT_MAX_BACKUP_AGE_HOURS = 168


def is_valid_digest(value: Any) -> bool:
    """Return True when value is a strict sha256:<64-lowercase-hex> digest."""
    return isinstance(value, str) and bool(_DIGEST_RE.fullmatch(value))


def _is_zero_restarts(value: Any) -> bool:
    return type(value) is int and value == 0


def _container_runtime_errors(item: dict[str, Any], name: str) -> list[str]:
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
    )
    return [msg for ok, msg in checks if not ok]


def _matches_app_affix(name: str, app: str) -> bool:
    return name.startswith((f"{app}-", f"{app}_")) or name.endswith(
        (f"-{app}", f"_{app}")
    )


def _matches_target_app(item: dict[str, Any], app: str | None) -> bool:
    if not app:
        return True
    name = str(item.get("name") or "")
    if app in (name, str(item.get("service") or "")):
        return True
    return _matches_app_affix(name, app)


def _check_single_container(
    item: Any, expected_digest: str, check_digest: bool
) -> list[str]:
    if not isinstance(item, dict):
        return ["OPS-VERIFY-CONTAINER: container entry must be a JSON object"]
    name = str(item.get("name") or "unknown")
    errs = _container_runtime_errors(item, name)
    if check_digest and item.get("image_digest") != expected_digest:
        errs.append(f"OPS-VERIFY-DIGEST: {name} digest mismatch")
    return errs


def _check_rollback_digest(observed: dict[str, Any], stateful: bool) -> list[str]:
    rollback = observed.get("rollback_digest")
    if rollback is None and not stateful:
        return []
    if not is_valid_digest(rollback):
        return ["OPS-VERIFY-ROLLBACK: missing valid N-1 rollback_digest"]
    return []


def _is_target_container(item: Any, multi: bool, app: str | None) -> bool:
    return (not multi) or (isinstance(item, dict) and _matches_target_app(item, app))


def _eval_container_list(
    raw: list[Any], expected_digest: str, app: str | None
) -> list[str]:
    multi = len(raw) > 1 and app is not None
    matched = 0
    errors: list[str] = []
    for item in raw:
        is_target = _is_target_container(item, multi, app)
        matched += int(is_target)
        errors.extend(_check_single_container(item, expected_digest, is_target))
    if multi and matched == 0:
        errors.append(
            f"OPS-VERIFY-DIGEST: no observed container matched target app '{app}'"
        )
    return errors


def check_containers(
    observed: dict[str, Any],
    expected_digest: str,
    *,
    app: str | None = None,
    stateful: bool = True,
) -> tuple[bool, list[str]]:
    """Verify running/healthy/0-restart containers, active app digest, and N-1 rollback digest."""
    raw = observed.get("containers")
    if not isinstance(raw, list) or not raw:
        return False, ["OPS-VERIFY-CONTAINER: no observed containers reported"]
    errors = [
        *_eval_container_list(raw, expected_digest, app),
        *_check_rollback_digest(observed, stateful),
    ]
    return not errors, errors


def _normalize_headers(raw: Any) -> dict[str, str]:
    if not isinstance(raw, dict):
        return {}
    return {str(k).lower(): str(v).strip() for k, v in raw.items()}


def _has_valid_hsts(raw_hsts: str) -> bool:
    match = _HSTS_MAX_AGE_RE.search(raw_hsts)
    return match is not None and int(match.group(1)) > 0


def _has_frame_guard(headers: dict[str, str]) -> bool:
    if headers.get("x-frame-options", "").upper() in _VALID_XFO:
        return True
    return "frame-ancestors" in headers.get("content-security-policy", "").lower()


def _check_oshp_headers(headers: dict[str, str]) -> list[str]:
    errors: list[str] = []
    if not _has_valid_hsts(headers.get("strict-transport-security", "")):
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
    """Verify HTTP 200/204 status, TLS >= 1.2 with >= 14d validity, and required OWASP OSHP headers."""
    errors: list[str] = []
    code = http_obs.get("status_code")
    if type(code) is not int or code not in _VALID_HTTP_STATUSES:
        errors.append(f"OPS-VERIFY-HTTP: status_code={code!r} not in (200, 204)")
    errors.extend(_check_tls_meta(http_obs))
    errors.extend(_check_oshp_headers(_normalize_headers(http_obs.get("headers"))))
    return not errors, errors


def _is_ascii_digits(text: str) -> bool:
    return text.isascii() and text.isdigit()


def _parse_port_string(raw: str) -> tuple[str, int] | None:
    text = raw.strip().split("/", 1)[0]
    if ":" not in text:
        return None
    host_part, port_part = text.rsplit(":", 1)
    if not _is_ascii_digits(port_part):
        return None
    return host_part.strip(), int(port_part)


def _parse_int_port(raw_port: Any) -> int | None:
    if type(raw_port) is int:
        return raw_port
    if isinstance(raw_port, str):
        token = raw_port.strip().split("/", 1)[0].strip()
        if _is_ascii_digits(token):
            return int(token)
    return None


def _parse_port_entry(entry: Any) -> tuple[str, int] | None:
    if isinstance(entry, str):
        return _parse_port_string(entry)
    if not isinstance(entry, dict):
        return None
    port = _parse_int_port(entry.get("port"))
    return (str(entry.get("host") or "").strip(), port) if port is not None else None


def _strip_ipv6_brackets(host: str) -> str:
    return host[1:-1] if host.startswith("[") and host.endswith("]") else host


def _is_internal_bind_addr(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if addr.is_loopback:
        return True
    return any(
        addr.version == net.version and addr in net for net in _INTERNAL_BIND_NETS
    )


def _is_public_bind_host(host: str) -> bool:
    if host in _WILDCARD_HOSTS:
        return True
    try:
        addr = ipaddress.ip_address(_strip_ipv6_brackets(host))
    except ValueError:
        return False
    return not _is_internal_bind_addr(addr)


def _is_exposed_sensitive_port(entry: Any) -> str | None:
    parsed = _parse_port_entry(entry)
    if parsed is None:
        return f"OPS-VERIFY-PORT: unparseable listening_ports entry {entry!r}"
    host, port = parsed
    if port in _SENSITIVE_PORTS and _is_public_bind_host(host):
        return f"OPS-VERIFY-PORT: sensitive port {port} bound publicly on {host or '*'}"
    return None


def check_listening_ports(observed: dict[str, Any]) -> tuple[bool, list[str]]:
    """Reject wildcard 0.0.0.0/:: binds on datastore or Docker daemon ports (OPS-ZERO-EXPOSURE-01)."""
    raw = observed.get("listening_ports", [])
    if not isinstance(raw, list):
        return False, ["OPS-VERIFY-PORT: listening_ports must be a list"]
    errors = [err for entry in raw if (err := _is_exposed_sensitive_port(entry))]
    return not errors, errors


def _is_valid_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX64_RE.fullmatch(value.strip()))


def _parse_utc_iso(raw: Any) -> datetime | None:
    if not isinstance(raw, str):
        return None
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.astimezone(UTC) if parsed.tzinfo is not None else None


def _extract_timestamp(doc: dict[str, Any]) -> Any:
    for key in _TIMESTAMP_KEYS:
        if key in doc and doc[key] is not None:
            return doc[key]
    return None


def _is_fresh_timestamp(
    doc: dict[str, Any], max_age_hours: int, *, require_present: bool = False
) -> bool:
    raw = _extract_timestamp(doc)
    if raw is None:
        return not require_present
    parsed = _parse_utc_iso(raw)
    if parsed is None:
        return False
    age = datetime.now(UTC) - parsed
    return timedelta(minutes=-5) <= age <= timedelta(hours=max_age_hours)


def _is_pbs_evidence_valid(doc: dict[str, Any]) -> bool:
    cov = doc.get("pbs_backup_coverage")
    target = cov if isinstance(cov, dict) else doc
    if target.get("covered") is True:
        return True
    status = str(target.get("status") or "").upper()
    return target.get("engine") == "pbs" and status in _BACKUP_PASS_STATUSES


def _has_valid_backup_hash(doc: dict[str, Any]) -> bool:
    for key in ("backup_sha256", "snapshot_sha256", "dump_sha256"):
        if key in doc:
            return _is_valid_hex64(doc[key])
    return False


def _is_restic_evidence_valid(doc: dict[str, Any]) -> bool:
    status = str(doc.get("status") or "").upper()
    if status not in _BACKUP_PASS_STATUSES:
        return False
    return _has_valid_backup_hash(doc)


def _backup_policy_error(evidence: dict[str, Any], max_age_hours: int) -> str | None:
    if evidence.get("dry_run") is True:
        return "OPS-VERIFY-BACKUP: dry_run backup receipt cannot certify production"
    require_ts = evidence.get("engine") == "restic"
    if not _is_fresh_timestamp(evidence, max_age_hours, require_present=require_ts):
        return "OPS-VERIFY-BACKUP: backup receipt timestamp invalid or stale"
    if _is_pbs_evidence_valid(evidence) or _is_restic_evidence_valid(evidence):
        return None
    return "OPS-VERIFY-BACKUP: backup policy evidence not verified/covered"


def check_backup_evidence(
    evidence: Any, *, max_age_hours: int = _DEFAULT_MAX_BACKUP_AGE_HOURS
) -> tuple[bool, list[str]]:
    """Verify either PBS coverage receipt or non-dry-run fresh Restic snapshot receipt."""
    if not isinstance(evidence, dict):
        return False, ["OPS-VERIFY-BACKUP: missing PBS or Restic backup evidence"]
    err = _backup_policy_error(evidence, max_age_hours)
    return (True, []) if err is None else (False, [err])
