# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-053, REQ-054: Pure Python 3.15 stdlib Greenmask & staging SQL PII auditor (SEC-06 redacted)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from engine._sarif_rules import HardeningFinding
from engine._yaml_lite import YamlParseError, parse_structured_text

_SECRET_KEY_TOKENS = (
    "salt",
    "seed",
    "hmac",
    "password",
    "passwd",
    "secret",
    "passphrase",
    "api_key",
    "private_key",
    "access_key",
    "token",
)
_ENV_REF_RE = re.compile(r"^\$\{[A-Za-z_][A-Za-z0-9_]*\}$")
_SOPS_REF_RE = re.compile(r"^ENC\[AES256_GCM,[^\]]+\]$")
_DSN_PASS_URI_RE = re.compile(r"://[^/\s:@]+:([^/\s@]+)@")
_DSN_PASS_KV_RE = re.compile(
    r"(?i)(?:^|[\s?&])password\s*=\s*(?:'([^']*)'|\"([^\"]*)\"|([^\s&'\"]+))"
)
_YAML_KV_RE = re.compile(r"^\s*-?\s*([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.*)$")

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)\b")
_SAFE_EMAIL_EXACT = frozenset({"example.com", "example.org", "example.net"})
_SAFE_EMAIL_SUFFIXES = (
    ".example",
    ".invalid",
    ".test",
    ".localhost",
    ".example.com",
    ".example.org",
    ".example.net",
)
_SSN_RE = re.compile(r"(?<!\d)\d{3}([- ])\d{2}\1\d{4}(?!\d)")
_CARD_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?<!\d)\d{13,19}(?!\d)"),
    re.compile(r"(?<!\d)\d{4}([ -])\d{4}\1\d{4}\1\d{1,7}(?!\d)"),
    re.compile(r"(?<!\d)\d{4}([ -])\d{6}\1\d{5}(?!\d)"),
)


def is_greenmask_file(path: Path) -> bool:
    """Return True when path is a Greenmask YAML configuration file."""
    return path.suffix.lower() in (".yml", ".yaml") and "greenmask" in path.name.lower()


def is_staging_sql_file(path: Path) -> bool:
    """Return True when path is a SQL fixture subject to OPS-PII-002 scanning."""
    return path.suffix.lower() == ".sql"


def _is_safe_secret_ref(value: str) -> bool:
    trimmed = value.strip().strip("'\"")
    if not trimmed:
        return False
    return bool(_ENV_REF_RE.match(trimmed) or _SOPS_REF_RE.match(trimmed))


_METADATA_KEY_SUFFIXES = (
    "_column",
    "_col",
    "_field",
    "_length",
    "_len",
    "_size",
    "_type",
    "_name",
    "_mode",
)
_IP_DOMAIN_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def _is_secret_key_name(key: str) -> bool:
    lower = key.lower()
    if lower.endswith(_METADATA_KEY_SUFFIXES):
        return False
    return any(tok in lower for tok in _SECRET_KEY_TOKENS)


def _kv_match_secret(match: re.Match[str]) -> str:
    return next((g for g in match.groups() if g is not None), "")


def _has_cleartext_dsn_pass(value: str) -> bool:
    if _is_safe_secret_ref(value):
        return False
    uri_hit = any(
        not _is_safe_secret_ref(m.group(1)) for m in _DSN_PASS_URI_RE.finditer(value)
    )
    kv_hit = any(
        not _is_safe_secret_ref(_kv_match_secret(m))
        for m in _DSN_PASS_KV_RE.finditer(value)
    )
    return uri_hit or kv_hit


def _is_cleartext_secret_val(val: Any) -> bool:
    if isinstance(val, bool):
        return False
    if isinstance(val, (int, float)):
        return True
    return isinstance(val, str) and not _is_safe_secret_ref(val)


def _find_next_key_line(lines: list[str], key: str, used: set[int]) -> int:
    target = key.lower()
    for idx, line in enumerate(lines, start=1):
        match = _YAML_KV_RE.match(line)
        if match and match.group(1).lower() == target and idx not in used:
            used.add(idx)
            return idx
    return 1


def _find_next_substring_line(lines: list[str], needle: str, used: set[int]) -> int:
    for idx, line in enumerate(lines, start=1):
        if needle in line and idx not in used:
            used.add(idx)
            return idx
    return 1


def _make_pii001(uri: str, lineno: int) -> HardeningFinding:
    return HardeningFinding(
        rule_id="OPS-PII-001",
        severity="CRITICAL",
        uri=uri,
        start_line=lineno,
        message=(
            "Cleartext Greenmask seed/salt or database credential "
            "forbidden outside SOPS/env reference (SEC-06 redacted)."
        ),
    )


def _check_leaf_str(
    node: str,
    ctx: tuple[str, list[str], set[int]],
    findings: list[HardeningFinding],
) -> None:
    if _has_cleartext_dsn_pass(node):
        uri, lines, used = ctx
        findings.append(_make_pii001(uri, _find_next_substring_line(lines, node, used)))


def _walk_greenmask_node(
    node: Any,
    ctx: tuple[str, list[str], set[int]],
    findings: list[HardeningFinding],
) -> None:
    if isinstance(node, dict):
        _walk_greenmask_dict(node, ctx, findings)
    elif isinstance(node, list):
        for item in node:
            _walk_greenmask_node(item, ctx, findings)
    elif isinstance(node, str):
        _check_leaf_str(node, ctx, findings)


def _has_cleartext_secret_item(val: Any) -> bool:
    if isinstance(val, list):
        return any(_is_cleartext_secret_val(item) for item in val)
    return _is_cleartext_secret_val(val)


def _check_dict_entry(
    key: str,
    val: Any,
    ctx: tuple[str, list[str], set[int]],
    findings: list[HardeningFinding],
) -> bool:
    uri, lines, used = ctx
    if _is_secret_key_name(key) and _has_cleartext_secret_item(val):
        findings.append(_make_pii001(uri, _find_next_key_line(lines, key, used)))
        return True
    if isinstance(val, str) and _has_cleartext_dsn_pass(val):
        findings.append(_make_pii001(uri, _find_next_key_line(lines, key, used)))
        return True
    return False


def _walk_greenmask_dict(
    mapping: dict[str, Any],
    ctx: tuple[str, list[str], set[int]],
    findings: list[HardeningFinding],
) -> None:
    for raw_key, val in mapping.items():
        if not _check_dict_entry(str(raw_key), val, ctx, findings):
            _walk_greenmask_node(val, ctx, findings)


def audit_greenmask_config(uri: str, text: str) -> list[HardeningFinding]:
    """Audit greenmask.{yml,yaml} for cleartext seeds/salts or raw DSNs (OPS-PII-001)."""
    try:
        parsed = parse_structured_text(text)
    except YamlParseError:
        return [
            HardeningFinding(
                rule_id="OPS-PII-001",
                severity="HIGH",
                uri=uri,
                start_line=1,
                message=(
                    "Greenmask configuration could not be parsed safely; "
                    "fail-closed secret check triggered."
                ),
            )
        ]
    findings: list[HardeningFinding] = []
    _walk_greenmask_node(parsed, (uri, text.splitlines(), set()), findings)
    return findings


def _is_synthetic_email_domain(domain: str) -> bool:
    lower = domain.lower().rstrip(".")
    if _IP_DOMAIN_RE.fullmatch(lower):
        return True
    return lower in _SAFE_EMAIL_EXACT or lower.endswith(_SAFE_EMAIL_SUFFIXES)


def _has_real_email(line: str) -> bool:
    return any(
        not _is_synthetic_email_domain(match.group(1))
        for match in _EMAIL_RE.finditer(line)
    )


def _has_card_iin(digits: str) -> bool:
    if digits[0] in ("3", "4", "5", "6"):
        return True
    return digits.startswith("2") and 2221 <= int(digits[:4]) <= 2720


def _luhn_step(digit: int, should_double: bool) -> int:
    if not should_double:
        return digit
    doubled = digit * 2
    return doubled - 9 if doubled > 9 else doubled


def _passes_luhn(digits: str) -> bool:
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        total += _luhn_step(int(ch), idx % 2 == 1)
    return total % 10 == 0


def _is_valid_card_digits(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or len(set(digits)) == 1:
        return False
    return _has_card_iin(digits) and _passes_luhn(digits)


def _extract_digits(token: str) -> str:
    return "".join(ch for ch in token if ch.isdigit())


def _pattern_has_luhn_card(pattern: re.Pattern[str], line: str) -> bool:
    return any(
        _is_valid_card_digits(_extract_digits(m.group(0)))
        for m in pattern.finditer(line)
    )


def _has_luhn_card(line: str) -> bool:
    return any(_pattern_has_luhn_card(pat, line) for pat in _CARD_PATTERNS)


def _scan_sql_line(uri: str, lineno: int, line: str) -> list[HardeningFinding]:
    checks: tuple[tuple[bool, str], ...] = (
        (
            _has_real_email(line),
            "Potential unmasked email address detected in SQL fixture (SEC-06 redacted).",
        ),
        (
            bool(_SSN_RE.search(line)),
            "Potential unmasked SSN/national-ID pattern detected in SQL fixture (SEC-06 redacted).",
        ),
        (
            _has_luhn_card(line),
            "Potential unmasked payment card number detected in SQL fixture (SEC-06 redacted).",
        ),
    )
    return [
        HardeningFinding("OPS-PII-002", "HIGH", uri, lineno, msg)
        for triggered, msg in checks
        if triggered
    ]


def audit_staging_sql(uri: str, text: str) -> list[HardeningFinding]:
    """Scan SQL fixtures for unmasked PII without echoing raw PII (OPS-PII-002, SEC-06)."""
    findings: list[HardeningFinding] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if line.strip():
            findings.extend(_scan_sql_line(uri, lineno, line))
    return findings
