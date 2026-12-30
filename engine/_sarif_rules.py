# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-018: Static infrastructure hardening rule definitions and SEC-06 redaction helpers."""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Any

FORBIDDEN_SEC06_KEYS = frozenset({"snippet", "contextRegion", "contents", "rendered"})
SEVERITY_TO_LEVEL: dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}
SEVERITY_TO_SCORE: dict[str, str] = {
    "CRITICAL": "9.5",
    "HIGH": "7.5",
    "MEDIUM": "5.0",
    "LOW": "2.0",
}

_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{12,}\b"),
    re.compile(r"\b(?:glpat|glft|xox[baprs])-[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"\bpypi-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bAGE-SECRET-KEY-1[0-9A-Z]{20,}\b"),
    re.compile(r"\bglrt-[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    re.compile(r"\b(?:npm|hf)_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(
        r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|rediss?|mongodb(?:\+srv)?|amqps?)"
        r"://[^/\s:@\"'${}]+:[^/\s@\"'${}]+@"
    ),
    re.compile(
        r"(?i)\b(password|passwd|db_pass|secret|api_key|private_key|access_key|"
        r"client_secret|passphrase|salt|token)\s*[:=]\s*"
        r"(?!['\"]?(?:\$\{?|[A-Z0-9_]+_TOKEN\b|/run/secrets/|/etc/ops-11x/secrets/|ENC\[))"
        r"(?:'[^']{8,}'|\"[^\"]{8,}\"|[^\s'\"]{8,})"
    ),
)
_SOPS_ENC_VALUE_RE = re.compile(r"ENC\[AES256_GCM,[^\]]*\]")
_PURE_VAR_IMG_RE = re.compile(
    r"^\$\{[A-Za-z_][A-Za-z0-9_]*(?::\?[^}]*)?\}"
    r"(?:@\$\{[A-Za-z_][A-Za-z0-9_]*(?::\?[^}]*)?\})?$"
)
_LATEST_IMG_RE = re.compile(r"^\s*image\s*:\s*['\"]?([^'\"#\s]+)['\"]?")
_DOCKERFILE_FROM_RE = re.compile(
    r"(?i)^\s*FROM\s+(?:--platform=\S+\s+)?([^\s]+)(?:\s+AS\s+([^\s]+))?"
)
_SHA256_PIN_RE = re.compile(r"@sha256:(?:([a-f0-9]{64})|\{\{[^}]+\}\})$")
_SYNTHETIC_HEX_RUN_RE = re.compile(
    r"(?:^0{8,}|([0-9a-f])\1{7,}|01234567|4b5c6d7e8f9a|deadbeef|cafebabe)"
)
_DB_EXPOSURE_RE = re.compile(
    r"(?:['\"]?(?:0\.0\.0\.0|\[::\]|::|\d{1,3}(?:\.\d{1,3}){3}):"
    r"(?:(5432|6379|3306|27017|9200|2375|2376)\b|\d+:(5432|6379|3306|27017|9200|2375|2376)\b)"
    r"|^\s*-\s*['\"]?(5432|6379|3306|27017|9200|2375|2376):\d+['\"]?\s*$)"
)
_BARE_DB_PORT_RE = re.compile(
    r"^\s*-\s*['\"]?(5432|6379|3306|27017|9200|2375|2376)['\"]?\s*$"
)
_LOOPBACK_PREFIX_RE = re.compile(r"(?:127\.0\.0\.1|\[::1\]|localhost):")
_PRIVILEGED_RE = re.compile(r"^\s*privileged\s*:\s*true\b", re.IGNORECASE)
_DOCKER_SOCK_RE = re.compile(
    r"(?:(?:/var)?/run/+docker\.sock|['\"]?/var/run:/var/run|['\"]?/run:/run)"
)
_SHELL_EXEC_RE = re.compile(r'(?i)(executor\s*=\s*"shell"|executor\s*:\s*shell\b)')


@dataclass(frozen=True)
class HardeningFinding:
    """Normalized internal finding emitted prior to SARIF 2.1.0 serialization."""

    rule_id: str
    severity: str
    uri: str
    start_line: int
    message: str


def normalize_severity(raw: str) -> str:
    """Normalize severity to the 4-level QA-11X profile (CRITICAL|HIGH|MEDIUM|LOW, INFO->LOW)."""
    upper = raw.strip().upper()
    if upper == "INFO":
        return "LOW"
    if upper in SEVERITY_TO_LEVEL:
        return upper
    return "MEDIUM"


def redact_sec06_text(text: str) -> str:
    """Redact potential secret material from diagnostic messages (SEC-06)."""
    redacted = text
    for pat in _SECRET_PATTERNS:
        redacted = pat.sub("[REDACTED_SEC06]", redacted)
    return redacted


def _strip_sec06_dict(mapping: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in mapping.items():
        if key not in FORBIDDEN_SEC06_KEYS:
            out[key] = strip_sec06_keys(val)
    return out


def strip_sec06_keys(payload: Any) -> Any:
    """Recursively remove forbidden SEC-06 source-code keys from SARIF structures."""
    if isinstance(payload, dict):
        return _strip_sec06_dict(payload)
    if isinstance(payload, list):
        return [strip_sec06_keys(item) for item in payload]
    return payload


def primary_location_line_hash(rule_id: str, uri: str, start_line: int) -> str:
    """Compute canonical QA-11X R6 partialFingerprints.primaryLocationLineHash."""
    token = f"{rule_id}|{uri}|{start_line}".encode()
    return hashlib.sha256(token).hexdigest()


def _is_env_secret_file(uri: str) -> bool:
    name = uri.rsplit("/", 1)[-1]
    return name == ".env" or (
        name.startswith(".env.") and not name.endswith(".example")
    )


def _is_seq_same_indent(
    indent: int, scope_indent: int, stripped: str, allow_same_indent_seq: bool
) -> bool:
    return allow_same_indent_seq and indent == scope_indent and stripped.startswith("-")


def _is_scope_exit(
    indent: int, scope_indent: int | None, stripped: str, allow_same_indent_seq: bool
) -> bool:
    if scope_indent is None or indent > scope_indent:
        return False
    return not _is_seq_same_indent(
        indent, scope_indent, stripped, allow_same_indent_seq
    )


def _update_named_block_scope(
    line: str,
    scope_indent: int | None,
    key: str,
    *,
    allow_same_indent_seq: bool = False,
) -> int | None:
    stripped = _strip_inline_comment(line).strip()
    if not stripped:
        return scope_indent
    indent = len(line) - len(line.lstrip(" "))
    if stripped.startswith(key):
        return indent
    if _is_scope_exit(indent, scope_indent, stripped, allow_same_indent_seq):
        return None
    return scope_indent


@dataclass(frozen=True)
class _LineScanContext:
    uri: str
    lineno: int
    in_socket_proxy: bool = False
    in_ports_block: bool = False


def _is_dockerfile_uri(uri: str) -> bool:
    name = uri.rsplit("/", 1)[-1]
    return (
        name == "Dockerfile"
        or name.startswith("Dockerfile.")
        or name.lower().endswith(".dockerfile")
    )


def _is_exempt_from_ref(ref: str, stages: set[str]) -> bool:
    return ref.lower() == "scratch" or ref.lower() in stages or ref.startswith("$")


def _check_dockerfile_ref(uri: str, lineno: int, ref: str) -> HardeningFinding | None:
    if _is_unpinned_image(ref):
        return HardeningFinding(
            "OPS-IMG-DOCKERFILE",
            "HIGH",
            uri,
            lineno,
            "Dockerfile FROM image must be pinned by immutable @sha256 digest.",
        )
    hex_val = _extract_sha256_hex(ref)
    if hex_val and is_synthetic_sha256_hex(hex_val):
        return HardeningFinding(
            "OPS-IMG-SYNTHETIC-DIGEST",
            "HIGH",
            uri,
            lineno,
            "Synthetic or placeholder @sha256 image digest detected.",
        )
    return None


def _check_dockerfile_from(
    uri: str, lineno: int, line: str, stages: set[str]
) -> HardeningFinding | None:
    match = _DOCKERFILE_FROM_RE.match(line)
    if not match:
        return None
    ref = match.group(1)
    exempt = _is_exempt_from_ref(ref, stages)
    if match.group(2):
        stages.add(match.group(2).lower())
    return None if exempt else _check_dockerfile_ref(uri, lineno, ref)


def scan_file_lines(uri: str, text: str) -> list[HardeningFinding]:
    """Scan a single infrastructure file for ops-11x constitutional violations."""
    findings: list[HardeningFinding] = []
    if _is_env_secret_file(uri):
        findings.append(
            HardeningFinding(
                rule_id="OPS-SEC-001",
                severity="CRITICAL",
                uri=uri,
                start_line=1,
                message="Cleartext .env secret file forbidden by OPS-ZERO-CLEARTEXT-SECRETS-01.",
            )
        )
    proxy_indent: int | None = None
    ports_indent: int | None = None
    is_df = _is_dockerfile_uri(uri)
    df_stages: set[str] = set()
    for lineno, line in enumerate(text.splitlines(), start=1):
        proxy_indent = _update_named_block_scope(
            line, proxy_indent, "docker-socket-proxy:"
        )
        ports_indent = _update_named_block_scope(
            line, ports_indent, "ports:", allow_same_indent_seq=True
        )
        ctx = _LineScanContext(
            uri=uri,
            lineno=lineno,
            in_socket_proxy=proxy_indent is not None,
            in_ports_block=ports_indent is not None,
        )
        findings.extend(_scan_single_line(ctx, line))
        if is_df:
            df_hit = _check_dockerfile_from(uri, lineno, line, df_stages)
            if df_hit is not None:
                findings.append(df_hit)
    return findings


def _scan_single_line(ctx: _LineScanContext, line: str) -> list[HardeningFinding]:
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return []
    secret_scrubbed = _SOPS_ENC_VALUE_RE.sub("", line)
    hits = _check_secret_and_image(ctx.uri, ctx.lineno, secret_scrubbed)
    hits.extend(_check_runtime_and_ci(ctx, line))
    return hits


def _is_unpinned_image(img: str) -> bool:
    if ":latest" in img.lower():
        return True
    if _PURE_VAR_IMG_RE.fullmatch(img):
        return False
    return not bool(_SHA256_PIN_RE.search(img))


def is_synthetic_sha256_hex(hex_digest: str) -> bool:
    """Detect placeholder/synthetic 64-hex digests via pattern and Shannon entropy (< 3.2 bits/char)."""
    low = hex_digest.strip().lower()
    if len(low) != 64:
        return False
    if _SYNTHETIC_HEX_RUN_RE.search(low):
        return True
    counts = Counter(low)
    entropy = -sum((c / 64.0) * math.log2(c / 64.0) for c in counts.values())
    return entropy < 3.2


def _extract_sha256_hex(img: str) -> str | None:
    match = _SHA256_PIN_RE.search(img)
    return match.group(1) if match else None


def _check_image_pin(uri: str, lineno: int, line: str) -> HardeningFinding | None:
    match = _LATEST_IMG_RE.search(line)
    if not match:
        return None
    img = match.group(1)
    if _is_unpinned_image(img):
        return HardeningFinding(
            "OPS-IMG-001",
            "HIGH",
            uri,
            lineno,
            "Unpinned or :latest container image detected.",
        )
    hex_val = _extract_sha256_hex(img)
    if hex_val and is_synthetic_sha256_hex(hex_val):
        return HardeningFinding(
            "OPS-IMG-SYNTHETIC-DIGEST",
            "HIGH",
            uri,
            lineno,
            "Synthetic or placeholder @sha256 image digest detected.",
        )
    return None


def _check_secret_and_image(uri: str, lineno: int, line: str) -> list[HardeningFinding]:
    hits: list[HardeningFinding] = []
    if any(pat.search(line) for pat in _SECRET_PATTERNS):
        hits.append(
            HardeningFinding(
                "OPS-SEC-001",
                "CRITICAL",
                uri,
                lineno,
                "Cleartext credential or private key detected.",
            )
        )
    img_hit = _check_image_pin(uri, lineno, line)
    if img_hit is not None:
        hits.append(img_hit)
    return hits


_LINE_RULES: tuple[tuple[re.Pattern[str], str, str, str], ...] = (
    (
        _DB_EXPOSURE_RE,
        "OPS-EXP-001",
        "CRITICAL",
        "Datastore bound to 0.0.0.0 violates OPS-ZERO-EXPOSURE-01.",
    ),
    (
        _PRIVILEGED_RE,
        "OPS-CNT-001",
        "HIGH",
        "Privileged container mode forbidden by OPS-RULE-ZERO.",
    ),
    (
        _SHELL_EXEC_RE,
        "OPS-CI-001",
        "CRITICAL",
        "Insecure GitLab shell executor forbidden; use Docker executor.",
    ),
)


def _strip_inline_comment(line: str) -> str:
    return line.split("#", 1)[0]


def _is_disallowed_docker_sock(line: str, in_socket_proxy: bool) -> bool:
    code = _strip_inline_comment(line)
    if not _DOCKER_SOCK_RE.search(code):
        return False
    return not (in_socket_proxy and ":ro" in code and "docker.sock" in code)


def _line_triggers_rule(pattern: re.Pattern[str], rule_id: str, line: str) -> bool:
    code = _strip_inline_comment(line)
    if not pattern.search(code):
        return False
    return not (rule_id == "OPS-EXP-001" and _LOOPBACK_PREFIX_RE.search(code))


def _bare_port_hit(ctx: _LineScanContext, line: str) -> HardeningFinding | None:
    code = _strip_inline_comment(line)
    if not (ctx.in_ports_block and _BARE_DB_PORT_RE.search(code)):
        return None
    return HardeningFinding(
        "OPS-EXP-001",
        "CRITICAL",
        ctx.uri,
        ctx.lineno,
        "Datastore bound to 0.0.0.0 violates OPS-ZERO-EXPOSURE-01.",
    )


def _check_runtime_and_ci(ctx: _LineScanContext, line: str) -> list[HardeningFinding]:
    hits: list[HardeningFinding] = [
        HardeningFinding(rule_id, severity, ctx.uri, ctx.lineno, msg)
        for pattern, rule_id, severity, msg in _LINE_RULES
        if _line_triggers_rule(pattern, rule_id, line)
    ]
    bare_hit = _bare_port_hit(ctx, line)
    if bare_hit is not None:
        hits.append(bare_hit)
    if _is_disallowed_docker_sock(line, ctx.in_socket_proxy):
        hits.append(
            HardeningFinding(
                "OPS-SOC-001",
                "CRITICAL",
                ctx.uri,
                ctx.lineno,
                "Direct /var/run/docker.sock mount violates OPS-RULE-ZERO.",
            )
        )
    return hits
