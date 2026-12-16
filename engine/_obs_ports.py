# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-053, REQ-055: Port-exposure and memory-limit parsers for observability-lite rules."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

OBS_PORTS = frozenset({8428, 9428, 8000, 8080, 8090})
_MEM_RE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*([a-zA-Z]*)\s*$")
_UNIT_TO_MIB: dict[str, float] = {
    "": 1.0 / (1024.0 * 1024.0),
    "b": 1.0 / (1024.0 * 1024.0),
    "k": 1.0 / 1024.0,
    "kb": 1.0 / 1024.0,
    "ki": 1.0 / 1024.0,
    "kib": 1.0 / 1024.0,
    "m": 1.0,
    "mb": 1.0,
    "mi": 1.0,
    "mib": 1.0,
    "g": 1024.0,
    "gb": 1024.0,
    "gi": 1024.0,
    "gib": 1024.0,
}
_VAR_EXPR_RE = re.compile(r"^\$\{[A-Za-z_][A-Za-z0-9_]*(?::?-(.*))?\}$")


def _parse_str_memory_mib(raw: str) -> float | None:
    match = _MEM_RE.match(raw)
    if not match:
        return None
    factor = _UNIT_TO_MIB.get(match.group(2).lower())
    val = float(match.group(1))
    if factor is None or val <= 0:
        return None
    return val * factor


def parse_memory_mib(raw: Any) -> float | None:
    """Parse Docker Compose memory limit into MiB; return None when invalid."""
    if isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        return float(raw) / (1024.0 * 1024.0) if raw > 0 else None
    if isinstance(raw, str):
        return _parse_str_memory_mib(raw)
    return None


def _is_unspecified_ip(raw_host: str) -> bool:
    try:
        return ipaddress.ip_address(raw_host.strip("[]")).is_unspecified
    except ValueError:
        return False


def is_wildcard_host(host: str) -> bool:
    """Return True when host is empty, '*', unspecified IPv4/IPv6, or unsafe env var."""
    clean = host.strip().strip("'\"")
    if clean in ("", "*"):
        return True
    var_match = _VAR_EXPR_RE.match(clean)
    if var_match:
        default_val = var_match.group(1)
        return True if default_val is None else is_wildcard_host(default_val)
    return _is_unspecified_ip(clean)


def _port_range_hits_obs(token: str) -> bool:
    start_s, _, end_s = token.partition("-")
    if not (start_s.isdigit() and end_s.isdigit()):
        return False
    lo, hi = int(start_s), int(end_s)
    return any(lo <= port <= hi for port in OBS_PORTS)


def token_hits_obs_port(raw: Any) -> bool:
    """Return True when a port integer, string, or start-end range hits OBS_PORTS."""
    if isinstance(raw, bool):
        return False
    token = str(raw).strip().split("/", 1)[0]
    if token.isdigit():
        return int(token) in OBS_PORTS
    return "-" in token and _port_range_hits_obs(token)


def _split_braced_tokens(spec: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    for ch in spec:
        depth = _update_brace_depth(ch, depth)
        if ch == ":" and depth == 0:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    parts.append("".join(buf))
    return parts


def _update_brace_depth(ch: str, depth: int) -> int:
    if ch in "{[":
        return depth + 1
    if ch in "}]" and depth > 0:
        return depth - 1
    return depth


def _split_port_spec(spec: str) -> tuple[str, list[str]]:
    clean = spec.strip().strip("'\"").split("/", 1)[0]
    if clean.startswith("["):
        host, _, rest = clean.partition("]:")
        return f"{host}]", rest.split(":")
    parts = _split_braced_tokens(clean)
    if len(parts) >= 3:
        return parts[0], parts[1:]
    return "", parts


def _is_exposed_dict_port(entry: dict[str, Any]) -> bool:
    host = str(entry.get("host_ip") or "").strip()
    if not is_wildcard_host(host):
        return False
    return token_hits_obs_port(entry.get("published", "")) or token_hits_obs_port(
        entry.get("target", "")
    )


def _is_exposed_str_port(entry: str) -> bool:
    host, port_tokens = _split_port_spec(entry)
    return is_wildcard_host(host) and any(token_hits_obs_port(t) for t in port_tokens)


def is_exposed_port_entry(entry: Any) -> bool:
    """Return True when a Compose port entry exposes an observability port on a wildcard host."""
    if isinstance(entry, bool):
        return False
    if isinstance(entry, int):
        return entry in OBS_PORTS
    if isinstance(entry, str):
        return _is_exposed_str_port(entry)
    return isinstance(entry, dict) and _is_exposed_dict_port(entry)
