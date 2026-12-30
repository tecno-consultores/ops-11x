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
_VAR_EXPR_RE = re.compile(r"^\$\{[A-Za-z_][A-Za-z0-9_]*(?:(?::?-|:\+)(.*))?\}$")
_BARE_VAR_RE = re.compile(r"^\$[A-Za-z_][A-Za-z0-9_]*$")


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
        ip_obj = ipaddress.ip_address(raw_host.strip("[]"))
    except ValueError:
        return False
    mapped = getattr(ip_obj, "ipv4_mapped", None)
    return ip_obj.is_unspecified or bool(mapped and mapped.is_unspecified)


def _extract_var_default(raw_host: str) -> str | None:
    if _BARE_VAR_RE.match(raw_host):
        return ""
    match = _VAR_EXPR_RE.match(raw_host)
    if not match:
        return None
    if ":+" in raw_host:
        return ""
    return match.group(1) if match.group(1) is not None else ""


def is_wildcard_host(host: str) -> bool:
    """Return True when host is empty, wildcard, unspecified IP, or unsafe env var."""
    raw = host.strip().strip("'\"")
    if raw in ("", "*"):
        return True
    var_default = _extract_var_default(raw)
    if var_default is not None:
        return is_wildcard_host(var_default)
    return _is_unspecified_ip(raw)


_SAFE_PRIVATE_NETS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
)


def _is_public_routable_ip(raw_host: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(raw_host.strip("[]"))
    except ValueError:
        return False
    target = getattr(ip_obj, "ipv4_mapped", None) or ip_obj
    return not any(target in net for net in _SAFE_PRIVATE_NETS)


def is_unsafe_ai_host(host: str) -> bool:
    """Return True when host is wildcard, unspecified, unsafe env var, or globally routable IP."""
    raw = host.strip().strip("'\"")
    if is_wildcard_host(raw):
        return True
    var_default = _extract_var_default(raw)
    target = var_default if var_default is not None else raw
    return _is_public_routable_ip(target)


def _is_ascii_digits(text: str) -> bool:
    return text.isascii() and text.isdigit()


def _port_range_hits(token: str, target_ports: frozenset[int]) -> bool:
    start_s, _, end_s = token.partition("-")
    if not (_is_ascii_digits(start_s) and _is_ascii_digits(end_s)):
        return False
    lo, hi = int(start_s), int(end_s)
    return any(lo <= port <= hi for port in target_ports)


def token_hits_port(raw: Any, target_ports: frozenset[int]) -> bool:
    """Return True when a port integer, string, env default, or start-end range hits target_ports."""
    if isinstance(raw, bool):
        return False
    token = str(raw).strip().split("/", 1)[0]
    var_default = _extract_var_default(token)
    if var_default is not None:
        token = var_default.strip()
    if _is_ascii_digits(token):
        return int(token) in target_ports
    return "-" in token and _port_range_hits(token, target_ports)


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


def split_port_spec(spec: str) -> tuple[str, list[str]]:
    """Split a Compose string port mapping into (host, port_tokens), preserving ${VAR:-default}."""
    clean = spec.strip().strip("'\"").split("/", 1)[0]
    if clean.startswith("["):
        host, _, rest = clean.partition("]:")
        return f"{host}]", rest.split(":")
    parts = _split_braced_tokens(clean)
    if len(parts) >= 3:
        return parts[0], parts[1:]
    return "", parts


def _is_exposed_dict_port(entry: dict[str, Any], target_ports: frozenset[int]) -> bool:
    host = str(entry.get("host_ip") or "").strip()
    if not is_unsafe_ai_host(host):
        return False
    return token_hits_port(entry.get("published", ""), target_ports) or token_hits_port(
        entry.get("target", ""), target_ports
    )


def _is_exposed_str_port(entry: str, target_ports: frozenset[int]) -> bool:
    host, port_tokens = split_port_spec(entry)
    return is_unsafe_ai_host(host) and any(
        token_hits_port(t, target_ports) for t in port_tokens
    )


def is_exposed_port_for(entry: Any, target_ports: frozenset[int]) -> bool:
    """Return True when a Compose port entry exposes any port in target_ports on a wildcard host."""
    if isinstance(entry, bool):
        return False
    if isinstance(entry, int):
        return entry in target_ports
    if isinstance(entry, str):
        return _is_exposed_str_port(entry, target_ports)
    return isinstance(entry, dict) and _is_exposed_dict_port(entry, target_ports)


def is_exposed_port_entry(entry: Any) -> bool:
    """Return True when a Compose port entry exposes an observability port on a wildcard host."""
    return is_exposed_port_for(entry, OBS_PORTS)
