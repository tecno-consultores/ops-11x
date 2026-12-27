# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-037, M-01: OWASP anti-SSRF validator with default-deny RFC1918/CGNAT + operator allowlist."""

from __future__ import annotations

import os
import socket
from ipaddress import (
    IPv4Address,
    IPv4Network,
    IPv6Address,
    IPv6Network,
    ip_address,
    ip_network,
)
from typing import Any
from urllib.parse import urlparse

ALLOW_CIDRS_ENV = "OPS11X_DRIFT_ALLOW_CIDRS"
ALLOW_PORTS_ENV = "OPS11X_DRIFT_ALLOW_PORTS"
_DEFAULT_ALLOWED_PORTS = frozenset({80, 443})
_NAT64_WELL_KNOWN = ip_network("64:ff9b::/96")
_NAT64_LOCAL = ip_network("64:ff9b:1::/48")
_V4_COMPAT = ip_network("::/96")

_FORBIDDEN_HOSTNAMES = frozenset(
    {"localhost", "ip6-localhost", "metadata.google.internal", "metadata.goog"}
)
_ALWAYS_FORBIDDEN_NETS: tuple[IPv4Network | IPv6Network, ...] = (
    ip_network("127.0.0.0/8"),
    ip_network("169.254.0.0/16"),
    ip_network("100.100.100.200/32"),
    ip_network("0.0.0.0/8"),
    ip_network("192.0.0.0/24"),
    ip_network("198.18.0.0/15"),
    ip_network("240.0.0.0/4"),
    ip_network("::1/128"),
    ip_network("100::/64"),
    ip_network("64:ff9b:1::/48"),
    ip_network("fe80::/10"),
    ip_network("fec0::/10"),
    ip_network("fc00::/7"),
)
_PRIVATE_CGNAT_NETS: tuple[IPv4Network | IPv6Network, ...] = (
    ip_network("10.0.0.0/8"),
    ip_network("172.16.0.0/12"),
    ip_network("192.168.0.0/16"),
    ip_network("100.64.0.0/10"),
)


class DriftAuditError(ValueError):
    """Raised fail-closed on invalid drift inputs or OWASP anti-SSRF violations."""


def _unwrap_nat64_v4(ip_obj: IPv6Address) -> list[IPv4Address]:
    if any(ip_obj in net for net in (_NAT64_WELL_KNOWN, _NAT64_LOCAL, _V4_COMPAT)):
        return [IPv4Address(int(ip_obj) & 0xFFFFFFFF)]
    return []


def _unwrap_embedded_v4(ip_obj: IPv4Address | IPv6Address) -> list[IPv4Address]:
    if not isinstance(ip_obj, IPv6Address):
        return []
    base = [ip_obj.ipv4_mapped, ip_obj.sixtofour]
    out = [addr for addr in base if addr is not None]
    out.extend(ip_obj.teredo or ())
    out.extend(_unwrap_nat64_v4(ip_obj))
    return out


def _matches_any_net(
    ip_obj: IPv4Address | IPv6Address,
    nets: tuple[IPv4Network | IPv6Network, ...],
) -> bool:
    return any(ip_obj.version == net.version and ip_obj in net for net in nets)


def _is_special_forbidden_attr(ip_obj: IPv4Address | IPv6Address) -> bool:
    return any(
        (
            ip_obj.is_loopback,
            ip_obj.is_link_local,
            ip_obj.is_reserved,
            ip_obj.is_multicast,
            ip_obj.is_unspecified,
        )
    )


def _is_single_ip_always_forbidden(ip_obj: IPv4Address | IPv6Address) -> bool:
    return _is_special_forbidden_attr(ip_obj) or _matches_any_net(
        ip_obj, _ALWAYS_FORBIDDEN_NETS
    )


def _parse_single_allow_cidr(raw_token: str) -> IPv4Network | IPv6Network:
    try:
        net = ip_network(raw_token, strict=False)
    except ValueError as exc:
        raise DriftAuditError(
            f"SSRF_BLOCKED: Invalid CIDR in {ALLOW_CIDRS_ENV}: {raw_token}"
        ) from exc
    if net.prefixlen == 0:
        raise DriftAuditError(
            f"SSRF_BLOCKED: Wildcard CIDR forbidden in {ALLOW_CIDRS_ENV}: {raw_token}"
        )
    return net


def parse_env_allow_cidrs() -> tuple[IPv4Network | IPv6Network, ...]:
    """Parse operator-controlled OPS11X_DRIFT_ALLOW_CIDRS rejecting wildcards fail-closed."""
    raw_env = os.environ.get(ALLOW_CIDRS_ENV, "")
    tokens = [part.strip() for part in raw_env.split(",") if part.strip()]
    return tuple(_parse_single_allow_cidr(token) for token in tokens)


def _parse_topology_node_net(raw_addr: Any) -> IPv4Network | IPv6Network | None:
    if not isinstance(raw_addr, str) or not raw_addr.strip():
        return None
    try:
        ip_obj = ip_address(raw_addr.strip().strip("[]"))
    except ValueError:
        return None
    return ip_network(ip_obj)


def _node_allow_net(node: Any) -> IPv4Network | IPv6Network | None:
    if not isinstance(node, dict):
        return None
    return _parse_topology_node_net(node.get("address"))


def _extract_nodes(topology: dict[str, Any] | None) -> list[Any]:
    if not isinstance(topology, dict):
        return []
    nodes = topology.get("nodes")
    return nodes if isinstance(nodes, list) else []


def extract_topology_allow_nets(
    topology: dict[str, Any] | None,
) -> tuple[IPv4Network | IPv6Network, ...]:
    """Extract explicit /32 or /128 host allowlists from operator client-topology.yaml nodes."""
    nets: list[IPv4Network | IPv6Network] = []
    for node in _extract_nodes(topology):
        net = _node_allow_net(node)
        if net is not None:
            nets.append(net)
    return tuple(nets)


def build_operator_allowlist(
    topology: dict[str, Any] | None = None,
) -> tuple[IPv4Network | IPv6Network, ...]:
    """Combine operator env CIDRs and declared topology host IPs (never LLM parameters)."""
    return (*parse_env_allow_cidrs(), *extract_topology_allow_nets(topology))


def _check_single_ip_policy(
    ip_obj: IPv4Address | IPv6Address,
    host: str,
    allow_nets: tuple[IPv4Network | IPv6Network, ...],
) -> None:
    if _is_single_ip_always_forbidden(ip_obj):
        raise DriftAuditError(
            f"SSRF_BLOCKED: Loopback, link-local, ULA, or cloud metadata address forbidden: {host}"
        )
    is_private = _matches_any_net(ip_obj, _PRIVATE_CGNAT_NETS)
    if is_private and not _matches_any_net(ip_obj, allow_nets):
        raise DriftAuditError(
            f"SSRF_BLOCKED: Private RFC1918/CGNAT address denied by default ({ALLOW_CIDRS_ENV}): {host}"
        )


def _parse_literal_or_shorthand_ip(host: str) -> IPv4Address | IPv6Address | None:
    stripped = host.strip("[]")
    try:
        return ip_address(stripped)
    except ValueError:
        pass
    try:
        return IPv4Address(socket.inet_aton(stripped))
    except OSError:
        return None


def check_literal_ip(
    host: str,
    allow_nets: tuple[IPv4Network | IPv6Network, ...] = (),
) -> None:
    """Validate literal IP host (incl. IPv4 shorthand & NAT64) against SSRF policies."""
    ip_obj = _parse_literal_or_shorthand_ip(host)
    if ip_obj is None:
        return
    _check_single_ip_policy(ip_obj, host, allow_nets)
    for embedded_v4 in _unwrap_embedded_v4(ip_obj):
        _check_single_ip_policy(embedded_v4, host, allow_nets)


def _check_hostname_policy(
    host: str,
    allow_nets: tuple[IPv4Network | IPv6Network, ...],
) -> None:
    lower = host.lower().rstrip(".")
    if not lower or lower in _FORBIDDEN_HOSTNAMES or lower.endswith(".localhost"):
        raise DriftAuditError(f"SSRF_BLOCKED: Forbidden loopback/metadata host: {host}")
    check_literal_ip(lower, allow_nets)


def _has_embedded_creds(parsed: Any) -> bool:
    return parsed.username is not None or parsed.password is not None


def _parse_single_allowed_port(token: str) -> int:
    try:
        port_num = int(token)
    except ValueError as exc:
        raise DriftAuditError(
            f"SSRF_BLOCKED: Invalid port in {ALLOW_PORTS_ENV}: {token}"
        ) from exc
    if port_num < 1 or port_num > 65535:
        raise DriftAuditError(
            f"SSRF_BLOCKED: Port out of range in {ALLOW_PORTS_ENV}: {port_num}"
        )
    return port_num


def _parse_allowed_ports() -> frozenset[int]:
    raw_env = os.environ.get(ALLOW_PORTS_ENV, "").strip()
    if not raw_env:
        return _DEFAULT_ALLOWED_PORTS
    extra = {
        _parse_single_allowed_port(tok.strip())
        for tok in raw_env.split(",")
        if tok.strip()
    }
    return frozenset(_DEFAULT_ALLOWED_PORTS | extra)


def _parse_url_port(parsed: Any) -> int:
    try:
        raw_port = parsed.port
    except ValueError as exc:
        raise DriftAuditError(f"SSRF_BLOCKED: Invalid URL port: {exc}") from exc
    return raw_port or 443


def _extract_safe_port_path(parsed: Any) -> tuple[int, str]:
    eff_port = _parse_url_port(parsed)
    if eff_port not in _parse_allowed_ports():
        raise DriftAuditError(
            f"SSRF_BLOCKED: Port {eff_port} denied ({ALLOW_PORTS_ENV})"
        )
    path = parsed.path or "/"
    return eff_port, (f"{path}?{parsed.query}" if parsed.query else path)


def validate_safe_ro_url(
    url: str,
    *,
    topology: dict[str, Any] | None = None,
) -> tuple[str, int, str]:
    """Fail-closed OWASP anti-SSRF URL validation before opening any socket (REQ-037)."""
    allow_nets = build_operator_allowlist(topology)
    parsed = urlparse(url.strip())
    if parsed.scheme != "https":
        raise DriftAuditError(
            "SSRF_BLOCKED: Only https:// URLs are permitted for RO drift probes"
        )
    if _has_embedded_creds(parsed):
        raise DriftAuditError("SSRF_BLOCKED: Embedded URL credentials are forbidden")
    host = parsed.hostname or ""
    _check_hostname_policy(host, allow_nets)
    port, path = _extract_safe_port_path(parsed)
    return host, port, path
