# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-037, M-01: OWASP anti-SSRF validator with default-deny RFC1918/CGNAT + operator allowlist."""

from __future__ import annotations

import os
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

_FORBIDDEN_HOSTNAMES = frozenset(
    {"localhost", "ip6-localhost", "metadata.google.internal", "metadata.goog"}
)
_ALWAYS_FORBIDDEN_NETS: tuple[IPv4Network | IPv6Network, ...] = (
    ip_network("127.0.0.0/8"),
    ip_network("169.254.0.0/16"),
    ip_network("100.100.100.200/32"),
    ip_network("0.0.0.0/8"),
    ip_network("::1/128"),
    ip_network("fe80::/10"),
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


def _unwrap_embedded_v4(ip_obj: IPv4Address | IPv6Address) -> list[IPv4Address]:
    if not isinstance(ip_obj, IPv6Address):
        return []
    out: list[IPv4Address] = []
    for candidate in (ip_obj.ipv4_mapped, ip_obj.sixtofour):
        if candidate is not None:
            out.append(candidate)
    if ip_obj.teredo is not None:
        out.extend(ip_obj.teredo)
    return out


def _matches_any_net(
    ip_obj: IPv4Address | IPv6Address,
    nets: tuple[IPv4Network | IPv6Network, ...],
) -> bool:
    return any(ip_obj.version == net.version and ip_obj in net for net in nets)


def _is_single_ip_always_forbidden(ip_obj: IPv4Address | IPv6Address) -> bool:
    if ip_obj.is_loopback or ip_obj.is_link_local:
        return True
    if ip_obj.is_multicast or ip_obj.is_unspecified:
        return True
    return _matches_any_net(ip_obj, _ALWAYS_FORBIDDEN_NETS)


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


def check_literal_ip(
    host: str,
    allow_nets: tuple[IPv4Network | IPv6Network, ...] = (),
) -> None:
    """Validate literal IP host against always-forbidden and default-deny private policies."""
    try:
        ip_obj = ip_address(host.strip("[]"))
    except ValueError:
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


def _extract_safe_port_path(parsed: Any) -> tuple[int, str]:
    try:
        raw_port = parsed.port
    except ValueError as exc:
        raise DriftAuditError(f"SSRF_BLOCKED: Invalid URL port: {exc}") from exc
    return (raw_port if raw_port else 443), (parsed.path if parsed.path else "/")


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
