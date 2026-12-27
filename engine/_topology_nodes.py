# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-001, REQ-108: Node, role, connectivity, and provisioning spec validators for client-topology."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}$")
_SAFE_HOST_RE = re.compile(r"^(?:[A-Za-z0-9][A-Za-z0-9.:-]*|\[[0-9A-Fa-f:]+\])$")
_SSH_USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
_NODE_ROLES = frozenset(
    {
        "runner",
        "semaphore",
        "target_host",
        "traefik",
        "nginx",
        "postgres17",
        "keydb",
        "mysql",
        "gitlab_registry",
        "zot",
        "observability",
        "k8s_control",
        "k8s_worker",
        "ai_gateway",
    }
)
_SPEC_BOUNDS: dict[str, tuple[int, int]] = {
    "cpu": (1, 1024),
    "ram_mb": (256, 1048576),
    "disk_gb": (10, 65536),
    "vlan": (1, 4094),
}


def _is_int_in_range(val: Any, lo: int, hi: int) -> bool:
    return type(val) is int and lo <= val <= hi


def _matches_pattern(val: Any, pat: re.Pattern[str]) -> bool:
    return isinstance(val, str) and bool(pat.fullmatch(val))


def _check_spec_bounds(
    spec: dict[str, Any], idx: int, err_cls: type[ValueError]
) -> None:
    for field, (lo, hi) in _SPEC_BOUNDS.items():
        if field in spec and not _is_int_in_range(spec[field], lo, hi):
            raise err_cls(f"nodes[{idx}].spec.{field} must be an integer in {lo}..{hi}")


def _require_provisioned_spec_fields(
    spec: dict[str, Any], idx: int, err_cls: type[ValueError]
) -> None:
    for req_field in ("cpu", "ram_mb", "disk_gb"):
        if req_field not in spec:
            raise err_cls(
                f"nodes[{idx}].spec.{req_field} is required for provisioned providers"
            )


def _validate_node_spec(
    raw_spec: Any,
    idx: int,
    ctx: tuple[
        Callable[[Any, str], dict[str, Any]],
        Callable[[dict[str, Any], frozenset[str], str], None],
        type[ValueError],
        bool,
    ],
) -> None:
    ensure_dict, reject_unknown, err_cls, require_spec = ctx
    if raw_spec is None:
        if require_spec:
            raise err_cls(
                f"nodes[{idx}].spec (cpu, ram_mb, disk_gb) is required for provisioned providers"
            )
        return
    spec = ensure_dict(raw_spec, f"nodes[{idx}].spec")
    reject_unknown(
        spec, frozenset({"cpu", "ram_mb", "disk_gb", "vlan"}), f"nodes[{idx}].spec"
    )
    if require_spec:
        _require_provisioned_spec_fields(spec, idx, err_cls)
    _check_spec_bounds(spec, idx, err_cls)


def _is_known_role(role: Any, allow_legacy_semaphore: bool = True) -> bool:
    if not isinstance(role, str) or role not in _NODE_ROLES:
        return False
    return allow_legacy_semaphore or role != "semaphore"


def _is_valid_node_roles(roles: Any, allow_legacy_semaphore: bool = True) -> bool:
    if not isinstance(roles, list) or not roles:
        return False
    return all(_is_known_role(r, allow_legacy_semaphore) for r in roles) and len(
        set(roles)
    ) == len(roles)


def _validate_node_port_and_stateful(
    node: dict[str, Any], idx: int, err_cls: type[ValueError]
) -> None:
    port = node.get("ssh_port")
    if port is not None and not _is_int_in_range(port, 1, 65535):
        raise err_cls(f"nodes[{idx}].ssh_port must be 1..65535")
    if "stateful" in node and not isinstance(node["stateful"], bool):
        raise err_cls(f"nodes[{idx}].stateful must be a boolean")


def _validate_node_connectivity(
    node: dict[str, Any], idx: int, err_cls: type[ValueError]
) -> None:
    addr = node.get("address")
    if addr is not None and not _matches_pattern(addr, _SAFE_HOST_RE):
        raise err_cls(
            f"nodes[{idx}].address must be a valid hostname or IP without shell chars"
        )
    ssh_user = node.get("ssh_user")
    if ssh_user is not None and not _matches_pattern(ssh_user, _SSH_USER_RE):
        raise err_cls(f"nodes[{idx}].ssh_user is invalid")
    _validate_node_port_and_stateful(node, idx, err_cls)


def validate_single_node(
    raw_node: Any,
    idx: int,
    ctx: tuple[
        Callable[[Any, str], dict[str, Any]],
        Callable[[dict[str, Any], frozenset[str], str], None],
        type[ValueError],
        bool,
        bool,
    ],
) -> None:
    """Validate one node entry against v2.0/v1.0 schema and connectivity bounds."""
    ensure_dict, reject_unknown, err_cls, require_spec, allow_legacy = ctx
    node = ensure_dict(raw_node, f"nodes[{idx}]")
    reject_unknown(
        node,
        frozenset(
            {"name", "address", "ssh_user", "ssh_port", "stateful", "roles", "spec"}
        ),
        f"nodes[{idx}]",
    )
    name = node.get("name")
    if not isinstance(name, str) or not _SLUG_RE.fullmatch(name):
        raise err_cls(f"nodes[{idx}].name must be a valid slug")
    if not _is_valid_node_roles(node.get("roles"), allow_legacy):
        raise err_cls(f"nodes[{idx}].roles must contain unique valid ops-11x roles")
    _validate_node_connectivity(node, idx, err_cls)
    _validate_node_spec(
        node.get("spec"), idx, (ensure_dict, reject_unknown, err_cls, require_spec)
    )
