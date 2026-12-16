# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-001, REQ-002: Strict client-topology.schema.json validator helpers."""

from __future__ import annotations

import re
from typing import Any

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}$")
_BACKUP_TARGET_RE = re.compile(r"^(sftp|s3|azure|r2)://[^\s]+$")
_PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_CLEARTEXT_SECRET_KEY_RE = re.compile(
    r"(?i)(password|passwd|secret|api_key|private_key|access_token|token)"
)
_ROOT_KEYS = frozenset(
    {
        "schema_version",
        "client",
        "environment",
        "provider",
        "topology_mode",
        "deploy_trigger",
        "artifact_delivery",
        "proxy",
        "backup",
        "nodes",
    }
)
_ENVIRONMENTS = frozenset({"development", "staging", "production", "lab"})
_ALL_PROVIDERS = frozenset({"ssh_existing", "proxmox", "aws", "azure"})
_V010_PROVIDERS = frozenset({"ssh_existing"})
_ALL_PROFILES = frozenset({"gitlab_registry", "zot", "zero_registry_zstd"})
_V010_PROFILES = frozenset({"gitlab_registry", "zero_registry_zstd"})
_PROXY_ENGINES = frozenset({"traefik", "nginx"})
_TLS_MODES = frozenset({"letsencrypt", "corporate_ca", "internal"})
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
    }
)


class TopologyValidationError(ValueError):
    """Raised fail-closed when a client topology violates schema or v0.1.0 invariants."""


def _ensure_dict(obj: Any, label: str) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise TopologyValidationError(f"{label} must be an object")
    return obj


def _reject_unknown_keys(
    data: dict[str, Any], allowed: frozenset[str], label: str
) -> None:
    extra = sorted(set(data.keys()) - allowed)
    if extra:
        raise TopologyValidationError(f"Unknown fields in {label}: {', '.join(extra)}")


def _is_comment_or_sops(stripped: str) -> bool:
    return not stripped or stripped.startswith("#") or "ENC[AES256_GCM," in stripped


def _is_cleartext_env_line(line: str) -> bool:
    stripped = line.strip()
    if _is_comment_or_sops(stripped):
        return False
    return "=" in stripped and not stripped.startswith("-") and ":" not in stripped


def scan_raw_cleartext_secrets(raw: str) -> None:
    """Reject cleartext private keys and .env assignments in raw topology text."""
    if _PRIVATE_KEY_RE.search(raw):
        raise TopologyValidationError(
            "Cleartext private key material forbidden in topology (OPS-ZERO-CLEARTEXT-SECRETS-01)"
        )
    for lineno, line in enumerate(raw.splitlines(), start=1):
        if _is_cleartext_env_line(line):
            raise TopologyValidationError(
                f"Cleartext .env assignment forbidden at line {lineno}"
            )


def _assert_not_cleartext_entry(key: str, val: Any, path: str) -> None:
    if _CLEARTEXT_SECRET_KEY_RE.search(key) and not (
        isinstance(val, str) and val.startswith("ENC[AES256_GCM,")
    ):
        raise TopologyValidationError(
            f"Cleartext secret field '{path}.{key}' forbidden"
        )


def scan_dict_cleartext_secrets(obj: Any, path: str = "root") -> None:
    """Recursively reject unencrypted secret keys inside parsed topology dicts."""
    if isinstance(obj, dict):
        for key, val in obj.items():
            _assert_not_cleartext_entry(str(key), val, path)
            scan_dict_cleartext_secrets(val, f"{path}.{key}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            scan_dict_cleartext_secrets(item, f"{path}[{idx}]")


def _validate_topology_mode(topo_mode: Any) -> None:
    if topo_mode is not None and topo_mode not in ("separated", "single_host_fallback"):
        raise TopologyValidationError(
            "topology_mode must be separated|single_host_fallback"
        )


def _validate_provider(provider: Any) -> None:
    if provider not in _ALL_PROVIDERS:
        raise TopologyValidationError(f"Unsupported provider: {provider!r}")
    if provider not in _V010_PROVIDERS:
        raise TopologyValidationError(
            f"UNSUPPORTED_IN_V010: provider '{provider}' is deferred to v0.2.0; only 'ssh_existing' is active in v0.1.0"
        )


def _validate_deploy_trigger(raw_trigger: Any) -> None:
    if raw_trigger is None:
        return
    trigger = _ensure_dict(raw_trigger, "deploy_trigger")
    _reject_unknown_keys(
        trigger,
        frozenset({"mode", "protected_branch", "require_manual_gate"}),
        "deploy_trigger",
    )
    if trigger.get("mode") not in ("semaphore_api", "ssh_forced_command"):
        raise TopologyValidationError(
            "deploy_trigger.mode must be semaphore_api|ssh_forced_command"
        )
    if trigger.get("require_manual_gate") is False:
        raise TopologyValidationError(
            "deploy_trigger.require_manual_gate cannot be false"
        )


def _validate_root_scalars(data: dict[str, Any]) -> None:
    if data.get("schema_version") != "1.0":
        raise TopologyValidationError("schema_version must equal '1.0'")
    client = data.get("client")
    if not isinstance(client, str) or not _SLUG_RE.fullmatch(client):
        raise TopologyValidationError("client must be a lowercase slug (2..63 chars)")
    if data.get("environment") not in _ENVIRONMENTS:
        raise TopologyValidationError(
            "environment must be one of development|staging|production|lab"
        )
    _validate_topology_mode(data.get("topology_mode"))
    _validate_provider(data.get("provider"))
    _validate_deploy_trigger(data.get("deploy_trigger"))


def _validate_artifact_delivery(data: dict[str, Any]) -> None:
    ad = _ensure_dict(data.get("artifact_delivery"), "artifact_delivery")
    _reject_unknown_keys(
        ad,
        frozenset({"profile", "require_qa11x_verdict", "registry_host"}),
        "artifact_delivery",
    )
    profile = ad.get("profile")
    if profile not in _ALL_PROFILES:
        raise TopologyValidationError(
            f"Unsupported artifact_delivery.profile: {profile!r}"
        )
    if profile not in _V010_PROFILES:
        raise TopologyValidationError(
            f"UNSUPPORTED_IN_V010: profile '{profile}' is deferred to v0.2.0"
        )
    if not isinstance(ad.get("require_qa11x_verdict"), bool):
        raise TopologyValidationError(
            "artifact_delivery.require_qa11x_verdict must be a boolean"
        )


def _validate_proxy_options(proxy: dict[str, Any]) -> None:
    if proxy.get("oshp_headers") is False:
        raise TopologyValidationError("proxy.oshp_headers cannot be disabled")
    mode = proxy.get("traefik_provider_mode")
    if mode is not None and mode not in ("socket_proxy_ro", "file_provider"):
        raise TopologyValidationError(
            "proxy.traefik_provider_mode must be socket_proxy_ro|file_provider"
        )


def _validate_proxy(data: dict[str, Any]) -> None:
    proxy = _ensure_dict(data.get("proxy"), "proxy")
    _reject_unknown_keys(
        proxy,
        frozenset({"engine", "tls_mode", "traefik_provider_mode", "oshp_headers"}),
        "proxy",
    )
    if proxy.get("engine") not in _PROXY_ENGINES:
        raise TopologyValidationError("proxy.engine must be 'traefik' or 'nginx'")
    if proxy.get("tls_mode") not in _TLS_MODES:
        raise TopologyValidationError(
            "proxy.tls_mode must be letsencrypt|corporate_ca|internal"
        )
    _validate_proxy_options(proxy)


def _validate_backup_options(backup: dict[str, Any]) -> None:
    if backup.get("sops_encrypted") is False:
        raise TopologyValidationError("backup.sops_encrypted cannot be false")
    dump = backup.get("logical_dump")
    if dump is not None and dump not in ("pg_dump", "mysqldump", "none"):
        raise TopologyValidationError(
            "backup.logical_dump must be pg_dump|mysqldump|none"
        )


def _is_valid_backup_target(target: Any) -> bool:
    return isinstance(target, str) and bool(_BACKUP_TARGET_RE.fullmatch(target))


def _is_valid_cron(cron: Any) -> bool:
    return isinstance(cron, str) and len(cron) >= 9


def _validate_backup(data: dict[str, Any]) -> None:
    backup = _ensure_dict(data.get("backup"), "backup")
    _reject_unknown_keys(
        backup,
        frozenset(
            {
                "engine",
                "target",
                "verify_restore_cron",
                "logical_dump",
                "sops_encrypted",
            }
        ),
        "backup",
    )
    if backup.get("engine") != "restic":
        raise TopologyValidationError("backup.engine must equal 'restic'")
    if not _is_valid_backup_target(backup.get("target")):
        raise TopologyValidationError(
            "backup.target must be a valid sftp|s3|azure|r2 URI"
        )
    if not _is_valid_cron(backup.get("verify_restore_cron")):
        raise TopologyValidationError(
            "backup.verify_restore_cron must be a valid cron expression"
        )
    _validate_backup_options(backup)


def _is_positive_int(val: Any, min_val: int) -> bool:
    return type(val) is int and val >= min_val


def _validate_node_spec(raw_spec: Any, idx: int) -> None:
    if raw_spec is None:
        return
    spec = _ensure_dict(raw_spec, f"nodes[{idx}].spec")
    bounds = {"cpu": 1, "ram_mb": 256, "disk_gb": 10, "vlan": 1}
    _reject_unknown_keys(spec, frozenset(bounds.keys()), f"nodes[{idx}].spec")
    for field, minimum in bounds.items():
        if field in spec and not _is_positive_int(spec[field], minimum):
            raise TopologyValidationError(
                f"nodes[{idx}].spec.{field} must be an integer >= {minimum}"
            )


def _is_valid_node_roles(roles: Any) -> bool:
    if not isinstance(roles, list) or not roles:
        return False
    return all(r in _NODE_ROLES for r in roles)


def _validate_single_node(raw_node: Any, idx: int) -> None:
    node = _ensure_dict(raw_node, f"nodes[{idx}]")
    _reject_unknown_keys(
        node,
        frozenset(
            {"name", "address", "ssh_user", "ssh_port", "stateful", "roles", "spec"}
        ),
        f"nodes[{idx}]",
    )
    name = node.get("name")
    if not isinstance(name, str) or not _SLUG_RE.fullmatch(name):
        raise TopologyValidationError(f"nodes[{idx}].name must be a valid slug")
    if not _is_valid_node_roles(node.get("roles")):
        raise TopologyValidationError(
            f"nodes[{idx}].roles must contain valid ops-11x roles"
        )
    _validate_node_spec(node.get("spec"), idx)


def validate_topology_dict(parsed: Any) -> dict[str, Any]:
    """Validate parsed client topology structure strictly against v1.0 schema and v0.1.0 cut."""
    data = _ensure_dict(parsed, "topology")
    scan_dict_cleartext_secrets(data)
    _reject_unknown_keys(data, _ROOT_KEYS, "topology")
    _validate_root_scalars(data)
    _validate_artifact_delivery(data)
    _validate_proxy(data)
    _validate_backup(data)
    nodes = data.get("nodes")
    if not isinstance(nodes, list) or not nodes:
        raise TopologyValidationError("nodes must be a non-empty list")
    for idx, node in enumerate(nodes):
        _validate_single_node(node, idx)
    return data
