# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-001, REQ-025, REQ-047, REQ-059: Strict client-topology.schema.json validator helpers."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from engine._topology_m3 import validate_anonymization, validate_observability
from engine._topology_m4 import validate_ai_gateway, validate_kubernetes
from engine._topology_nodes import validate_single_node

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}$")
_CRON_FIELD_RE = re.compile(r"^[0-9*/,-]+$")
_BACKUP_TARGET_RE = re.compile(r"^(sftp|s3|azure|r2)://[A-Za-z0-9._:/@+-]+$")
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
        "observability",
        "anonymization",
        "kubernetes",
        "ai_gateway",
        "nodes",
    }
)
_SUPPORTED_SCHEMA_VERSIONS = frozenset({"1.0", "2.0"})
_ENVIRONMENTS = frozenset({"development", "staging", "production", "lab"})
_ALL_PROVIDERS = frozenset({"ssh_existing", "proxmox", "aws", "azure"})
_PROVISIONED_PROVIDERS = frozenset({"proxmox", "aws", "azure"})
_ALL_PROFILES = frozenset({"gitlab_registry", "ghcr", "zot", "zero_registry_zstd"})
_PROXY_ENGINES = frozenset({"traefik", "nginx"})
_TLS_MODES = frozenset({"letsencrypt", "corporate_ca", "internal"})


class TopologyValidationError(ValueError):
    """Raised fail-closed when a client topology violates schema or v1.0.0 invariants."""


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


_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


def _is_cleartext_env_line(line: str) -> bool:
    stripped = line.strip()
    if _is_comment_or_sops(stripped):
        return False
    return bool(_ENV_ASSIGN_RE.match(stripped))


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


_SAFE_BOOL_POLICY_KEYS = frozenset({"sops_secrets_encrypted"})


def _is_sops_encrypted_str(val: Any) -> bool:
    return isinstance(val, str) and val.startswith("ENC[AES256_GCM,")


def _assert_not_cleartext_entry(key: str, val: Any, path: str) -> None:
    if key in _SAFE_BOOL_POLICY_KEYS and isinstance(val, bool):
        return
    if _CLEARTEXT_SECRET_KEY_RE.search(key) and not _is_sops_encrypted_str(val):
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


def _validate_topology_mode(data: dict[str, Any]) -> None:
    if "topology_mode" not in data:
        return
    if data["topology_mode"] not in ("separated", "single_host_fallback"):
        raise TopologyValidationError(
            "topology_mode must be separated|single_host_fallback"
        )


def _validate_provider(provider: Any) -> None:
    if provider not in _ALL_PROVIDERS:
        raise TopologyValidationError(f"Unsupported provider: {provider!r}")


def _validate_trigger_fields(trigger: dict[str, Any]) -> None:
    if "protected_branch" in trigger and not _is_nonempty_str(
        trigger.get("protected_branch")
    ):
        raise TopologyValidationError(
            "deploy_trigger.protected_branch must be a non-empty string"
        )
    if (
        "require_manual_gate" in trigger
        and trigger.get("require_manual_gate") is not True
    ):
        raise TopologyValidationError(
            "deploy_trigger.require_manual_gate must be boolean true"
        )


def _validate_deploy_trigger(data: dict[str, Any], schema_version: str = "1.0") -> None:
    if "deploy_trigger" not in data:
        return
    trigger = _ensure_dict(data["deploy_trigger"], "deploy_trigger")
    _reject_unknown_keys(
        trigger,
        frozenset({"mode", "protected_branch", "require_manual_gate"}),
        "deploy_trigger",
    )
    allowed_modes = (
        ("ssh_forced_command",)
        if schema_version == "2.0"
        else ("semaphore_api", "ssh_forced_command")
    )
    if trigger.get("mode") not in allowed_modes:
        raise TopologyValidationError(
            f"deploy_trigger.mode must be {'|'.join(allowed_modes)} for schema_version {schema_version!r}"
        )
    _validate_trigger_fields(trigger)


def _validate_root_scalars(data: dict[str, Any]) -> None:
    schema_version = data.get("schema_version")
    if schema_version not in _SUPPORTED_SCHEMA_VERSIONS:
        raise TopologyValidationError("schema_version must be '1.0' or '2.0'")
    client = data.get("client")
    if not isinstance(client, str) or not _SLUG_RE.fullmatch(client):
        raise TopologyValidationError("client must be a lowercase slug (2..63 chars)")
    if data.get("environment") not in _ENVIRONMENTS:
        raise TopologyValidationError(
            "environment must be one of development|staging|production|lab"
        )
    _validate_topology_mode(data)
    _validate_provider(data.get("provider"))
    _validate_deploy_trigger(data, str(schema_version))


def _validate_registry_host(profile: Any, ad: dict[str, Any]) -> None:
    if profile == "zot" and not _is_nonempty_str(ad.get("registry_host")):
        raise TopologyValidationError(
            "artifact_delivery.registry_host is required when profile is 'zot'"
        )
    if "registry_host" in ad and not _is_nonempty_str(ad.get("registry_host")):
        raise TopologyValidationError(
            "artifact_delivery.registry_host must be a non-empty string"
        )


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
    _validate_registry_host(profile, ad)
    if not isinstance(ad.get("require_qa11x_verdict"), bool):
        raise TopologyValidationError(
            "artifact_delivery.require_qa11x_verdict must be a boolean"
        )


def _is_nonempty_str(val: Any) -> bool:
    return isinstance(val, str) and bool(val.strip())


def _validate_proxy_options(proxy: dict[str, Any]) -> None:
    if "oshp_headers" in proxy and proxy.get("oshp_headers") is not True:
        raise TopologyValidationError("proxy.oshp_headers must be boolean true")
    if "traefik_provider_mode" in proxy and proxy["traefik_provider_mode"] not in (
        "socket_proxy_ro",
        "file_provider",
    ):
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
    if "sops_encrypted" in backup and backup.get("sops_encrypted") is not True:
        raise TopologyValidationError("backup.sops_encrypted must be boolean true")
    if "logical_dump" in backup and backup["logical_dump"] not in (
        "pg_dump",
        "mysqldump",
        "none",
    ):
        raise TopologyValidationError(
            "backup.logical_dump must be pg_dump|mysqldump|none"
        )


def _is_valid_backup_target(target: Any) -> bool:
    return isinstance(target, str) and bool(_BACKUP_TARGET_RE.fullmatch(target))


def _is_valid_cron(cron: Any) -> bool:
    if not isinstance(cron, str) or len(cron.strip()) < 9:
        return False
    parts = cron.strip().split()
    return len(parts) == 5 and all(_CRON_FIELD_RE.fullmatch(p) for p in parts)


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


def _validate_nodes(data: dict[str, Any]) -> None:
    nodes = data.get("nodes")
    if not isinstance(nodes, list) or not nodes:
        raise TopologyValidationError("nodes must be a non-empty list")
    require_spec = data.get("provider") in _PROVISIONED_PROVIDERS
    allow_legacy = data.get("schema_version") == "1.0"
    ctx = (
        _ensure_dict,
        _reject_unknown_keys,
        TopologyValidationError,
        require_spec,
        allow_legacy,
    )
    for idx, node in enumerate(nodes):
        validate_single_node(node, idx, ctx)


_OPTIONAL_VALIDATORS: tuple[
    tuple[
        str,
        Callable[
            [
                Any,
                Callable[[Any, str], dict[str, Any]],
                Callable[[dict[str, Any], frozenset[str], str], None],
                type[ValueError],
            ],
            None,
        ],
    ],
    ...,
] = (
    ("observability", validate_observability),
    ("anonymization", validate_anonymization),
    ("kubernetes", validate_kubernetes),
    ("ai_gateway", validate_ai_gateway),
)


def _validate_optional_extensions(data: dict[str, Any]) -> None:
    for key, validator in _OPTIONAL_VALIDATORS:
        if key in data:
            validator(
                data[key],
                _ensure_dict,
                _reject_unknown_keys,
                TopologyValidationError,
            )


def validate_topology_dict(parsed: Any) -> dict[str, Any]:
    """Validate parsed client topology strictly against v2.0/v1.0 schema (ADR-0002 hybrid)."""
    data = _ensure_dict(parsed, "topology")
    scan_dict_cleartext_secrets(data)
    _reject_unknown_keys(data, _ROOT_KEYS, "topology")
    _validate_root_scalars(data)
    _validate_artifact_delivery(data)
    _validate_proxy(data)
    _validate_backup(data)
    _validate_optional_extensions(data)
    _validate_nodes(data)
    return data
