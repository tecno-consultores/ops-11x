# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-001, REQ-002, REQ-004: Topology loader and read-only workspace contract inspector."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

from engine._cli_ux import (
    EXIT_CODES_HELP,
    CliOutcome,
    add_dual_ux_flags,
    build_envelope,
    emit_dual_output,
)
from engine._fs_safe import read_regular_nofollow_bytes
from engine._topology_schema import (
    TopologyValidationError,
    scan_raw_cleartext_secrets,
    validate_topology_dict,
)
from engine._yaml_lite import YamlParseError, parse_structured_text

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_STATEFUL_ROLES = frozenset({"postgres17", "keydb", "mysql"})
_MAX_TOPOLOGY_BYTES = 2 * 1024 * 1024
_MAX_CONTRACT_BYTES = 10 * 1024 * 1024

__all__ = [
    "TopologyValidationError",
    "inspect_workspace_topology",
    "is_topology_stateful",
    "load_topology",
    "main",
]


def _read_topology_raw(path: Path) -> str:
    try:
        raw = read_regular_nofollow_bytes(path, max_bytes=_MAX_TOPOLOGY_BYTES)
        return raw.decode("utf-8")
    except FileNotFoundError as exc:
        raise TopologyValidationError(f"Topology file not found: {path}") from exc
    except (ValueError, OSError, UnicodeDecodeError) as exc:
        raise TopologyValidationError(str(exc)) from exc


def load_topology(path: Path) -> dict[str, Any]:
    """Load and fail-closed validate a client-topology.{yaml,json} file."""
    raw = _read_topology_raw(path)
    scan_raw_cleartext_secrets(raw)
    try:
        parsed = parse_structured_text(raw)
    except YamlParseError as exc:
        raise TopologyValidationError(str(exc)) from exc
    return validate_topology_dict(parsed)


def is_topology_stateful(topology: dict[str, Any]) -> bool:
    """Return True if any node declares stateful=True or a datastore role."""
    for node in topology.get("nodes", []):
        if node.get("stateful") is True:
            return True
        if any(role in _STATEFUL_ROLES for role in node.get("roles", [])):
            return True
    return False


def _find_default_topology(workspace: Path) -> Path:
    candidates = [
        workspace / "topology" / "prod.yaml",
        workspace / "topology" / "prod.json",
        workspace / "client-topology.yaml",
        workspace / "client-topology.json",
    ]
    for cand in candidates:
        if cand.is_symlink() or cand.is_file():
            return cand
    raise TopologyValidationError("No client-topology.{yaml,json} found in workspace")


def _is_valid_manifest_sha(manifest: Any) -> bool:
    if manifest is None:
        return True
    return isinstance(manifest, str) and bool(_HEX64_RE.fullmatch(manifest))


def _read_safe_json_dict(path: Path) -> dict[str, Any] | None:
    try:
        raw = read_regular_nofollow_bytes(path, max_bytes=_MAX_CONTRACT_BYTES)
        data = json.loads(raw.decode("utf-8"))
    except (json.JSONDecodeError, OSError, ValueError, UnicodeDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _is_valid_v1_attestation(data: dict[str, Any]) -> bool:
    ver = data.get("schema_version")
    return (
        type(ver) is int
        and ver == 1
        and _is_valid_manifest_sha(data.get("manifest_sha256"))
    )


def _inspect_qa11x_attestation(workspace: Path) -> dict[str, Any]:
    att_path = workspace / ".agents" / "artifacts" / "pr_verdict_attestation.json"
    if not att_path.is_file() or att_path.is_symlink():
        return {"present": False, "valid_v1": False}
    data = _read_safe_json_dict(att_path)
    if data is None:
        return {"present": True, "valid_v1": False}
    return {
        "present": True,
        "valid_v1": _is_valid_v1_attestation(data),
        "verdict": data.get("verdict"),
    }


def _inspect_fleet_lock(workspace: Path) -> dict[str, Any]:
    for rel in ("dist/fleet.lock.json", "fleet.lock.json"):
        lock_path = workspace / rel
        if lock_path.is_file() and not lock_path.is_symlink():
            data = _read_safe_json_dict(lock_path)
            valid = data is not None and data.get("schema_version") == "1.0"
            return {"present": True, "valid_v1_0": valid, "path": rel}
    return {"present": False, "valid_v1_0": False}


def _is_calm_model_file(path: Path) -> bool:
    return path.is_file() and (
        path.name == "calm.json" or path.name.endswith(".calm.json")
    )


def _find_calm_models(workspace: Path) -> list[str]:
    arch_dir = workspace / "architecture"
    if not arch_dir.is_dir():
        return []
    return sorted(
        str(p.relative_to(workspace))
        for p in arch_dir.iterdir()
        if _is_calm_model_file(p)
    )


def _resolve_provisioner(provider: str) -> str:
    if provider == "proxmox":
        return "mcp-proxmox-rest"
    if provider in ("aws", "azure"):
        return "opentofu"
    return "ssh_existing"


_SOPS_SKIP_DIRS = frozenset({".git", "node_modules", ".venv", "__pycache__", "dist"})


def _prune_sops_dirs(dirnames: list[str]) -> None:
    dirnames[:] = [d for d in dirnames if d not in _SOPS_SKIP_DIRS]


def _has_sops_config(workspace: Path) -> bool:
    if (workspace / ".sops.yaml").is_file():
        return True
    for _, dirnames, filenames in os.walk(workspace):
        _prune_sops_dirs(dirnames)
        if any(name.endswith(".sops.yaml") for name in filenames):
            return True
    return False


def inspect_workspace_topology(
    workspace: Path, topology_path: Path | None = None
) -> dict[str, Any]:
    """Inspect topology, roles, SOPS status, and frozen QA-11X contracts (read-only)."""
    topo_file = (
        topology_path
        if topology_path is not None
        else _find_default_topology(workspace)
    )
    topology = load_topology(topo_file)
    roles = sorted({role for node in topology["nodes"] for role in node["roles"]})
    sops_present = _has_sops_config(workspace)
    return {
        "schema_version": topology["schema_version"],
        "client": topology["client"],
        "environment": topology["environment"],
        "provider": topology["provider"],
        "provisioner": _resolve_provisioner(str(topology["provider"])),
        "artifact_profile": topology["artifact_delivery"]["profile"],
        "require_qa11x_verdict": topology["artifact_delivery"]["require_qa11x_verdict"],
        "proxy_engine": topology["proxy"]["engine"],
        "stateful": is_topology_stateful(topology),
        "node_count": len(topology["nodes"]),
        "roles": roles,
        "sops_configured": sops_present,
        "observability": topology.get("observability"),
        "anonymization": topology.get("anonymization"),
        "kubernetes": topology.get("kubernetes"),
        "ai_gateway": topology.get("ai_gateway"),
        "qa11x_contracts": {
            "pr_verdict_attestation": _inspect_qa11x_attestation(workspace),
            "fleet_lock": _inspect_fleet_lock(workspace),
            "calm_models": _find_calm_models(workspace),
        },
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Inspect ops-11x client topology (read-only).",
        epilog=EXIT_CODES_HELP,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--workspace", required=True, help="Target infrastructure workspace path."
    )
    parser.add_argument(
        "--topology", default=None, help="Optional explicit topology file path."
    )
    add_dual_ux_flags(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for read-only topology inspection."""
    args = _build_parser().parse_args(argv)
    workspace = Path(args.workspace).resolve()
    topo_path = Path(args.topology) if args.topology else None
    try:
        report = inspect_workspace_topology(workspace, topo_path)
    except (TopologyValidationError, OSError) as exc:
        err = {
            "status": "ERROR",
            "diagnostic_code": "OPS-TOPO-001",
            "error": str(exc),
            "remediation": "Fix topology schema errors against schemas/client-topology.schema.json.",
        }
        env = build_envelope(
            "engine.inspect_topology",
            CliOutcome("ERROR", 2, "OPS-TOPO-001", err["remediation"]),
            err,
        )
        emit_dual_output(
            human_mode=args.human, envelope=env, raw_payload=err, stream=sys.stderr
        )
        return 2
    env = build_envelope(
        "engine.inspect_topology",
        CliOutcome("PASS", 0, "OPS-TOPO-000"),
        report,
    )
    emit_dual_output(human_mode=args.human, envelope=env, raw_payload=report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
