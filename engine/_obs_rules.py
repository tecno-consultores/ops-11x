# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-053, REQ-055: Pure Python 3.15 stdlib observability-lite & CrowdSec hardening rules."""

from __future__ import annotations

import posixpath
import re
from pathlib import Path
from typing import Any

from engine._obs_ports import is_exposed_port_entry, parse_memory_mib
from engine._sarif_rules import HardeningFinding
from engine._yaml_lite import YamlParseError, parse_structured_text

MAX_OBS_RAM_MIB = 1024.0
_OBS_SERVICE_TOKENS = (
    "victoriametrics",
    "victoria-metrics",
    "victorialogs",
    "victoria-logs",
    "glitchtip",
    "crowdsec",
    "beszel",
)
_DOC_SEP_RE = re.compile(r"(?m)^---\s*$")
_FORBIDDEN_SOCK_DIRS = frozenset({"/var/run", "/run", "/var", "/"})
_OBS_NAME_RE = re.compile(r"(?:^|[._-])(obs|observability|crowdsec)(?:$|[._-])")


def is_crowdsec_acquis_file(path: Path) -> bool:
    """Return True when path is a CrowdSec acquisition YAML file (including acquis.d/*)."""
    return (
        path.suffix.lower() in (".yml", ".yaml") and "acquis" in path.as_posix().lower()
    )


def is_obs_compose_path(path: Path) -> bool:
    """Return True when path filename/folder identifies an observability/CrowdSec manifest."""
    if path.suffix.lower() not in (".yml", ".yaml") or is_crowdsec_acquis_file(path):
        return False
    lower_name = path.name.lower()
    lower_posix = path.as_posix().lower()
    return bool(_OBS_NAME_RE.search(lower_name)) or "observability" in lower_posix


def _is_obs_service(name: str, svc_cfg: dict[str, Any]) -> bool:
    haystack = f"{name} {svc_cfg.get('image') or ''}".lower()
    return any(token in haystack for token in _OBS_SERVICE_TOKENS)


def _is_crowdsec_service(svc_name: str, svc_cfg: dict[str, Any]) -> bool:
    haystack = f"{svc_name} {svc_cfg.get('image') or ''}".lower()
    return "crowdsec" in haystack


def _as_dict(val: Any) -> dict[str, Any]:
    return val if isinstance(val, dict) else {}


def _extract_deploy_memory_raw(svc_cfg: dict[str, Any]) -> tuple[bool, Any]:
    deploy = _as_dict(svc_cfg.get("deploy"))
    resources = _as_dict(deploy.get("resources"))
    limits = _as_dict(resources.get("limits"))
    return ("memory" in limits), limits.get("memory")


def _collect_memory_candidates(svc_cfg: dict[str, Any]) -> list[Any]:
    candidates: list[Any] = []
    if "mem_limit" in svc_cfg:
        candidates.append(svc_cfg["mem_limit"])
    has_deploy_mem, deploy_mem = _extract_deploy_memory_raw(svc_cfg)
    if has_deploy_mem:
        candidates.append(deploy_mem)
    return candidates


def _resolve_service_memory_mib(svc_cfg: dict[str, Any]) -> float | None:
    candidates = _collect_memory_candidates(svc_cfg)
    if not candidates:
        return None
    parsed: list[float] = []
    for raw in candidates:
        mib = parse_memory_mib(raw)
        if mib is None:
            return None
        parsed.append(mib)
    return max(parsed)


def _is_forbidden_sock_path(raw: str) -> bool:
    path_part = raw.strip().strip("'\"").split(":", 1)[0]
    if not path_part:
        return False
    norm = posixpath.normpath(path_part)
    if norm.startswith("//"):
        norm = "/" + norm.lstrip("/")
    return "docker.sock" in norm or norm in _FORBIDDEN_SOCK_DIRS


def _volume_has_docker_sock(entry: Any) -> bool:
    if isinstance(entry, str):
        parts = entry.split(":")
        return any(_is_forbidden_sock_path(p) for p in parts[:2])
    if isinstance(entry, dict):
        return any(
            _is_forbidden_sock_path(str(entry.get(k, ""))) for k in ("source", "target")
        )
    return False


def _env_has_docker_host(env_cfg: Any) -> bool:
    if isinstance(env_cfg, dict):
        return any(str(k).strip().upper() == "DOCKER_HOST" for k in env_cfg)
    if isinstance(env_cfg, list):
        return any(
            str(item).strip().upper().split("=", 1)[0] == "DOCKER_HOST"
            for item in env_cfg
        )
    return False


def _has_docker_sock_access(svc_cfg: dict[str, Any]) -> bool:
    volumes = svc_cfg.get("volumes")
    has_vol = isinstance(volumes, list) and any(
        _volume_has_docker_sock(v) for v in volumes
    )
    return has_vol or _env_has_docker_host(svc_cfg.get("environment"))


def _find_service_line(lines: list[str], svc_name: str) -> int:
    pat = re.compile(rf"^\s+{re.escape(svc_name)}\s*:\s*(?:#.*)?$")
    for idx, line in enumerate(lines, start=1):
        if pat.match(line):
            return idx
    return 1


def _check_obs_socket_access(
    uri: str, svc_name: str, svc_cfg: dict[str, Any], lineno: int
) -> list[HardeningFinding]:
    if not _has_docker_sock_access(svc_cfg):
        return []
    return [
        HardeningFinding(
            rule_id="OPS-OBS-001",
            severity="CRITICAL",
            uri=uri,
            start_line=lineno,
            message=(
                f"Service '{svc_name}' must never mount docker.sock/run dir or set "
                "DOCKER_HOST (OPS-RULE-ZERO); use read-only log mounts."
            ),
        )
    ]


def _uses_host_network(svc_cfg: dict[str, Any]) -> bool:
    return str(svc_cfg.get("network_mode") or "").strip().lower() == "host"


def _check_service_obs_ports(
    uri: str, svc_name: str, svc_cfg: dict[str, Any], lineno: int
) -> list[HardeningFinding]:
    ports = svc_cfg.get("ports")
    bad_port = isinstance(ports, list) and any(is_exposed_port_entry(e) for e in ports)
    if not (bad_port or _uses_host_network(svc_cfg)):
        return []
    return [
        HardeningFinding(
            rule_id="OPS-OBS-003",
            severity="HIGH",
            uri=uri,
            start_line=lineno,
            message=(
                f"Service '{svc_name}' exposes observability port on 0.0.0.0/host "
                "network; bind 127.0.0.1 or internal network only (OPS-ZERO-EXPOSURE-01)."
            ),
        )
    ]


def _eval_service_ram(
    uri: str, svc_name: str, svc_cfg: dict[str, Any], lineno: int
) -> tuple[float, list[HardeningFinding]]:
    mib = _resolve_service_memory_mib(svc_cfg)
    if mib is not None:
        return mib, []
    return 0.0, [
        HardeningFinding(
            rule_id="OPS-OBS-002",
            severity="HIGH",
            uri=uri,
            start_line=lineno,
            message=(
                f"Observability service '{svc_name}' missing valid mem_limit "
                "(<= 1024 MiB stack budget required)."
            ),
        )
    ]


def _check_obs_ram_budget(
    uri: str,
    target_services: list[tuple[str, dict[str, Any]]],
    lines: list[str],
) -> list[HardeningFinding]:
    findings: list[HardeningFinding] = []
    total_mib = 0.0
    for svc_name, svc_cfg in target_services:
        lineno = _find_service_line(lines, svc_name)
        mib, svc_hits = _eval_service_ram(uri, svc_name, svc_cfg, lineno)
        total_mib += mib
        findings.extend(svc_hits)
    if total_mib > MAX_OBS_RAM_MIB:
        findings.append(
            HardeningFinding(
                rule_id="OPS-OBS-002",
                severity="HIGH",
                uri=uri,
                start_line=1,
                message=(
                    f"Observability stack declared mem_limit ({total_mib:.1f} MiB) "
                    "exceeds 1024 MiB budget."
                ),
            )
        )
    return findings


def _audit_single_service(
    uri: str,
    name: str,
    svc_cfg: dict[str, Any],
    context: tuple[bool, list[str]],
) -> list[HardeningFinding]:
    is_dedicated_obs, lines = context
    lineno = _find_service_line(lines, name)
    is_obs = is_dedicated_obs or _is_obs_service(name, svc_cfg)
    hits: list[HardeningFinding] = []
    if is_obs or _is_crowdsec_service(name, svc_cfg):
        hits.extend(_check_obs_socket_access(uri, name, svc_cfg, lineno))
        hits.extend(_check_service_obs_ports(uri, name, svc_cfg, lineno))
    return hits


def _select_ram_targets(
    is_dedicated_obs: bool, services: dict[str, Any]
) -> list[tuple[str, dict[str, Any]]]:
    targets: list[tuple[str, dict[str, Any]]] = []
    for svc_name, svc_cfg in services.items():
        if not isinstance(svc_cfg, dict):
            continue
        name = str(svc_name)
        if is_dedicated_obs or _is_obs_service(name, svc_cfg):
            targets.append((name, svc_cfg))
    return targets


def _parse_obs_services(text: str) -> dict[str, Any] | None:
    try:
        parsed = parse_structured_text(text)
    except YamlParseError:
        return None
    services = parsed.get("services") if isinstance(parsed, dict) else None
    return services if isinstance(services, dict) else {}


def _audit_obs_services_map(
    uri: str,
    services: dict[str, Any],
    is_dedicated_obs: bool,
    lines: list[str],
) -> list[HardeningFinding]:
    findings: list[HardeningFinding] = []
    for svc_name, svc_cfg in services.items():
        if isinstance(svc_cfg, dict):
            findings.extend(
                _audit_single_service(
                    uri, str(svc_name), svc_cfg, (is_dedicated_obs, lines)
                )
            )
    ram_targets = _select_ram_targets(is_dedicated_obs, services)
    if ram_targets:
        findings.extend(_check_obs_ram_budget(uri, ram_targets, lines))
    return findings


def audit_observability_compose(
    path: Path, uri: str, text: str
) -> list[HardeningFinding]:
    """Audit Compose manifests for OPS-OBS-001 (sock/DOCKER_HOST), OPS-OBS-002 (RAM), OPS-OBS-003 (ports)."""
    is_dedicated_obs = is_obs_compose_path(path)
    services = _parse_obs_services(text)
    if services is None:
        if not is_dedicated_obs:
            return []
        return [
            HardeningFinding(
                rule_id="OPS-OBS-002",
                severity="HIGH",
                uri=uri,
                start_line=1,
                message="Observability Compose manifest could not be parsed safely; fail-closed check triggered.",
            )
        ]
    return _audit_obs_services_map(uri, services, is_dedicated_obs, text.splitlines())


def _has_yaml_content(doc_text: str) -> bool:
    return any(
        line.strip() and not line.strip().startswith("#")
        for line in doc_text.splitlines()
    )


def _node_has_docker_source(node: Any) -> bool:
    if isinstance(node, dict):
        return _dict_has_docker_source(node)
    if isinstance(node, list):
        return any(_node_has_docker_source(item) for item in node)
    return False


def _is_docker_source_pair(key: Any, val: Any) -> bool:
    return (
        str(key).strip().lower() == "source"
        and isinstance(val, str)
        and val.strip().lower() == "docker"
    )


def _dict_has_docker_source(mapping: dict[str, Any]) -> bool:
    for key, val in mapping.items():
        if _is_docker_source_pair(key, val) or _node_has_docker_source(val):
            return True
    return False


def _check_acquis_doc(
    uri: str, doc_text: str, start_line: int
) -> list[HardeningFinding]:
    if not _has_yaml_content(doc_text):
        return []
    try:
        parsed = parse_structured_text(doc_text)
    except YamlParseError:
        return [
            HardeningFinding(
                rule_id="OPS-OBS-001",
                severity="HIGH",
                uri=uri,
                start_line=start_line,
                message="CrowdSec acquisition YAML could not be parsed safely; fail-closed check triggered.",
            )
        ]
    if _node_has_docker_source(parsed):
        return [
            HardeningFinding(
                rule_id="OPS-OBS-001",
                severity="CRITICAL",
                uri=uri,
                start_line=start_line,
                message="CrowdSec acquisition 'source: docker' violates OPS-RULE-ZERO; use read-only log filenames.",
            )
        ]
    return []


def audit_crowdsec_acquis(uri: str, text: str) -> list[HardeningFinding]:
    """Audit CrowdSec acquis.yaml documents to forbid 'source: docker' (OPS-OBS-001)."""
    findings: list[HardeningFinding] = []
    line_cursor = 1
    for doc in _DOC_SEP_RE.split(text):
        findings.extend(_check_acquis_doc(uri, doc, line_cursor))
        line_cursor += doc.count("\n") + 1
    return findings
