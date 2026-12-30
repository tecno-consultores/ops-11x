# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-064, REQ-066: Pure Python 3.15 stdlib sovereign AI gateway auditor (OPS-AI-001..003)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from engine._ai_governance import (
    check_virtual_key_budgets as _check_virtual_key_budgets,
)
from engine._ai_governance import has_valid_top_budget as _has_valid_top_budget
from engine._ai_governance import parse_ai_config as _parse_ai_config
from engine._obs_ports import (
    is_exposed_port_for,
    is_unsafe_ai_host,
    split_port_spec,
    token_hits_port,
)
from engine._sarif_rules import HardeningFinding
from engine._yaml_lite import YamlParseError, parse_structured_text

AI_PORTS = frozenset({11434, 8085, 4000})
_AI_SERVICE_TOKENS = ("ollama", "bifrost", "litellm", "vllm", "ai-gateway")
_LITELLM_RE = re.compile(r"(?i)litellm")
_ANSIBLE_GUARD_RE = re.compile(r"""(?i)^\s*(fail_msg:|-\s*["']?'litellm'\s+not\s+in)""")
_SECRET_KEY_NORM_TOKENS = (
    "apikey",
    "masterkey",
    "secret",
    "token",
    "password",
    "keyref",
    "authorization",
    "credential",
    "bearer",
)
_LISTEN_KEYS = frozenset({"listen_addr", "listen", "bind_ip", "bind_addr", "host"})
_ENV_REF_RE = re.compile(
    r"^(?:\$\{[A-Za-z_][A-Za-z0-9_]*\}|env\.[A-Za-z_][A-Za-z0-9_]*)$"
)
_SOPS_REF_RE = re.compile(r"^ENC\[AES256_GCM,[^\]]+\]$")
_RAW_LEAF_SECRET_RE = re.compile(
    r"(?i)(?:\bbearer\s+(?!\$\{|ENC\[)[^\s'\"]{6,}|://[^/\s:@]+:(?!\$\{|ENC\[)[^/\s@]+@|\b(?:sk-[A-Za-z0-9_-]{10,}|sk-ant-[A-Za-z0-9_-]{10,}|AIza[0-9A-Za-z_-]{12,}))"
)


_AI_CONFIG_EXCLUDED = ("compose", "traefik", "topology")


def _in_ai_gateway_dir(path: Path) -> bool:
    return "ai-gateway" in {p.lower() for p in path.parent.parts}


def is_ai_config_file(path: Path) -> bool:
    """Return True when path is an AI gateway JSON or YAML config file (e.g. bifrost-config.*)."""
    if path.suffix.lower() not in (".json", ".yml", ".yaml"):
        return False
    lower_name = path.name.lower()
    if any(tok in lower_name for tok in _AI_CONFIG_EXCLUDED):
        return False
    return "bifrost" in lower_name or _in_ai_gateway_dir(path)


def is_ai_compose_path(path: Path) -> bool:
    """Return True when path is an AI gateway Compose manifest."""
    if path.suffix.lower() not in (".yml", ".yaml"):
        return False
    lower_name = path.name.lower()
    lower_posix = path.as_posix().lower()
    return ("compose" in lower_name and "ai" in lower_name) or (
        "ai-gateway" in lower_posix and "compose" in lower_name
    )


def _is_safe_secret_ref(value: str) -> bool:
    trimmed = value.strip().strip("'\"")
    if not trimmed:
        return False
    return bool(_ENV_REF_RE.match(trimmed) or _SOPS_REF_RE.match(trimmed))


def _is_secret_key(key: str) -> bool:
    norm = re.sub(r"[-_]", "", key.lower())
    return any(tok in norm for tok in _SECRET_KEY_NORM_TOKENS)


def _is_cleartext_val(val: Any) -> bool:
    if isinstance(val, bool):
        return False
    if isinstance(val, (int, float)):
        return True
    return isinstance(val, str) and not _is_safe_secret_ref(val)


def _is_ignored_litellm_line(line: str) -> bool:
    stripped = line.strip()
    return (
        not stripped or stripped.startswith("#") or bool(_ANSIBLE_GUARD_RE.match(line))
    )


def scan_litellm_lines(uri: str, text: str) -> list[HardeningFinding]:
    """Flag any non-comment reference to banned LiteLLM across infra manifests (OPS-AI-001)."""
    return [
        HardeningFinding(
            rule_id="OPS-AI-001",
            severity="CRITICAL",
            uri=uri,
            start_line=lineno,
            message=(
                "LiteLLM Proxy is permanently forbidden by ops-11x policy "
                "(2026 supply-chain/CISA KEV); use Ollama + Bifrost (Apache-2.0)."
            ),
        )
        for lineno, line in enumerate(text.splitlines(), start=1)
        if not _is_ignored_litellm_line(line) and _LITELLM_RE.search(line)
    ]


def _is_ai_service(name: str, svc_cfg: dict[str, Any]) -> bool:
    haystack = f"{name} {svc_cfg.get('image') or ''}".lower()
    return any(tok in haystack for tok in _AI_SERVICE_TOKENS)


def _find_service_line(lines: list[str], svc_name: str) -> int:
    pat = re.compile(rf"^\s+{re.escape(svc_name)}\s*:\s*(?:#.*)?$")
    for idx, line in enumerate(lines, start=1):
        if pat.match(line):
            return idx
    return 1


def _is_public_ai_dict_port(entry: dict[str, Any]) -> bool:
    host = str(entry.get("host_ip") or "").strip()
    if not is_unsafe_ai_host(host):
        return False
    return token_hits_port(entry.get("published", ""), AI_PORTS) or token_hits_port(
        entry.get("target", ""), AI_PORTS
    )


def _is_public_ai_str_port(entry: str) -> bool:
    host, ports = split_port_spec(entry)
    return is_unsafe_ai_host(host) and any(token_hits_port(p, AI_PORTS) for p in ports)


def _is_public_ai_port_entry(entry: Any) -> bool:
    if isinstance(entry, dict):
        return _is_public_ai_dict_port(entry)
    return isinstance(entry, str) and _is_public_ai_str_port(entry)


def _has_exposed_ai_port_entry(ports: Any) -> bool:
    if not isinstance(ports, list):
        return False
    return any(
        is_exposed_port_for(entry, AI_PORTS) or _is_public_ai_port_entry(entry)
        for entry in ports
    )


def _service_exposes_ai_port(svc_cfg: dict[str, Any], check_host_net: bool) -> bool:
    if (
        check_host_net
        and str(svc_cfg.get("network_mode") or "").strip().lower() == "host"
    ):
        return True
    return _has_exposed_ai_port_entry(svc_cfg.get("ports"))


def _check_ai_service(
    uri: str, svc_name: str, svc_cfg: dict[str, Any], ctx: tuple[bool, list[str]]
) -> list[HardeningFinding]:
    check_host_net, lines = ctx
    if not _service_exposes_ai_port(svc_cfg, check_host_net):
        return []
    return [
        HardeningFinding(
            rule_id="OPS-AI-002",
            severity="HIGH",
            uri=uri,
            start_line=_find_service_line(lines, svc_name),
            message=(
                f"AI gateway service '{svc_name}' exposes inference/gateway port on "
                "0.0.0.0, public IP, or host network; bind 127.0.0.1 only (OPS-ZERO-EXPOSURE-01)."
            ),
        )
    ]


def audit_ai_compose(path: Path, uri: str, text: str) -> list[HardeningFinding]:
    """Audit Compose manifests for AI port exposure on any service (OPS-AI-002)."""
    try:
        parsed = parse_structured_text(text)
    except YamlParseError:
        if not is_ai_compose_path(path):
            return []
        return [
            HardeningFinding(
                "OPS-AI-002",
                "HIGH",
                uri,
                1,
                "AI gateway Compose manifest could not be parsed safely; fail-closed check triggered.",
            )
        ]
    services = parsed.get("services") if isinstance(parsed, dict) else None
    if not isinstance(services, dict):
        return []
    return _audit_ai_services_map(path, uri, services, text.splitlines())


def _audit_ai_services_map(
    path: Path, uri: str, services: dict[str, Any], lines: list[str]
) -> list[HardeningFinding]:
    is_dedicated = is_ai_compose_path(path)
    out: list[HardeningFinding] = []
    for svc_name, svc_cfg in services.items():
        if not isinstance(svc_cfg, dict):
            continue
        name = str(svc_name)
        check_host_net = is_dedicated or _is_ai_service(name, svc_cfg)
        out.extend(_check_ai_service(uri, name, svc_cfg, (check_host_net, lines)))
    return out


def _find_key_line(lines: list[str], key: str, used: set[int]) -> int:
    pat = re.compile(rf'(?:^|\s)"?{re.escape(key)}"?\s*:')
    for idx, line in enumerate(lines, start=1):
        if pat.search(line) and idx not in used:
            used.add(idx)
            return idx
    return 1


def _make_ai003_secret(uri: str, lineno: int) -> HardeningFinding:
    return HardeningFinding(
        rule_id="OPS-AI-003",
        severity="CRITICAL",
        uri=uri,
        start_line=lineno,
        message=(
            "Cleartext AI gateway API key or credential forbidden outside "
            "SOPS/env reference (SEC-06 redacted)."
        ),
    )


def _check_secret_value(
    val: Any,
    lineno: int,
    ctx: tuple[str, list[str], set[int]],
    findings: list[HardeningFinding],
) -> None:
    uri = ctx[0]
    if isinstance(val, dict):
        _walk_secret_container(val, lineno, ctx, findings)
        return
    if isinstance(val, list):
        for item in val:
            _check_secret_value(item, lineno, ctx, findings)
        return
    if _is_cleartext_val(val):
        findings.append(_make_ai003_secret(uri, lineno))


def _walk_secret_container(
    mapping: dict[str, Any],
    lineno: int,
    ctx: tuple[str, list[str], set[int]],
    findings: list[HardeningFinding],
) -> None:
    for sub_key, sub_val in mapping.items():
        if isinstance(sub_val, (dict, list)):
            _walk_ai_config(sub_val, ctx, findings)
        elif _is_secret_key(str(sub_key)) or _is_cleartext_val(sub_val):
            _check_secret_value(sub_val, lineno, ctx, findings)


def _extract_listen_host(val: str) -> str:
    stripped = val.strip()
    if stripped.startswith("["):
        return stripped.partition("]:")[0] + "]" if "]:" in stripped else stripped
    if stripped.count(":") > 1:
        return stripped
    return stripped.rsplit(":", 1)[0] if ":" in stripped else stripped


def _check_listen_addr(
    key: str, val: Any, lineno: int, uri: str
) -> list[HardeningFinding]:
    if key.lower() not in _LISTEN_KEYS or not isinstance(val, str):
        return []
    if is_unsafe_ai_host(_extract_listen_host(val)):
        return [
            HardeningFinding(
                "OPS-AI-002",
                "HIGH",
                uri,
                lineno,
                "AI gateway listen address must bind 127.0.0.1/private interface, never 0.0.0.0.",
            )
        ]
    return []


def _walk_ai_list(
    items: list[Any],
    ctx: tuple[str, list[str], set[int]],
    findings: list[HardeningFinding],
) -> None:
    for item in items:
        _walk_ai_config(item, ctx, findings)


def _walk_ai_config(
    node: Any,
    ctx: tuple[str, list[str], set[int]],
    findings: list[HardeningFinding],
) -> None:
    if isinstance(node, dict):
        _walk_ai_dict(node, ctx, findings)
    elif isinstance(node, list):
        _walk_ai_list(node, ctx, findings)
    elif isinstance(node, str) and _RAW_LEAF_SECRET_RE.search(node):
        findings.append(_make_ai003_secret(ctx[0], 1))


def _walk_ai_dict(
    mapping: dict[str, Any],
    ctx: tuple[str, list[str], set[int]],
    findings: list[HardeningFinding],
) -> None:
    uri, lines, used = ctx
    for raw_key, val in mapping.items():
        key = str(raw_key)
        lineno = _find_key_line(lines, key, used)
        findings.extend(_check_listen_addr(key, val, lineno, uri))
        if _is_secret_key(key):
            _check_secret_value(val, lineno, ctx, findings)
        else:
            _walk_ai_config(val, ctx, findings)


def _provider_keys(prov: Any) -> list[Any]:
    if not isinstance(prov, dict):
        return []
    keys = prov.get("keys")
    return keys if isinstance(keys, list) else []


def _collect_provider_key_entries(parsed: dict[str, Any]) -> list[Any]:
    providers = parsed.get("providers")
    if not isinstance(providers, dict):
        return []
    entries: list[Any] = []
    for prov in providers.values():
        entries.extend(_provider_keys(prov))
    return entries


def _collect_gov_vkey_entries(parsed: dict[str, Any]) -> list[Any]:
    gov = parsed.get("governance")
    if not isinstance(gov, dict):
        return []
    vkeys = gov.get("virtual_keys")
    return vkeys if isinstance(vkeys, list) else []


def _collect_top_vkey_entries(parsed: dict[str, Any]) -> list[Any]:
    vkeys = parsed.get("virtual_keys")
    return vkeys if isinstance(vkeys, list) else []


def _flag_unsafe_key_value(
    val: Any,
    ctx: tuple[str, list[str], set[int]],
    findings: list[HardeningFinding],
) -> None:
    if isinstance(val, str) and _is_safe_secret_ref(val):
        return
    uri, lines, used = ctx
    lineno = _find_key_line(lines, "value", used)
    findings.append(_make_ai003_secret(uri, lineno))


def _check_bifrost_key_values(
    parsed: dict[str, Any],
    ctx: tuple[str, list[str], set[int]],
    findings: list[HardeningFinding],
) -> None:
    entries = [
        *_collect_provider_key_entries(parsed),
        *_collect_gov_vkey_entries(parsed),
        *_collect_top_vkey_entries(parsed),
    ]
    for entry in entries:
        if isinstance(entry, dict) and "value" in entry:
            _flag_unsafe_key_value(entry["value"], ctx, findings)


def audit_ai_config(path: Path, uri: str, text: str) -> list[HardeningFinding]:
    """Audit Bifrost / AI gateway JSON or YAML config for keys, listen addr, and budget caps."""
    ok, parsed = _parse_ai_config(path, text)
    if not ok or not isinstance(parsed, dict):
        return [
            HardeningFinding(
                "OPS-AI-003",
                "HIGH",
                uri,
                1,
                "AI gateway configuration could not be parsed safely as an object; fail-closed triggered.",
            )
        ]
    findings: list[HardeningFinding] = []
    used_lines: set[int] = set()
    ctx = (uri, text.splitlines(), used_lines)
    _walk_ai_config(parsed, ctx, findings)
    _check_bifrost_key_values(parsed, ctx, findings)
    if not _has_valid_top_budget(parsed):
        findings.append(
            HardeningFinding(
                "OPS-AI-003",
                "HIGH",
                uri,
                1,
                "AI gateway config missing finite positive budget_usd_monthly or governance.budgets cap.",
            )
        )
    findings.extend(_check_virtual_key_budgets(uri, parsed))
    return findings
