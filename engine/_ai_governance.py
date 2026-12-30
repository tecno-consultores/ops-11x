# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-066, REQ-114: Bifrost AI Gateway governance budgets, virtual keys, and strict JSON/YAML parsing."""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

from engine._sarif_rules import HardeningFinding
from engine._yaml_lite import YamlParseError, parse_structured_text


def is_finite_positive_budget(raw: Any) -> bool:
    """Return True when raw is a finite strictly positive numeric budget."""
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        return False
    return math.isfinite(raw) and raw > 0


def _is_valid_budget_id(raw: Any) -> bool:
    return isinstance(raw, str) and bool(raw.strip())


def _is_valid_budget_entry(entry: Any) -> bool:
    return (
        isinstance(entry, dict)
        and _is_valid_budget_id(entry.get("id"))
        and is_finite_positive_budget(entry.get("max_limit"))
    )


def _gov_list(config: dict[str, Any], key: str) -> list[Any] | None:
    gov = config.get("governance")
    if not isinstance(gov, dict):
        return None
    val = gov.get(key)
    return val if isinstance(val, list) else None


def _has_official_bifrost_budget(config: dict[str, Any]) -> bool:
    budgets = _gov_list(config, "budgets")
    if not budgets:
        return False
    return all(_is_valid_budget_entry(b) for b in budgets)


def _valid_budget_ids(config: dict[str, Any]) -> frozenset[str]:
    budgets = _gov_list(config, "budgets")
    if not budgets:
        return frozenset()
    return frozenset(str(b["id"]).strip() for b in budgets if _is_valid_budget_entry(b))


def has_valid_top_budget(config: dict[str, Any]) -> bool:
    """Verify either legacy budget_usd_monthly or official Bifrost governance.budgets."""
    return is_finite_positive_budget(
        config.get("budget_usd_monthly")
    ) or _has_official_bifrost_budget(config)


def _is_unbounded_official_vkey(entry: Any, valid_ids: frozenset[str]) -> bool:
    if not isinstance(entry, dict):
        return True
    bid = entry.get("budget_id")
    if isinstance(bid, str) and bid.strip() in valid_ids:
        return False
    return not is_finite_positive_budget(entry.get("budget_usd_monthly"))


def _eval_official_vkey_list(
    uri: str, vkeys: list[Any], valid_ids: frozenset[str]
) -> list[HardeningFinding]:
    return [
        HardeningFinding(
            "OPS-AI-003",
            "HIGH",
            uri,
            1,
            "Bifrost governance.virtual_keys entry missing valid budget_id or positive budget.",
        )
        for entry in vkeys
        if _is_unbounded_official_vkey(entry, valid_ids)
    ]


def _check_official_vkeys(uri: str, config: dict[str, Any]) -> list[HardeningFinding]:
    gov = config.get("governance")
    if not isinstance(gov, dict) or "virtual_keys" not in gov:
        return []
    vkeys = gov["virtual_keys"]
    if not isinstance(vkeys, list):
        return [
            HardeningFinding(
                "OPS-AI-003",
                "HIGH",
                uri,
                1,
                "Bifrost governance.virtual_keys must be a list of virtual key objects.",
            )
        ]
    return _eval_official_vkey_list(uri, vkeys, _valid_budget_ids(config))


def _is_unbounded_legacy_vkey(entry: Any) -> bool:
    return not isinstance(entry, dict) or not is_finite_positive_budget(
        entry.get("budget_usd_monthly")
    )


def _check_legacy_vkeys(uri: str, config: dict[str, Any]) -> list[HardeningFinding]:
    if "virtual_keys" not in config:
        return []
    vkeys = config["virtual_keys"]
    if not isinstance(vkeys, list):
        return [
            HardeningFinding(
                "OPS-AI-003",
                "HIGH",
                uri,
                1,
                "AI gateway virtual_keys must be a list of virtual key objects.",
            )
        ]
    return [
        HardeningFinding(
            "OPS-AI-003",
            "HIGH",
            uri,
            1,
            "AI gateway virtual_keys entry missing finite positive budget_usd_monthly cap.",
        )
        for entry in vkeys
        if _is_unbounded_legacy_vkey(entry)
    ]


def check_virtual_key_budgets(
    uri: str, config: dict[str, Any]
) -> list[HardeningFinding]:
    """Validate virtual_keys entries in both official Bifrost governance and v1.x schemas."""
    return [
        *_check_official_vkeys(uri, config),
        *_check_legacy_vkeys(uri, config),
    ]


def _reject_dup_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise ValueError(f"Duplicate JSON key rejected: {key!r}")
        out[key] = val
    return out


def _reject_json_constant(marker: str) -> Any:
    raise ValueError(f"Non-finite JSON constant forbidden: {marker}")


def parse_ai_config(path: Path, text: str) -> tuple[bool, Any]:
    """Parse Bifrost JSON/YAML strictly rejecting duplicate keys and NaN/Infinity."""
    try:
        if path.suffix.lower() == ".json":
            return True, json.loads(
                text,
                object_pairs_hook=_reject_dup_json_keys,
                parse_constant=_reject_json_constant,
            )
        return True, parse_structured_text(text)
    except (ValueError, YamlParseError):
        return False, None
