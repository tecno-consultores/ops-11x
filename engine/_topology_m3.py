# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-047: Strictly additive v0.3.0 topology validators (observability-lite & Greenmask)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

_OBS_ENUMS: dict[str, frozenset[str]] = {
    "metrics": frozenset({"victoriametrics", "none"}),
    "logs": frozenset({"victorialogs", "none"}),
    "errors": frozenset({"glitchtip", "none"}),
    "ips": frozenset({"crowdsec", "none"}),
    "hosts": frozenset({"beszel", "none"}),
}
_OBS_KEYS = frozenset({"enabled", "ram_budget_mb", *_OBS_ENUMS.keys()})
_ANON_KEYS = frozenset(
    {"engine", "sops_seed_encrypted", "subset_enabled", "target_environment"}
)
_ANON_TARGET_ENVS = frozenset({"staging", "development", "lab"})


def _is_int_in_range(val: Any, lo: int, hi: int) -> bool:
    return type(val) is int and lo <= val <= hi


def _is_allowed_str(val: Any, choices: frozenset[str]) -> bool:
    return isinstance(val, str) and val in choices


def _validate_obs_engines(obs: dict[str, Any], err_cls: type[ValueError]) -> None:
    for field, choices in _OBS_ENUMS.items():
        if field in obs and not _is_allowed_str(obs[field], choices):
            raise err_cls(f"observability.{field} has invalid engine")


def _validate_obs_scalars(obs: dict[str, Any], err_cls: type[ValueError]) -> None:
    if "enabled" in obs and not isinstance(obs["enabled"], bool):
        raise err_cls("observability.enabled must be a boolean")
    if "ram_budget_mb" in obs and not _is_int_in_range(obs["ram_budget_mb"], 256, 1024):
        raise err_cls(
            "observability.ram_budget_mb must be an integer in 256..1024 (< 1 GB RAM)"
        )


def validate_observability(
    raw_obs: Any,
    ensure_dict: Callable[[Any, str], dict[str, Any]],
    reject_unknown: Callable[[dict[str, Any], frozenset[str], str], None],
    err_cls: type[ValueError],
) -> None:
    """Validate optional additive observability-lite topology block (REQ-047)."""
    obs = ensure_dict(raw_obs, "observability")
    reject_unknown(obs, _OBS_KEYS, "observability")
    _validate_obs_scalars(obs, err_cls)
    _validate_obs_engines(obs, err_cls)


def validate_anonymization(
    raw_anon: Any,
    ensure_dict: Callable[[Any, str], dict[str, Any]],
    reject_unknown: Callable[[dict[str, Any], frozenset[str], str], None],
    err_cls: type[ValueError],
) -> None:
    """Validate optional additive Greenmask anonymization topology block (REQ-047)."""
    anon = ensure_dict(raw_anon, "anonymization")
    reject_unknown(anon, _ANON_KEYS, "anonymization")
    checks: tuple[tuple[bool, str], ...] = (
        (
            anon.get("engine") != "greenmask",
            "anonymization.engine must equal 'greenmask'",
        ),
        (
            anon.get("sops_seed_encrypted") is not True,
            "anonymization.sops_seed_encrypted must be boolean true",
        ),
        (
            "subset_enabled" in anon and not isinstance(anon["subset_enabled"], bool),
            "anonymization.subset_enabled must be a boolean",
        ),
        (
            not _is_allowed_str(anon.get("target_environment"), _ANON_TARGET_ENVS),
            "anonymization.target_environment must be staging|development|lab (never production)",
        ),
    )
    for failed, msg in checks:
        if failed:
            raise err_cls(msg)
