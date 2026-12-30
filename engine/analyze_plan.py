# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-026, REQ-033, REQ-034: Deterministic offline blast-radius analyzer (OpenTofu/Ansible/Compose/Squawk)."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from engine._cli_ux import (
    EXIT_CODES_HELP,
    add_dual_ux_flags,
    build_envelope,
    emit_dual_output,
    outcome_for,
)
from engine._fs_safe import read_regular_nofollow_bytes
from engine._yaml_lite import YamlParseError, parse_structured_text

_STATEFUL_TF_TYPES = frozenset(
    {
        "aws_db_instance",
        "aws_rds_cluster",
        "aws_ebs_volume",
        "aws_s3_bucket",
        "aws_efs_file_system",
        "aws_dynamodb_table",
        "azurerm_postgresql_flexible_server",
        "azurerm_mysql_flexible_server",
        "azurerm_mssql_database",
        "azurerm_managed_disk",
        "azurerm_storage_account",
        "proxmox_virtual_environment_vm",
        "docker_volume",
    }
)
_STATEFUL_NAME_RE = re.compile(
    r"(?i)(postgres|mysql|mariadb|keydb|redis|stateful|database|db_data|volume|restic)"
)
_SQUAWK_DESTRUCTIVE_RULES = frozenset(
    {
        "ban-drop-column",
        "ban-drop-table",
        "ban-drop-database",
        "ban-truncate",
        "ban-drop-not-null",
    }
)
_SQUAWK_LOCK_RULES = frozenset(
    {
        "adding-field-with-default",
        "require-concurrent-index-creation",
        "changing-column-type",
        "adding-not-nullable-field",
        "adding-foreign-key-constraint",
    }
)
_DESTRUCTIVE_SQL_RE = re.compile(
    r"(?i)\b(DROP\s+(?:TABLE|COLUMN|DATABASE|SCHEMA|CONSTRAINT)|TRUNCATE(?:\s+TABLE)?\s+[A-Za-z_\"])"
)
_MAX_PLAN_BYTES = 10 * 1024 * 1024


class PlanAnalysisError(ValueError):
    """Raised fail-closed when a plan input cannot be parsed or classified."""


@dataclass
class _BlastAccumulator:
    source_format: str
    create: int = 0
    update: int = 0
    replace: int = 0
    delete: int = 0
    destructive_targets: list[dict[str, str]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _is_stateful_resource(resource_type: str, address: str) -> bool:
    if resource_type in _STATEFUL_TF_TYPES:
        return True
    return bool(_STATEFUL_NAME_RE.search(address))


def _is_replace_action(actions: list[str]) -> bool:
    return set(actions) == {"delete", "create"}


def _record_tf_actions(
    acc: _BlastAccumulator, address: str, rtype: str, actions: list[str]
) -> None:
    if _is_replace_action(actions):
        acc.replace += 1
        _flag_if_stateful(acc, address, rtype, "replace")
        return
    if "delete" in actions:
        acc.delete += 1
        _flag_if_stateful(acc, address, rtype, "delete")
        return
    acc.create += int("create" in actions)
    acc.update += int("update" in actions and "create" not in actions)


def _flag_if_stateful(
    acc: _BlastAccumulator, address: str, rtype: str, action: str
) -> None:
    if not _is_stateful_resource(rtype, address):
        acc.warnings.append(f"Non-stateful resource scheduled for {action}: {address}")
        return
    acc.destructive_targets.append(
        {
            "address": address,
            "resource_type": rtype,
            "action": action,
            "reason": (
                "Stateful database, volume, or node scheduled for destructive "
                f"{action} without verified backup override (OPS-BACKUP-BEFORE-MUTATE-01)."
            ),
        }
    )


def _str_field(mapping: dict[str, Any], key: str, default: str) -> str:
    val = mapping.get(key)
    return str(val) if val else default


def _extract_tf_actions(rc: Any) -> tuple[str, str, list[str]] | None:
    if not isinstance(rc, dict):
        return None
    change = rc.get("change")
    if not isinstance(change, dict):
        return None
    actions = change.get("actions")
    if not isinstance(actions, list):
        return None
    return (
        _str_field(rc, "address", "unknown"),
        _str_field(rc, "type", "unknown"),
        [str(a) for a in actions],
    )


def _analyze_opentofu(payload: dict[str, Any]) -> _BlastAccumulator:
    raw_changes = payload.get("resource_changes")
    if not isinstance(raw_changes, list):
        raise PlanAnalysisError("OpenTofu plan resource_changes must be a JSON array")
    acc = _BlastAccumulator(source_format="opentofu_plan_json")
    for rc in raw_changes:
        extracted = _extract_tf_actions(rc)
        if extracted is not None:
            _record_tf_actions(acc, *extracted)
    return acc


def _has_destructive_verb(state: str, lower_blob: str) -> bool:
    return state == "absent" or any(v in lower_blob for v in ("destroy", "drop"))


def _is_destructive_ansible_task(name: str, task: dict[str, Any]) -> bool:
    state = str(task.get("state") or "").lower()
    blob = f"{name} {task.get('action', '')} {task.get('cmd', '')}"
    return _has_destructive_verb(state, blob.lower()) and bool(
        _STATEFUL_NAME_RE.search(blob)
    )


def _record_ansible_task(acc: _BlastAccumulator, task: Any) -> None:
    if not isinstance(task, dict):
        return
    name = str(task.get("name") or "unnamed-task")
    if _is_destructive_ansible_task(name, task):
        acc.delete += 1
        acc.destructive_targets.append(
            {
                "address": name,
                "resource_type": "ansible_task",
                "action": "delete",
                "reason": "Ansible check/diff schedules destructive action on stateful target.",
            }
        )
        return
    acc.delete += int(str(task.get("state") or "").lower() == "absent")
    acc.update += int(task.get("changed") is True)


def _extract_strict_list(
    payload: dict[str, Any], keys: tuple[str, ...], label: str
) -> list[Any]:
    out: list[Any] = []
    for key in keys:
        if key not in payload:
            continue
        val = payload[key]
        if not isinstance(val, list):
            raise PlanAnalysisError(f"{label} '{key}' must be a JSON/YAML array")
        out.extend(val)
    return out


def _analyze_ansible(payload: dict[str, Any]) -> _BlastAccumulator:
    acc = _BlastAccumulator(source_format="ansible_check_diff")
    tasks = _extract_strict_list(payload, ("tasks", "changed_tasks"), "Ansible")
    for task in tasks:
        _record_ansible_task(acc, task)
    return acc


def _collect_compose_removed(
    acc: _BlastAccumulator, before: dict[str, Any], after: dict[str, Any]
) -> None:
    for svc in sorted(set(before.keys()) - set(after.keys())):
        acc.delete += 1
        _flag_if_stateful(acc, f"service.{svc}", "docker_service", "delete")
    acc.create += len(set(after.keys()) - set(before.keys()))
    for svc in sorted(set(before.keys()) & set(after.keys())):
        if before[svc] != after[svc]:
            acc.update += 1


def _extract_compose_dict_pair(
    payload: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    before = payload.get("before")
    after = payload.get("after")
    if not isinstance(before, dict) or not isinstance(after, dict):
        raise PlanAnalysisError(
            "Compose diff 'before' and 'after' must be JSON/YAML objects"
        )
    return before, after


def _dict_or_empty(val: Any) -> dict[str, Any]:
    return val if isinstance(val, dict) else {}


def _collect_compose_removed_volumes(
    acc: _BlastAccumulator, before_root: dict[str, Any], after_root: dict[str, Any]
) -> None:
    b_vols = before_root.get("volumes")
    a_vols = after_root.get("volumes")
    if not isinstance(b_vols, dict):
        return
    after_keys = set(a_vols.keys()) if isinstance(a_vols, dict) else set()
    for vol in sorted(set(b_vols.keys()) - after_keys):
        acc.delete += 1
        _flag_if_stateful(acc, f"volume.{vol}", "docker_volume", "delete")


def _analyze_compose_diff(
    acc: _BlastAccumulator, before: dict[str, Any], after: dict[str, Any]
) -> None:
    _collect_compose_removed(
        acc,
        _dict_or_empty(before.get("services")),
        _dict_or_empty(after.get("services")),
    )
    _collect_compose_removed_volumes(acc, before, after)


def _analyze_compose(payload: dict[str, Any]) -> _BlastAccumulator:
    acc = _BlastAccumulator(source_format="compose_config")
    if "before" in payload or "after" in payload:
        before, after = _extract_compose_dict_pair(payload)
        _analyze_compose_diff(acc, before, after)
        return acc
    services = payload.get("services")
    if not isinstance(services, dict):
        raise PlanAnalysisError("Compose 'services' must be a JSON/YAML object")
    acc.create = len(services)
    return acc


def _is_destructive_squawk(rule: str, msg: str) -> bool:
    return rule in _SQUAWK_DESTRUCTIVE_RULES or bool(_DESTRUCTIVE_SQL_RE.search(msg))


def _first_str(mapping: dict[str, Any], keys: tuple[str, ...], default: str) -> str:
    for key in keys:
        if mapping.get(key):
            return str(mapping[key])
    return default


def _record_squawk_item(acc: _BlastAccumulator, item: Any) -> None:
    if not isinstance(item, dict):
        return
    rule = _first_str(item, ("rule_name", "rule"), "squawk-rule")
    target = _first_str(item, ("file", "migration"), "migration.sql")
    msg = _str_field(item, "message", rule)
    is_drop = _is_destructive_squawk(rule, msg)
    if is_drop or rule in _SQUAWK_LOCK_RULES:
        acc.delete += int(is_drop)
        acc.replace += int(not is_drop)
        acc.destructive_targets.append(
            {
                "address": target,
                "resource_type": "postgres17_migration",
                "action": rule,
                "reason": f"Squawk destructive or table-locking PG17 migration blocked: {msg}",
            }
        )
        return
    acc.update += 1


def _analyze_squawk(items: list[Any]) -> _BlastAccumulator:
    acc = _BlastAccumulator(source_format="squawk_migrations")
    for item in items:
        _record_squawk_item(acc, item)
    return acc


def _analyze_squawk_dict(parsed: dict[str, Any]) -> _BlastAccumulator:
    raw = _extract_strict_list(parsed, ("squawk_violations", "violations"), "Squawk")
    return _analyze_squawk(raw)


_DICT_PLAN_DISPATCH: tuple[tuple[frozenset[str], Any], ...] = (
    (frozenset({"resource_changes"}), _analyze_opentofu),
    (frozenset({"squawk_violations", "violations"}), _analyze_squawk_dict),
    (frozenset({"tasks", "changed_tasks"}), _analyze_ansible),
    (frozenset({"services", "before", "after"}), _analyze_compose),
)


def _detect_and_analyze(parsed: Any) -> _BlastAccumulator:
    if isinstance(parsed, list):
        return _analyze_squawk(parsed)
    if not isinstance(parsed, dict):
        raise PlanAnalysisError("Plan payload must be a JSON/YAML object or array")
    keys = set(parsed.keys())
    for trigger_keys, handler in _DICT_PLAN_DISPATCH:
        if keys & trigger_keys:
            result: _BlastAccumulator = handler(parsed)
            return result
    raise PlanAnalysisError("Unrecognized plan payload format")


def _compute_risk_level(acc: _BlastAccumulator) -> str:
    if acc.destructive_targets:
        return "DESTRUCTIVE"
    if acc.delete > 0 or acc.replace > 0:
        return "HIGH"
    if acc.update > 0:
        return "MEDIUM"
    return "LOW"


def _load_plan_payload(plan_path: Path) -> Any:
    try:
        raw_bytes = read_regular_nofollow_bytes(plan_path, max_bytes=_MAX_PLAN_BYTES)
        raw = raw_bytes.decode("utf-8")
    except FileNotFoundError as exc:
        raise PlanAnalysisError(f"Plan file not found: {plan_path}") from exc
    except (ValueError, OSError, UnicodeDecodeError) as exc:
        raise PlanAnalysisError(str(exc)) from exc
    try:
        return parse_structured_text(raw)
    except YamlParseError as exc:
        raise PlanAnalysisError(f"Invalid plan payload: {exc}") from exc


def analyze_plan(
    plan_path: Path, *, backup_override_verified: bool = False
) -> dict[str, Any]:
    """Classify infrastructure plan blast radius deterministically offline (REQ-034)."""
    parsed = _load_plan_payload(plan_path)
    acc = _detect_and_analyze(parsed)
    risk = _compute_risk_level(acc)
    blocked = risk == "DESTRUCTIVE" and not backup_override_verified
    return {
        "schema_version": "1.0.0",
        "source_format": acc.source_format,
        "risk_level": risk,
        "blocked": blocked,
        "backup_override_verified": backup_override_verified,
        "resource_counts": {
            "create": acc.create,
            "update": acc.update,
            "replace": acc.replace,
            "delete": acc.delete,
        },
        "destructive_targets": acc.destructive_targets,
        "warnings": acc.warnings,
        "generated_at_utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Analyze plan blast radius offline",
        epilog=EXIT_CODES_HELP,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--plan", required=True, help="Path to plan JSON/YAML file")
    parser.add_argument(
        "--backup-override-verified",
        action="store_true",
        help="Explicitly confirm verified Restic backup + logical dump override",
    )
    add_dual_ux_flags(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for offline blast-radius analysis."""
    args = _build_parser().parse_args(argv)
    try:
        result = analyze_plan(
            Path(args.plan), backup_override_verified=args.backup_override_verified
        )
    except (PlanAnalysisError, OSError) as exc:
        print(
            json.dumps(
                {
                    "status": "ERROR",
                    "diagnostic_code": "OPS-BLAST-002",
                    "error": str(exc),
                    "remediation": "Supply a valid OpenTofu, Compose, or Squawk JSON/YAML plan.",
                },
                separators=(",", ":"),
            ),
            file=sys.stderr,
        )
        return 2
    outcome = outcome_for(
        not result["blocked"],
        "OPS-BLAST-000",
        (
            1,
            "OPS-BLAST-001",
            "Verify encrypted Restic backup + logical dump and pass --backup-override-verified.",
        ),
    )
    env = build_envelope("engine.analyze_plan", outcome, result)
    emit_dual_output(human_mode=args.human, envelope=env, raw_payload=result)
    return outcome.exit_code


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
