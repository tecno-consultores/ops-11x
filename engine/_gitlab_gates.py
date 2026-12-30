# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""GitLab CI manual-gate, protected-branch, and extends resolution helpers (OPS-GL-003/004)."""

from __future__ import annotations

import re
from typing import Any

_PINNED_REF_RE = re.compile(r"^([a-f0-9]{40}|v?\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?)$")
_PROTECTED_GUARD_RE = re.compile(
    r"""CI_COMMIT_REF_PROTECTED\s*==\s*['"]?true['"]?""", re.IGNORECASE
)
_KNOWN_MANUAL_TEMPLATES = frozenset({".ops11x_deploy_ssh_forced_command"})
_MANUAL_TEMPLATE_FILE = "deploy-ssh-forced-command.yml"


def is_ops_templates_project(project: str) -> bool:
    """Return True when project belongs to the protected ops-11x-templates group."""
    return project == "ops-11x-templates" or project.startswith("ops-11x-templates/")


def is_pinned_remote_template(item: Any) -> bool:
    """Return True when include dict pins an immutable ref inside ops-11x-templates."""
    if not isinstance(item, dict) or "remote" in item:
        return False
    ref = str(item.get("ref", "")).strip()
    project = str(item.get("project", "")).strip()
    return is_ops_templates_project(project) and bool(_PINNED_REF_RE.fullmatch(ref))


def normalize_include_entries(raw_inc: Any) -> list[Any]:
    """Normalize GitLab include value (scalar, dict, or list) into a list."""
    if isinstance(raw_inc, list):
        return raw_inc
    return [raw_inc] if raw_inc else []


def _is_rule_protected(rule: Any) -> bool:
    if not isinstance(rule, dict):
        return False
    if str(rule.get("when", "")).strip().lower() == "never":
        return True
    if_expr = rule.get("if")
    if not isinstance(if_expr, str) or "||" in if_expr:
        return False
    return bool(_PROTECTED_GUARD_RE.search(if_expr))


def _is_active_protected_rule(rule: Any) -> bool:
    if not isinstance(rule, dict):
        return False
    return str(rule.get("when", "")).strip().lower() != "never" and _is_rule_protected(
        rule
    )


def _is_protected_rule_list(rules: list[Any]) -> bool:
    return any(_is_active_protected_rule(r) for r in rules) and all(
        _is_rule_protected(r) for r in rules
    )


def has_protected_branch_guard(job: dict[str, Any]) -> bool:
    """Return True when job rules require CI_COMMIT_REF_PROTECTED == 'true' without bypasses."""
    rules = job.get("rules")
    return isinstance(rules, list) and bool(rules) and _is_protected_rule_list(rules)


def _is_rule_blocking_or_manual(rule: Any) -> bool:
    if not isinstance(rule, dict):
        return False
    when_val = str(rule.get("when", "")).strip().lower()
    return when_val in ("manual", "never")


def _is_manual_rule(rule: Any) -> bool:
    return (
        isinstance(rule, dict) and str(rule.get("when", "")).strip().lower() == "manual"
    )


def _rules_enforce_manual(rules: list[Any]) -> bool:
    return any(_is_manual_rule(r) for r in rules) and all(
        _is_rule_blocking_or_manual(r) for r in rules
    )


def _entry_file_names(raw_file: Any) -> list[str]:
    if isinstance(raw_file, str):
        return [raw_file]
    if isinstance(raw_file, list):
        return [item for item in raw_file if isinstance(item, str)]
    return []


def _is_manual_template_file(raw_path: str) -> bool:
    return raw_path.strip().rsplit("/", 1)[-1] == _MANUAL_TEMPLATE_FILE


def _includes_manual_deploy_template(item: Any) -> bool:
    if not isinstance(item, dict) or not is_pinned_remote_template(item):
        return False
    return any(_is_manual_template_file(f) for f in _entry_file_names(item.get("file")))


def _job_level_manual_gate(job: dict[str, Any]) -> bool:
    rules = job.get("rules")
    if isinstance(rules, list) and rules:
        return _rules_enforce_manual(rules)
    return str(job.get("when", "")).strip().lower() == "manual"


def _overrides_manual_unsafely(tpl: Any) -> bool:
    if not isinstance(tpl, dict):
        return False
    if "rules" not in tpl and "when" not in tpl:
        return False
    return not _job_level_manual_gate(tpl)


def _last_known_manual_index(names: list[str]) -> int:
    last_idx = -1
    for idx, name in enumerate(names):
        if name in _KNOWN_MANUAL_TEMPLATES:
            last_idx = idx
    return last_idx


def _extends_list_safe(ext: list[Any], doc: dict[str, Any]) -> bool:
    names = [str(item).strip() for item in ext]
    last_idx = _last_known_manual_index(names)
    if last_idx < 0:
        return False
    return not any(
        _overrides_manual_unsafely(doc.get(t)) for t in names[last_idx + 1 :]
    )


def _extends_known_manual_gate(job: dict[str, Any], doc: dict[str, Any]) -> bool:
    ext = job.get("extends")
    if isinstance(ext, str):
        return ext.strip() in _KNOWN_MANUAL_TEMPLATES
    if isinstance(ext, list):
        return _extends_list_safe(ext, doc)
    return False


def _is_unsafe_tpl_def(tpl: Any) -> bool:
    return not isinstance(tpl, dict) or not _job_level_manual_gate(tpl)


def _has_unsafe_local_template_override(doc: dict[str, Any]) -> bool:
    return any(
        _is_unsafe_tpl_def(doc[tpl_name])
        for tpl_name in _KNOWN_MANUAL_TEMPLATES
        if tpl_name in doc
    )


def allows_known_manual_extends(doc: dict[str, Any]) -> bool:
    """Return True when doc pins deploy-ssh-forced-command.yml without unsafe local override."""
    entries = normalize_include_entries(doc.get("include"))
    has_pinned_tpl = any(_includes_manual_deploy_template(e) for e in entries)
    return has_pinned_tpl and not _has_unsafe_local_template_override(doc)


def has_manual_gate(job: dict[str, Any], ctx: tuple[bool, dict[str, Any]]) -> bool:
    """Return True when job enforces when: manual directly or via verified pinned template extends."""
    if "rules" in job or "when" in job:
        return _job_level_manual_gate(job)
    allow_known_extends, doc = ctx
    return allow_known_extends and _extends_known_manual_gate(job, doc)
