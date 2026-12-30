# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-043: Dedicated GitLab CI static auditor (OPS-GL-001..004) & Gitleaks MIT (--redact) ingestion."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from engine._sarif_rules import HardeningFinding, redact_sec06_text
from engine._yaml_lite import YamlParseError, parse_structured_text

_PINNED_REF_RE = re.compile(r"^([a-f0-9]{40}|v?\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?)$")
_PROTECTED_GUARD_RE = re.compile(
    r"""CI_COMMIT_REF_PROTECTED\s*==\s*['"]?true['"]?""", re.IGNORECASE
)
_BLOCK_SCALAR_RE = re.compile(r"^(\s*(?:-\s+|[A-Za-z0-9_.-]+:\s*))([|>][-+]?)\s*$")
_TAG_TOKEN_RE = re.compile(r"![A-Za-z0-9_.-]+\b")
_PROD_TARGET_TAGS = frozenset({"target_host", "prod-host", "production-host", "prod"})
_SENSITIVE_VARS = (
    "SEMAPHORE_API_TOKEN",
    "OPS11X_DEPLOY_KEY",
    "OPS11X_DEPLOY_SSH_KEY",
    "OPS11X_DEPLOY_SSH_KEY_FILE",
    "SSH_PRIVATE_KEY",
)
_KNOWN_MANUAL_TEMPLATES = frozenset({".ops11x_deploy_ssh_forced_command"})
_RESERVED_TOP_KEYS = frozenset(
    {
        "stages",
        "variables",
        "include",
        "default",
        "workflow",
        "image",
        "services",
        "before_script",
        "after_script",
        "cache",
    }
)


def is_gitlab_ci_file(path: Path) -> bool:
    """Return True for .gitlab-ci.{yml,yaml} or *.gitlab-ci.{yml,yaml} files."""
    lower = path.name.lower()
    if lower in (".gitlab-ci.yml", ".gitlab-ci.yaml"):
        return True
    return lower.endswith((".gitlab-ci.yml", ".gitlab-ci.yaml"))


def _indent_of(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _collect_block_body(
    lines: list[str], start_idx: int, base_indent: int
) -> tuple[str, int]:
    chunks: list[str] = []
    for idx in range(start_idx, len(lines)):
        stripped = lines[idx].strip()
        if not stripped:
            continue
        if _indent_of(lines[idx]) <= base_indent:
            return " ".join(chunks), idx
        chunks.append(stripped)
    return " ".join(chunks), len(lines)


def _neutralize_unquoted_tags(line: str) -> str:
    stripped = line.lstrip()
    if stripped.startswith(("-", "#")) and ('"' in line or "'" in line):
        return line
    return _TAG_TOKEN_RE.sub('"yaml_tag"', line)


def _preprocess_gitlab_yaml(text: str) -> str:
    """Fold YAML block scalars (|, >) and neutralise !reference tags so _yaml_lite never fails open."""
    lines = text.splitlines()
    out: list[str] = []
    skip_until = 0
    for idx, line in enumerate(lines):
        if idx < skip_until:
            continue
        match = _BLOCK_SCALAR_RE.match(line)
        if match:
            body, skip_until = _collect_block_body(lines, idx + 1, _indent_of(line))
            safe_body = body.replace("\\", "\\\\").replace('"', '\\"')
            out.append(f'{match.group(1)}"{safe_body}"')
            continue
        out.append(_neutralize_unquoted_tags(line))
    return "\n".join(out)


def _has_sensitive_var(text: str) -> bool:
    return any(tok in text for tok in _SENSITIVE_VARS)


def _fallback_raw_gitlab_findings(uri: str, text: str) -> list[HardeningFinding]:
    """Fail-closed scanner when exotic YAML syntax still resists bounded parsing."""
    checks: tuple[tuple[bool, str, str, str], ...] = (
        (
            True,
            "OPS-GL-001",
            "HIGH",
            "GitLab CI YAML contains unsupported anchors/tags; fail-closed audit triggered.",
        ),
        (
            _has_sensitive_var(text) and not _PROTECTED_GUARD_RE.search(text),
            "OPS-GL-003",
            "CRITICAL",
            "GitLab CI references deploy token without protected-branch guard.",
        ),
        (
            "deploy" in text.lower() and "manual" not in text.lower(),
            "OPS-GL-004",
            "HIGH",
            "GitLab CI deploy workflow missing when: manual gate.",
        ),
    )
    return [
        HardeningFinding(rule_id, sev, uri, 1, msg)
        for failed, rule_id, sev, msg in checks
        if failed
    ]


def _is_ops_templates_project(project: str) -> bool:
    return project == "ops-11x-templates" or project.startswith("ops-11x-templates/")


def _is_pinned_remote_template(item: Any) -> bool:
    if not isinstance(item, dict) or "remote" in item:
        return False
    ref = str(item.get("ref", "")).strip()
    project = str(item.get("project", "")).strip()
    return _is_ops_templates_project(project) and bool(_PINNED_REF_RE.fullmatch(ref))


def _is_pinned_include(item: dict[str, Any]) -> bool:
    if "remote" in item:
        return False
    if "local" in item:
        return True
    return _is_pinned_remote_template(item)


def _is_unpinned_include_entry(entry: Any) -> bool:
    if isinstance(entry, str):
        return True
    return isinstance(entry, dict) and not _is_pinned_include(entry)


def _normalize_include_entries(raw_inc: Any) -> list[Any]:
    if isinstance(raw_inc, list):
        return raw_inc
    return [raw_inc] if raw_inc else []


def _check_includes(uri: str, doc: dict[str, Any]) -> list[HardeningFinding]:
    entries = _normalize_include_entries(doc.get("include"))
    return [
        HardeningFinding(
            rule_id="OPS-GL-002",
            severity="HIGH",
            uri=uri,
            start_line=1,
            message=(
                "GitLab CI include must pin an immutable tag/SHA in "
                "protected group ops-11x-templates."
            ),
        )
        for entry in entries
        if _is_unpinned_include_entry(entry)
    ]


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


def _has_protected_branch_guard(job: dict[str, Any]) -> bool:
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


def _extends_known_manual_gate(job: dict[str, Any]) -> bool:
    ext = job.get("extends")
    if isinstance(ext, str):
        return ext.strip() in _KNOWN_MANUAL_TEMPLATES
    if isinstance(ext, list):
        return any(str(item).strip() in _KNOWN_MANUAL_TEMPLATES for item in ext)
    return False


def _job_level_manual_gate(job: dict[str, Any]) -> bool:
    rules = job.get("rules")
    if isinstance(rules, list) and rules:
        return _rules_enforce_manual(rules)
    return str(job.get("when", "")).strip().lower() == "manual"


def _is_unsafe_tpl_def(tpl: Any) -> bool:
    return not isinstance(tpl, dict) or not _job_level_manual_gate(tpl)


def _has_unsafe_local_template_override(doc: dict[str, Any]) -> bool:
    return any(
        _is_unsafe_tpl_def(doc[tpl_name])
        for tpl_name in _KNOWN_MANUAL_TEMPLATES
        if tpl_name in doc
    )


def _allows_known_manual_extends(doc: dict[str, Any]) -> bool:
    entries = _normalize_include_entries(doc.get("include"))
    has_pinned_tpl = any(_is_pinned_remote_template(e) for e in entries)
    return has_pinned_tpl and not _has_unsafe_local_template_override(doc)


def _has_manual_gate(job: dict[str, Any], allow_known_extends: bool = False) -> bool:
    if "rules" in job or "when" in job:
        return _job_level_manual_gate(job)
    return allow_known_extends and _extends_known_manual_gate(job)


def _uses_deploy_token(job: dict[str, Any]) -> bool:
    fields = (
        job.get("script", ""),
        job.get("before_script", ""),
        job.get("after_script", ""),
        job.get("variables", ""),
    )
    blob = " ".join(repr(f) for f in fields)
    return any(token in blob for token in _SENSITIVE_VARS)


def _is_prod_deploy_job(name: str, job: dict[str, Any]) -> bool:
    lower = name.lower()
    if lower.startswith("."):
        return False
    stage = str(job.get("stage", "")).lower()
    return "deploy" in stage or ("deploy" in lower and "prod" in lower)


def _violates_runner_isolation(job: dict[str, Any]) -> bool:
    if str(job.get("executor", "")).strip().lower() == "shell":
        return True
    tags = job.get("tags")
    if not isinstance(tags, list):
        return False
    return any(str(t).lower() in _PROD_TARGET_TAGS for t in tags)


def _audit_single_job(
    uri: str, name: str, job: dict[str, Any], allow_extends: bool = False
) -> list[HardeningFinding]:
    checks: tuple[tuple[bool, str, str, str], ...] = (
        (
            _violates_runner_isolation(job),
            "OPS-GL-001",
            "CRITICAL",
            f"Job '{name}' uses shell executor or targets production host tags.",
        ),
        (
            _uses_deploy_token(job) and not _has_protected_branch_guard(job),
            "OPS-GL-003",
            "CRITICAL",
            f"Job '{name}' accesses deploy credentials without protected-branch rules.",
        ),
        (
            _is_prod_deploy_job(name, job) and not _has_manual_gate(job, allow_extends),
            "OPS-GL-004",
            "HIGH",
            f"Production deploy job '{name}' missing mandatory when: manual gate.",
        ),
    )
    return [
        HardeningFinding(rule_id, sev, uri, 1, msg)
        for failed, rule_id, sev, msg in checks
        if failed
    ]


def _audit_root_defaults(uri: str, doc: dict[str, Any]) -> list[HardeningFinding]:
    hits: list[HardeningFinding] = []
    default_cfg = doc.get("default")
    if isinstance(default_cfg, dict) and _violates_runner_isolation(default_cfg):
        hits.append(
            HardeningFinding(
                "OPS-GL-001",
                "CRITICAL",
                uri,
                1,
                "Top-level default section uses shell executor or targets production host tags.",
            )
        )
    if any(tok in repr(doc.get("variables", "")) for tok in _SENSITIVE_VARS):
        hits.append(
            HardeningFinding(
                "OPS-GL-003",
                "CRITICAL",
                uri,
                1,
                "Root variables expose deploy token outside protected job scope.",
            )
        )
    return hits


def _audit_job_entries(uri: str, parsed: dict[str, Any]) -> list[HardeningFinding]:
    allow_extends = _allows_known_manual_extends(parsed)
    hits: list[HardeningFinding] = []
    for key, val in parsed.items():
        if key not in _RESERVED_TOP_KEYS and isinstance(val, dict):
            hits.extend(_audit_single_job(uri, str(key), val, allow_extends))
    return hits


def audit_gitlab_ci(uri: str, text: str) -> list[HardeningFinding]:
    """Run OPS-GL-001..004 static GitLab CI security checks fail-closed (REQ-043)."""
    try:
        parsed = parse_structured_text(_preprocess_gitlab_yaml(text))
    except YamlParseError:
        return _fallback_raw_gitlab_findings(uri, text)
    if not isinstance(parsed, dict):
        return []
    return [
        *_check_includes(uri, parsed),
        *_audit_root_defaults(uri, parsed),
        *_audit_job_entries(uri, parsed),
    ]


def is_gitleaks_entry(item: dict[str, Any]) -> bool:
    """Detect native Gitleaks JSON finding objects without leaking raw secrets."""
    return "RuleID" in item and ("File" in item or "Fingerprint" in item)


def _safe_line_num(raw_line: Any) -> int:
    return int(raw_line) if isinstance(raw_line, int) and raw_line >= 1 else 1


def convert_gitleaks_entry(item: dict[str, Any], sanitize_uri: Any) -> HardeningFinding:
    """Convert Gitleaks MIT JSON finding to SEC-06 redacted HardeningFinding."""
    rule_slug = str(item.get("RuleID", "") or "generic-secret")
    raw_uri = str(item.get("File", "") or "gitleaks")
    line = _safe_line_num(item.get("StartLine", 1))
    desc = str(item.get("Description", "") or f"Potential secret ({rule_slug})")
    # SEC-06: Deliberately ignore item['Secret'] and item['Match'] so cleartext never leaves.
    safe_msg = redact_sec06_text(f"Gitleaks redacted secret finding: {desc}")
    return HardeningFinding(
        rule_id=f"GITLEAKS-{rule_slug}",
        severity="CRITICAL",
        uri=str(sanitize_uri(raw_uri)),
        start_line=line,
        message=safe_msg,
    )
