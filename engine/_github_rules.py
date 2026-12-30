# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-108, REQ-115: Pure-stdlib GitHub Actions CD workflow hardening auditor (OPS-GH-001..004)."""

from __future__ import annotations

import re
from pathlib import Path

from engine._sarif_rules import HardeningFinding, is_synthetic_sha256_hex

_USES_RE = re.compile(r"^\s*-?\s*uses\s*:\s*['\"]?([^'\"#\s]+)['\"]?")
_SHA40_USE_RE = re.compile(r"@[0-9a-f]{40}$")
_DOCKER_SHA256_RE = re.compile(r"@sha256:([a-f0-9]{64})$")
_PERM_WRITE_ALL_RE = re.compile(
    r"^\s*permissions\s*:\s*['\"]?write-all['\"]?\s*(?:#.*)?$"
)
_UNTRUSTED_EXPR_RE = re.compile(
    r"\$\{\{\s*github\.event\.(?:issue|pull_request|comment|review|discussion|head_commit|commits)"
    r"[^}]*\.(?:title|body|label|head\.ref|head\.label|message|name)\s*\}\}"
)
_PROD_JOB_RE = re.compile(r"^  ([a-zA-Z0-9_-]*deploy[a-zA-Z0-9_-]*)\s*:\s*(?:#.*)?$")
_RUNS_ON_LATEST_RE = re.compile(
    r"^\s*runs-on\s*:\s*['\"]?ubuntu-latest['\"]?\s*(?:#.*)?$"
)
_ENV_BLOCK_RE = re.compile(r"^(\s*(?:-\s+)?)env\s*:\s*(?:#.*)?$")
_ENV_PROD_RE = re.compile(
    r"^\s*environment\s*:\s*(?:'production'|\"production\"|production)\s*(?:#.*)?$"
)
_ENV_MAP_START_RE = re.compile(r"^(\s*)environment\s*:\s*(?:#.*)?$")
_ENV_NAME_PROD_RE = re.compile(
    r"^\s*name\s*:\s*(?:'production'|\"production\"|production)\s*(?:#.*)?$"
)
_CHECKOUT_RE = re.compile(r"actions/checkout@")
_PERSIST_FALSE_RE = re.compile(r"^\s*persist-credentials\s*:\s*false\b")


def is_github_workflow_file(path: Path) -> bool:
    """Return True for .github/workflows/*.{yml,yaml} and github-cd-workflows/*.{yml,yaml}."""
    if path.suffix.lower() not in (".yml", ".yaml"):
        return False
    posix = path.as_posix().lower()
    return (
        posix.startswith(".github/workflows/")
        or "/.github/workflows/" in posix
        or "github-cd-workflows/" in posix
    )


def _is_pinned_docker_use(ref: str) -> bool:
    if not ref.startswith("docker://") or ":latest" in ref.lower():
        return False
    match = _DOCKER_SHA256_RE.search(ref)
    return match is not None and not is_synthetic_sha256_hex(match.group(1))


def _is_valid_uses_ref(ref: str) -> bool:
    return (
        ref.startswith("./")
        or bool(_SHA40_USE_RE.search(ref))
        or _is_pinned_docker_use(ref)
    )


def _check_uses_line(uri: str, lineno: int, line: str) -> HardeningFinding | None:
    match = _USES_RE.match(line)
    if not match:
        return None
    ref = match.group(1)
    if _is_valid_uses_ref(ref):
        return None
    return HardeningFinding(
        rule_id="OPS-GH-001",
        severity="HIGH",
        uri=uri,
        start_line=lineno,
        message=f"GitHub Action '{ref}' must pin a full 40-char commit SHA or @sha256 digest (SEC-CI-ACTION-REF).",
    )


def _check_checkout_persist(lines: list[str], start_idx: int) -> bool:
    end = min(len(lines), start_idx + 8)
    for idx in range(start_idx + 1, end):
        nxt = lines[idx]
        if nxt.lstrip().startswith("- "):
            break
        if _PERSIST_FALSE_RE.match(nxt):
            return True
    return False


def _update_env_indent(line: str, env_indent: int | None) -> int | None:
    match = _ENV_BLOCK_RE.match(line)
    if match:
        return len(match.group(1))
    indent = len(line) - len(line.lstrip(" "))
    if env_indent is not None and indent <= env_indent:
        return None
    return env_indent


def _check_untrusted_expr(
    uri: str, lineno: int, line: str, in_env: bool
) -> list[HardeningFinding]:
    if in_env or not _UNTRUSTED_EXPR_RE.search(line):
        return []
    return [
        HardeningFinding(
            "OPS-GH-003",
            "CRITICAL",
            uri,
            lineno,
            "Untrusted github.event.* expression interpolated directly; pass via env: instead.",
        )
    ]


def _check_perms_and_checkout(
    uri: str, lines: list[str], idx: int
) -> list[HardeningFinding]:
    lineno = idx + 1
    line = lines[idx]
    hits: list[HardeningFinding] = []
    if _PERM_WRITE_ALL_RE.match(line):
        hits.append(
            HardeningFinding(
                "OPS-GH-002",
                "HIGH",
                uri,
                lineno,
                "GitHub workflow forbids 'permissions: write-all'; declare least-privilege permissions.",
            )
        )
    if _CHECKOUT_RE.search(line) and not _check_checkout_persist(lines, idx):
        hits.append(
            HardeningFinding(
                "OPS-GH-002",
                "MEDIUM",
                uri,
                lineno,
                "actions/checkout must declare 'persist-credentials: false'.",
            )
        )
    return hits


def _scan_active_line(
    uri: str, lines: list[str], idx: int, in_env: bool
) -> list[HardeningFinding]:
    lineno = idx + 1
    line = lines[idx]
    hits: list[HardeningFinding] = []
    use_hit = _check_uses_line(uri, lineno, line)
    if use_hit is not None:
        hits.append(use_hit)
    hits.extend(_check_perms_and_checkout(uri, lines, idx))
    hits.extend(_check_untrusted_expr(uri, lineno, line, in_env))
    return hits


def _scan_lines_rules(uri: str, lines: list[str]) -> list[HardeningFinding]:
    hits: list[HardeningFinding] = []
    env_indent: int | None = None
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        env_indent = _update_env_indent(line, env_indent)
        hits.extend(_scan_active_line(uri, lines, idx, env_indent is not None))
    return hits


def _has_top_permissions(lines: list[str]) -> bool:
    return any(line.startswith("permissions:") for line in lines)


def _is_job_block_boundary(line: str) -> bool:
    if not line:
        return False
    if not line[0].isspace():
        return True
    return line.startswith("  ") and not line.startswith("   ") and ":" in line


def _collect_job_block(lines: list[str], start_idx: int) -> list[str]:
    block: list[str] = []
    for idx in range(start_idx + 1, len(lines)):
        if _is_job_block_boundary(lines[idx]):
            break
        block.append(lines[idx])
    return block


def _is_reusable_workflow_job(block: list[str]) -> bool:
    return any(ln.startswith(("    uses:", "    uses ")) for ln in block) and not any(
        ln.lstrip().startswith("runs-on:") for ln in block
    )


def _is_blank_or_comment(line: str) -> bool:
    stripped = line.strip()
    return not stripped or stripped.startswith("#")


def _collect_indented_body(
    block: list[str], start_idx: int, base_indent: int
) -> list[str]:
    body: list[str] = []
    for ln in block[start_idx + 1 :]:
        if _is_blank_or_comment(ln):
            continue
        if len(ln) - len(ln.lstrip(" ")) <= base_indent:
            break
        body.append(ln)
    return body


def _matches_prod_env_line(block: list[str], idx: int) -> bool:
    ln = block[idx]
    if _ENV_PROD_RE.match(ln):
        return True
    match = _ENV_MAP_START_RE.match(ln)
    if not match:
        return False
    body = _collect_indented_body(block, idx, len(match.group(1)))
    return any(_ENV_NAME_PROD_RE.match(entry) for entry in body)


def _has_prod_env_gate(block: list[str]) -> bool:
    return any(_matches_prod_env_line(block, idx) for idx in range(len(block)))


def _needs_prod_env_gate(block: list[str]) -> bool:
    return not _is_reusable_workflow_job(block) and not _has_prod_env_gate(block)


def _uses_floating_ubuntu(block: list[str]) -> bool:
    return any(_RUNS_ON_LATEST_RE.match(ln) for ln in block)


def _audit_deploy_job(
    uri: str, job_name: str, lineno: int, block: list[str]
) -> list[HardeningFinding]:
    hits: list[HardeningFinding] = []
    if _needs_prod_env_gate(block):
        hits.append(
            HardeningFinding(
                "OPS-GH-004",
                "HIGH",
                uri,
                lineno,
                f"GitHub deploy job '{job_name}' missing 'environment: production' manual gate.",
            )
        )
    if _uses_floating_ubuntu(block):
        hits.append(
            HardeningFinding(
                "OPS-GH-004",
                "MEDIUM",
                uri,
                lineno,
                f"GitHub deploy job '{job_name}' uses floating 'ubuntu-latest'; pin ubuntu-24.04 or self-hosted.",
            )
        )
    return hits


def _scan_deploy_jobs(uri: str, lines: list[str]) -> list[HardeningFinding]:
    hits: list[HardeningFinding] = []
    for idx, line in enumerate(lines):
        match = _PROD_JOB_RE.match(line)
        if not match:
            continue
        job_name = match.group(1)
        block = _collect_job_block(lines, idx)
        hits.extend(_audit_deploy_job(uri, job_name, idx + 1, block))
    return hits


def audit_github_workflow(uri: str, text: str) -> list[HardeningFinding]:
    """Audit GitHub Actions workflow for SHA-40 pins, permissions, injection, and deploy gates."""
    lines = text.splitlines()
    hits = _scan_lines_rules(uri, lines)
    if not _has_top_permissions(lines):
        hits.append(
            HardeningFinding(
                "OPS-GH-002",
                "MEDIUM",
                uri,
                1,
                "GitHub workflow missing top-level least-privilege 'permissions:' block.",
            )
        )
    hits.extend(_scan_deploy_jobs(uri, lines))
    return hits


__all__ = ["audit_github_workflow", "is_github_workflow_file"]
