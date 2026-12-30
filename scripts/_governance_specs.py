# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Living Roadmap and APPROVED EARS spec validators for ops-11x governance."""

from __future__ import annotations

import re
from pathlib import Path

_STATUS_RE = re.compile(r"^\s*[-*]\s*\*\*Status:\*\*\s*`?([A-Z]+)`?\s*$")
_REQ_DEF_RE = re.compile(r"^\s*[-*]\s+\*{0,2}(REQ-\d{3,})\b")
_MATRIX_ROW_RE = re.compile(
    r"^\|\s*`?(REQ-\d{3,})`?\s*\|([^|]+)\|([^|]+)\|([^|]+)\|([^|]+)\|"
)
_LINE_SPEC_RE = re.compile(r"^L?(\d+)$")
_ROADMAP_DONE_ROW_RE = re.compile(
    r"^\|\s*\*{0,2}(?:Milestone|Hito)\s+\d+(?:\.\d+)?\*{0,2}\s*\|.*\|\s*`?100%`?\s*\|$",
    re.IGNORECASE,
)


def _is_ungraduated_milestone(stripped: str) -> bool:
    return bool(_ROADMAP_DONE_ROW_RE.match(stripped)) or stripped.startswith("## ✅")


def _scan_roadmap_lines(text: str, name: str) -> list[str]:
    errors: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if _is_ungraduated_milestone(stripped):
            errors.append(f"{name}: ungraduated 100% milestone found ({stripped})")
    return errors


def _check_single_roadmap(path: Path, name: str) -> list[str]:
    if path.is_symlink() or not path.is_file():
        return [f"Living Roadmap missing or symlink: {name}"]
    return _scan_roadmap_lines(path.read_text(encoding="utf-8"), name)


def check_living_roadmap(workspace: Path) -> list[str]:
    """Validate Pattern A Living Roadmap consistency for EN and ES roadmaps."""
    errors: list[str] = []
    for name in ("ROADMAP.md", "ROADMAP.es.md"):
        errors.extend(_check_single_roadmap(workspace / name, name))
    return errors


def _strip_fenced_lines(text: str) -> list[str]:
    kept: list[str] = []
    in_fence = False
    for line in text.splitlines():
        if line.strip().startswith("```"):
            in_fence = not in_fence
            continue
        if not in_fence:
            kept.append(line)
    return kept


def _extract_spec_status(lines: list[str]) -> str | None:
    for line in lines[:40]:
        match = _STATUS_RE.match(line)
        if match:
            return match.group(1)
    return None


def _extract_spec_reqs(lines: list[str]) -> set[str]:
    reqs: set[str] = set()
    for line in lines:
        match = _REQ_DEF_RE.match(line)
        if match:
            reqs.add(match.group(1))
    return reqs


def _extract_matrix_rows(
    lines: list[str],
) -> tuple[dict[str, tuple[str, str, str, str]], list[str]]:
    rows: dict[str, tuple[str, str, str, str]] = {}
    dups: list[str] = []
    for line in lines:
        match = _MATRIX_ROW_RE.match(line.strip())
        if not match:
            continue
        req_id = match.group(1)
        if req_id in rows:
            dups.append(f"{req_id}: duplicate row in Conformance Matrix")
        rows[req_id] = (
            match.group(2).strip().upper(),
            match.group(3).strip().upper(),
            match.group(4).strip(),
            match.group(5).strip(),
        )
    return rows, dups


def _is_blank_or_tbd(cleaned: str) -> bool:
    return not cleaned or cleaned.upper() == "TBD" or " " in cleaned


def _parse_colon_ref(cleaned: str) -> tuple[str, int | None] | None:
    rel_file, raw_line = cleaned.rsplit(":", 1)
    match = _LINE_SPEC_RE.match(raw_line)
    if not rel_file or not match:
        return None
    return rel_file, int(match.group(1))


def _parse_file_line(cleaned: str) -> tuple[str, int | None] | None:
    if _is_blank_or_tbd(cleaned):
        return None
    if ":" not in cleaned:
        return cleaned, None
    return _parse_colon_ref(cleaned)


def _has_unsafe_part(rel_path: str) -> bool:
    return any(part in ("", ".", "..") for part in Path(rel_path).parts)


def _is_safe_rel_path(rel_path: str) -> bool:
    return (
        not rel_path.startswith("/")
        and "\x00" not in rel_path
        and not _has_unsafe_part(rel_path)
    )


def _is_regular_contained(candidate: Path, root_real: Path) -> bool:
    return (
        not candidate.is_symlink()
        and candidate.is_file()
        and candidate.resolve().is_relative_to(root_real)
    )


def _resolve_contained_file(workspace: Path, rel_path: str) -> Path | None:
    if not _is_safe_rel_path(rel_path):
        return None
    root_real = workspace.resolve()
    candidate = root_real / rel_path
    return candidate if _is_regular_contained(candidate, root_real) else None


def _is_line_out_of_range(line_no: int | None, total: int) -> bool:
    return line_no is not None and (line_no < 1 or line_no > total)


def _is_blank_target_line(lines: list[str], line_no: int | None) -> bool:
    return line_no is not None and line_no > 1 and not lines[line_no - 1].strip()


def _check_line_and_token(
    text: str, rel_file: str, line_no: int | None, req_token: str | None
) -> str | None:
    lines = text.splitlines()
    total = len(lines)
    if _is_line_out_of_range(line_no, total):
        return f"Line L{line_no} out of range in {rel_file} ({total} lines)"
    if _is_blank_target_line(lines, line_no):
        return f"Line L{line_no} points to blank line in {rel_file}"
    if req_token is not None and req_token not in text:
        return f"Verification test {rel_file} missing literal token {req_token}"
    return None


def _verify_single_ref(
    workspace: Path, raw_ref: str, req_token: str | None
) -> str | None:
    cleaned = raw_ref.strip().strip("`")
    parsed = _parse_file_line(cleaned)
    if parsed is None:
        return f"Invalid spec reference: {cleaned!r}"
    rel_file, line_no = parsed
    target = _resolve_contained_file(workspace, rel_file)
    if target is None:
        return f"Spec reference file missing or unsafe: {rel_file}"
    text = target.read_text(encoding="utf-8")
    return _check_line_and_token(text, rel_file, line_no, req_token)


def _verify_ref_list(
    workspace: Path, raw_cell: str, req_token: str | None
) -> list[str]:
    errors: list[str] = []
    for part in raw_cell.split(","):
        err = _verify_single_ref(workspace, part, req_token)
        if err is not None:
            errors.append(err)
    return errors


def _check_matrix_entry(
    workspace: Path, req_id: str, row: tuple[str, str, str, str]
) -> list[str]:
    priority, status, impl_ref, test_ref = row
    if priority == "MUST" and status != "PASS":
        return [f"{req_id}: MUST requirement incomplete (Status={status})"]
    if status != "PASS":
        return []
    impl_errs = _verify_ref_list(workspace, impl_ref, None)
    test_errs = _verify_ref_list(workspace, test_ref, req_id)
    return impl_errs + test_errs


def _validate_spec_reqs_vs_matrix(
    workspace: Path,
    reqs: set[str],
    rows: dict[str, tuple[str, str, str, str]],
) -> list[str]:
    errors: list[str] = []
    for req_id in sorted(reqs):
        row = rows.get(req_id)
        if row is None:
            errors.append(f"{req_id}: missing from Conformance Matrix")
        else:
            errors.extend(_check_matrix_entry(workspace, req_id, row))
    return errors


def _format_spec_errors(rel_spec: str, errs: list[str]) -> list[str]:
    return [f"{rel_spec}: {err}" for err in errs]


def check_spec_file(workspace: Path, rel_spec: str) -> list[str]:
    """Validate an APPROVED EARS spec file and its Conformance Matrix references."""
    target = _resolve_contained_file(workspace, rel_spec)
    if target is None:
        return [f"Spec file missing or unsafe: {rel_spec}"]
    lines = _strip_fenced_lines(target.read_text(encoding="utf-8"))
    if _extract_spec_status(lines) != "APPROVED":
        return [f"{rel_spec}: expected Status: APPROVED"]
    reqs = _extract_spec_reqs(lines)
    if not reqs:
        return [f"{rel_spec}: no REQ-NNN requirements found"]
    rows, dup_errs = _extract_matrix_rows(lines)
    errs = dup_errs + _validate_spec_reqs_vs_matrix(workspace, reqs, rows)
    return _format_spec_errors(rel_spec, errs)


def _record_spec_reqs(seen: dict[str, str], rel_spec: str, reqs: set[str]) -> list[str]:
    errors: list[str] = []
    for req_id in sorted(reqs):
        prev = seen.get(req_id)
        if prev is not None:
            errors.append(
                f"{rel_spec}: duplicate global REQ-ID {req_id} (already defined in {prev})"
            )
        else:
            seen[req_id] = rel_spec
    return errors


def check_spec_uniqueness(workspace: Path, rel_specs: list[str]) -> list[str]:
    """Reject duplicate REQ-NNN identifiers defined across multiple EARS spec files."""
    seen: dict[str, str] = {}
    errors: list[str] = []
    for rel_spec in rel_specs:
        target = _resolve_contained_file(workspace, rel_spec)
        if target is None:
            continue
        lines = _strip_fenced_lines(target.read_text(encoding="utf-8"))
        errors.extend(_record_spec_reqs(seen, rel_spec, _extract_spec_reqs(lines)))
    return errors
