#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Pure-stdlib Thin-Repo governance validator (JSON, boundaries, roadmap, specs)."""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path
from typing import Any

from engine._deploy_sidecars import strict_json_loads

_IGNORED_DIRS = frozenset(
    {
        ".cache",
        ".git",
        ".mypy_cache",
        ".mutmut-cache",
        ".pytest_cache",
        ".ruff_cache",
        ".trivycache",
        ".venv",
        "__pycache__",
        "build",
        "coverage",
        "dist",
        "graphify-out",
        "htmlcov",
        "mutants",
        "node_modules",
        "target",
        "vendor",
        "venv",
    }
)
_JSON_SUFFIXES = (".json", ".json.example")
_CODE_SUFFIXES = frozenset(
    {".py", ".ts", ".js", ".mjs", ".cjs", ".sh", ".tf", ".yml", ".yaml", ".rego"}
)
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


def _prune_dirnames(dirnames: list[str]) -> list[str]:
    return [name for name in sorted(dirnames) if name not in _IGNORED_DIRS]


def _filter_json_names(base: Path, filenames: list[str]) -> list[Path]:
    return [base / name for name in sorted(filenames) if name.endswith(_JSON_SUFFIXES)]


def _iter_json_files(root: Path) -> list[Path]:
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = _prune_dirnames(dirnames)
        found.extend(_filter_json_names(Path(dirpath), filenames))
    return found


def _audit_single_json(path: Path, root: Path) -> str | None:
    rel = path.relative_to(root).as_posix()
    if path.is_symlink():
        return f"SEC-PATH-01 symlink JSON rejected: {rel}"
    try:
        strict_json_loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        return f"{rel}: {exc}"
    return None


def check_json_duplicates(workspace: Path) -> list[str]:
    """Audit every JSON file under workspace rejecting duplicate keys fail-closed."""
    errors: list[str] = []
    for path in _iter_json_files(workspace):
        err = _audit_single_json(path, workspace)
        if err is not None:
            errors.append(err)
    return errors


def _is_non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _all_non_empty_strs(items: list[Any]) -> bool:
    return all(_is_non_empty_str(item) for item in items)


def _check_str_list_min(values: Any, min_len: int) -> list[str] | None:
    if not isinstance(values, list) or len(values) < min_len:
        return None
    if not _all_non_empty_strs(values):
        return None
    return list(map(str.strip, values))


def _any_code_name(filenames: list[str]) -> bool:
    return any(
        name == "MANIFEST.json" or Path(name).suffix in _CODE_SUFFIXES
        for name in filenames
    )


def _dir_has_code_files(target: Path) -> bool:
    if not target.is_dir():
        return False
    for _, dirnames, filenames in os.walk(target):
        dirnames[:] = _prune_dirnames(dirnames)
        if _any_code_name(filenames):
            return True
    return False


def _check_layer_dirs(root: Path, base: str, dirs: list[str]) -> list[str]:
    base_dir = (root / base).resolve()
    errors: list[str] = []
    for item in dirs:
        if not _dir_has_code_files(base_dir / item):
            errors.append(
                f"boundaries.json: '{item}' has 0 code files (missing or empty layer)"
            )
    return errors


def _validate_layers_rule(rule: dict[str, Any], root: Path) -> list[str]:
    if set(rule.keys()) != {"kind", "root", "layers"}:
        return ["boundaries.json: 'layers' rule allows only 'kind', 'root', 'layers'"]
    if not _is_non_empty_str(rule["root"]):
        return ["boundaries.json: 'layers.root' must be a non-empty string"]
    layers = _check_str_list_min(rule["layers"], 2)
    if layers is None:
        return ["boundaries.json: 'layers.layers' requires >= 2 non-empty strings"]
    return _check_layer_dirs(root, rule["root"].strip(), layers)


def _validate_independence_rule(rule: dict[str, Any], root: Path) -> list[str]:
    if set(rule.keys()) != {"kind", "modules"}:
        return ["boundaries.json: 'independence' allows only 'kind' and 'modules'"]
    modules = _check_str_list_min(rule["modules"], 2)
    if modules is None:
        return ["boundaries.json: 'independence.modules' requires >= 2 strings"]
    return _check_layer_dirs(root, ".", modules)


def _is_valid_forbidden_values(item: dict[str, Any]) -> bool:
    return (
        _is_non_empty_str(item["source"])
        and _check_str_list_min(item["forbidden"], 1) is not None
    )


def _validate_forbidden_item(item: Any) -> list[str]:
    if not isinstance(item, dict):
        return ["boundaries.json: forbidden entry must be a JSON object"]
    if set(item.keys()) != {"source", "forbidden"}:
        return ["boundaries.json: forbidden entry requires exact 'source'/'forbidden'"]
    if not _is_valid_forbidden_values(item):
        return ["boundaries.json: invalid 'source' or 'forbidden' values"]
    return []


def _collect_forbidden_errors(raw_rules: list[Any]) -> list[str]:
    errors: list[str] = []
    for item in raw_rules:
        errors.extend(_validate_forbidden_item(item))
    return errors


def _validate_forbidden_rule(rule: dict[str, Any], root: Path) -> list[str]:
    _ = root
    if set(rule.keys()) != {"kind", "rules"}:
        return ["boundaries.json: 'forbidden' allows only 'kind' and 'rules'"]
    raw_rules = rule["rules"]
    if not isinstance(raw_rules, list) or not raw_rules:
        return ["boundaries.json: 'forbidden.rules' must be a non-empty array"]
    return _collect_forbidden_errors(raw_rules)


_BOUNDARY_HANDLERS = {
    "layers": _validate_layers_rule,
    "independence": _validate_independence_rule,
    "forbidden": _validate_forbidden_rule,
}


def _validate_boundary_entry(entry: Any, root: Path) -> list[str]:
    if not isinstance(entry, dict):
        return ["boundaries.json: each rules_sets item must be a JSON object"]
    handler = _BOUNDARY_HANDLERS.get(str(entry.get("kind") or ""))
    if handler is None:
        return [f"boundaries.json: unknown rule kind {entry.get('kind')!r}"]
    return handler(entry, root)


def _load_boundaries_doc(path: Path) -> tuple[Any, str | None]:
    if path.is_symlink():
        return None, "SEC-PATH-01 symlink rejected: .agents/boundaries.json"
    try:
        return strict_json_loads(path.read_text(encoding="utf-8")), None
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        return None, f".agents/boundaries.json: {exc}"


def _as_non_empty_list(value: Any) -> list[Any] | None:
    return value if isinstance(value, list) and value else None


def _extract_rules_sets(doc: Any) -> list[Any] | None:
    if not isinstance(doc, dict) or set(doc.keys()) != {"rules_sets"}:
        return None
    return _as_non_empty_list(doc["rules_sets"])


def _boundary_file_absent(bpath: Path) -> bool:
    return not bpath.exists() and not bpath.is_symlink()


def _collect_boundary_errors(rules_sets: list[Any], workspace: Path) -> list[str]:
    errors: list[str] = []
    for entry in rules_sets:
        errors.extend(_validate_boundary_entry(entry, workspace))
    return errors


def check_boundaries(workspace: Path) -> list[str]:
    """Validate .agents/boundaries.json against canonical schema and live code dirs."""
    bpath = workspace / ".agents" / "boundaries.json"
    if _boundary_file_absent(bpath):
        return []
    doc, err = _load_boundaries_doc(bpath)
    if err is not None:
        return [err]
    rules_sets = _extract_rules_sets(doc)
    if rules_sets is None:
        return ["boundaries.json requires exact key 'rules_sets' as non-empty array"]
    return _collect_boundary_errors(rules_sets, workspace)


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


def _extract_matrix_rows(lines: list[str]) -> dict[str, tuple[str, str, str, str]]:
    rows: dict[str, tuple[str, str, str, str]] = {}
    for line in lines:
        match = _MATRIX_ROW_RE.match(line.strip())
        if match:
            rows[match.group(1)] = (
                match.group(2).strip().upper(),
                match.group(3).strip().upper(),
                match.group(4).strip(),
                match.group(5).strip(),
            )
    return rows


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


def _check_line_and_token(
    text: str, rel_file: str, line_no: int | None, req_token: str | None
) -> str | None:
    total = len(text.splitlines())
    if _is_line_out_of_range(line_no, total):
        return f"Line L{line_no} out of range in {rel_file} ({total} lines)"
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
    if priority == "MUST" and status in {"PENDING", "PARTIAL", "MISSING"}:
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
    rows = _extract_matrix_rows(lines)
    errs = _validate_spec_reqs_vs_matrix(workspace, reqs, rows)
    return _format_spec_errors(rel_spec, errs)


def build_parser() -> argparse.ArgumentParser:
    """Build CLI parser for ops-11x Thin-Repo governance validator."""
    parser = argparse.ArgumentParser(
        description="Validate JSON integrity, boundaries, roadmap, and EARS specs."
    )
    parser.add_argument("--workspace", type=Path, default=Path("."))
    parser.add_argument(
        "--json",
        action="store_true",
        dest="check_json",
        help="Validate all JSON files for duplicate keys and .agents/boundaries.json.",
    )
    parser.add_argument(
        "--specs",
        nargs="+",
        default=[],
        help="Validate Living Roadmap and listed APPROVED EARS spec files.",
    )
    return parser


def _check_specs_batch(workspace: Path, specs: list[str]) -> list[str]:
    errors = check_living_roadmap(workspace)
    for rel_spec in specs:
        errors.extend(check_spec_file(workspace, rel_spec))
    return errors


def _run_selected_checks(args: argparse.Namespace) -> list[str]:
    workspace = args.workspace.resolve()
    errors: list[str] = []
    if args.check_json or not args.specs:
        errors.extend(check_json_duplicates(workspace))
        errors.extend(check_boundaries(workspace))
    if args.specs:
        errors.extend(_check_specs_batch(workspace, args.specs))
    return errors


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning 0 on PASS and 1 on governance violations."""
    args = build_parser().parse_args(argv)
    errors = _run_selected_checks(args)
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print("OK: ops-11x Thin-Repo governance checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
