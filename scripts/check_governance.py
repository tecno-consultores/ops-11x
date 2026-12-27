#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Pure-stdlib Thin-Repo governance validator (JSON, boundaries, roadmap, specs)."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Any

from engine._deploy_sidecars import strict_json_loads
from scripts._governance_specs import (
    check_living_roadmap,
    check_spec_file,
    check_spec_uniqueness,
)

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


def _validate_forbidden_item(item: Any, root: Path) -> list[str]:
    if not isinstance(item, dict):
        return ["boundaries.json: forbidden entry must be a JSON object"]
    if set(item.keys()) != {"source", "forbidden"}:
        return ["boundaries.json: forbidden entry requires exact 'source'/'forbidden'"]
    if not _is_valid_forbidden_values(item):
        return ["boundaries.json: invalid 'source' or 'forbidden' values"]
    dirs = [item["source"].strip(), *map(str.strip, item["forbidden"])]
    return _check_layer_dirs(root, ".", dirs)


def _collect_forbidden_errors(raw_rules: list[Any], root: Path) -> list[str]:
    errors: list[str] = []
    for item in raw_rules:
        errors.extend(_validate_forbidden_item(item, root))
    return errors


def _validate_forbidden_rule(rule: dict[str, Any], root: Path) -> list[str]:
    if set(rule.keys()) != {"kind", "rules"}:
        return ["boundaries.json: 'forbidden' allows only 'kind' and 'rules'"]
    raw_rules = rule["rules"]
    if not isinstance(raw_rules, list) or not raw_rules:
        return ["boundaries.json: 'forbidden.rules' must be a non-empty array"]
    return _collect_forbidden_errors(raw_rules, root)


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
    errors.extend(check_spec_uniqueness(workspace, specs))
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
