# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-017, REQ-108: Bounded, fail-closed stdlib JSON and YAML-1.2 subset parser."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from engine._yaml_scalars import (
    YamlParseError as YamlParseError,
)
from engine._yaml_scalars import (
    advance_quote as _advance_quote,
)
from engine._yaml_scalars import (
    check_depth as _check_depth,
)
from engine._yaml_scalars import (
    is_quoted as _is_quoted,
)
from engine._yaml_scalars import (
    looks_like_inline_map_entry as _looks_like_inline_map_entry,
)
from engine._yaml_scalars import (
    parse_scalar_or_flow as _parse_scalar_or_flow,
)
from engine._yaml_scalars import (
    peek_char as _peek_char,
)
from engine._yaml_scalars import (
    split_key_value as _split_key_value,
)

_FORBIDDEN_YAML_RE = re.compile(r"(^|[\s\[{,:])([&*!][^\s\]\},]+)")


@dataclass(frozen=True)
class _Line:
    lineno: int
    indent: int
    text: str


def _reject_dup_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise YamlParseError(f"Duplicate JSON key '{key}'")
        out[key] = val
    return out


def _reject_json_constant(marker: str) -> Any:
    raise YamlParseError(f"Non-finite JSON constant forbidden: {marker}")


def _has_valid_flow_delims(text: str) -> bool:
    return (text.startswith("{") and text.endswith("}")) or (
        text.startswith("[") and text.endswith("]")
    )


def _check_json_depth(obj: Any, depth: int = 0) -> None:
    _check_depth(depth, 1)
    if isinstance(obj, dict):
        for val in obj.values():
            _check_json_depth(val, depth + 1)
    elif isinstance(obj, list):
        for item in obj:
            _check_json_depth(item, depth + 1)


def _parse_json_or_flow(stripped: str) -> Any:
    try:
        parsed = json.loads(
            stripped,
            object_pairs_hook=_reject_dup_json_keys,
            parse_constant=_reject_json_constant,
        )
    except RecursionError as exc:
        raise YamlParseError("Maximum YAML nesting depth exceeded at line 1") from exc
    except json.JSONDecodeError:
        if _has_valid_flow_delims(stripped):
            return _parse_scalar_or_flow(stripped, 1, 0)
        raise YamlParseError("Malformed JSON or flow YAML document") from None
    _check_json_depth(parsed, 0)
    return parsed


def parse_structured_text(raw: str) -> Any:
    """Parse JSON or bounded YAML-1.2 subset without third-party dependencies."""
    stripped = raw.strip()
    if not stripped:
        raise YamlParseError("Empty structured document")
    if stripped[0] in ("{", "["):
        return _parse_json_or_flow(stripped)
    lines = _tokenize_lines(raw)
    if not lines:
        raise YamlParseError("Document contains only comments or blank lines")
    value, next_idx = _parse_block(lines, 0, lines[0].indent, 0)
    if next_idx != len(lines):
        raise YamlParseError(
            f"Unexpected trailing content at line {lines[next_idx].lineno}"
        )
    return value


def _is_unquoted_comment(line: str, idx: int, quote: str | None) -> bool:
    if quote is not None or line[idx] != "#":
        return False
    return idx == 0 or line[idx - 1].isspace()


def _strip_comment(line: str) -> str:
    quote: str | None = None
    escaped = False
    for idx, ch in enumerate(line):
        if _is_unquoted_comment(line, idx, quote):
            return line[:idx].rstrip()
        quote, escaped = _advance_quote(ch, quote, escaped, _peek_char(line, idx))
    return line.rstrip()


def _check_forbidden_syntax(raw_line: str, cleaned: str, lineno: int) -> None:
    leading = len(raw_line) - len(raw_line.lstrip(" \t"))
    if "\t" in raw_line[:leading]:
        raise YamlParseError(f"Tab indentation forbidden at line {lineno}")
    unquoted = _mask_quoted_segments(cleaned)
    if _FORBIDDEN_YAML_RE.search(unquoted):
        raise YamlParseError(
            f"YAML anchors, aliases, or custom tags forbidden at line {lineno}"
        )


def _mask_quoted_segments(text: str) -> str:
    out: list[str] = []
    quote: str | None = None
    escaped = False
    for idx, ch in enumerate(text):
        prev = quote
        quote, escaped = _advance_quote(ch, quote, escaped, _peek_char(text, idx))
        masked = prev is not None or quote is not None
        out.append(" " if masked else ch)
    return "".join(out)


def _handle_doc_separator(marker: str, has_content: bool, lineno: int) -> bool:
    if marker not in ("---", "..."):
        return False
    if marker == "---" and has_content:
        raise YamlParseError(
            f"Multi-document YAML separator '---' forbidden at line {lineno}"
        )
    return True


def _tokenize_lines(raw: str) -> list[_Line]:
    result: list[_Line] = []
    for lineno, raw_line in enumerate(raw.splitlines(), start=1):
        cleaned = _strip_comment(raw_line)
        marker = cleaned.strip()
        if not marker or _handle_doc_separator(marker, bool(result), lineno):
            continue
        _check_forbidden_syntax(raw_line, cleaned, lineno)
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        result.append(_Line(lineno=lineno, indent=indent, text=cleaned.lstrip(" ")))
    return result


def _is_seq_line(line: _Line) -> bool:
    return line.text.startswith("- ") or line.text == "-"


def _at_block_indent(lines: list[_Line], idx: int, base_indent: int) -> bool:
    return 0 <= idx < len(lines) and lines[idx].indent == base_indent


def _parse_block(
    lines: list[_Line], idx: int, base_indent: int, depth: int
) -> tuple[Any, int]:
    _check_depth(depth, lines[idx].lineno)
    if _is_seq_line(lines[idx]):
        return _parse_sequence(lines, idx, base_indent, depth)
    return _parse_mapping(lines, idx, base_indent, depth)


def _parse_sequence(
    lines: list[_Line], idx: int, base_indent: int, depth: int
) -> tuple[list[Any], int]:
    items: list[Any] = []
    for _ in range(len(lines)):
        if not _at_block_indent(lines, idx, base_indent) or not _is_seq_line(
            lines[idx]
        ):
            break
        item, idx = _parse_sequence_item(lines, idx, base_indent, depth)
        items.append(item)
    return items, idx


def _parse_sequence_item(
    lines: list[_Line], idx: int, base_indent: int, depth: int
) -> tuple[Any, int]:
    rest = lines[idx].text[1:].strip()
    if not rest:
        return _parse_nested_child(lines, idx + 1, base_indent, depth + 1)
    if _looks_like_inline_map_entry(rest):
        return _parse_inline_sequence_mapping(lines, idx, base_indent, depth)
    return _parse_scalar_or_flow(rest, lines[idx].lineno, depth + 1), idx + 1


def _merge_no_dup(mapping: dict[str, Any], extra: dict[str, Any], lineno: int) -> None:
    for key, val in extra.items():
        if key in mapping:
            raise YamlParseError(f"Duplicate mapping key '{key}' at line {lineno}")
        mapping[key] = val


def _parse_inline_sequence_mapping(
    lines: list[_Line], idx: int, base_indent: int, depth: int
) -> tuple[dict[str, Any], int]:
    rest = lines[idx].text[1:].strip()
    lineno = lines[idx].lineno
    key, raw_val = _split_key_value(rest, lineno)
    mapping: dict[str, Any] = {}
    child_indent = base_indent + 2
    if raw_val:
        mapping[key] = _parse_scalar_or_flow(raw_val, lineno, depth + 1)
        idx += 1
    else:
        mapping[key], idx = _parse_nested_child(lines, idx + 1, child_indent, depth + 1)
    if idx < len(lines) and lines[idx].indent >= child_indent:
        extra, idx = _parse_mapping(lines, idx, lines[idx].indent, depth + 1)
        _merge_no_dup(mapping, extra, lineno)
    return mapping, idx


def _parse_mapping_value(
    lines: list[_Line], idx: int, base_indent: int, depth: int
) -> tuple[Any, int]:
    _, raw_val = _split_key_value(lines[idx].text, lines[idx].lineno)
    if raw_val:
        return _parse_scalar_or_flow(raw_val, lines[idx].lineno, depth + 1), idx + 1
    return _parse_nested_child(lines, idx + 1, base_indent, depth + 1)


def _parse_mapping(
    lines: list[_Line], idx: int, base_indent: int, depth: int
) -> tuple[dict[str, Any], int]:
    mapping: dict[str, Any] = {}
    for _ in range(len(lines)):
        if not _at_block_indent(lines, idx, base_indent) or _is_seq_line(lines[idx]):
            break
        line = lines[idx]
        key, _ = _split_key_value(line.text, line.lineno)
        if key in mapping:
            raise YamlParseError(f"Duplicate mapping key '{key}' at line {line.lineno}")
        mapping[key], idx = _parse_mapping_value(lines, idx, base_indent, depth)
    return mapping, idx


def _parse_nested_child(
    lines: list[_Line], idx: int, parent_indent: int, depth: int
) -> tuple[Any, int]:
    if idx >= len(lines):
        return None, idx
    child = lines[idx]
    if child.indent == parent_indent and _is_seq_line(child):
        return _parse_sequence(lines, idx, parent_indent, depth)
    if child.indent <= parent_indent:
        return None, idx
    return _parse_block(lines, idx, child.indent, depth)


__all__ = ["YamlParseError", "_is_quoted", "parse_structured_text"]
