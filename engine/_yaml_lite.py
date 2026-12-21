# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-017: Bounded, fail-closed stdlib JSON and YAML-1.2 subset parser."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

_FORBIDDEN_YAML_RE = re.compile(r"(^|[\s\[{,:])([&*!][^\s\]\},]+)")
_INT_RE = re.compile(r"^-?[0-9]+$")
_FLOAT_RE = re.compile(r"^-?[0-9]+\.[0-9]+$")


class YamlParseError(ValueError):
    """Raised fail-closed on unsupported or malformed YAML-1.2 subset input."""


@dataclass(frozen=True)
class _Line:
    lineno: int
    indent: int
    text: str


def parse_structured_text(raw: str) -> Any:
    """Parse JSON or bounded YAML-1.2 subset without third-party dependencies."""
    stripped = raw.strip()
    if not stripped:
        raise YamlParseError("Empty structured document")
    if stripped[0] in ("{", "["):
        return _parse_json_strict(stripped)
    lines = _tokenize_lines(raw)
    if not lines:
        raise YamlParseError("Document contains only comments or blank lines")
    value, next_idx = _parse_block(lines, 0, lines[0].indent)
    if next_idx != len(lines):
        raise YamlParseError(
            f"Unexpected trailing content at line {lines[next_idx].lineno}"
        )
    return value


def _parse_json_strict(text: str) -> Any:
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise YamlParseError(f"Malformed JSON: {exc}") from exc


def _toggle_quote(ch: str, quote: str | None) -> str | None:
    if quote is not None:
        return None if ch == quote else quote
    return ch if ch in ('"', "'") else None


def _is_unquoted_comment(line: str, idx: int, quote: str | None) -> bool:
    if quote is not None or line[idx] != "#":
        return False
    return idx == 0 or line[idx - 1].isspace()


def _strip_comment(line: str) -> str:
    quote: str | None = None
    for idx, ch in enumerate(line):
        if _is_unquoted_comment(line, idx, quote):
            return line[:idx].rstrip()
        quote = _toggle_quote(ch, quote)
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
    for ch in text:
        prev = quote
        quote = _toggle_quote(ch, quote)
        masked = prev is not None or quote is not None
        out.append(" " if masked else ch)
    return "".join(out)


def _tokenize_lines(raw: str) -> list[_Line]:
    result: list[_Line] = []
    for lineno, raw_line in enumerate(raw.splitlines(), start=1):
        cleaned = _strip_comment(raw_line)
        if not cleaned.strip() or cleaned.strip() in ("---", "..."):
            continue
        _check_forbidden_syntax(raw_line, cleaned, lineno)
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        result.append(_Line(lineno=lineno, indent=indent, text=cleaned.lstrip(" ")))
    return result


def _is_seq_line(line: _Line) -> bool:
    return line.text.startswith("- ") or line.text == "-"


def _at_block_indent(lines: list[_Line], idx: int, base_indent: int) -> bool:
    return 0 <= idx < len(lines) and lines[idx].indent == base_indent


def _parse_block(lines: list[_Line], idx: int, base_indent: int) -> tuple[Any, int]:
    if _is_seq_line(lines[idx]):
        return _parse_sequence(lines, idx, base_indent)
    return _parse_mapping(lines, idx, base_indent)


def _parse_sequence(
    lines: list[_Line], idx: int, base_indent: int
) -> tuple[list[Any], int]:
    items: list[Any] = []
    for _ in range(len(lines)):
        if not _at_block_indent(lines, idx, base_indent) or not _is_seq_line(
            lines[idx]
        ):
            break
        item, idx = _parse_sequence_item(lines, idx, base_indent)
        items.append(item)
    return items, idx


def _parse_sequence_item(
    lines: list[_Line], idx: int, base_indent: int
) -> tuple[Any, int]:
    rest = lines[idx].text[1:].strip()
    if not rest:
        return _parse_nested_child(lines, idx + 1, base_indent)
    if _looks_like_inline_map_entry(rest):
        return _parse_inline_sequence_mapping(lines, idx, base_indent, rest)
    return _parse_scalar_or_flow(rest, lines[idx].lineno), idx + 1


def _parse_inline_sequence_mapping(
    lines: list[_Line], idx: int, base_indent: int, rest: str
) -> tuple[dict[str, Any], int]:
    key, raw_val = _split_key_value(rest, lines[idx].lineno)
    mapping: dict[str, Any] = {}
    child_indent = base_indent + 2
    if raw_val:
        mapping[key] = _parse_scalar_or_flow(raw_val, lines[idx].lineno)
        idx += 1
    else:
        mapping[key], idx = _parse_nested_child(lines, idx + 1, child_indent)
    if idx < len(lines) and lines[idx].indent >= child_indent:
        extra, idx = _parse_mapping(lines, idx, lines[idx].indent)
        mapping.update(extra)
    return mapping, idx


def _parse_mapping_value(
    lines: list[_Line], idx: int, base_indent: int, raw_val: str
) -> tuple[Any, int]:
    if raw_val:
        return _parse_scalar_or_flow(raw_val, lines[idx].lineno), idx + 1
    return _parse_nested_child(lines, idx + 1, base_indent)


def _parse_mapping(
    lines: list[_Line], idx: int, base_indent: int
) -> tuple[dict[str, Any], int]:
    mapping: dict[str, Any] = {}
    for _ in range(len(lines)):
        if not _at_block_indent(lines, idx, base_indent) or lines[idx].text.startswith(
            "- "
        ):
            break
        line = lines[idx]
        key, raw_val = _split_key_value(line.text, line.lineno)
        if key in mapping:
            raise YamlParseError(f"Duplicate mapping key '{key}' at line {line.lineno}")
        mapping[key], idx = _parse_mapping_value(lines, idx, base_indent, raw_val)
    return mapping, idx


def _parse_nested_child(
    lines: list[_Line], idx: int, parent_indent: int
) -> tuple[Any, int]:
    if idx >= len(lines) or lines[idx].indent <= parent_indent:
        return None, idx
    return _parse_block(lines, idx, lines[idx].indent)


def _looks_like_inline_map_entry(text: str) -> bool:
    if text[0] in ('"', "'", "{", "["):
        return False
    return ":" in text and (": " in text or text.endswith(":"))


def _split_key_value(text: str, lineno: int) -> tuple[str, str]:
    colon = text.find(":")
    if colon <= 0:
        raise YamlParseError(f"Expected 'key: value' mapping entry at line {lineno}")
    key = text[:colon].strip().strip('"').strip("'")
    rest = text[colon + 1 :].strip()
    return key, rest


def _parse_scalar_or_flow(token: str, lineno: int) -> Any:
    if token.startswith("{") and token.endswith("}"):
        return _parse_flow_dict(token[1:-1], lineno)
    if token.startswith("[") and token.endswith("]"):
        return _parse_flow_list(token[1:-1], lineno)
    return _parse_scalar(token)


_DEPTH_DELTA: dict[str, int] = {"{": 1, "[": 1, "}": -1, "]": -1}


def _is_top_comma(ch: str, quote: str | None, depth: int) -> bool:
    return ch == "," and quote is None and depth == 0


def _split_flow_items(inner: str) -> list[str]:
    items: list[str] = []
    buf: list[str] = []
    depth = 0
    quote: str | None = None
    for ch in inner:
        quote, depth = _update_flow_state(ch, quote, depth)
        if _is_top_comma(ch, quote, depth):
            items.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        items.append(tail)
    return items


def _update_flow_state(
    ch: str, quote: str | None, depth: int
) -> tuple[str | None, int]:
    next_quote = _toggle_quote(ch, quote)
    if quote is not None or next_quote is not None:
        return next_quote, depth
    return None, max(0, depth + _DEPTH_DELTA.get(ch, 0))


def _parse_flow_dict(inner: str, lineno: int) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for entry in _split_flow_items(inner):
        key, val = _split_key_value(entry, lineno)
        out[key] = _parse_scalar_or_flow(val, lineno)
    return out


def _parse_flow_list(inner: str, lineno: int) -> list[Any]:
    return [_parse_scalar_or_flow(item, lineno) for item in _split_flow_items(inner)]


_SCALAR_LITERALS: dict[str, Any] = {
    "null": None,
    "~": None,
    "true": True,
    "false": False,
}


def _is_quoted(token: str) -> bool:
    if len(token) < 2:
        return False
    return token[0] == token[-1] and token[0] in ('"', "'")


def _parse_scalar(token: str) -> Any:
    if _is_quoted(token):
        return token[1:-1]
    lower = token.lower()
    if lower in _SCALAR_LITERALS:
        return _SCALAR_LITERALS[lower]
    return _parse_number_or_str(token)


def _parse_number_or_str(token: str) -> int | float | str:
    if _INT_RE.fullmatch(token):
        return int(token)
    if _FLOAT_RE.fullmatch(token):
        return float(token)
    return token
