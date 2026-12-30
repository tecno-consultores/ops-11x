# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-017, REQ-108: Quote tracking, scalar parsing, and bounded flow-YAML parsers."""

from __future__ import annotations

import re
from typing import Any

_INT_RE = re.compile(r"^-?[0-9]+$")
_FLOAT_RE = re.compile(r"^-?[0-9]+\.[0-9]+$")
_MAX_DEPTH = 64
_DEPTH_DELTA: dict[str, int] = {"{": 1, "[": 1, "}": -1, "]": -1}
_SCALAR_LITERALS: dict[str, Any] = {
    "null": None,
    "~": None,
    "true": True,
    "false": False,
}


class YamlParseError(ValueError):
    """Raised fail-closed on unsupported or malformed YAML-1.2 subset input."""


def check_depth(depth: int, lineno: int) -> None:
    """Reject YAML nesting deeper than _MAX_DEPTH fail-closed."""
    if depth > _MAX_DEPTH:
        raise YamlParseError(f"Maximum YAML nesting depth exceeded at line {lineno}")


def _toggle_quote(ch: str, quote: str | None) -> str | None:
    if quote is not None:
        return None if ch == quote else quote
    return ch if ch in ('"', "'") else None


def peek_char(text: str, idx: int) -> str:
    """Return the character immediately following idx, or empty string at end of text."""
    return text[idx + 1] if idx + 1 < len(text) else ""


def _starts_escape(ch: str, quote: str | None, next_ch: str) -> bool:
    if quote == '"':
        return ch == "\\"
    if quote == "'":
        return ch == "'" and next_ch == "'"
    return False


def advance_quote(
    ch: str, quote: str | None, escaped: bool, next_ch: str = ""
) -> tuple[str | None, bool]:
    """Advance single/double quote and backslash/'' escape state across one character."""
    if escaped:
        return quote, False
    if _starts_escape(ch, quote, next_ch):
        return quote, True
    return _toggle_quote(ch, quote), False


def find_unquoted_colon(text: str) -> int:
    """Return index of first ':' outside quotes, or -1 if absent."""
    quote: str | None = None
    escaped = False
    for idx, ch in enumerate(text):
        if ch == ":" and quote is None:
            return idx
        quote, escaped = advance_quote(ch, quote, escaped, peek_char(text, idx))
    return -1


def looks_like_inline_map_entry(text: str) -> bool:
    """Return True when a sequence item text starts an inline 'key: value' mapping."""
    if text[0] in ("{", "["):
        return False
    colon = find_unquoted_colon(text)
    if colon <= 0:
        return False
    return colon == len(text) - 1 or text[colon + 1].isspace()


def _has_matching_outer_quotes(text: str) -> bool:
    return len(text) >= 2 and text[0] in ('"', "'") and text[-1] == text[0]


def is_quoted(text: str) -> bool:
    """Return True only when text is a single balanced outer-quoted YAML string."""
    if not _has_matching_outer_quotes(text):
        return False
    quote: str | None = None
    escaped = False
    last_idx = len(text) - 1
    for idx, ch in enumerate(text):
        quote, escaped = advance_quote(ch, quote, escaped, peek_char(text, idx))
        if quote is None and idx < last_idx:
            return False
    return quote is None


def unescape_quoted(raw: str) -> str:
    """Strip outer YAML quotes and unescape standard double/single quote sequences."""
    body = raw[1:-1]
    if raw[0] == '"':
        return body.replace('\\"', '"').replace("\\\\", "\\")
    return body.replace("''", "'")


def _unquote_key(raw_key: str) -> str:
    stripped = raw_key.strip()
    return unescape_quoted(stripped) if is_quoted(stripped) else stripped


def split_key_value(text: str, lineno: int) -> tuple[str, str]:
    """Split a YAML mapping line on its first unquoted colon."""
    colon = find_unquoted_colon(text)
    if colon <= 0:
        raise YamlParseError(f"Expected 'key: value' mapping entry at line {lineno}")
    key = _unquote_key(text[:colon])
    if not key:
        raise YamlParseError(f"Empty mapping key at line {lineno}")
    return key, text[colon + 1 :].strip()


def _is_top_comma(ch: str, quote: str | None, depth: int) -> bool:
    return ch == "," and quote is None and depth == 0


def _step_flow_depth(ch: str, prev_q: str | None, quote: str | None, depth: int) -> int:
    if prev_q is None and quote is None:
        return max(0, depth + _DEPTH_DELTA.get(ch, 0))
    return depth


def split_flow_items(inner: str) -> list[str]:
    """Split top-level comma-separated YAML flow collection items respecting quotes/nesting."""
    items: list[str] = []
    buf: list[str] = []
    depth = 0
    quote: str | None = None
    escaped = False
    for idx, ch in enumerate(inner):
        prev_q = quote
        quote, escaped = advance_quote(ch, quote, escaped, peek_char(inner, idx))
        depth = _step_flow_depth(ch, prev_q, quote, depth)
        if _is_top_comma(ch, quote, depth):
            items.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    return [*items, tail] if tail else items


def parse_flow_dict(inner: str, lineno: int, depth: int) -> dict[str, Any]:
    """Parse a flow YAML mapping rejecting duplicate keys."""
    out: dict[str, Any] = {}
    for entry in split_flow_items(inner):
        key, val = split_key_value(entry, lineno)
        if key in out:
            raise YamlParseError(f"Duplicate mapping key '{key}' at line {lineno}")
        out[key] = parse_scalar_or_flow(val, lineno, depth)
    return out


def parse_flow_list(inner: str, lineno: int, depth: int) -> list[Any]:
    """Parse a flow YAML sequence."""
    return [
        parse_scalar_or_flow(item, lineno, depth) for item in split_flow_items(inner)
    ]


def _parse_number_or_str(raw: str) -> int | float | str:
    if _INT_RE.fullmatch(raw):
        return int(raw)
    if _FLOAT_RE.fullmatch(raw):
        return float(raw)
    return raw


def parse_scalar(raw: str) -> Any:
    """Parse a single YAML scalar literal, quoted string, integer, float, or bare string."""
    if is_quoted(raw):
        return unescape_quoted(raw)
    lower = raw.lower()
    if lower in _SCALAR_LITERALS:
        return _SCALAR_LITERALS[lower]
    return _parse_number_or_str(raw)


def parse_scalar_or_flow(raw: str, lineno: int, depth: int = 0) -> Any:
    """Parse a flow mapping, flow sequence, or scalar value with nesting guard."""
    check_depth(depth, lineno)
    if raw.startswith("{") and raw.endswith("}"):
        return parse_flow_dict(raw[1:-1], lineno, depth + 1)
    if raw.startswith("[") and raw.endswith("]"):
        return parse_flow_list(raw[1:-1], lineno, depth + 1)
    return parse_scalar(raw)
