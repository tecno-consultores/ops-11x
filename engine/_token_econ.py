# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-075, REQ-076: OPS-AI-TOKEN-ECON-01 compact JSON, SARIF summary-first pagination & cache writer."""

from __future__ import annotations

import json
import os
import re
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DEFAULT_FINDINGS_LIMIT = 15
MAX_FINDINGS_LIMIT = 50
_MAX_MSG_CHARS = 140
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


@dataclass(frozen=True)
class SummaryPage:
    """Bounded pagination window for summary-first SARIF findings."""

    limit: int = DEFAULT_FINDINGS_LIMIT
    offset: int = 0
    report_path: str | None = None


def strip_ansi(text: str) -> str:
    """Remove any ANSI escape sequences from text."""
    return _ANSI_RE.sub("", text)


def ensure_no_color(json_mode: bool = False) -> None:
    """Enforce NO_COLOR=1 whenever emitting JSON or writing to a non-TTY stream."""
    if json_mode or not sys.stdout.isatty():
        os.environ.setdefault("NO_COLOR", "1")


_PRESERVED_NULL_KEYS = frozenset({"rollback_digest"})


def _is_omittable(key: str, val: Any) -> bool:
    if key in _PRESERVED_NULL_KEYS and val is None:
        return False
    return val is None or val == ""


def _strip_dict(mapping: dict[str, Any]) -> dict[str, Any]:
    return {
        k: strip_empty_fields(v)
        for k, v in mapping.items()
        if not _is_omittable(str(k), v)
    }


def strip_empty_fields(obj: Any) -> Any:
    """Recursively remove null/empty-string dict keys and strip ANSI escapes from strings."""
    if isinstance(obj, dict):
        return _strip_dict(obj)
    if isinstance(obj, list):
        return [strip_empty_fields(item) for item in obj]
    return strip_ansi(obj) if isinstance(obj, str) else obj


def dumps_compact(obj: Any) -> str:
    """Emit minified deterministic JSON without null/empty fields or ANSI escapes."""
    cleaned = strip_empty_fields(obj)
    return strip_ansi(json.dumps(cleaned, separators=(",", ":"), sort_keys=True))


def _as_dict(val: Any) -> dict[str, Any]:
    return val if isinstance(val, dict) else {}


def _safe_line_no(raw: Any) -> int:
    try:
        val = int(raw)
        return val if val >= 1 else 1
    except (TypeError, ValueError):
        return 1


def _extract_location(res: dict[str, Any]) -> str:
    locs = res.get("locations")
    if not isinstance(locs, list) or not locs:
        return "unknown:1"
    phys = _as_dict(_as_dict(locs[0]).get("physicalLocation"))
    uri = str(_as_dict(phys.get("artifactLocation")).get("uri") or "unknown")
    line = _safe_line_no(_as_dict(phys.get("region")).get("startLine"))
    return f"{uri}:{line}"


def _truncate_message(raw_msg: str) -> str:
    one_line = " ".join(strip_ansi(raw_msg).split())
    if len(one_line) <= _MAX_MSG_CHARS:
        return one_line
    return one_line[: _MAX_MSG_CHARS - 1].rstrip() + "…"


def _compact_finding(res: dict[str, Any]) -> dict[str, str]:
    raw_msg = str(_as_dict(res.get("message")).get("text") or "")
    props = _as_dict(res.get("properties"))
    sev = str(props.get("severity") or res.get("level") or "HIGH")
    return {
        "rule_id": str(res.get("ruleId") or "OPS-UNKNOWN"),
        "severity": sev,
        "location": _extract_location(res),
        "remediation": _truncate_message(raw_msg),
    }


def _as_list(val: Any) -> list[Any]:
    return val if isinstance(val, list) else []


def _extract_sarif_results(sarif: dict[str, Any]) -> list[dict[str, Any]]:
    runs = _as_list(sarif.get("runs"))
    if not runs:
        return []
    return [
        r for r in _as_list(_as_dict(runs[0]).get("results")) if isinstance(r, dict)
    ]


def _count_blocking(results: list[dict[str, Any]]) -> int:
    return sum(1 for r in results if r.get("level") in ("error", "warning"))


def _attach_page_slice(
    summary: dict[str, Any], results: list[dict[str, Any]], page: SummaryPage
) -> None:
    lim = max(1, min(page.limit, MAX_FINDINGS_LIMIT))
    off = max(0, page.offset)
    sliced = results[off : off + lim]
    remaining = max(0, len(results) - (off + len(sliced)))
    summary["findings"] = [_compact_finding(r) for r in sliced]
    summary["limit"] = lim
    if off > 0:
        summary["offset"] = off
    if remaining > 0:
        summary["truncated"] = True
        summary["remaining"] = remaining


def summarize_sarif(
    sarif: dict[str, Any], page: SummaryPage | None = None
) -> dict[str, Any]:
    """Convert SARIF 2.1.0 into a token-budgeted summary (PASS <= 2 KB, FAIL <= 8 KB)."""
    eff = page or SummaryPage()
    results = _extract_sarif_results(sarif)
    summary: dict[str, Any] = {
        "total": len(results),
        "blocking": _count_blocking(results),
    }
    if eff.report_path:
        summary["report_path"] = eff.report_path
    if results:
        _attach_page_slice(summary, results, eff)
    return summary


def _write_private_file(target: Path, rendered: str) -> None:
    if target.is_symlink():
        raise OSError(f"SEC-PATH-01 symlink rejected: {target.name}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW
    fd = os.open(target, flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(rendered)
    os.chmod(target, 0o600)


def _assert_safe_cache_ancestors(workspace: Path, rel_target: Path) -> None:
    probe = workspace
    for part in rel_target.parts:
        probe = probe / part
        if probe.is_symlink():
            raise OSError(f"SEC-PATH-01 symlink rejected: {part}")


def write_sarif_cache(workspace: Path, filename: str, sarif: dict[str, Any]) -> str:
    """Persist full SARIF 2.1.0 to .agents/.cache/sarif/ (private 0700 mkdtemp fallback)."""
    rendered = json.dumps(sarif, separators=(",", ":"), sort_keys=True) + "\n"
    safe_name = Path(filename).name
    rel_target = Path(".agents") / ".cache" / "sarif" / safe_name
    preferred = workspace / rel_target
    try:
        _assert_safe_cache_ancestors(workspace, rel_target)
        preferred.parent.mkdir(parents=True, exist_ok=True)
        _write_private_file(preferred, rendered)
        return rel_target.as_posix()
    except OSError:
        fallback_dir = Path(tempfile.mkdtemp(prefix="ops11x-sarif-"))
        os.chmod(fallback_dir, 0o700)
        fallback = fallback_dir / safe_name
        _write_private_file(fallback, rendered)
        return str(fallback)
