# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-018, REQ-043: External SARIF, Trivy, Gitleaks, Conftest & ansible-lint adapters (SEC-06)."""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from engine._deploy_sidecars import strict_json_loads
from engine._gitlab_rules import convert_gitleaks_entry, is_gitleaks_entry
from engine._sarif_rules import HardeningFinding, normalize_severity, redact_sec06_text

Sanitizer = Callable[[str], str]
_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")


def _is_absolute_sarif_uri(normalized: str) -> bool:
    return (
        normalized.startswith("/")
        or normalized.lower().startswith("file:")
        or bool(_DRIVE_PREFIX_RE.match(normalized))
    )


def _clean_rel_parts(raw_parts: list[str]) -> list[str]:
    return [part for part in raw_parts if part not in ("", ".")]


def _normalize_relative_parts(normalized: str, raw_uri: str) -> str:
    raw_parts = normalized.split("/")
    if ".." in raw_parts:
        raise ValueError(
            f"SEC-PATH-01 path traversal forbidden in SARIF URI: {raw_uri}"
        )
    parts = _clean_rel_parts(raw_parts)
    return "/".join(parts) if parts else "unknown"


def sanitize_sarif_uri(uri: str) -> str:
    """Reject NUL bytes, absolute paths, and '..' traversal in SARIF URIs."""
    if "\x00" in uri:
        raise ValueError(f"SEC-PATH-01 NUL byte forbidden in SARIF URI: {uri!r}")
    normalized = uri.strip().replace("\\", "/")
    if _is_absolute_sarif_uri(normalized):
        raise ValueError(f"SEC-PATH-01 absolute path forbidden in SARIF URI: {uri}")
    return _normalize_relative_parts(normalized, uri)


def _dict_or_empty(val: Any) -> dict[str, Any]:
    return val if isinstance(val, dict) else {}


def _positive_line(raw_line: Any) -> int:
    return int(raw_line) if isinstance(raw_line, int) and raw_line >= 1 else 1


def _level_to_severity(level: str) -> str:
    mapping = {"error": "HIGH", "warning": "MEDIUM", "note": "LOW", "none": "LOW"}
    return mapping.get(level.lower(), "MEDIUM")


def _is_effectively_suppressed(raw_result: dict[str, Any]) -> bool:
    suppressions = raw_result.get("suppressions")
    if not isinstance(suppressions, list):
        return False
    return any(
        isinstance(sup, dict) and sup.get("status") == "accepted"
        for sup in suppressions
    )


def _is_active_result(res: Any) -> bool:
    return isinstance(res, dict) and not _is_effectively_suppressed(res)


def _iter_active_results(run: Any) -> list[dict[str, Any]]:
    if not isinstance(run, dict):
        return []
    return [res for res in (run.get("results") or []) if _is_active_result(res)]


def _parse_physical_location(
    phys: dict[str, Any], sanitize_uri: Sanitizer
) -> tuple[str, int]:
    art = _dict_or_empty(phys.get("artifactLocation"))
    reg = _dict_or_empty(phys.get("region"))
    uri = sanitize_uri(str(art.get("uri") or "external"))
    return uri, _positive_line(reg.get("startLine", 1))


def _extract_location(res: dict[str, Any], sanitize_uri: Sanitizer) -> tuple[str, int]:
    locs = res.get("locations")
    first = locs[0] if isinstance(locs, list) and locs else None
    phys = first.get("physicalLocation") if isinstance(first, dict) else None
    if isinstance(phys, dict):
        return _parse_physical_location(phys, sanitize_uri)
    return "external", 1


def _convert_external_result(
    res: dict[str, Any], sanitize_uri: Sanitizer
) -> HardeningFinding:
    rule_id = str(res.get("ruleId") or "OPS-EXT-001")
    props = _dict_or_empty(res.get("properties"))
    fallback_sev = _level_to_severity(str(res.get("level", "warning")))
    sev = normalize_severity(str(props.get("severity") or fallback_sev))
    uri, line = _extract_location(res, sanitize_uri)
    msg_obj = _dict_or_empty(res.get("message"))
    msg = redact_sec06_text(str(msg_obj.get("text") or f"External finding {rule_id}"))
    return HardeningFinding(
        rule_id=rule_id, severity=sev, uri=uri, start_line=line, message=msg
    )


def _extract_external_sarif(
    payload: dict[str, Any], sanitize_uri: Sanitizer
) -> list[HardeningFinding]:
    findings: list[HardeningFinding] = []
    for run in payload.get("runs") or []:
        findings.extend(
            _convert_external_result(res, sanitize_uri)
            for res in _iter_active_results(run)
        )
    return findings


def _is_trivy_fail(mis: Any) -> bool:
    return isinstance(mis, dict) and mis.get("Status", "FAIL") == "FAIL"


def _convert_trivy_misconfig(uri: str, mis: dict[str, Any]) -> HardeningFinding:
    cause = _dict_or_empty(mis.get("CauseMetadata"))
    line = _positive_line(cause.get("StartLine", 1))
    rule_id = str(mis.get("ID") or "TRIVY-IAC")
    sev = normalize_severity(str(mis.get("Severity") or "HIGH"))
    msg = redact_sec06_text(str(mis.get("Message") or mis.get("Title") or rule_id))
    return HardeningFinding(
        rule_id=rule_id, severity=sev, uri=uri, start_line=line, message=msg
    )


def _convert_trivy_vuln(uri: str, vuln: dict[str, Any]) -> HardeningFinding:
    rule_id = str(vuln.get("VulnerabilityID") or "TRIVY-CVE")
    sev = normalize_severity(str(vuln.get("Severity") or "HIGH"))
    pkg = str(vuln.get("PkgName") or "pkg")
    msg = redact_sec06_text(str(vuln.get("Title") or f"{rule_id} in {pkg}"))
    return HardeningFinding(
        rule_id=rule_id, severity=sev, uri=uri, start_line=1, message=msg
    )


def _convert_trivy_secret(uri: str, sec: dict[str, Any]) -> HardeningFinding:
    rule_id = str(sec.get("RuleID") or "TRIVY-SECRET")
    sev = normalize_severity(str(sec.get("Severity") or "CRITICAL"))
    line = _positive_line(sec.get("StartLine", 1))
    msg = redact_sec06_text(str(sec.get("Title") or f"Secret detected ({rule_id})"))
    return HardeningFinding(
        rule_id=rule_id, severity=sev, uri=uri, start_line=line, message=msg
    )


def _collect_trivy_bucket(
    items: Any,
    uri: str,
    converter: Callable[[str, dict[str, Any]], HardeningFinding],
    predicate: Callable[[Any], bool] = lambda x: isinstance(x, dict),
) -> list[HardeningFinding]:
    return [converter(uri, item) for item in (items or []) if predicate(item)]


def _iter_trivy_misconfigs(
    result: Any, sanitize_uri: Sanitizer
) -> list[HardeningFinding]:
    if not isinstance(result, dict):
        return []
    uri = sanitize_uri(str(result.get("Target") or "trivy"))
    return [
        *_collect_trivy_bucket(
            result.get("Misconfigurations"),
            uri,
            _convert_trivy_misconfig,
            _is_trivy_fail,
        ),
        *_collect_trivy_bucket(result.get("Vulnerabilities"), uri, _convert_trivy_vuln),
        *_collect_trivy_bucket(result.get("Secrets"), uri, _convert_trivy_secret),
    ]


def _extract_trivy_findings(
    payload: dict[str, Any], sanitize_uri: Sanitizer
) -> list[HardeningFinding]:
    findings: list[HardeningFinding] = []
    for result in payload.get("Results") or []:
        findings.extend(_iter_trivy_misconfigs(result, sanitize_uri))
    return findings


def _is_conftest_entry(item: dict[str, Any]) -> bool:
    return "failures" in item or "warnings" in item


def _conftest_bucket(items: Any, sev: str, uri: str) -> list[HardeningFinding]:
    out: list[HardeningFinding] = []
    for msg_obj in items or []:
        text = str(msg_obj.get("msg") if isinstance(msg_obj, dict) else msg_obj)
        out.append(
            HardeningFinding("OPA-CONFTEST", sev, uri, 1, redact_sec06_text(text))
        )
    return out


def _extract_conftest_entry(
    entry: dict[str, Any], sanitize_uri: Sanitizer
) -> list[HardeningFinding]:
    uri = sanitize_uri(str(entry.get("filename") or "conftest"))
    return [
        *_conftest_bucket(entry.get("failures"), "HIGH", uri),
        *_conftest_bucket(entry.get("warnings"), "MEDIUM", uri),
    ]


def _convert_ansible_lint_entry(
    entry: dict[str, Any], sanitize_uri: Sanitizer
) -> HardeningFinding:
    loc = _dict_or_empty(entry.get("location"))
    lines = _dict_or_empty(loc.get("lines"))
    uri = sanitize_uri(str(loc.get("path") or "ansible"))
    rule_id = str(entry.get("check_name") or "ANSIBLE-LINT")
    sev = normalize_severity(str(entry.get("severity") or "MEDIUM"))
    msg = redact_sec06_text(str(entry.get("description") or rule_id))
    return HardeningFinding(
        rule_id, sev, uri, _positive_line(lines.get("begin", 1)), msg
    )


def _extract_list_entry(item: Any, sanitize_uri: Sanitizer) -> list[HardeningFinding]:
    if not isinstance(item, dict):
        return []
    if is_gitleaks_entry(item):
        return [convert_gitleaks_entry(item, sanitize_uri)]
    if _is_conftest_entry(item):
        return _extract_conftest_entry(item, sanitize_uri)
    return (
        [_convert_ansible_lint_entry(item, sanitize_uri)]
        if "check_name" in item
        else []
    )


def _extract_list_findings(
    items: list[Any], sanitize_uri: Sanitizer
) -> list[HardeningFinding]:
    findings: list[HardeningFinding] = []
    for item in items:
        findings.extend(_extract_list_entry(item, sanitize_uri))
    return findings


def _extract_dict_payload(
    payload: dict[str, Any], sanitize_uri: Sanitizer
) -> list[HardeningFinding]:
    if "runs" in payload:
        return _extract_external_sarif(payload, sanitize_uri)
    if "Results" in payload:
        return _extract_trivy_findings(payload, sanitize_uri)
    return []


def _extract_any_payload(
    payload: Any, sanitize_uri: Sanitizer
) -> list[HardeningFinding]:
    if isinstance(payload, list):
        return _extract_list_findings(payload, sanitize_uri)
    if isinstance(payload, dict):
        return _extract_dict_payload(payload, sanitize_uri)
    return []


def _assert_no_symlink_ancestors(root_real: Path, candidate: Path) -> Path:
    if not candidate.is_relative_to(root_real):
        raise ValueError(f"SEC-PATH-01 external SARIF escapes workspace: {candidate}")
    probe = root_real
    for part in candidate.relative_to(root_real).parts:
        probe = probe / part
        if probe.is_symlink():
            raise ValueError(f"SEC-PATH-01 symlink rejected: {part}")
    return probe


def _resolve_external_path(ext_path: Path, workspace_root: Path | None) -> Path:
    if ext_path.is_symlink():
        raise ValueError(f"SEC-PATH-01 symlink rejected: {ext_path.name}")
    if ".." in ext_path.parts:
        raise ValueError(f"SEC-PATH-01 path traversal rejected: {ext_path}")
    if workspace_root is None:
        return ext_path
    root_real = workspace_root.resolve()
    candidate = ext_path if ext_path.is_absolute() else root_real / ext_path
    return _assert_no_symlink_ancestors(root_real, candidate)


_MAX_EXTERNAL_BYTES = 10 * 1024 * 1024


def _read_external_text(safe_path: Path) -> str:
    if not safe_path.is_file():
        raise ValueError(f"External report not a regular file: {safe_path}")
    if safe_path.stat().st_size > _MAX_EXTERNAL_BYTES:
        raise ValueError(
            f"External report exceeds {_MAX_EXTERNAL_BYTES} byte safety cap"
        )
    return safe_path.read_text(encoding="utf-8")


def load_external_findings(
    external_sarif_paths: list[Path] | None,
    sanitize_uri: Sanitizer = sanitize_sarif_uri,
    *,
    workspace_root: Path | None = None,
) -> list[HardeningFinding]:
    """Load and normalize external SARIF, Trivy, Gitleaks, Conftest, or ansible-lint outputs."""
    findings: list[HardeningFinding] = []
    for ext_path in external_sarif_paths or []:
        safe_path = _resolve_external_path(ext_path, workspace_root)
        payload = strict_json_loads(_read_external_text(safe_path))
        findings.extend(_extract_any_payload(payload, sanitize_uri))
    return findings
