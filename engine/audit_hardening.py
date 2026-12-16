# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-018, REQ-043: Offline infrastructure hardening audit emitting SEC-06 redacted SARIF 2.1.0."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from engine._gitlab_rules import (
    audit_gitlab_ci,
    convert_gitleaks_entry,
    is_gitlab_ci_file,
    is_gitleaks_entry,
)
from engine._sarif_rules import (
    SEVERITY_TO_LEVEL,
    SEVERITY_TO_SCORE,
    HardeningFinding,
    normalize_severity,
    primary_location_line_hash,
    redact_sec06_text,
    scan_file_lines,
    strip_sec06_keys,
)
from engine._yaml_lite import YamlParseError, parse_structured_text

_SCANNABLE_EXTS = frozenset({".yml", ".yaml", ".toml", ".conf", ".json", ".j2"})
_SKIP_DIRS = frozenset(
    {".git", "node_modules", "__pycache__", ".venv", ".agents", "dist"}
)
_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

_RULE_CATALOG: dict[str, str] = {
    "OPS-SEC-001": "Zero cleartext secrets or private keys (OPS-ZERO-CLEARTEXT-SECRETS-01)",
    "OPS-IMG-001": "Container images must be pinned by immutable @sha256 digest",
    "OPS-EXP-001": "Datastores must never bind to 0.0.0.0 (OPS-ZERO-EXPOSURE-01)",
    "OPS-CNT-001": "Privileged containers are forbidden (OPS-RULE-ZERO)",
    "OPS-CNT-002": "Compose services must set read_only: true and cap_drop: [ALL]",
    "OPS-SOC-001": "Writable /var/run/docker.sock mounts are forbidden (OPS-RULE-ZERO)",
    "OPS-CI-001": "GitLab shell executor is forbidden; use isolated Docker executor",
    "OPS-GL-001": "GitLab CI jobs must not target production host tags or shell executor",
    "OPS-GL-002": "GitLab CI include must pin immutable ref/SHA in protected ops-11x-templates",
    "OPS-GL-003": "GitLab CI deploy tokens require protected-branch rules guard",
    "OPS-GL-004": "GitLab CI production deploy jobs require when: manual (OPS-DEPLOY-GATE-01)",
}


def _is_special_infra_name(name: str) -> bool:
    return name in (".env", ".gitlab-ci.yml") or name.startswith(".env.")


def _should_scan(path: Path, workspace: Path) -> bool:
    rel_parts = path.relative_to(workspace).parts
    if any(part in _SKIP_DIRS for part in rel_parts):
        return False
    return _is_special_infra_name(path.name) or path.suffix.lower() in _SCANNABLE_EXTS


def _is_compose_file(path: Path) -> bool:
    name = path.name.lower()
    return "compose" in name and path.suffix.lower() in (".yml", ".yaml")


def _parse_compose_services(text: str) -> dict[str, Any] | None:
    try:
        parsed = parse_structured_text(text)
    except YamlParseError:
        return None
    services = parsed.get("services") if isinstance(parsed, dict) else None
    return services if isinstance(services, dict) else {}


def _audit_compose_services(uri: str, text: str) -> list[HardeningFinding]:
    services = _parse_compose_services(text)
    if services is None:
        return [
            HardeningFinding(
                rule_id="OPS-CNT-002",
                severity="MEDIUM",
                uri=uri,
                start_line=1,
                message="Compose file could not be parsed safely; fail-closed hardening check triggered.",
            )
        ]
    findings: list[HardeningFinding] = []
    for svc_name, svc_cfg in services.items():
        if isinstance(svc_cfg, dict):
            findings.extend(_check_compose_service(uri, str(svc_name), svc_cfg))
    return findings


def _check_compose_service(
    uri: str, svc_name: str, svc_cfg: dict[str, Any]
) -> list[HardeningFinding]:
    findings: list[HardeningFinding] = []
    if svc_cfg.get("read_only") is not True:
        findings.append(
            HardeningFinding(
                rule_id="OPS-CNT-002",
                severity="MEDIUM",
                uri=uri,
                start_line=1,
                message=f"Service '{svc_name}' missing read_only: true hardening.",
            )
        )
    cap_drop = svc_cfg.get("cap_drop")
    has_drop_all = isinstance(cap_drop, list) and "ALL" in cap_drop
    if not has_drop_all:
        findings.append(
            HardeningFinding(
                rule_id="OPS-CNT-002",
                severity="MEDIUM",
                uri=uri,
                start_line=1,
                message=f"Service '{svc_name}' missing cap_drop: [ALL] hardening.",
            )
        )
    return findings


def _is_effectively_suppressed(raw_result: dict[str, Any]) -> bool:
    suppressions = raw_result.get("suppressions")
    if not isinstance(suppressions, list):
        return False
    for sup in suppressions:
        if isinstance(sup, dict) and sup.get("status") in ("accepted", "underReview"):
            return True
    return False


def _dict_or_empty(val: Any) -> dict[str, Any]:
    return val if isinstance(val, dict) else {}


def _sanitize_uri(uri: str) -> str:
    clean = uri.replace("\\", "/").lstrip("/")
    raw_parts = clean.split("/")
    if ".." in raw_parts:
        raise ValueError(f"Path traversal forbidden in SARIF URI: {uri}")
    parts = [p for p in raw_parts if p not in ("", ".")]
    return "/".join(parts) or "unknown"


def _iter_active_results(run: Any) -> list[dict[str, Any]]:
    if not isinstance(run, dict):
        return []
    out: list[dict[str, Any]] = []
    for res in run.get("results", []):
        if isinstance(res, dict) and not _is_effectively_suppressed(res):
            out.append(res)
    return out


def _extract_external_sarif_findings(payload: dict[str, Any]) -> list[HardeningFinding]:
    findings: list[HardeningFinding] = []
    for run in payload.get("runs", []):
        findings.extend(
            _convert_external_result(res) for res in _iter_active_results(run)
        )
    return findings


def _convert_external_result(res: dict[str, Any]) -> HardeningFinding:
    rule_id = str(res.get("ruleId") or "OPS-EXT-001")
    props = _dict_or_empty(res.get("properties"))
    fallback_sev = _level_to_severity(str(res.get("level", "warning")))
    sev = normalize_severity(str(props.get("severity") or fallback_sev))
    uri, line = _extract_location(res)
    msg_obj = _dict_or_empty(res.get("message"))
    msg = redact_sec06_text(str(msg_obj.get("text") or f"External finding {rule_id}"))
    return HardeningFinding(
        rule_id=rule_id, severity=sev, uri=uri, start_line=line, message=msg
    )


def _level_to_severity(level: str) -> str:
    mapping = {"error": "HIGH", "warning": "MEDIUM", "note": "LOW", "none": "LOW"}
    return mapping.get(level.lower(), "MEDIUM")


def _positive_line(raw_line: Any) -> int:
    return int(raw_line) if isinstance(raw_line, int) and raw_line >= 1 else 1


def _parse_physical_location(phys: dict[str, Any]) -> tuple[str, int]:
    art = _dict_or_empty(phys.get("artifactLocation"))
    reg = _dict_or_empty(phys.get("region"))
    uri = _sanitize_uri(str(art.get("uri") or "external"))
    return uri, _positive_line(reg.get("startLine", 1))


def _extract_location(res: dict[str, Any]) -> tuple[str, int]:
    locs = res.get("locations")
    first = locs[0] if isinstance(locs, list) and locs else None
    phys = first.get("physicalLocation") if isinstance(first, dict) else None
    if isinstance(phys, dict):
        return _parse_physical_location(phys)
    return "external", 1


def _build_sarif_result(finding: HardeningFinding) -> dict[str, Any]:
    uri = _sanitize_uri(finding.uri)
    sev = normalize_severity(finding.severity)
    level = SEVERITY_TO_LEVEL[sev]
    msg = redact_sec06_text(finding.message)
    line = max(1, finding.start_line)
    return {
        "ruleId": finding.rule_id,
        "level": level,
        "kind": "fail",
        "message": {"text": msg},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": line},
                }
            }
        ],
        "partialFingerprints": {
            "primaryLocationLineHash": primary_location_line_hash(
                finding.rule_id, uri, line
            )
        },
        "properties": {
            "severity": sev,
            "security-severity": SEVERITY_TO_SCORE[sev],
        },
    }


def _build_sarif_rules(findings: list[HardeningFinding]) -> list[dict[str, Any]]:
    rule_ids = sorted({f.rule_id for f in findings})
    return [
        {
            "id": rid,
            "shortDescription": {
                "text": _RULE_CATALOG.get(rid, f"External rule {rid}")
            },
        }
        for rid in rule_ids
    ]


def _is_scannable_regular_file(path: Path, workspace: Path) -> bool:
    if not path.is_file() or path.is_symlink():
        return False
    return _should_scan(path, workspace)


def _scan_single_file(path: Path, workspace: Path) -> list[HardeningFinding]:
    uri = _sanitize_uri(path.relative_to(workspace).as_posix())
    text = path.read_text(encoding="utf-8", errors="replace")
    hits = scan_file_lines(uri, text)
    if _is_compose_file(path):
        hits.extend(_audit_compose_services(uri, text))
    if is_gitlab_ci_file(path):
        hits.extend(audit_gitlab_ci(uri, text))
    return hits


def _scan_workspace_files(workspace: Path) -> list[HardeningFinding]:
    findings: list[HardeningFinding] = []
    for path in sorted(workspace.rglob("*")):
        if _is_scannable_regular_file(path, workspace):
            findings.extend(_scan_single_file(path, workspace))
    return findings


def _is_trivy_fail(mis: Any) -> bool:
    return isinstance(mis, dict) and mis.get("Status", "FAIL") == "FAIL"


def _iter_trivy_misconfigs(result: Any) -> list[HardeningFinding]:
    if not isinstance(result, dict):
        return []
    uri = _sanitize_uri(str(result.get("Target") or "trivy"))
    return [
        _convert_trivy_misconfig(uri, mis)
        for mis in result.get("Misconfigurations", [])
        if _is_trivy_fail(mis)
    ]


def _extract_trivy_findings(payload: dict[str, Any]) -> list[HardeningFinding]:
    findings: list[HardeningFinding] = []
    for result in payload.get("Results", []):
        findings.extend(_iter_trivy_misconfigs(result))
    return findings


def _convert_trivy_misconfig(uri: str, mis: dict[str, Any]) -> HardeningFinding:
    cause = _dict_or_empty(mis.get("CauseMetadata"))
    line = _positive_line(cause.get("StartLine", 1))
    rule_id = str(mis.get("ID") or "TRIVY-IAC")
    sev = normalize_severity(str(mis.get("Severity") or "HIGH"))
    msg = redact_sec06_text(str(mis.get("Message") or mis.get("Title") or rule_id))
    return HardeningFinding(
        rule_id=rule_id, severity=sev, uri=uri, start_line=line, message=msg
    )


def _is_conftest_entry(item: dict[str, Any]) -> bool:
    return "failures" in item or "warnings" in item


def _extract_list_entry(item: Any) -> list[HardeningFinding]:
    if not isinstance(item, dict):
        return []
    if is_gitleaks_entry(item):
        return [convert_gitleaks_entry(item, _sanitize_uri)]
    if _is_conftest_entry(item):
        return _extract_conftest_entry(item)
    return [_convert_ansible_lint_entry(item)] if "check_name" in item else []


def _extract_list_scanner_findings(items: list[Any]) -> list[HardeningFinding]:
    findings: list[HardeningFinding] = []
    for item in items:
        findings.extend(_extract_list_entry(item))
    return findings


def _extract_conftest_entry(entry: dict[str, Any]) -> list[HardeningFinding]:
    uri = _sanitize_uri(str(entry.get("filename") or "conftest"))
    out: list[HardeningFinding] = []
    for key, sev in (("failures", "HIGH"), ("warnings", "MEDIUM")):
        for msg_obj in entry.get(key, []):
            text = str(msg_obj.get("msg") if isinstance(msg_obj, dict) else msg_obj)
            out.append(
                HardeningFinding("OPA-CONFTEST", sev, uri, 1, redact_sec06_text(text))
            )
    return out


def _convert_ansible_lint_entry(entry: dict[str, Any]) -> HardeningFinding:
    loc = _dict_or_empty(entry.get("location"))
    lines = _dict_or_empty(loc.get("lines"))
    uri = _sanitize_uri(str(loc.get("path") or "ansible"))
    rule_id = str(entry.get("check_name") or "ANSIBLE-LINT")
    sev = normalize_severity(str(entry.get("severity") or "MEDIUM"))
    msg = redact_sec06_text(str(entry.get("description") or rule_id))
    return HardeningFinding(
        rule_id, sev, uri, _positive_line(lines.get("begin", 1)), msg
    )


def _extract_dict_external_payload(payload: dict[str, Any]) -> list[HardeningFinding]:
    if "runs" in payload:
        return _extract_external_sarif_findings(payload)
    if "Results" in payload:
        return _extract_trivy_findings(payload)
    return []


def _extract_any_external_payload(payload: Any) -> list[HardeningFinding]:
    if isinstance(payload, list):
        return _extract_list_scanner_findings(payload)
    if isinstance(payload, dict):
        return _extract_dict_external_payload(payload)
    return []


def _load_external_findings(
    external_sarif_paths: list[Path] | None,
) -> list[HardeningFinding]:
    findings: list[HardeningFinding] = []
    for ext_path in external_sarif_paths or []:
        payload = json.loads(ext_path.read_text(encoding="utf-8"))
        findings.extend(_extract_any_external_payload(payload))
    return findings


def audit_workspace(
    workspace: Path, external_sarif_paths: list[Path] | None = None
) -> dict[str, Any]:
    """Audit an infrastructure workspace and return SEC-06 redacted SARIF 2.1.0."""
    findings = _scan_workspace_files(workspace) + _load_external_findings(
        external_sarif_paths
    )

    sarif: dict[str, Any] = {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ops-11x-hardening-auditor",
                        "version": "0.2.0",
                        "informationUri": "https://github.com/tecno-consultores/ops-11x",
                        "rules": _build_sarif_rules(findings),
                    }
                },
                "results": [_build_sarif_result(f) for f in findings],
            }
        ],
    }
    cleaned: dict[str, Any] = strip_sec06_keys(sarif)
    return cleaned


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for offline SARIF 2.1.0 hardening audit."""
    parser = argparse.ArgumentParser(
        description="Audit infrastructure hardening -> SARIF 2.1.0 (SEC-06)."
    )
    parser.add_argument(
        "--workspace", required=True, help="Workspace directory to audit."
    )
    parser.add_argument(
        "--external-sarif",
        action="append",
        default=[],
        help="Optional external SARIF path.",
    )
    parser.add_argument(
        "--output", default=None, help="Optional output SARIF file path."
    )
    args = parser.parse_args(argv)
    workspace = Path(args.workspace).resolve()
    ext_paths = [Path(p).resolve() for p in args.external_sarif]
    sarif = audit_workspace(workspace, ext_paths)
    rendered = json.dumps(sarif, indent=2, sort_keys=True)
    if args.output:
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)
    results = sarif["runs"][0]["results"]
    has_blocking = any(r.get("level") in ("error", "warning") for r in results)
    return 1 if has_blocking else 0


if __name__ == "__main__":
    raise SystemExit(main())
