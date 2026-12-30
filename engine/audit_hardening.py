# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-018, REQ-043, REQ-054, REQ-055, REQ-065, REQ-066: Offline infrastructure hardening audit emitting SEC-06 redacted SARIF 2.1.0."""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import engine
from engine._ai_rules import (
    audit_ai_compose,
    audit_ai_config,
    is_ai_compose_path,
    is_ai_config_file,
    scan_litellm_lines,
)
from engine._cli_ux import (
    EXIT_CODES_HELP,
    add_dual_ux_flags,
    build_envelope,
    emit_dual_output,
    outcome_for,
)
from engine._external_scanners import load_external_findings, sanitize_sarif_uri
from engine._fs_safe import read_regular_nofollow_bytes, write_regular_nofollow_text
from engine._github_rules import audit_github_workflow, is_github_workflow_file
from engine._gitlab_rules import audit_gitlab_ci, is_gitlab_ci_file
from engine._k8s_rules import audit_k8s_manifest, is_k8s_yaml_candidate
from engine._obs_rules import (
    audit_crowdsec_acquis,
    audit_observability_compose,
    is_crowdsec_acquis_file,
    is_obs_compose_path,
)
from engine._pii_guard import (
    audit_greenmask_config,
    audit_staging_sql,
    is_greenmask_file,
    is_staging_sql_file,
)
from engine._sarif_rules import (
    SEVERITY_TO_LEVEL,
    SEVERITY_TO_SCORE,
    HardeningFinding,
    _is_env_secret_file,
    normalize_severity,
    primary_location_line_hash,
    redact_sec06_text,
    scan_file_lines,
    strip_sec06_keys,
)
from engine._token_econ import (
    DEFAULT_FINDINGS_LIMIT,
    SummaryPage,
    summarize_sarif,
    write_sarif_cache,
)
from engine._yaml_lite import YamlParseError, parse_structured_text

_SCANNABLE_EXTS = frozenset(
    {".yml", ".yaml", ".toml", ".conf", ".json", ".j2", ".sql", ".sh", ".tf", ".tfvars"}
)
_SKIP_DIRS = frozenset(
    {".git", "node_modules", "__pycache__", ".venv", ".agents", "dist"}
)
_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_MAX_SCAN_FILE_BYTES = 10 * 1024 * 1024
_LOGGER = logging.getLogger("ops11x.audit_hardening")

_RULE_CATALOG: dict[str, str] = {
    "OPS-SEC-001": "Zero cleartext secrets or private keys (OPS-ZERO-CLEARTEXT-SECRETS-01)",
    "OPS-IMG-001": "Container images must be pinned by immutable @sha256 digest",
    "OPS-IMG-DOCKERFILE": "Dockerfile FROM images must be pinned by immutable @sha256 digest",
    "OPS-IMG-SYNTHETIC-DIGEST": "Container image @sha256 digests must be genuine, never synthetic placeholders",
    "OPS-EXP-001": "Datastores must never bind to 0.0.0.0 (OPS-ZERO-EXPOSURE-01)",
    "OPS-CNT-001": "Privileged containers are forbidden (OPS-RULE-ZERO)",
    "OPS-CNT-002": "Compose services must set read_only: true and cap_drop: [ALL]",
    "OPS-SOC-001": "Writable /var/run/docker.sock mounts are forbidden (OPS-RULE-ZERO)",
    "OPS-CI-001": "GitLab shell executor is forbidden; use isolated Docker executor",
    "OPS-GL-001": "GitLab CI jobs must not target production host tags or shell executor",
    "OPS-GL-002": "GitLab CI include must pin immutable ref/SHA in protected ops-11x-templates",
    "OPS-GL-003": "GitLab CI deploy tokens require protected-branch rules guard",
    "OPS-GL-004": "GitLab CI production deploy jobs require when: manual (OPS-DEPLOY-GATE-01)",
    "OPS-GH-001": "GitHub Actions uses: references must pin a 40-char commit SHA",
    "OPS-GH-002": "GitHub workflows require least-privilege permissions and persist-credentials: false",
    "OPS-GH-003": "GitHub workflows must not interpolate untrusted github.event.* expressions",
    "OPS-GH-004": "GitHub deploy jobs require environment: production and pinned runners",
    "OPS-PII-001": "Greenmask config must not embed cleartext seeds/salts or raw DSN passwords",
    "OPS-PII-002": "Staging SQL fixtures must not contain unmasked PII (SEC-06 redacted)",
    "OPS-OBS-001": "CrowdSec must never mount /var/run/docker.sock or declare source: docker",
    "OPS-OBS-002": "Observability-lite Compose services require mem_limit summing <= 1024 MiB",
    "OPS-OBS-003": "Observability ports (8428/9428/8000/8080/8090) must never bind 0.0.0.0",
    "OPS-K8S-001": "Kubernetes workloads and namespaces must enforce Pod Security restricted",
    "OPS-K8S-002": "Kubernetes containers require @sha256 image digests and resource limits",
    "OPS-K8S-003": "Production ArgoCD/Flux GitOps manifests require manual promotion gates",
    "OPS-AI-001": "LiteLLM Proxy is permanently forbidden; use Ollama + Bifrost (Apache-2.0)",
    "OPS-AI-002": "AI inference/gateway ports (11434/8085/4000) must never bind 0.0.0.0/host",
    "OPS-AI-003": "AI gateway configs require SOPS/env API keys and positive budget caps",
    "OPS-AUDIT-LIMIT": "Workspace files must be readable regular files <= 10 MiB for fail-closed auditing",
}


def _is_special_infra_name(name: str) -> bool:
    return (
        name in (".env", ".gitlab-ci.yml", "Dockerfile")
        or name.startswith((".env.", "Dockerfile."))
        or name.lower().endswith(".dockerfile")
    )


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
    has_drop_all = isinstance(cap_drop, list) and any(
        str(c).strip().upper() == "ALL" for c in cap_drop
    )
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


def _sanitize_uri(uri: str) -> str:
    return sanitize_sarif_uri(uri)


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


def _is_compose_or_obs_yaml(path: Path) -> bool:
    return (
        _is_compose_file(path) or is_obs_compose_path(path) or is_ai_compose_path(path)
    )


def _audit_compose_all(path: Path, uri: str, text: str) -> list[HardeningFinding]:
    hits = _audit_compose_services(uri, text) if _is_compose_file(path) else []
    hits.extend(audit_observability_compose(path, uri, text))
    hits.extend(audit_ai_compose(path, uri, text))
    return hits


def _audit_k8s_file(path: Path, uri: str, text: str) -> list[HardeningFinding]:
    return audit_k8s_manifest(path, uri, text)


def _wrap_uri_text(
    fn: Callable[[str, str], list[HardeningFinding]],
) -> Callable[[Path, str, str], list[HardeningFinding]]:
    def _runner(_path: Path, uri: str, text: str) -> list[HardeningFinding]:
        return fn(uri, text)

    return _runner


_SPECIALIZED_AUDITORS: tuple[
    tuple[Callable[[Path], bool], Callable[[Path, str, str], list[HardeningFinding]]],
    ...,
] = (
    (_is_compose_or_obs_yaml, _audit_compose_all),
    (is_gitlab_ci_file, _wrap_uri_text(audit_gitlab_ci)),
    (is_github_workflow_file, _wrap_uri_text(audit_github_workflow)),
    (is_crowdsec_acquis_file, _wrap_uri_text(audit_crowdsec_acquis)),
    (is_greenmask_file, _wrap_uri_text(audit_greenmask_config)),
    (is_staging_sql_file, _wrap_uri_text(audit_staging_sql)),
    (is_k8s_yaml_candidate, _audit_k8s_file),
    (is_ai_config_file, audit_ai_config),
)


def _read_bounded_text(
    path: Path, uri: str
) -> tuple[str | None, HardeningFinding | None]:
    try:
        raw = read_regular_nofollow_bytes(path, max_bytes=_MAX_SCAN_FILE_BYTES)
        return raw.decode("utf-8", errors="replace"), None
    except (ValueError, OSError) as exc:
        _LOGGER.warning("Fail-closed scan error on %s: %s", path.name, exc)
        return None, HardeningFinding(
            rule_id="OPS-AUDIT-LIMIT",
            severity="HIGH",
            uri=uri,
            start_line=1,
            message=(
                "File could not be audited safely (oversized >10MiB or unsafe "
                f"regular file): {exc}"
            ),
        )


def _env_only_findings(uri: str) -> list[HardeningFinding]:
    return scan_file_lines(uri, "") if _is_env_secret_file(uri) else []


def _run_specialized_auditors(
    rel_path: Path, uri: str, text: str
) -> list[HardeningFinding]:
    hits: list[HardeningFinding] = []
    for matcher, auditor in _SPECIALIZED_AUDITORS:
        if matcher(rel_path):
            hits.extend(auditor(rel_path, uri, text))
    return hits


def _scan_single_file(path: Path, workspace: Path) -> list[HardeningFinding]:
    uri = _sanitize_uri(path.relative_to(workspace).as_posix())
    text, read_err = _read_bounded_text(path, uri)
    if read_err is not None:
        return [*_env_only_findings(uri), read_err]
    if not text:
        return _env_only_findings(uri)
    rel_path = Path(uri)
    hits = scan_file_lines(uri, text) + scan_litellm_lines(uri, text)
    return [*hits, *_run_specialized_auditors(rel_path, uri, text)]


def _collect_dir_files(base: Path, filenames: list[str], workspace: Path) -> list[Path]:
    return [
        cand
        for name in sorted(filenames)
        if _is_scannable_regular_file(cand := base / name, workspace)
    ]


def _walk_workspace_files(workspace: Path) -> list[Path]:
    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(workspace):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        files.extend(_collect_dir_files(Path(dirpath), filenames, workspace))
    return files


def _scan_workspace_files(workspace: Path) -> list[HardeningFinding]:
    findings: list[HardeningFinding] = []
    for path in _walk_workspace_files(workspace):
        findings.extend(_scan_single_file(path, workspace))
    return findings


def audit_workspace(
    workspace: Path,
    external_sarif_paths: list[Path] | None = None,
    *,
    confine_external: bool = False,
) -> dict[str, Any]:
    """Audit an infrastructure workspace and return SEC-06 redacted SARIF 2.1.0."""
    root_guard = workspace if confine_external else None
    findings = _scan_workspace_files(workspace) + load_external_findings(
        external_sarif_paths, _sanitize_uri, workspace_root=root_guard
    )

    sarif: dict[str, Any] = {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ops-11x-hardening-auditor",
                        "version": engine.__version__,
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


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Audit infrastructure hardening -> SARIF 2.1.0 (SEC-06).",
        epilog=EXIT_CODES_HELP,
        formatter_class=argparse.RawDescriptionHelpFormatter,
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
    parser.add_argument(
        "--summary",
        action="store_true",
        help="Emit compact summary-first findings (writes full SARIF to .agents/.cache/sarif/).",
    )
    parser.add_argument("--limit", type=int, default=DEFAULT_FINDINGS_LIMIT)
    parser.add_argument("--offset", type=int, default=0)
    add_dual_ux_flags(parser)
    return parser


def _has_blocking_sarif(sarif: dict[str, Any]) -> bool:
    results = sarif["runs"][0]["results"]
    return any(r.get("level") in ("error", "warning") for r in results)


def _build_audit_payload(
    workspace: Path, sarif: dict[str, Any], args: argparse.Namespace
) -> dict[str, Any]:
    if not args.summary:
        return sarif
    rpath = write_sarif_cache(workspace, "ops-11x-hardening.sarif", sarif)
    return summarize_sarif(sarif, SummaryPage(args.limit, args.offset, rpath))


def _parse_raw_output_path(raw_output: str) -> Path:
    cleaned = raw_output.strip()
    if not cleaned or "\x00" in cleaned:
        raise ValueError("SEC-PATH-01 empty or NUL output path rejected")
    raw_path = Path(cleaned)
    if ".." in raw_path.parts:
        raise ValueError(f"SEC-PATH-01 path traversal rejected: {raw_output}")
    return raw_path


def _assert_no_symlink_chain(root_real: Path, candidate: Path) -> Path:
    rel_parts = candidate.relative_to(root_real).parts
    if not rel_parts:
        raise ValueError("SEC-PATH-01 output path must be a file inside workspace")
    probe = root_real
    for part in rel_parts:
        probe = probe / part
        if probe.is_symlink():
            raise ValueError(f"SEC-PATH-01 symlink output rejected: {part}")
    return probe


def _resolve_contained_output(workspace: Path, raw_output: str) -> Path:
    raw_path = _parse_raw_output_path(raw_output)
    root_real = workspace.resolve()
    candidate = raw_path if raw_path.is_absolute() else root_real / raw_path
    if not candidate.is_relative_to(root_real):
        raise ValueError(f"SEC-PATH-01 output path escapes workspace: {raw_output}")
    return _assert_no_symlink_chain(root_real, candidate)


def _write_sarif_output(
    out_path: Path, sarif: dict[str, Any], has_blocking: bool
) -> int:
    rendered = json.dumps(sarif, indent=2, sort_keys=True) + "\n"
    write_regular_nofollow_text(out_path, rendered, mode=0o600)
    return 1 if has_blocking else 0


def _run_audit_cli(args: argparse.Namespace) -> int:
    workspace = Path(args.workspace).resolve()
    ext_paths = [Path(p) for p in args.external_sarif]
    out_path = (
        _resolve_contained_output(workspace, args.output) if args.output else None
    )
    sarif = audit_workspace(workspace, ext_paths, confine_external=True)
    has_blocking = _has_blocking_sarif(sarif)
    if out_path is not None:
        return _write_sarif_output(out_path, sarif, has_blocking)
    payload = _build_audit_payload(workspace, sarif, args)
    outcome = outcome_for(
        not has_blocking,
        "OPS-AUDIT-000",
        (1, "OPS-AUDIT-001", "Resolve SARIF findings before deployment."),
    )
    env = build_envelope("engine.audit_hardening", outcome, payload)
    emit_dual_output(human_mode=args.human, envelope=env, raw_payload=payload)
    return outcome.exit_code


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for offline SARIF 2.1.0 hardening audit."""
    args = _build_parser().parse_args(argv)
    try:
        return _run_audit_cli(args)
    except (ValueError, OSError) as exc:
        err = {
            "status": "ERROR",
            "diagnostic_code": "OPS-CLI-001",
            "error": redact_sec06_text(str(exc)),
        }
        print(json.dumps(err, sort_keys=True), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
