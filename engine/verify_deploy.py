# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-101: Strictly read-only post-deploy verifier (`ops-11x verify-deploy`)."""

from __future__ import annotations

import argparse
import http.client
import os
import re
import ssl
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import engine
from engine._cli_ux import (
    EXIT_CODES_HELP,
    EXIT_FAIL,
    EXIT_PASS,
    CliOutcome,
    add_dual_ux_flags,
    build_envelope,
    emit_dual_output,
    outcome_for,
)
from engine._deploy_dr import validate_safe_output_path
from engine._deploy_sidecars import read_strict_json_file
from engine._drift_ssrf import (
    DriftAuditError,
    build_operator_allowlist,
    validate_safe_ro_url,
)
from engine._topology_schema import TopologyValidationError
from engine._verify_checks import (
    check_backup_evidence,
    check_containers,
    check_http_observation,
    check_listening_ports,
    is_valid_digest,
)
from engine.audit_drift import (
    _cert_days_remaining,
    _collect_response_headers,
    _PinnedHTTPSConnection,
    _resolve_pinned_ip,
)
from engine.inspect_topology import is_topology_stateful, load_topology

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")


class VerifyDeployError(ValueError):
    """Raised fail-closed on invalid verify-deploy arguments, paths, or SSRF blocks."""


@dataclass(frozen=True)
class VerifyDeployOptions:
    """Bounded parameter object for read-only post-deploy verification."""

    topology_path: Path
    app: str
    expected_digest: str
    health_url: str | None = None
    observed_file: Path | None = None
    backup_evidence_file: Path | None = None
    markdown_out: Path | None = None
    allow_live_ro: bool = False
    timeout_seconds: float = 5.0


def _validate_options(opts: VerifyDeployOptions) -> None:
    if not _SLUG_RE.fullmatch(opts.app):
        raise VerifyDeployError("app must be a lowercase slug (1..63 chars)")
    if not is_valid_digest(opts.expected_digest):
        raise VerifyDeployError("expected_digest must match sha256:<64-lowercase-hex>")


def _read_optional_json_dict(path: Path | None, label: str) -> dict[str, Any]:
    if path is None:
        return {}
    if path.is_symlink():
        raise VerifyDeployError(f"SEC-PATH-01 symlink rejected for {label}: {path}")
    try:
        _, doc = read_strict_json_file(path)
    except (OSError, ValueError) as exc:
        raise VerifyDeployError(f"Invalid {label}: {exc}") from exc
    if not isinstance(doc, dict):
        raise VerifyDeployError(f"{label} must be a JSON object")
    return doc


def _extract_tls_info(sock: Any) -> tuple[str, int | None]:
    if not isinstance(sock, ssl.SSLSocket) and not (
        callable(getattr(sock, "version", None))
        and callable(getattr(sock, "getpeercert", None))
    ):
        return "unknown", None
    return str(sock.version() or "unknown"), _cert_days_remaining(sock.getpeercert())


def _execute_pinned_get(
    conn: _PinnedHTTPSConnection, path: str, url: str
) -> dict[str, Any]:
    conn.request(
        "GET",
        path,
        headers={"User-Agent": f"ops-11x-verify-deploy/{engine.__version__}"},
    )
    resp = conn.getresponse()
    resp.read(4096)
    headers = _collect_response_headers(resp)
    tls_ver, days = _extract_tls_info(conn.sock)
    return {
        "target": url,
        "status_code": int(resp.status),
        "tls_version": tls_ver,
        "cert_days_remaining": days,
        "headers": headers,
    }


def _probe_live_health(
    url: str, timeout: float, topology: dict[str, Any]
) -> dict[str, Any]:
    bounded = max(0.5, min(timeout, 5.0))
    try:
        host, port, path = validate_safe_ro_url(url, topology=topology)
        allow_nets = build_operator_allowlist(topology)
        pinned_ip = _resolve_pinned_ip(host, port, allow_nets)
    except DriftAuditError as exc:
        raise VerifyDeployError(str(exc)) from exc
    conn = _PinnedHTTPSConnection(pinned_ip, host, port, bounded)
    try:
        return _execute_pinned_get(conn, path, url)
    except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
        raise VerifyDeployError(f"Read-only HTTPS health probe failed: {exc}") from exc
    finally:
        conn.close()


def _eval_http_obs(http_obs: dict[str, Any]) -> tuple[str, list[str]]:
    ok, errs = check_http_observation(http_obs)
    return _status_label(ok), errs


def _resolve_live_http_check(
    opts: VerifyDeployOptions, topology: dict[str, Any]
) -> tuple[str, list[str]]:
    if opts.health_url is None:
        return "SKIPPED", []
    if not opts.allow_live_ro:
        return (
            "FAIL",
            [
                "OPS-VERIFY-LIVE-OFFLINE: live HTTPS probe requires --allow-live-ro or observed http data"
            ],
        )
    live_obs = _probe_live_health(opts.health_url, opts.timeout_seconds, topology)
    return _eval_http_obs(live_obs)


def _resolve_http_check(
    opts: VerifyDeployOptions, observed: dict[str, Any], topology: dict[str, Any]
) -> tuple[str, list[str]]:
    raw_http = observed.get("http")
    if isinstance(raw_http, dict):
        return _eval_http_obs(raw_http)
    return _resolve_live_http_check(opts, topology)


def _render_closure_markdown(
    opts: VerifyDeployOptions,
    verdict: str,
    checks: dict[str, str],
    blockers: list[str],
) -> str:
    short_dig = opts.expected_digest[:19]
    lines = [
        f"### Ops-11X Post-Deploy Verification — `{opts.app}` (`{verdict}`)",
        f"- **Digest:** `{short_dig}...` | **Containers:** `{checks['containers']}` | **HTTP/TLS/OSHP:** `{checks['http_tls_oshp']}` | **Ports:** `{checks['ports']}` | **Backup:** `{checks['backup']}`",
    ]
    if blockers:
        lines.append(f"- **Blockers ({len(blockers)}):** " + "; ".join(blockers[:5]))
    return "\n".join(lines) + "\n"


def _write_markdown_out(path: Path | None, markdown: str) -> str | None:
    if path is None:
        return None
    try:
        safe = validate_safe_output_path(str(path))
    except ValueError as exc:
        raise VerifyDeployError(str(exc)) from exc
    safe.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW
    fd = os.open(safe, flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(markdown)
    os.chmod(safe, 0o600)
    return str(safe)


def _status_label(ok: bool) -> str:
    return "PASS" if ok else "FAIL"


def _load_backup_doc(opts: VerifyDeployOptions, observed: dict[str, Any]) -> Any:
    if opts.backup_evidence_file is not None:
        return _read_optional_json_dict(opts.backup_evidence_file, "backup_evidence")
    return observed.get("backup_evidence")


def _resolve_backup_check(
    opts: VerifyDeployOptions, observed: dict[str, Any], stateful: bool
) -> tuple[str, list[str]]:
    doc = _load_backup_doc(opts, observed)
    if not stateful and doc is None:
        return "NOT_APPLICABLE", []
    ok, errs = check_backup_evidence(doc)
    return _status_label(ok), errs


def verify_deployment(opts: VerifyDeployOptions) -> dict[str, Any]:
    """Run strictly read-only post-deploy checks and return compact verdict + closure Markdown."""
    _validate_options(opts)
    topology = load_topology(opts.topology_path)
    stateful = is_topology_stateful(topology)
    observed = _read_optional_json_dict(opts.observed_file, "observed_file")
    c_ok, c_errs = check_containers(
        observed, opts.expected_digest, app=opts.app, stateful=stateful
    )
    h_status, h_errs = _resolve_http_check(opts, observed, topology)
    p_ok, p_errs = check_listening_ports(observed)
    b_status, b_errs = _resolve_backup_check(opts, observed, stateful)
    checks = {
        "containers": _status_label(c_ok),
        "http_tls_oshp": h_status,
        "ports": _status_label(p_ok),
        "backup": b_status,
    }
    blockers = [*c_errs, *h_errs, *p_errs, *b_errs]
    verdict = _status_label(not blockers)
    markdown = _render_closure_markdown(opts, verdict, checks, blockers)
    written_md = _write_markdown_out(opts.markdown_out, markdown)
    result: dict[str, Any] = {
        "schema_version": "1.0.0",
        "verdict": verdict,
        "client": str(topology["client"]),
        "app": opts.app,
        "stateful": stateful,
        "expected_digest": opts.expected_digest,
        "checks": checks,
        "blockers": blockers,
        "markdown_summary": markdown,
        "verified_at_utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "live_mutations_executed": 0,
    }
    if written_md is not None:
        result["markdown_out"] = written_md
    return result


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Read-only post-deploy verifier (containers, TLS/OSHP, zero-exposure ports, backup).",
        epilog=EXIT_CODES_HELP,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--topology", required=True)
    parser.add_argument("--app", required=True)
    parser.add_argument("--expected-digest", required=True)
    parser.add_argument("--health-url", default=None)
    parser.add_argument("--observed-file", default=None)
    parser.add_argument("--backup-evidence", default=None)
    parser.add_argument("--markdown-out", default=None)
    parser.add_argument("--allow-live-ro", action="store_true")
    parser.add_argument("--timeout", type=float, default=5.0)
    add_dual_ux_flags(parser)
    return parser


def _opt_path(raw: str | None) -> Path | None:
    return Path(raw) if raw else None


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for read-only post-deploy verification."""
    args = _build_parser().parse_args(argv)
    opts = VerifyDeployOptions(
        topology_path=Path(args.topology),
        app=args.app,
        expected_digest=args.expected_digest,
        health_url=args.health_url,
        observed_file=_opt_path(args.observed_file),
        backup_evidence_file=_opt_path(args.backup_evidence),
        markdown_out=_opt_path(args.markdown_out),
        allow_live_ro=bool(args.allow_live_ro),
        timeout_seconds=float(args.timeout),
    )
    try:
        out = verify_deployment(opts)
    except (TopologyValidationError, VerifyDeployError, OSError) as exc:
        err = {
            "status": "ERROR",
            "diagnostic_code": "OPS-VERIFY-001",
            "error": str(exc),
            "remediation": "Check topology, app slug, sha256 digest, observed JSON, or SSRF allowlist.",
        }
        env = build_envelope(
            "engine.verify_deploy",
            CliOutcome("ERROR", 2, "OPS-VERIFY-001", err["remediation"]),
            err,
        )
        emit_dual_output(
            human_mode=args.human, envelope=env, raw_payload=err, stream=sys.stderr
        )
        return 2
    ok = out["verdict"] == "PASS"
    outcome = outcome_for(
        ok,
        "OPS-VERIFY-000",
        (
            EXIT_FAIL,
            "OPS-VERIFY-FAIL",
            "Resolve post-deploy blockers before closing ticket.",
        ),
    )
    env = build_envelope("engine.verify_deploy", outcome, out)
    emit_dual_output(human_mode=args.human, envelope=env, raw_payload=out)
    return EXIT_PASS if ok else EXIT_FAIL


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
