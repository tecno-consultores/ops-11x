# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-033, REQ-037: Offline & opt-in read-only HTTPS drift auditor (OWASP anti-SSRF -> SARIF 2.1.0 SEC-06)."""

from __future__ import annotations

import argparse
import concurrent.futures
import http.client
import json
import socket
import ssl
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from ipaddress import IPv4Network, IPv6Network
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import engine
from engine._cli_ux import (
    EXIT_CODES_HELP,
    add_dual_ux_flags,
    build_envelope,
    emit_dual_output,
    outcome_for,
)
from engine._deploy_sidecars import strict_json_loads
from engine._drift_ssrf import (
    ALLOW_CIDRS_ENV,
    DriftAuditError,
    build_operator_allowlist,
    check_literal_ip,
    validate_safe_ro_url,
)
from engine._fs_safe import read_regular_nofollow_bytes
from engine._sarif_rules import (
    SEVERITY_TO_LEVEL,
    SEVERITY_TO_SCORE,
    HardeningFinding,
    normalize_severity,
    primary_location_line_hash,
    redact_sec06_text,
    strip_sec06_keys,
)
from engine._token_econ import (
    DEFAULT_FINDINGS_LIMIT,
    SummaryPage,
    summarize_sarif,
    write_sarif_cache,
)
from engine._topology_schema import TopologyValidationError
from engine.inspect_topology import load_topology

_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_MAX_SNAPSHOT_BYTES = 10 * 1024 * 1024
_REQUIRED_OSHP_HEADERS: tuple[tuple[str, str], ...] = (
    ("strict-transport-security", "OPS-DRIFT-HSTS"),
    ("x-content-type-options", "OPS-DRIFT-XCTO"),
    ("x-frame-options", "OPS-DRIFT-XFO"),
    ("referrer-policy", "OPS-DRIFT-REFERRER"),
    ("permissions-policy", "OPS-DRIFT-PERMS"),
    ("content-security-policy", "OPS-DRIFT-CSP"),
)
_MIN_TLS_VERSIONS = frozenset({"TLSv1.2", "TLSv1.3"})
_RULE_DESCRIPTIONS: dict[str, str] = {
    "OPS-DRIFT-TLS": "Endpoint TLS version or certificate validity violates ops-11x policy",
    "OPS-DRIFT-HSTS": "Missing Strict-Transport-Security OSHP header",
    "OPS-DRIFT-XCTO": "Missing or invalid X-Content-Type-Options: nosniff header",
    "OPS-DRIFT-XFO": "Missing X-Frame-Options header",
    "OPS-DRIFT-REFERRER": "Missing Referrer-Policy header",
    "OPS-DRIFT-PERMS": "Missing Permissions-Policy header",
    "OPS-DRIFT-CSP": "Missing Content-Security-Policy header",
    "OPS-DRIFT-SERVER": "Reverse proxy exposes server version banner (server_tokens)",
    "OPS-DRIFT-HTTP": "Observed HTTPS endpoint returned a non-200/204 HTTP status code",
    "OPS-DRIFT-TOFU": "Live infrastructure drifted from declared OpenTofu state",
    "OPS-DRIFT-ANSIBLE": "Legacy v1.0 Ansible check drift detected on observed host state",
}

__all__ = [
    "ALLOW_CIDRS_ENV",
    "DriftAuditError",
    "DriftOptions",
    "audit_drift",
    "main",
    "validate_safe_ro_url",
]


@dataclass(frozen=True)
class DriftOptions:
    """Bounded parameter object for drift audit execution."""

    observed_state_path: Path | None = None
    target_url: str | None = None
    allow_live_ro: bool = False
    timeout_seconds: float = 5.0


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection pinned to a pre-validated IP to prevent DNS rebinding TOCTOU."""

    def __init__(
        self,
        pinned_ip: str,
        sni_host: str,
        port: int,
        timeout: float,
    ) -> None:
        ctx = ssl.create_default_context()
        super().__init__(
            sni_host,
            port=port,
            timeout=timeout,
            context=ctx,
        )
        self._pinned_ip = pinned_ip
        self._sni_host = sni_host
        self._ssl_ctx = ctx

    def connect(self) -> None:
        raw = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        self.sock = self._ssl_ctx.wrap_socket(raw, server_hostname=self._sni_host)


def _getaddrinfo_bounded(host: str, port: int, timeout: float) -> list[Any]:
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    fut = pool.submit(lambda: socket.getaddrinfo(host, port, type=socket.SOCK_STREAM))
    try:
        return list(fut.result(timeout=max(0.5, min(timeout, 5.0))))
    except concurrent.futures.TimeoutError as exc:
        raise DriftAuditError(f"DNS resolution timed out for {host}") from exc
    except socket.gaierror as exc:
        raise DriftAuditError(f"DNS resolution failed for {host}: {exc}") from exc
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


def _resolve_pinned_ip(
    host: str,
    port: int,
    allow_nets: tuple[IPv4Network | IPv6Network, ...] = (),
    timeout: float = 5.0,
) -> str:
    infos = _getaddrinfo_bounded(host, port, timeout)
    if not infos:
        raise DriftAuditError(f"No DNS records resolved for {host}")
    for entry in infos:
        check_literal_ip(str(entry[4][0]), allow_nets)
    return str(infos[0][4][0])


def _cert_days_remaining(cert: dict[str, Any] | None) -> int | None:
    if not cert or not isinstance(cert.get("notAfter"), str):
        return None
    try:
        expiry_epoch = ssl.cert_time_to_seconds(str(cert["notAfter"]))
    except ValueError:
        return None
    return int((expiry_epoch - datetime.now(UTC).timestamp()) // 86400)


def _collect_response_headers(resp: http.client.HTTPResponse) -> dict[str, str]:
    merged: dict[str, list[str]] = {}
    for key, val in resp.getheaders():
        merged.setdefault(key.lower(), []).append(val)
    return {k: ", ".join(vals) for k, vals in merged.items()}


def _execute_pinned_head(
    conn: _PinnedHTTPSConnection, path: str, url: str
) -> dict[str, Any]:
    conn.request(
        "HEAD", path, headers={"User-Agent": f"ops-11x-drift-ro/{engine.__version__}"}
    )
    resp = conn.getresponse()
    headers = _collect_response_headers(resp)
    sock = conn.sock
    is_tls = isinstance(sock, ssl.SSLSocket)
    tls_ver = sock.version() if is_tls else None
    days = _cert_days_remaining(sock.getpeercert()) if is_tls else None
    raw_status = getattr(resp, "status", None)
    obs: dict[str, Any] = {
        "target": url,
        "tls_version": tls_ver or "unknown",
        "cert_days_remaining": days,
        "headers": headers,
    }
    if type(raw_status) is int:
        obs["status_code"] = raw_status
    return obs


def _probe_live_https(
    url: str,
    timeout: float,
    topology: dict[str, Any] | None = None,
) -> dict[str, Any]:
    host, port, path = validate_safe_ro_url(url, topology=topology)
    allow_nets = build_operator_allowlist(topology)
    bounded = max(0.5, min(timeout, 5.0))
    pinned_ip = _resolve_pinned_ip(host, port, allow_nets, timeout=bounded)
    conn = _PinnedHTTPSConnection(pinned_ip, host, port, bounded)
    try:
        return _execute_pinned_head(conn, path, url)
    except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
        raise DriftAuditError(f"Read-only HTTPS probe failed: {exc}") from exc
    finally:
        conn.close()


def _check_cert_expiry(uri: str, days: Any) -> list[HardeningFinding]:
    if type(days) is not int:
        return [
            HardeningFinding(
                "OPS-DRIFT-TLS",
                "HIGH",
                uri,
                1,
                "TLS certificate expiry metadata missing or invalid.",
            )
        ]
    if days >= 14:
        return []
    sev = "CRITICAL" if days <= 0 else "MEDIUM"
    return [
        HardeningFinding(
            "OPS-DRIFT-TLS",
            sev,
            uri,
            1,
            f"TLS certificate expires in {days} days (< 14d threshold).",
        )
    ]


def _http_status_severity(code: Any) -> str:
    if type(code) is not int or code >= 400:
        return "HIGH"
    return "MEDIUM"


def _check_http_status(uri: str, obs: dict[str, Any]) -> list[HardeningFinding]:
    code = obs.get("status_code")
    if code is None or (type(code) is int and code in (200, 204)):
        return []
    return [
        HardeningFinding(
            "OPS-DRIFT-HTTP",
            _http_status_severity(code),
            uri,
            1,
            f"Observed HTTPS endpoint returned HTTP status {code!r} (expected 200 or 204).",
        )
    ]


def _check_tls_state(uri: str, obs: dict[str, Any]) -> list[HardeningFinding]:
    hits: list[HardeningFinding] = []
    tls_ver = str(obs.get("tls_version") or "")
    if tls_ver not in _MIN_TLS_VERSIONS:
        hits.append(
            HardeningFinding(
                "OPS-DRIFT-TLS",
                "CRITICAL",
                uri,
                1,
                f"Observed TLS version '{tls_ver or 'missing'}' below TLSv1.2 minimum.",
            )
        )
    hits.extend(_check_cert_expiry(uri, obs.get("cert_days_remaining")))
    return hits


def _normalize_headers(raw_headers: Any) -> dict[str, str]:
    if not isinstance(raw_headers, dict):
        return {}
    return {str(k).lower(): str(v) for k, v in raw_headers.items()}


def _is_header_invalid(header_key: str, val: str) -> bool:
    if not val:
        return True
    return header_key == "x-content-type-options" and val.lower() != "nosniff"


def _check_oshp_headers(uri: str, headers: dict[str, str]) -> list[HardeningFinding]:
    hits = [
        HardeningFinding(
            rule_id,
            "HIGH",
            uri,
            1,
            f"Declared OSHP header '{header_key}' missing or misconfigured.",
        )
        for header_key, rule_id in _REQUIRED_OSHP_HEADERS
        if _is_header_invalid(header_key, headers.get(header_key, "").strip())
    ]
    if "/" in headers.get("server", ""):
        hits.append(
            HardeningFinding(
                "OPS-DRIFT-SERVER",
                "LOW",
                uri,
                1,
                "Reverse proxy exposes software version in Server header (disable server_tokens).",
            )
        )
    return hits


def _as_str_list(obs: dict[str, Any], key: str) -> list[str]:
    val = obs.get(key)
    if val is None:
        return []
    if not isinstance(val, list):
        raise DriftAuditError(f"Observed state '{key}' must be a JSON array")
    return [str(item) for item in val]


def _check_iac_drift(uri: str, obs: dict[str, Any]) -> list[HardeningFinding]:
    tofu_hits = [
        HardeningFinding(
            "OPS-DRIFT-TOFU",
            "HIGH",
            uri,
            1,
            f"OpenTofu drift detected on resource '{res}'.",
        )
        for res in _as_str_list(obs, "tofu_drift_resources")
    ]
    ans_hits = [
        HardeningFinding(
            "OPS-DRIFT-ANSIBLE",
            "MEDIUM",
            uri,
            1,
            f"Ansible check drift detected on task '{task}'.",
        )
        for task in _as_str_list(obs, "ansible_changed_tasks")
    ]
    return [*tofu_hits, *ans_hits]


def _optional_port_suffix(scheme: str, port: int | None) -> str:
    default_port = 443 if scheme == "https" else 80
    return f":{port}" if port and port != default_port else ""


def _format_http_uri(parsed: Any) -> str | None:
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
    port_part = _optional_port_suffix(parsed.scheme, parsed.port)
    return f"{parsed.scheme}://{host}{port_part}{parsed.path or '/'}"


def _sanitize_drift_uri(raw_uri: str) -> str:
    clean = redact_sec06_text(raw_uri).replace("\\", "/")
    if ".." in clean.split("/"):
        raise DriftAuditError("Path traversal forbidden in drift target URI")
    http_uri = _format_http_uri(urlparse(clean))
    return http_uri if http_uri else (clean.lstrip("/") or "drift")


def _read_snapshot_text(snapshot_path: Path) -> str:
    try:
        raw = read_regular_nofollow_bytes(snapshot_path, max_bytes=_MAX_SNAPSHOT_BYTES)
        return raw.decode("utf-8")
    except FileNotFoundError as exc:
        raise DriftAuditError(
            f"Observed state file missing or symlink rejected: {snapshot_path}"
        ) from exc
    except (ValueError, OSError, UnicodeDecodeError) as exc:
        if "SEC-PATH-01" in str(exc):
            raise DriftAuditError(
                f"Observed state file missing or symlink rejected: {snapshot_path}"
            ) from exc
        raise DriftAuditError(f"Observed state snapshot unreadable: {exc}") from exc


def _load_offline_snapshot(snapshot_path: Path | None) -> tuple[str, dict[str, Any]]:
    if snapshot_path is None:
        raise DriftAuditError(
            "observed_state_path is required in offline mode (allow_live_ro=false)"
        )
    raw = _read_snapshot_text(snapshot_path)
    try:
        parsed = strict_json_loads(raw)
    except ValueError as exc:
        raise DriftAuditError(f"Invalid observed state JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise DriftAuditError("Observed state snapshot must be a JSON object")
    raw_target = str(parsed.get("target") or snapshot_path.name)
    return _sanitize_drift_uri(raw_target), parsed


def _load_observed_state(
    opts: DriftOptions,
    topology: dict[str, Any] | None = None,
) -> tuple[str, dict[str, Any]]:
    if not opts.allow_live_ro:
        return _load_offline_snapshot(opts.observed_state_path)
    if not opts.target_url:
        raise DriftAuditError("target_url is required when allow_live_ro=true")
    probe = _probe_live_https(opts.target_url, opts.timeout_seconds, topology=topology)
    return _sanitize_drift_uri(opts.target_url), probe


def _to_sarif_result(finding: HardeningFinding) -> dict[str, Any]:
    sev = normalize_severity(finding.severity)
    uri = _sanitize_drift_uri(finding.uri)
    msg = redact_sec06_text(finding.message)
    line = max(1, finding.start_line)
    return {
        "ruleId": finding.rule_id,
        "level": SEVERITY_TO_LEVEL[sev],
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


def _build_drift_sarif(findings: list[HardeningFinding]) -> dict[str, Any]:
    rules = [
        {
            "id": rid,
            "shortDescription": {"text": _RULE_DESCRIPTIONS.get(rid, rid)},
        }
        for rid in sorted({f.rule_id for f in findings})
    ]
    sarif: dict[str, Any] = {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ops-11x-audit-drift",
                        "version": engine.__version__,
                        "rules": rules,
                    }
                },
                "results": [_to_sarif_result(f) for f in findings],
            }
        ],
    }
    cleaned = strip_sec06_keys(sarif)
    return cleaned if isinstance(cleaned, dict) else sarif


def audit_drift(topology_path: Path, opts: DriftOptions) -> dict[str, Any]:
    """Compare declared topology expectations vs observed snapshot/RO HTTPS -> SARIF 2.1.0 (REQ-037)."""
    try:
        topology = load_topology(topology_path)
    except TopologyValidationError as exc:
        raise DriftAuditError(f"Invalid topology: {exc}") from exc
    uri, obs = _load_observed_state(opts, topology)
    headers = _normalize_headers(obs.get("headers"))
    findings = [
        *_check_tls_state(uri, obs),
        *_check_http_status(uri, obs),
        *_check_oshp_headers(uri, headers),
        *_check_iac_drift(uri, obs),
    ]
    return _build_drift_sarif(findings)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Audit infrastructure drift (SARIF 2.1.0)",
        epilog=EXIT_CODES_HELP,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--topology", required=True)
    parser.add_argument("--observed-state", default=None)
    parser.add_argument("--target-url", default=None)
    parser.add_argument("--allow-live-ro", action="store_true")
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument(
        "--summary",
        action="store_true",
        help="Emit compact summary-first drift findings (writes full SARIF to .agents/.cache/sarif/).",
    )
    parser.add_argument("--limit", type=int, default=DEFAULT_FINDINGS_LIMIT)
    parser.add_argument("--offset", type=int, default=0)
    add_dual_ux_flags(parser)
    return parser


def _build_drift_payload(
    topo_path: Path, sarif: dict[str, Any], args: argparse.Namespace
) -> dict[str, Any]:
    if not args.summary:
        return sarif
    rpath = write_sarif_cache(topo_path.resolve().parent, "ops-11x-drift.sarif", sarif)
    return summarize_sarif(sarif, SummaryPage(args.limit, args.offset, rpath))


def _has_blocking_drift(sarif: dict[str, Any]) -> bool:
    results = sarif["runs"][0]["results"]
    return any(r.get("level") in ("error", "warning") for r in results)


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for offline or opt-in read-only drift auditing."""
    args = _build_parser().parse_args(argv)
    opts = DriftOptions(
        observed_state_path=Path(args.observed_state) if args.observed_state else None,
        target_url=args.target_url,
        allow_live_ro=args.allow_live_ro,
        timeout_seconds=args.timeout,
    )
    topo_path = Path(args.topology)
    try:
        sarif = audit_drift(topo_path, opts)
    except (DriftAuditError, json.JSONDecodeError, OSError) as exc:
        print(
            json.dumps(
                {
                    "status": "ERROR",
                    "diagnostic_code": "OPS-DRIFT-002",
                    "error": str(exc),
                    "remediation": "Provide --observed-state or --allow-live-ro --target-url <public-https>.",
                },
                separators=(",", ":"),
            ),
            file=sys.stderr,
        )
        return 2
    payload = _build_drift_payload(topo_path, sarif, args)
    has_blocking = _has_blocking_drift(sarif)
    outcome = outcome_for(
        not has_blocking,
        "OPS-DRIFT-000",
        (
            1,
            "OPS-DRIFT-001",
            "Reconcile drift via target-host .deb config or reverse proxy routes.",
        ),
    )
    env = build_envelope("engine.audit_drift", outcome, payload)
    emit_dual_output(human_mode=args.human, envelope=env, raw_payload=payload)
    return 1 if has_blocking else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
