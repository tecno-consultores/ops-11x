# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-033, REQ-037: Offline & opt-in read-only HTTPS drift auditor (OWASP anti-SSRF -> SARIF 2.1.0 SEC-06)."""

from __future__ import annotations

import argparse
import http.client
import ipaddress
import json
import socket
import ssl
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from engine._cli_ux import (
    EXIT_CODES_HELP,
    add_dual_ux_flags,
    build_envelope,
    emit_dual_output,
    outcome_for,
)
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
_REQUIRED_OSHP_HEADERS: tuple[tuple[str, str], ...] = (
    ("strict-transport-security", "OPS-DRIFT-HSTS"),
    ("x-content-type-options", "OPS-DRIFT-XCTO"),
    ("x-frame-options", "OPS-DRIFT-XFO"),
    ("referrer-policy", "OPS-DRIFT-REFERRER"),
    ("permissions-policy", "OPS-DRIFT-PERMS"),
    ("content-security-policy", "OPS-DRIFT-CSP"),
)
_FORBIDDEN_HOSTNAMES = frozenset(
    {"localhost", "ip6-localhost", "metadata.google.internal", "metadata.goog"}
)
_FORBIDDEN_NETS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.100.100.200/32"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fc00::/7"),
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
    "OPS-DRIFT-TOFU": "Live infrastructure drifted from declared OpenTofu state",
    "OPS-DRIFT-ANSIBLE": "Live host configuration drifted from declared Ansible state",
}


class DriftAuditError(ValueError):
    """Raised fail-closed on invalid drift inputs or OWASP anti-SSRF violations."""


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


def _unwrap_embedded_v4(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> list[ipaddress.IPv4Address]:
    if not isinstance(ip_obj, ipaddress.IPv6Address):
        return []
    out: list[ipaddress.IPv4Address] = []
    for candidate in (ip_obj.ipv4_mapped, ip_obj.sixtofour):
        if candidate is not None:
            out.append(candidate)
    if ip_obj.teredo is not None:
        out.extend(ip_obj.teredo)
    return out


def _matches_forbidden_net(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> bool:
    return any(
        ip_obj.version == net.version and ip_obj in net for net in _FORBIDDEN_NETS
    )


def _is_single_ip_forbidden(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> bool:
    if ip_obj.is_loopback or ip_obj.is_link_local:
        return True
    if ip_obj.is_multicast or ip_obj.is_unspecified:
        return True
    return _matches_forbidden_net(ip_obj)


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if _is_single_ip_forbidden(ip_obj):
        return True
    return any(_is_single_ip_forbidden(v4) for v4 in _unwrap_embedded_v4(ip_obj))


def _check_literal_ip(host: str) -> None:
    try:
        ip_obj = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return
    if _is_forbidden_ip(ip_obj):
        raise DriftAuditError(
            f"SSRF_BLOCKED: Loopback, link-local, ULA, or cloud metadata address forbidden: {host}"
        )


def _check_hostname_policy(host: str) -> None:
    lower = host.lower().rstrip(".")
    if not lower or lower in _FORBIDDEN_HOSTNAMES or lower.endswith(".localhost"):
        raise DriftAuditError(f"SSRF_BLOCKED: Forbidden loopback/metadata host: {host}")
    _check_literal_ip(lower)


def _has_embedded_creds(parsed: Any) -> bool:
    return parsed.username is not None or parsed.password is not None


def _extract_safe_port_path(parsed: Any) -> tuple[int, str]:
    try:
        raw_port = parsed.port
    except ValueError as exc:
        raise DriftAuditError(f"SSRF_BLOCKED: Invalid URL port: {exc}") from exc
    return (raw_port if raw_port else 443), (parsed.path if parsed.path else "/")


def validate_safe_ro_url(url: str) -> tuple[str, int, str]:
    """Fail-closed OWASP anti-SSRF URL validation before opening any socket (REQ-037)."""
    parsed = urlparse(url.strip())
    if parsed.scheme != "https":
        raise DriftAuditError(
            "SSRF_BLOCKED: Only https:// URLs are permitted for RO drift probes"
        )
    if _has_embedded_creds(parsed):
        raise DriftAuditError("SSRF_BLOCKED: Embedded URL credentials are forbidden")
    host = parsed.hostname or ""
    _check_hostname_policy(host)
    port, path = _extract_safe_port_path(parsed)
    return host, port, path


def _resolve_pinned_ip(host: str, port: int) -> str:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise DriftAuditError(f"DNS resolution failed for {host}: {exc}") from exc
    if not infos:
        raise DriftAuditError(f"No DNS records resolved for {host}")
    for entry in infos:
        _check_literal_ip(str(entry[4][0]))
    return str(infos[0][4][0])


def _cert_days_remaining(cert: dict[str, Any] | None) -> int | None:
    if not cert or not isinstance(cert.get("notAfter"), str):
        return None
    raw_date = str(cert["notAfter"])
    expires = datetime.strptime(raw_date, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=UTC)
    return int((expires - datetime.now(UTC)).total_seconds() // 86400)


def _execute_pinned_head(
    conn: _PinnedHTTPSConnection, path: str, url: str
) -> dict[str, Any]:
    conn.request("HEAD", path, headers={"User-Agent": "ops-11x-drift-ro/1.0.0"})
    resp = conn.getresponse()
    headers = {k.lower(): v for k, v in resp.getheaders()}
    sock = conn.sock
    is_tls = isinstance(sock, ssl.SSLSocket)
    tls_ver = sock.version() if is_tls else None
    days = _cert_days_remaining(sock.getpeercert()) if is_tls else None
    return {
        "target": url,
        "tls_version": tls_ver or "unknown",
        "cert_days_remaining": days,
        "headers": headers,
    }


def _probe_live_https(url: str, timeout: float) -> dict[str, Any]:
    host, port, path = validate_safe_ro_url(url)
    pinned_ip = _resolve_pinned_ip(host, port)
    bounded = max(0.5, min(timeout, 5.0))
    conn = _PinnedHTTPSConnection(pinned_ip, host, port, bounded)
    try:
        return _execute_pinned_head(conn, path, url)
    except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
        raise DriftAuditError(f"Read-only HTTPS probe failed: {exc}") from exc
    finally:
        conn.close()


def _check_cert_expiry(uri: str, days: Any) -> list[HardeningFinding]:
    if not isinstance(days, int) or days >= 14:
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


def _format_http_uri(parsed: Any) -> str | None:
    if parsed.scheme in ("http", "https") and parsed.hostname:
        return f"{parsed.scheme}://{parsed.hostname}{parsed.path or '/'}"
    return None


def _sanitize_drift_uri(raw_uri: str) -> str:
    clean = redact_sec06_text(raw_uri).replace("\\", "/")
    if ".." in clean.split("/"):
        raise DriftAuditError("Path traversal forbidden in drift target URI")
    http_uri = _format_http_uri(urlparse(clean))
    return http_uri if http_uri else (clean.lstrip("/") or "drift")


def _load_offline_snapshot(snapshot_path: Path | None) -> tuple[str, dict[str, Any]]:
    if snapshot_path is None:
        raise DriftAuditError(
            "observed_state_path is required in offline mode (allow_live_ro=false)"
        )
    if not snapshot_path.is_file():
        raise DriftAuditError(f"Observed state file not found: {snapshot_path}")
    parsed = json.loads(snapshot_path.read_text(encoding="utf-8"))
    if not isinstance(parsed, dict):
        raise DriftAuditError("Observed state snapshot must be a JSON object")
    raw_target = str(parsed.get("target") or snapshot_path.name)
    return _sanitize_drift_uri(raw_target), parsed


def _load_observed_state(opts: DriftOptions) -> tuple[str, dict[str, Any]]:
    if not opts.allow_live_ro:
        return _load_offline_snapshot(opts.observed_state_path)
    if not opts.target_url:
        raise DriftAuditError("target_url is required when allow_live_ro=true")
    return _sanitize_drift_uri(opts.target_url), _probe_live_https(
        opts.target_url, opts.timeout_seconds
    )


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
                        "version": "1.0.1",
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
        load_topology(topology_path)
    except TopologyValidationError as exc:
        raise DriftAuditError(f"Invalid topology: {exc}") from exc
    uri, obs = _load_observed_state(opts)
    headers = _normalize_headers(obs.get("headers"))
    findings = [
        *_check_tls_state(uri, obs),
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
    except (DriftAuditError, json.JSONDecodeError) as exc:
        print(
            json.dumps(
                {
                    "status": "ERROR",
                    "diagnostic_code": "OPS-DRIFT-002",
                    "error": str(exc),
                    "remediation": "Provide --observed-state or --allow-live-ro --target-url <public-https>.",
                },
                separators=(",", ":"),
            )
        )
        return 2
    payload = _build_drift_payload(topo_path, sarif, args)
    outcome = outcome_for(
        not sarif["runs"][0]["results"],
        "OPS-DRIFT-000",
        (0, "OPS-DRIFT-001", "Reconcile drift via Ansible/Semaphore."),
    )
    env = build_envelope("engine.audit_drift", outcome, payload)
    emit_dual_output(human_mode=args.human, envelope=env, raw_payload=payload)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
