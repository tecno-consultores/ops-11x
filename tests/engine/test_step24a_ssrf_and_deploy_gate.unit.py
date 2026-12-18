# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Step 24a (M-01 + M-03): Default-deny RFC1918/CGNAT anti-SSRF & deploy-gate hardening tests."""

from __future__ import annotations

import socket
import ssl
import stat
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from engine._drift_ssrf import (
    ALLOW_CIDRS_ENV,
    extract_topology_allow_nets,
    parse_env_allow_cidrs,
)
from engine.audit_drift import (
    DriftAuditError,
    DriftOptions,
    _build_parser,
    audit_drift,
    validate_safe_ro_url,
)

_BASE = Path(__file__).resolve().parents[2]
REPO_ROOT = _BASE.parent if _BASE.name == "mutants" else _BASE

TOPO_LAN_YAML = """
schema_version: "1.0"
client: "acme-proxmox"
environment: "production"
provider: "proxmox"
topology_mode: "separated"
artifact_delivery:
  profile: "zot"
  registry_host: "zot.acme.internal"
  require_qa11x_verdict: true
proxy:
  engine: "traefik"
  tls_mode: "internal"
  traefik_provider_mode: "file_provider"
  oshp_headers: true
backup:
  engine: "restic"
  target: "sftp://nas.internal/backups/acme-proxmox"
  verify_restore_cron: "0 4 * * 0"
  logical_dump: "pg_dump"
  sops_encrypted: true
nodes:
  - name: "app-prod-01"
    address: "10.30.0.10"
    ssh_user: "ops-deploy"
    ssh_port: 22
    stateful: true
    roles: ["target_host", "traefik", "postgres17"]
    spec:
      cpu: 8
      ram_mb: 16384
      disk_gb: 200
      vlan: 30
"""


def _write_lan_topo(tmp_path: Path) -> Path:
    path = tmp_path / "client-topology.yaml"
    path.write_text(TOPO_LAN_YAML, encoding="utf-8")
    return path


def _addrinfo(ip: str) -> list[tuple[int, int, int, str, tuple[str, int]]]:
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443))]


def _make_clean_conn() -> MagicMock:
    fake_sock = MagicMock(spec=ssl.SSLSocket)
    fake_sock.version.return_value = "TLSv1.3"
    fake_sock.getpeercert.return_value = {"notAfter": "Dec 31 23:59:59 2030 GMT"}
    fake_resp = MagicMock()
    fake_resp.getheaders.return_value = [
        ("Strict-Transport-Security", "max-age=31536000"),
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "no-referrer"),
        ("Permissions-Policy", "camera=()"),
        ("Content-Security-Policy", "default-src 'self'"),
    ]
    fake_conn = MagicMock()
    fake_conn.sock = fake_sock
    fake_conn.getresponse.return_value = fake_resp
    return fake_conn


@pytest.mark.parametrize(
    "url",
    [
        "https://10.0.0.5/",
        "https://10.30.0.10/",
        "https://172.16.0.1/",
        "https://172.31.255.254/",
        "https://192.168.1.10/",
        "https://100.64.0.1/",
        "https://100.127.255.254/",
        "https://[::ffff:10.0.0.5]/",
        "https://[::ffff:192.168.1.10]/",
        "https://[::ffff:100.64.0.1]/",
    ],
)
def test_m01_default_denies_rfc1918_and_cgnat_without_allowlist(
    monkeypatch: pytest.MonkeyPatch,
    url: str,
) -> None:
    """M-01: RFC1918 and CGNAT targets fail closed by default without operator allowlist."""
    monkeypatch.delenv(ALLOW_CIDRS_ENV, raising=False)
    with pytest.raises(DriftAuditError, match="SSRF_BLOCKED"):
        validate_safe_ro_url(url)


@pytest.mark.parametrize(
    ("cidrs", "allowed_url", "denied_url"),
    [
        ("10.30.0.0/24", "https://10.30.0.10/", "https://10.30.1.10/"),
        ("172.16.5.10/24", "https://172.16.5.99/", "https://172.16.6.1/"),
        (
            "192.168.50.0/24, 100.64.10.0/24",
            "https://100.64.10.25/",
            "https://100.64.11.1/",
        ),
        ("10.30.0.10", "https://[::ffff:10.30.0.10]/", "https://10.30.0.11/"),
    ],
)
def test_m01_allows_operator_env_cidrs_and_denies_outside_range(
    monkeypatch: pytest.MonkeyPatch,
    cidrs: str,
    allowed_url: str,
    denied_url: str,
) -> None:
    """M-01: OPS11X_DRIFT_ALLOW_CIDRS unlocks only matching operator-specified subnets."""
    monkeypatch.setenv(ALLOW_CIDRS_ENV, cidrs)
    host, port, path = validate_safe_ro_url(allowed_url)
    assert host
    assert port == 443
    assert path == "/"
    with pytest.raises(DriftAuditError, match="SSRF_BLOCKED"):
        validate_safe_ro_url(denied_url)


@pytest.mark.parametrize(
    "bad_cidrs",
    [
        "0.0.0.0/0",
        "::/0",
        "0.0.0.1/0",
        "10.30.0.0/24,0.0.0.0/0",
        "not-a-valid-cidr",
    ],
)
def test_m01_rejects_wildcard_and_malformed_env_cidrs_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
    bad_cidrs: str,
) -> None:
    """M-01: Wildcard (0.0.0.0/0, ::/0) or malformed OPS11X_DRIFT_ALLOW_CIDRS fails closed."""
    monkeypatch.setenv(ALLOW_CIDRS_ENV, bad_cidrs)
    with pytest.raises(DriftAuditError, match="SSRF_BLOCKED"):
        validate_safe_ro_url("https://10.30.0.10/")


@pytest.mark.parametrize(
    "always_blocked_url",
    [
        "https://127.0.0.1/",
        "https://[::1]/",
        "https://[::ffff:127.0.0.1]/",
        "https://169.254.169.254/latest/meta-data/",
        "https://[fe80::1]/",
        "https://100.100.100.200/latest/meta-data/",
        "https://[fd00:ec2::254]/latest/meta-data/",
        "https://[fc00::1]/",
        "https://224.0.0.1/",
        "https://[ff02::1]/",
        "https://0.0.0.0/",
        "https://[::]/",
    ],
)
def test_m01_always_blocks_loopback_imds_multicast_unspecified_and_ula(
    monkeypatch: pytest.MonkeyPatch,
    always_blocked_url: str,
) -> None:
    """M-01: Loopback, link-local/IMDS, Alibaba IMDS, multicast, unspecified, and ULA stay blocked even if allowlisted."""
    broad_allow = (
        "127.0.0.0/8,169.254.0.0/16,100.64.0.0/10,224.0.0.0/4,"
        "0.0.0.0/8,::1/128,fe80::/10,fc00::/7,ff00::/8"
    )
    monkeypatch.setenv(ALLOW_CIDRS_ENV, broad_allow)
    evil_topo = {
        "nodes": [
            {"address": "127.0.0.1"},
            {"address": "169.254.169.254"},
            {"address": "100.100.100.200"},
            {"address": "fd00:ec2::254"},
            {"address": "224.0.0.1"},
            {"address": "0.1.2.3"},
        ]
    }
    with pytest.raises(DriftAuditError, match="SSRF_BLOCKED"):
        validate_safe_ro_url(always_blocked_url, topology=evil_topo)


def test_m01_topology_allowlist_extracts_only_valid_literal_node_ips(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """M-01: extract_topology_allow_nets safely ignores non-dicts, hostnames, and blanks."""
    monkeypatch.setenv(ALLOW_CIDRS_ENV, " , ")
    assert parse_env_allow_cidrs() == ()
    assert extract_topology_allow_nets(None) == ()
    assert extract_topology_allow_nets({"nodes": "not-a-list"}) == ()
    nets = extract_topology_allow_nets(
        {
            "nodes": [
                "not-a-dict",
                {"name": "missing-addr"},
                {"address": ""},
                {"address": "app.acme.internal"},
                {"address": "10.30.0.10"},
                {"address": "[2001:db8::1]"},
            ]
        }
    )
    assert [str(net) for net in nets] == ["10.30.0.10/32", "2001:db8::1/128"]


def test_m01_audit_drift_allows_topology_declared_lan_host_and_blocks_undeclared(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """M-01: audit_drift permits explicit client-topology.yaml host IP and denies undeclared RFC1918."""
    monkeypatch.delenv(ALLOW_CIDRS_ENV, raising=False)
    topo = _write_lan_topo(tmp_path)
    fake_conn = _make_clean_conn()

    with (
        patch(
            "engine.audit_drift.socket.getaddrinfo",
            return_value=_addrinfo("10.30.0.10"),
        ),
        patch("engine.audit_drift._PinnedHTTPSConnection", return_value=fake_conn),
    ):
        sarif = audit_drift(
            topo,
            DriftOptions(target_url="https://app.acme.internal/", allow_live_ro=True),
        )
        assert sarif["runs"][0]["results"] == []

    # Undeclared sibling LAN IP resolved via DNS must fail closed
    with patch(
        "engine.audit_drift.socket.getaddrinfo",
        return_value=_addrinfo("10.30.0.11"),
    ):
        with pytest.raises(DriftAuditError, match="SSRF_BLOCKED"):
            audit_drift(
                topo,
                DriftOptions(
                    target_url="https://sibling.acme.internal/",
                    allow_live_ro=True,
                ),
            )


def test_m01_audit_drift_allows_env_cidr_live_probe_and_never_exposes_cli_allowlist(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """M-01: Operator OPS11X_DRIFT_ALLOW_CIDRS works in audit_drift with zero CLI/MCP allowlist flags."""
    topo = _write_lan_topo(tmp_path)
    fake_conn = _make_clean_conn()
    monkeypatch.setenv(ALLOW_CIDRS_ENV, "192.168.50.0/24")

    with (
        patch(
            "engine.audit_drift.socket.getaddrinfo",
            return_value=_addrinfo("192.168.50.25"),
        ),
        patch("engine.audit_drift._PinnedHTTPSConnection", return_value=fake_conn),
    ):
        sarif = audit_drift(
            topo,
            DriftOptions(target_url="https://192.168.50.25/", allow_live_ro=True),
        )
        assert sarif["runs"][0]["results"] == []

    help_text = _build_parser().format_help()
    assert "allow-cidr" not in help_text
    assert "allowlist" not in help_text
    assert not hasattr(DriftOptions(), "allow_cidrs")


def test_m03_deploy_gate_sshd_and_script_hardening_invariants() -> None:
    """M-03: Static contract check for hardened 90-ops-11x-deploy-gate.conf and deploy-gate script."""
    pkg_dir = REPO_ROOT / "packaging" / "deb-payloads" / "ops-11x-target-host"
    sshd_conf = (pkg_dir / "files" / "90-ops-11x-deploy-gate.conf").read_text(
        encoding="utf-8"
    )
    assert "PermitUserEnvironment no" in sshd_conf
    assert "AllowStreamLocalForwarding no" in sshd_conf
    assert "AllowTcpForwarding no" in sshd_conf
    assert "PermitTTY no" in sshd_conf

    gate_path = pkg_dir / "scripts" / "deploy-gate"
    assert gate_path.stat().st_mode & stat.S_IXUSR
    gate_src = gate_path.read_text(encoding="utf-8")
    assert "readonly APPS_DIR LOG_FILE FLEET_LOCK_PATH" in gate_src
    assert "SERVICE_REGEX='^[a-z0-9][a-z0-9_.-]*$'" in gate_src
    assert '-- "${service_name}"' in gate_src
    assert "OPS11X_FLEET_LOCK_PATH" in gate_src
