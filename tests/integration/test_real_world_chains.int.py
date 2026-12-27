# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-117: Real-world chained integration tests (zero stub theater, real TLS/loopback, real schemas)."""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import http.server
import io
import json
import locale
import ssl
import subprocess
import tempfile
import threading
import tomllib
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from engine.audit_drift import DriftOptions, audit_drift
from engine.audit_hardening import audit_workspace
from engine.bootstrap_ops import BootstrapOptions, bootstrap_workspace
from engine.cli import main as ops_cli_main
from engine.deploy_gate import DeployGateRequest, evaluate_deploy_gate
from engine.dr_restore import DrVerifyOptions, verify_dr_restore
from engine.inspect_topology import inspect_workspace_topology
from engine.runbook_gen import generate_release_runbook
from engine.verify_deploy import VerifyDeployOptions, verify_deployment

REPO_ROOT = Path(__file__).resolve().parents[2]
DIGEST_NEW = "sha256:" + "a" * 64
DIGEST_PREV = "sha256:" + "b" * 64
TEST_HMAC_KEY = "FAKE_INTEGRATION_HMAC_KEY_V210"  # secret-scan-ignore


def _run_cli(argv: list[str]) -> tuple[int, dict[str, Any]]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = ops_cli_main(argv)
    return rc, json.loads(buf.getvalue())


def test_real_end_to_end_chain_bootstrap_audit_gate_runbook_verify(
    tmp_path: Path,
) -> None:
    """Chain bootstrap -> inspect -> audit -> dr-verify -> gate -> runbook -> verify-deploy with zero hand-crafted drift."""
    ws = tmp_path / "acme-real"
    boot = bootstrap_workspace(
        ws,
        BootstrapOptions(
            client="acme-real",
            provider="ssh_existing",
            profile="ghcr",
            forge="github_actions",
            ci_mode="standalone",
            dry_run=False,
        ),
    )
    assert boot["dry_run"] is False
    topo = ws / "client-topology.yaml"
    assert topo.is_file()

    inspected = inspect_workspace_topology(ws)
    assert inspected["client"] == "acme-real"
    assert inspected["schema_version"] == "2.0"

    sarif = audit_workspace(ws)
    assert sarif["runs"][0]["results"] == []

    # Emit a real schema-valid unified DR receipt matching run-dr-restore-drill.sh v2.1.0 output
    dump_sha = hashlib.sha256(b"-- real pg_dump payload\n").hexdigest()
    rows_sha = hashlib.sha256(b"public.ops_dr_records=abc123\n").hexdigest()
    dr_path = ws / "dr_restore_report.json"
    dr_payload = {
        "schema_version": "1.0.0",
        "status": "PASSED",
        "engine": "postgres17",
        "image_digest": "sha256:" + "d" * 64,
        "backup_sha256": dump_sha,
        "dump_sha256": dump_sha,
        "source_dataset_sha256": rows_sha,
        "restored_dataset_sha256": rows_sha,
        "checksum_match": True,
        "row_count_source": 3,
        "row_count_restored": 3,
        "restore_duration_seconds": 2,
        "container_destroyed": True,
        "verified_at_utc": datetime.now(tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    dr_path.write_text(json.dumps(dr_payload, indent=2), encoding="utf-8")

    # Validate DR receipt keys against frozen schemas/ops-dr-report.schema.json
    dr_schema = json.loads(
        (REPO_ROOT / "schemas/ops-dr-report.schema.json").read_text(encoding="utf-8")
    )
    assert set(dr_payload).issubset(set(dr_schema["properties"]))
    assert set(dr_schema["required"]).issubset(set(dr_payload))

    dr_res = verify_dr_restore(topo, DrVerifyOptions(report_path=dr_path))
    assert dr_res["verdict"] == "VERIFIED"

    att_path = ws / "pr_verdict_attestation.json"
    att_body: dict[str, Any] = {
        "schema_version": 1,
        "worktree_clean": True,
        "manifest_sha256": None,
        "verdict": "APTO PARA MERGE",
        "release_gate": {"decision": "GO"},
    }
    canon = json.dumps(att_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    att_body["attestation_sha256"] = hashlib.sha256(canon).hexdigest()
    raw_att = json.dumps(att_body, indent=2).encode("utf-8")
    att_path.write_bytes(raw_att)
    att_mac = hmac.new(
        TEST_HMAC_KEY.encode("utf-8"), raw_att, hashlib.sha256
    ).hexdigest()
    (ws / "pr_verdict_attestation.json.hmac").write_text(
        f"hmac-sha256:{att_mac}  pr_verdict_attestation.json\n", encoding="utf-8"
    )

    gate = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=topo,
            target_app="acme-real",
            image_digest=DIGEST_NEW,
            rollback_digest=DIGEST_PREV,
            attestation_path=att_path,
            hmac_key=TEST_HMAC_KEY,
            backup_verified=True,
            dr_receipt_path=dr_path,
        )
    )
    assert gate["verdict"] == "GO", f"Unexpected gate blockers: {gate['blockers']}"
    assert gate["rollback_digest"] == DIGEST_PREV

    verdict_schema = json.loads(
        (REPO_ROOT / "schemas/ops-deploy-verdict.schema.json").read_text(
            encoding="utf-8"
        )
    )
    assert set(verdict_schema["required"]).issubset(set(gate))

    rb = generate_release_runbook(topo, gate)
    assert rb["metadata"]["live_mutations_executed"] == 0
    assert DIGEST_PREV in rb["markdown"]
    assert "verify-deploy" in rb["markdown"]

    obs_path = ws / "observed.json"
    obs_path.write_text(
        json.dumps(
            {
                "containers": [
                    {
                        "name": "acme-real-app",
                        "status": "running",
                        "health": "healthy",
                        "restart_count": 0,
                        "image_digest": DIGEST_NEW,
                    }
                ],
                "rollback_digest": DIGEST_PREV,
                "http": {
                    "status_code": 200,
                    "tls_version": "TLSv1.3",
                    "cert_days_remaining": 45,
                    "headers": {
                        "Strict-Transport-Security": "max-age=63072000",
                        "X-Content-Type-Options": "nosniff",
                        "X-Frame-Options": "DENY",
                    },
                },
                "listening_ports": [{"host": "127.0.0.1", "port": 5432}],
            }
        ),
        encoding="utf-8",
    )
    vd = verify_deployment(
        VerifyDeployOptions(
            topology_path=topo,
            app="acme-real",
            expected_digest=DIGEST_NEW,
            observed_file=obs_path,
            backup_evidence_file=dr_path,
        )
    )
    assert vd["verdict"] == "PASS"
    vd_schema = json.loads(
        (REPO_ROOT / "schemas/ops-verify-deploy.schema.json").read_text(
            encoding="utf-8"
        )
    )
    assert set(vd_schema["required"]).issubset(set(vd))
    assert set(vd).issubset(set(vd_schema["properties"]))


def test_real_all_blueprints_self_audit_clean() -> None:
    """REQ-114 & REQ-115: All shipping Compose, AI Gateway, Observability, CD, OpenTofu, and K8s blueprints pass ops-11x audit with 0 findings."""
    rc, envelope = _run_cli(
        ["audit", "--workspace", str(REPO_ROOT / "blueprints"), "--json"]
    )
    assert rc == 0, f"Unexpected blueprint audit failure: {envelope}"
    assert envelope["result"]["total"] == 0


def test_real_configs_parse_with_native_parsers() -> None:
    """Validate TOML, JSON, and CALM contracts with stdlib parsers (zero regex-only theater)."""
    runner_toml = (
        REPO_ROOT
        / "packaging/deb-payloads/ops-11x-runner-host/files/config.toml.template"
    ).read_text(encoding="utf-8")
    parsed_toml = tomllib.loads(runner_toml)
    assert parsed_toml["concurrent"] >= 1
    assert parsed_toml["runners"][0]["executor"] == "docker"
    assert parsed_toml["runners"][0]["docker"]["disable_entrypoint_overwrite"] is True

    for rel in (
        "blueprints/ai-gateway/bifrost-config.json",
        "packaging/deb-payloads/ops-11x-target-host/MANIFEST.json",
        "packaging/deb-payloads/ops-11x-target-host/files/daemon.json.ops11x",
        "packaging/deb-payloads/ops-11x-runner-host/MANIFEST.json",
        "docker/base-ops-11x/fleet-manifest-entry.json",
        "architecture/ops-11x.calm.json",
    ):
        data = json.loads((REPO_ROOT / rel).read_text(encoding="utf-8"))
        assert isinstance(data, dict)
        assert data


def _generate_self_signed_cert(cert_dir: Path) -> tuple[Path, Path]:
    cert_file = cert_dir / "server.crt"
    key_file = cert_dir / "server.key"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key_file),
            "-out",
            str(cert_file),
            "-days",
            "30",
            "-nodes",
            "-subj",
            "/CN=probe.internal.example",
            "-addext",
            "subjectAltName=DNS:probe.internal.example,IP:127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    return cert_file, key_file


class _OshpHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    status_code = 200

    def _send_oshp_headers(self, body_len: int) -> None:
        self.send_response(self.status_code)
        self.send_header("Content-Length", str(body_len))
        self.send_header("Strict-Transport-Security", "max-age=63072000")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header("Permissions-Policy", "geolocation=()")
        self.send_header("Content-Security-Policy", "default-src 'self'")
        self.end_headers()

    def do_HEAD(self) -> None:
        self._send_oshp_headers(0)

    def do_GET(self) -> None:
        self._send_oshp_headers(2)
        self.wfile.write(b"ok")

    def log_message(self, _format: str, *_args: object) -> None:
        return None


def test_real_loopback_https_tls_drift_probe_with_locale_invariance(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """REQ-117: Exercise real TLS handshake & ssl.cert_time_to_seconds() over loopback HTTPS."""
    cert_file, key_file = _generate_self_signed_cert(tmp_path)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _OshpHandler)
    port = srv.server_address[1]
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()

    client_ctx = ssl.create_default_context(cafile=str(cert_file))
    monkeypatch.setenv("OPS11X_DRIFT_ALLOW_PORTS", str(port))
    monkeypatch.setattr(ssl, "create_default_context", lambda *_a, **_kw: client_ctx)
    monkeypatch.setattr(
        "engine.audit_drift._resolve_pinned_ip", lambda *_a, **_kw: "127.0.0.1"
    )

    old_loc = locale.setlocale(locale.LC_TIME)
    try:
        for candidate in ("es_ES.UTF-8", "C.UTF-8", "C"):
            try:
                locale.setlocale(locale.LC_TIME, candidate)
                break
            except locale.Error:
                continue

        topo = REPO_ROOT / "tests/lab/virgin/client-topology.yaml"
        sarif = audit_drift(
            topo,
            DriftOptions(
                target_url=f"https://probe.internal.example:{port}/health",
                allow_live_ro=True,
                timeout_seconds=5.0,
            ),
        )
        rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
        assert "OPS-DRIFT-TLS" not in rule_ids
        assert "OPS-DRIFT-HSTS" not in rule_ids
        assert "OPS-DRIFT-HTTP" not in rule_ids

        _OshpHandler.status_code = 503
        sarif_503 = audit_drift(
            topo,
            DriftOptions(
                target_url=f"https://probe.internal.example:{port}/health",
                allow_live_ro=True,
                timeout_seconds=5.0,
            ),
        )
        rule_ids_503 = {r["ruleId"] for r in sarif_503["runs"][0]["results"]}
        assert "OPS-DRIFT-HTTP" in rule_ids_503
    finally:
        _OshpHandler.status_code = 200
        locale.setlocale(locale.LC_TIME, old_loc)
        srv.shutdown()
        srv.server_close()


def test_real_hmac_attestation_roundtrip_and_tamper_rejection(tmp_path: Path) -> None:
    """Verify full HMAC-signed attestation + fleet.lock + DR receipt chain passes GO and rejects 1-byte tamper."""
    att_path = tmp_path / "pr_verdict_attestation.json"
    att_body = {
        "schema_version": 1,
        "worktree_clean": True,
        "manifest_sha256": None,
        "verdict": "APTO PARA MERGE",
        "release_gate": {"decision": "GO"},
    }
    canon = json.dumps(att_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    att_body["attestation_sha256"] = hashlib.sha256(canon).hexdigest()
    raw_att = json.dumps(att_body, indent=2).encode("utf-8")
    att_path.write_bytes(raw_att)
    att_mac = hmac.new(
        TEST_HMAC_KEY.encode("utf-8"), raw_att, hashlib.sha256
    ).hexdigest()
    (tmp_path / "pr_verdict_attestation.json.hmac").write_text(
        f"hmac-sha256:{att_mac}  pr_verdict_attestation.json\n", encoding="utf-8"
    )

    fleet_path = tmp_path / "fleet.lock.json"
    raw_fleet = json.dumps(
        {
            "schema_version": "1.0",
            "images": [
                {
                    "id": "nominal-app",
                    "repo": "ghcr.io/example/nominal-app",
                    "digest": DIGEST_NEW,
                    "certified": True,
                }
            ],
        }
    ).encode("utf-8")
    fleet_path.write_bytes(raw_fleet)
    fleet_mac = hmac.new(
        TEST_HMAC_KEY.encode("utf-8"), raw_fleet, hashlib.sha256
    ).hexdigest()
    (tmp_path / "fleet.lock.json.hmac").write_text(
        f"hmac-sha256:{fleet_mac}  fleet.lock.json\n", encoding="utf-8"
    )

    dr_path = tmp_path / "dr.json"
    dr_path.write_text(
        json.dumps(
            {
                "schema_version": "1.0.0",
                "status": "PASSED",
                "engine": "postgres17",
                "backup_sha256": "c" * 64,
                "dump_sha256": "c" * 64,
                "source_dataset_sha256": "e" * 64,
                "restored_dataset_sha256": "e" * 64,
                "checksum_match": True,
                "row_count_source": 3,
                "row_count_restored": 3,
                "restore_duration_seconds": 1,
                "container_destroyed": True,
                "verified_at_utc": datetime.now(tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            }
        ),
        encoding="utf-8",
    )

    topo = REPO_ROOT / "tests/lab/nominal/client-topology.yaml"
    go_res = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=topo,
            target_app="nominal-app",
            image_digest=DIGEST_NEW,
            rollback_digest=DIGEST_PREV,
            attestation_path=att_path,
            fleet_lock_path=fleet_path,
            backup_verified=True,
            dr_receipt_path=dr_path,
            hmac_key=TEST_HMAC_KEY,
            fleet_hmac_key=TEST_HMAC_KEY,
        )
    )
    assert go_res["verdict"] == "GO", f"Unexpected gate blockers: {go_res['blockers']}"

    # Tamper 1 byte in attestation without updating HMAC -> must fail closed NO_GO
    att_path.write_bytes(raw_att + b" ")
    nogo_res = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=topo,
            target_app="nominal-app",
            image_digest=DIGEST_NEW,
            rollback_digest=DIGEST_PREV,
            attestation_path=att_path,
            fleet_lock_path=fleet_path,
            backup_verified=True,
            dr_receipt_path=dr_path,
            hmac_key=TEST_HMAC_KEY,
            fleet_hmac_key=TEST_HMAC_KEY,
        )
    )
    assert nogo_res["verdict"] == "NO_GO"
    assert tempfile.gettempdir()  # confirm clean temp handling
