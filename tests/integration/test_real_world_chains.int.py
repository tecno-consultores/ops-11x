# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-117, AUD5-006: Real-world chained integration tests (subprocess CLI, recursive schema validator, real TLS/loopback)."""

from __future__ import annotations

import hashlib
import hmac
import http.server
import json
import locale
import re
import shutil
import ssl
import stat
import subprocess
import sys
import threading
import tomllib
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from engine.audit_drift import DriftOptions, _cert_days_remaining, audit_drift
from engine.audit_hardening import audit_workspace
from engine.bootstrap_ops import BootstrapOptions, bootstrap_workspace
from engine.deploy_gate import DeployGateRequest, evaluate_deploy_gate
from engine.dr_restore import DrVerifyOptions, verify_dr_restore
from engine.inspect_topology import inspect_workspace_topology
from engine.verify_deploy import VerifyDeployOptions, verify_deployment

REPO_ROOT = Path(__file__).resolve().parents[2]
DIGEST_NEW = "sha256:" + "a" * 64
DIGEST_PREV = "sha256:" + "b" * 64
TEST_HMAC_KEY = "FAKE_INTEGRATION_HMAC_KEY_V210"  # secret-scan-ignore


def _matches_json_type(val: Any, expected: str) -> bool:
    checks = {
        "null": val is None,
        "boolean": type(val) is bool,
        "integer": type(val) is int,
        "number": type(val) in (int, float),
        "string": isinstance(val, str),
        "array": isinstance(val, list),
        "object": isinstance(val, dict),
    }
    return checks.get(expected, False)


def _check_schema_type(val: Any, raw_type: str | list[str], path: str) -> None:
    allowed = [raw_type] if isinstance(raw_type, str) else raw_type
    assert any(_matches_json_type(val, t) for t in allowed), (
        f"{path}: expected type {raw_type}, got {type(val).__name__}"
    )


def _check_string_schema(val: str, schema: dict[str, Any], path: str) -> None:
    if "pattern" in schema:
        assert re.search(schema["pattern"], val) is not None, (
            f"{path}: {val!r} failed pattern {schema['pattern']!r}"
        )
    if "minLength" in schema:
        assert len(val) >= int(schema["minLength"]), f"{path}: shorter than minLength"
    if "maxLength" in schema:
        assert len(val) <= int(schema["maxLength"]), f"{path}: longer than maxLength"


def _check_numeric_schema(val: int | float, schema: dict[str, Any], path: str) -> None:
    if "minimum" in schema:
        assert val >= schema["minimum"], f"{path}: {val} < minimum {schema['minimum']}"
    if "maximum" in schema:
        assert val <= schema["maximum"], f"{path}: {val} > maximum {schema['maximum']}"


def _check_object_keys(
    val: dict[str, Any], schema: dict[str, Any], props: dict[str, Any], path: str
) -> None:
    for req_key in schema.get("required", []):
        assert req_key in val, f"{path}: missing required key {req_key!r}"
    if schema.get("additionalProperties") is False:
        extra = set(val.keys()) - set(props.keys())
        assert not extra, f"{path}: unexpected additionalProperties {sorted(extra)}"


def _check_object_schema(
    val: dict[str, Any], schema: dict[str, Any], path: str
) -> None:
    props: dict[str, Any] = schema.get("properties", {})
    _check_object_keys(val, schema, props, path)
    for key, subval in val.items():
        if key in props:
            _assert_matches_json_schema(subval, props[key], f"{path}.{key}")


def _check_array_schema(val: list[Any], schema: dict[str, Any], path: str) -> None:
    if "minItems" in schema:
        assert len(val) >= int(schema["minItems"]), f"{path}: fewer than minItems"
    item_schema = schema.get("items")
    if isinstance(item_schema, dict):
        for idx, item in enumerate(val):
            _assert_matches_json_schema(item, item_schema, f"{path}[{idx}]")


def _check_value_by_kind(val: Any, schema: dict[str, Any], path: str) -> None:
    if isinstance(val, str):
        _check_string_schema(val, schema, path)
    elif type(val) in (int, float):
        _check_numeric_schema(val, schema, path)
    elif isinstance(val, dict):
        _check_object_schema(val, schema, path)
    elif isinstance(val, list):
        _check_array_schema(val, schema, path)


def _assert_matches_json_schema(
    instance: Any, schema: dict[str, Any], path: str = "$"
) -> None:
    """Recursive pure-stdlib JSON Schema validator (types, const, enum, patterns, bounds, nested additionalProperties)."""
    if "type" in schema:
        _check_schema_type(instance, schema["type"], path)
    if "const" in schema:
        assert type(instance) is type(schema["const"]), (
            f"{path}: expected const type {type(schema['const'])!r}, got {type(instance)!r}"
        )
        assert instance == schema["const"], (
            f"{path}: expected const {schema['const']!r}, got {instance!r}"
        )
    if "enum" in schema:
        assert instance in schema["enum"], (
            f"{path}: {instance!r} not in enum {schema['enum']!r}"
        )
    _check_value_by_kind(instance, schema, path)


def _run_cli_subprocess(argv: list[str]) -> tuple[int, str, str]:
    proc = subprocess.run(
        [sys.executable, "-m", "engine.cli", *argv],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


def _load_schema(rel_path: str) -> dict[str, Any]:
    return dict(json.loads((REPO_ROOT / rel_path).read_text(encoding="utf-8")))


def _write_signed_att_and_key(ws: Path) -> tuple[Path, Path]:
    key_path = ws / "hmac.key"
    key_path.write_text(TEST_HMAC_KEY + "\n", encoding="utf-8")
    key_path.chmod(0o600)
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
    return att_path, key_path


def _write_unified_dr_receipt(ws: Path) -> tuple[Path, dict[str, Any]]:
    dump_sha = hashlib.sha256(b"-- real pg_dump payload\n").hexdigest()
    rows_sha = hashlib.sha256(b"public.ops_dr_records=abc123\n").hexdigest()
    dr_path = ws / "dr_restore_report.json"
    dr_payload: dict[str, Any] = {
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
    return dr_path, dr_payload


def test_real_end_to_end_chain_bootstrap_audit_gate_runbook_verify(
    tmp_path: Path,
) -> None:
    """Chain real subprocess CLI calls: bootstrap -> inspect -> audit --output -> dr-verify -> gate --json -> runbook -> verify-deploy."""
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
    assert inspect_workspace_topology(ws)["client"] == "acme-real"
    assert audit_workspace(ws)["runs"][0]["results"] == []

    # Real subprocess: ops-11x audit --output .agents/.cache/sarif/ops-11x.sarif --json
    rel_sarif = ".agents/.cache/sarif/ops-11x.sarif"
    rc_aud, out_aud, err_aud = _run_cli_subprocess(
        ["audit", "--workspace", str(ws), "--output", rel_sarif, "--json"]
    )
    assert rc_aud == 0, f"audit stderr: {err_aud}"
    aud_env = json.loads(out_aud)
    assert aud_env["result"]["total"] == 0
    sarif_file = ws / rel_sarif
    assert stat.S_IMODE(sarif_file.stat().st_mode) == 0o600

    # Schema-validated DR receipt + dr-verify
    dr_path, dr_payload = _write_unified_dr_receipt(ws)
    dr_schema = _load_schema("schemas/ops-dr-report.schema.json")
    _assert_matches_json_schema(dr_payload, dr_schema)
    with pytest.raises(AssertionError, match="additionalProperties"):
        _assert_matches_json_schema({**dr_payload, "rogue": 1}, dr_schema)
    assert (
        verify_dr_restore(topo, DrVerifyOptions(report_path=dr_path))["verdict"]
        == "VERIFIED"
    )

    # Real subprocess chain: ops-11x gate --json > verdict.json && ops-11x runbook --verdict verdict.json
    att_path, key_path = _write_signed_att_and_key(ws)
    rc_gate, out_gate, err_gate = _run_cli_subprocess(
        [
            "gate",
            "--topology",
            str(topo),
            "--target-app",
            "acme-real",
            "--image-digest",
            DIGEST_NEW,
            "--rollback-digest",
            DIGEST_PREV,
            "--attestation",
            str(att_path),
            "--hmac-key-file",
            str(key_path),
            "--backup-verified",
            "--dr-receipt",
            str(dr_path),
            "--json",
        ]
    )
    assert rc_gate == 0, f"gate stderr: {err_gate} stdout: {out_gate}"
    gate_env = json.loads(out_gate)
    _assert_matches_json_schema(
        gate_env["result"], _load_schema("schemas/ops-deploy-verdict.schema.json")
    )
    verdict_file = ws / "verdict.json"
    verdict_file.write_text(out_gate, encoding="utf-8")

    rc_rb, out_rb, err_rb = _run_cli_subprocess(
        ["runbook", "--topology", str(topo), "--verdict", str(verdict_file), "--json"]
    )
    assert rc_rb == 0, f"runbook stderr: {err_rb}"
    rb_res = json.loads(out_rb)["result"]
    assert rb_res["metadata"]["live_mutations_executed"] == 0
    assert DIGEST_PREV in rb_res["markdown"]
    assert (
        "--observed-file /var/lib/ops-11x/observed-state.json"
        in (rb_res["metadata"]["post_deploy_verify_cmd"])
    )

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
    _assert_matches_json_schema(
        vd, _load_schema("schemas/ops-verify-deploy.schema.json")
    )


def test_real_all_blueprints_self_audit_clean(tmp_path: Path) -> None:
    """REQ-114 & REQ-115: All shipping blueprints pass ops-11x audit --full with 0 findings and zero .agents/ pollution."""
    bp_copy = tmp_path / "blueprints"
    shutil.copytree(
        REPO_ROOT / "blueprints",
        bp_copy,
        ignore=shutil.ignore_patterns(".agents"),
    )
    rc, out, err = _run_cli_subprocess(
        ["audit", "--workspace", str(bp_copy), "--full", "--json"]
    )
    assert rc == 0, f"Unexpected blueprint audit failure: {err}\n{out}"
    envelope = json.loads(out)
    assert envelope["result"]["runs"][0]["results"] == []
    assert not (bp_copy / ".agents").exists()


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


def _try_non_english_lc_time() -> str:
    for candidate in ("es_ES.UTF-8", "fr_FR.UTF-8", "de_DE.UTF-8", "C.UTF-8", "C"):
        try:
            return locale.setlocale(locale.LC_TIME, candidate)
        except locale.Error:
            continue
    return locale.setlocale(locale.LC_TIME)


def _assert_cert_time_locale_invariance() -> None:
    for month_num, not_after in (
        (1, "Jan 15 00:00:00 2030 GMT"),
        (4, "Apr 15 00:00:00 2030 GMT"),
        (8, "Aug 15 00:00:00 2030 GMT"),
        (12, "Dec 15 00:00:00 2030 GMT"),
    ):
        expected = int(datetime(2030, month_num, 15, 0, 0, 0, tzinfo=UTC).timestamp())
        assert ssl.cert_time_to_seconds(not_after) == expected
        days = _cert_days_remaining({"notAfter": not_after})
        assert isinstance(days, int)
        assert days > 14
    with pytest.raises(ValueError, match="time data"):
        ssl.cert_time_to_seconds("Dic 15 00:00:00 2030 GMT")
    assert _cert_days_remaining({"notAfter": "Dic 15 00:00:00 2030 GMT"}) is None


def test_real_loopback_https_tls_drift_and_verify_deploy_with_locale_invariance(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """REQ-117 & AUD5-006: Exercise live TLS audit_drift & verify_deployment(allow_live_ro=True) + LC_TIME invariance."""
    cert_file, key_file = _generate_self_signed_cert(tmp_path)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _OshpHandler)
    port = srv.server_address[1]
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    client_ctx = ssl.create_default_context(cafile=str(cert_file))
    monkeypatch.setenv("OPS11X_DRIFT_ALLOW_PORTS", str(port))
    monkeypatch.setattr(ssl, "create_default_context", lambda *_a, **_kw: client_ctx)
    monkeypatch.setattr(
        "engine.audit_drift._resolve_pinned_ip", lambda *_a, **_kw: "127.0.0.1"
    )
    monkeypatch.setattr(
        "engine.verify_deploy._resolve_pinned_ip", lambda *_a, **_kw: "127.0.0.1"
    )

    obs_no_http = tmp_path / "obs_live.json"
    obs_no_http.write_text(
        json.dumps(
            {
                "containers": [
                    {
                        "name": "virgin-web",
                        "status": "running",
                        "health": "healthy",
                        "restart_count": 0,
                        "image_digest": DIGEST_NEW,
                    }
                ],
                "listening_ports": [{"host": "127.0.0.1", "port": 5432}],
            }
        ),
        encoding="utf-8",
    )

    old_loc = locale.setlocale(locale.LC_TIME)
    try:
        _try_non_english_lc_time()
        _assert_cert_time_locale_invariance()
        topo = REPO_ROOT / "tests/lab/virgin/client-topology.yaml"
        url = f"https://probe.internal.example:{port}/health"

        sarif = audit_drift(
            topo, DriftOptions(target_url=url, allow_live_ro=True, timeout_seconds=5.0)
        )
        rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
        assert not ({"OPS-DRIFT-TLS", "OPS-DRIFT-HSTS", "OPS-DRIFT-HTTP"} & rule_ids)

        vd_ok = verify_deployment(
            VerifyDeployOptions(
                topology_path=topo,
                app="virgin-web",
                expected_digest=DIGEST_NEW,
                health_url=url,
                observed_file=obs_no_http,
                allow_live_ro=True,
                timeout_seconds=5.0,
            )
        )
        assert vd_ok["verdict"] == "PASS"
        assert vd_ok["checks"]["http_tls_oshp"] == "PASS"
        _assert_matches_json_schema(
            vd_ok, _load_schema("schemas/ops-verify-deploy.schema.json")
        )

        _OshpHandler.status_code = 503
        sarif_503 = audit_drift(
            topo, DriftOptions(target_url=url, allow_live_ro=True, timeout_seconds=5.0)
        )
        assert "OPS-DRIFT-HTTP" in {
            r["ruleId"] for r in sarif_503["runs"][0]["results"]
        }
        vd_503 = verify_deployment(
            VerifyDeployOptions(
                topology_path=topo,
                app="virgin-web",
                expected_digest=DIGEST_NEW,
                health_url=url,
                observed_file=obs_no_http,
                allow_live_ro=True,
                timeout_seconds=5.0,
            )
        )
        assert vd_503["verdict"] == "FAIL"
        assert vd_503["checks"]["http_tls_oshp"] == "FAIL"
    finally:
        _OshpHandler.status_code = 200
        locale.setlocale(locale.LC_TIME, old_loc)
        srv.shutdown()
        srv.server_close()


def test_real_hmac_attestation_roundtrip_and_tamper_rejection(tmp_path: Path) -> None:
    """Verify full HMAC-signed attestation + fleet.lock + DR receipt chain passes GO and rejects 1-byte tamper."""
    att_path, _ = _write_signed_att_and_key(tmp_path)
    raw_att = att_path.read_bytes()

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
    dr_path, _ = _write_unified_dr_receipt(tmp_path)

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
