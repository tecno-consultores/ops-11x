# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Margin-hardening unit tests for CLI parsers, renderers, and live-probe error contracts."""

from __future__ import annotations

import argparse
import json
import ssl
from pathlib import Path
from typing import Any, ClassVar

import pytest

from engine import (
    analyze_plan,
    audit_drift,
    audit_hardening,
    bootstrap_ops,
    cli,
    deploy_gate,
    dr_restore,
    inspect_topology,
    runbook_gen,
)
from engine._cli_ux import EXIT_CODES_HELP

HEX64_A = "a" * 64
DIGEST_A = f"sha256:{HEX64_A}"
DIGEST_B = f"sha256:{'b' * 64}"


def _write_topo(path: Path, *, stateful: bool = False) -> Path:
    doc: dict[str, Any] = {
        "schema_version": "1.0",
        "client": "acme-ops",
        "environment": "production",
        "provider": "ssh_existing",
        "deploy_trigger": {"mode": "ssh_forced_command", "require_manual_gate": True},
        "artifact_delivery": {
            "profile": "gitlab_registry",
            "require_qa11x_verdict": False,
        },
        "proxy": {"engine": "traefik", "tls_mode": "internal"},
        "backup": {
            "engine": "restic",
            "target": "s3://backups/acme",
            "verify_restore_cron": "0 3 * * 0",
            "logical_dump": "pg_dump",
        },
        "nodes": [
            {"name": "runner-01", "address": "10.0.0.5", "roles": ["runner"]},
            {
                "name": "target-01",
                "address": "10.0.0.10",
                "stateful": stateful,
                "roles": ["postgres17"] if stateful else ["target_host"],
            },
        ],
    }
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def test_unified_cli_parser_help_and_defaults() -> None:
    parser = cli._build_parser()
    top_help = parser.format_help()
    assert parser.prog == "ops-11x"
    assert "sovereign infrastructure" in top_help
    assert "ops-11x inspect --workspace tests/lab/nominal" in top_help
    assert EXIT_CODES_HELP.splitlines()[0] in top_help

    subparsers_action = next(
        a for a in parser._actions if isinstance(a, argparse._SubParsersAction)
    )
    assert isinstance(subparsers_action.choices, dict)
    for subcmd, expected_snippet in (
        ("inspect", "--workspace"),
        ("audit", "--external-sarif"),
        ("gate", "--fleet-hmac-key-file"),
        ("runbook", "--verdict"),
        ("bootstrap", "--write-examples"),
        ("blast-radius", "--backup-override-verified"),
        ("dr-verify", "--allow-stateless-na"),
        ("drift", "--allow-live-ro"),
        ("version", "--json"),
    ):
        assert subcmd in top_help
        sub_help = subparsers_action.choices[subcmd].format_help()
        assert expected_snippet in sub_help

    aud = parser.parse_args(["audit", "--workspace", "w"])
    assert aud.summary is True
    assert aud.full is False
    assert aud.limit == 15
    assert aud.offset == 0
    assert aud.external_sarif == []

    boot = parser.parse_args(["bootstrap", "--target", "d", "--client", "acme"])
    assert boot.provider == "ssh_existing"
    assert boot.profile == "gitlab_registry"
    assert boot.apply is False
    assert boot.write_examples is False

    dr = parser.parse_args(["dr-verify", "--topology", "t"])
    assert dr.report is None
    assert dr.max_age_hours == 168
    assert dr.max_rto_seconds == 300.0
    assert dr.allow_stateless_na is False

    dft = parser.parse_args(["drift", "--topology", "t"])
    assert dft.observed_state is None
    assert dft.target_url is None
    assert dft.allow_live_ro is False
    assert dft.timeout == 5.0
    assert dft.summary is True
    assert dft.full is False


def test_module_cli_parsers_help_and_defaults() -> None:
    p_plan = analyze_plan._build_parser()
    assert "Analyze plan blast radius offline" in p_plan.format_help()
    assert EXIT_CODES_HELP.splitlines()[0] in p_plan.format_help()
    ns_plan = p_plan.parse_args(["--plan", "p.json"])
    assert ns_plan.backup_override_verified is False

    p_aud = audit_hardening._build_parser()
    aud_help = p_aud.format_help()
    assert "SARIF 2.1.0 (SEC-06)" in aud_help
    assert "Workspace directory to audit." in aud_help
    assert ".agents/.cache/sarif/" in aud_help
    ns_aud = p_aud.parse_args(["--workspace", "w"])
    assert ns_aud.external_sarif == []
    assert ns_aud.output is None
    assert ns_aud.summary is False
    assert ns_aud.limit == 15
    assert ns_aud.offset == 0

    p_dft = audit_drift._build_parser()
    assert "Audit infrastructure drift (SARIF 2.1.0)" in p_dft.format_help()
    ns_dft = p_dft.parse_args(["--topology", "t"])
    assert ns_dft.timeout == 5.0
    assert ns_dft.limit == 15
    assert ns_dft.offset == 0
    assert ns_dft.allow_live_ro is False

    p_boot = bootstrap_ops._build_parser()
    assert "Hydrate ops-11x starter blueprints" in p_boot.format_help()
    ns_boot = p_boot.parse_args(["--target", "d", "--client", "acme"])
    assert ns_boot.provider == "ssh_existing"
    assert ns_boot.profile == "gitlab_registry"
    assert ns_boot.apply is False
    assert ns_boot.write_examples is False

    p_ins = inspect_topology._build_parser()
    assert "Inspect ops-11x client topology (read-only)." in p_ins.format_help()
    ns_ins = p_ins.parse_args(["--workspace", "w"])
    assert ns_ins.topology is None

    p_rb = runbook_gen._build_parser()
    assert "Generate deterministic ops-11x release runbook." in p_rb.format_help()
    ns_rb = p_rb.parse_args(["--topology", "t", "--verdict", "v"])
    assert ns_rb.format == "json"

    p_dr = dr_restore._build_parser()
    assert "Verify DR backup restore offline" in p_dr.format_help()
    ns_dr = p_dr.parse_args(["--topology", "t"])
    assert ns_dr.max_age_hours == 168
    assert ns_dr.max_rto_seconds == 300.0

    ns_gate = deploy_gate._parse_args(
        ["--topology", "t", "--target-app", "a", "--image-digest", DIGEST_A]
    )
    assert ns_gate.rollback_digest is None
    assert ns_gate.attestation is None
    assert ns_gate.fleet_lock is None
    assert ns_gate.hmac_key_file is None
    assert ns_gate.fleet_hmac_key_file is None
    assert ns_gate.backup_verified is False
    assert ns_gate.output is None


def test_runbook_exact_markdown_and_host_selection(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    topo = _write_topo(tmp_path / "topo.json", stateful=False)
    verdict = {
        "verdict": "GO",
        "target_app": "hub-api",
        "image_digest": DIGEST_A,
        "rollback_digest": DIGEST_B,
    }
    bundle = runbook_gen.generate_release_runbook(topo, verdict)
    meta = bundle["metadata"]
    assert meta["target_host"] == "10.0.0.10"
    assert meta["environment"] == "production"
    assert meta["provider"] == "ssh_existing"
    assert meta["proxy_engine"] == "traefik"
    assert meta["backup_target"] == "s3://backups/acme"
    assert (
        meta["post_deploy_verify_cmd"]
        == "curl -sSI https://hub-api.acme-ops.internal/health "
        "| grep -iE 'strict-transport-security|x-content-type-options|x-frame-options|content-security-policy'"
    )

    md = bundle["markdown"]
    for expected_line in (
        "# Operator Release Runbook — `hub-api` (production)",
        "> **OPS-DEPLOY-GATE-01:** Generated offline for explicit human operator execution. Zero live commands were executed.",
        "## 1. Pre-Deploy Encrypted Backup Verification (`OPS-BACKUP-BEFORE-MUTATE-01`)",
        "- Verify latest encrypted Restic snapshot at `s3://backups/acme`:",
        "## 2. Human-Approved Immutable Deployment",
        "- **Target Host:** `10.0.0.10`",
        "- **Trigger Mode:** `ssh_forced_command`",
        f"- **Pinned Digest:** `{DIGEST_A}`",
        "## 3. Post-Deploy TLS & OWASP Secure Headers (OSHP) Verification",
        "## 4. Deterministic `N-1` Rollback (`< 15s` Target)",
        f"- **Retained `N-1` Digest:** `{DIGEST_B}`",
    ):
        assert expected_line in md

    verdict_p = tmp_path / "v.json"
    verdict_p.write_text(json.dumps(verdict), encoding="utf-8")
    assert (
        runbook_gen.main(
            ["--topology", str(topo), "--verdict", str(verdict_p), "--human"]
        )
        == 0
    )
    assert capsys.readouterr().out == md

    assert (
        runbook_gen.main(
            ["--topology", str(topo), "--verdict", str(tmp_path / "missing.json")]
        )
        == 1
    )
    err = json.loads(capsys.readouterr().err)
    assert err["status"] == "BLOCKED"
    assert err["diagnostic_code"] == "OPS-RUNBOOK-001"
    assert "ops-11x gate" in err["remediation"]


class _FakeResp:
    def getheaders(self) -> list[tuple[str, str]]:
        return [
            ("Strict-Transport-Security", "max-age=31536000"),
            ("X-Content-Type-Options", "nosniff"),
        ]


class _FakeTlsSock:
    def version(self) -> str:
        return "TLSv1.3"

    def getpeercert(self) -> dict[str, str]:
        return {"notAfter": "Dec 31 23:59:59 2030 GMT"}


class _FakeConn:
    recorded: ClassVar[dict[str, Any]] = {}
    closed: ClassVar[list[bool]] = []
    fail: ClassVar[bool] = False

    def __init__(
        self, pinned_ip: str, sni_host: str, port: int, timeout: float
    ) -> None:
        self.recorded["init"] = (pinned_ip, sni_host, port, timeout)
        self.sock: Any = _FakeTlsSock()

    def request(self, method: str, path: str, headers: dict[str, str]) -> None:
        if self.fail:
            raise OSError("reset by peer")
        self.recorded["req"] = (method, path, headers)

    def getresponse(self) -> _FakeResp:
        return _FakeResp()

    def close(self) -> None:
        self.closed.append(True)


def test_audit_drift_live_probe_sarif_fields_and_cli_envelopes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _FakeConn.recorded = {}
    _FakeConn.closed = []
    _FakeConn.fail = False
    monkeypatch.setattr(ssl, "SSLSocket", _FakeTlsSock)
    monkeypatch.setattr(
        audit_drift, "_resolve_pinned_ip", lambda _h, _p, _a: "93.184.216.34"
    )
    monkeypatch.setattr(audit_drift, "_PinnedHTTPSConnection", _FakeConn)

    probe = audit_drift._probe_live_https("https://example.org/status", 99.0)
    assert _FakeConn.recorded["init"] == ("93.184.216.34", "example.org", 443, 5.0)
    assert _FakeConn.recorded["req"] == (
        "HEAD",
        "/status",
        {"User-Agent": "ops-11x-drift-ro/1.0.0"},
    )
    assert probe["target"] == "https://example.org/status"
    assert probe["tls_version"] == "TLSv1.3"
    assert isinstance(probe["cert_days_remaining"], int)
    assert probe["headers"]["strict-transport-security"] == "max-age=31536000"
    assert _FakeConn.closed == [True]

    probe_min = audit_drift._probe_live_https("https://example.org/", 0.1)
    assert _FakeConn.recorded["init"][3] == 0.5
    assert probe_min["tls_version"] == "TLSv1.3"

    _FakeConn.fail = True
    with pytest.raises(
        audit_drift.DriftAuditError, match="Read-only HTTPS probe failed: reset by peer"
    ):
        audit_drift._probe_live_https("https://example.org/", 2.0)

    topo = _write_topo(tmp_path / "topo.json")
    snap = tmp_path / "obs.json"
    snap.write_text(
        json.dumps(
            {
                "target": "https://app.example.org/api",
                "tls_version": "TLSv1.1",
                "headers": {},
            }
        ),
        encoding="utf-8",
    )
    sarif = audit_drift.audit_drift(
        topo, audit_drift.DriftOptions(observed_state_path=snap)
    )
    assert sarif["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert sarif["version"] == "2.1.0"
    res0 = sarif["runs"][0]["results"][0]
    assert res0["kind"] == "fail"
    assert res0["level"] == "error"
    assert res0["locations"][0]["physicalLocation"]["region"]["startLine"] == 1
    assert len(res0["partialFingerprints"]["primaryLocationLineHash"]) == 64
    assert res0["properties"]["security-severity"] == "9.5"

    assert (
        audit_drift.main(
            ["--topology", str(topo), "--observed-state", str(snap), "--human"]
        )
        == 0
    )
    out_h = capsys.readouterr().out
    assert "[FAIL] engine.audit_drift (OPS-DRIFT-001)" in out_h
    assert "Reconcile drift via Ansible/Semaphore." in out_h

    assert audit_drift.main(["--topology", str(topo)]) == 2
    err_d = json.loads(capsys.readouterr().out)
    assert err_d["status"] == "ERROR"
    assert "Provide --observed-state" in err_d["remediation"]


def test_bootstrap_and_inspect_cli_exact_envelopes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / "ws"
    assert bootstrap_ops.main(["--target", str(target), "--client", "acme-1"]) == 0
    raw_boot = json.loads(capsys.readouterr().out)
    assert raw_boot["schema_version"] == "1.0.0"
    assert raw_boot["dry_run"] is True
    assert raw_boot["client"] == "acme-1"
    assert raw_boot["provider"] == "ssh_existing"
    assert raw_boot["profile"] == "gitlab_registry"
    assert len(raw_boot["files"]) == 4
    assert all(len(f["sha256"]) == 64 for f in raw_boot["files"])

    assert bootstrap_ops.main(["--target", str(target), "--client", "INVALID"]) == 2
    boot_err = json.loads(capsys.readouterr().out)
    assert boot_err["status"] == "ERROR"
    assert "Use a valid lowercase client slug" in boot_err["remediation"]

    assert (
        inspect_topology.main(["--workspace", str(tmp_path / "nope"), "--human"]) == 1
    )
    ins_err = capsys.readouterr().err
    assert "[ERROR] engine.inspect_topology (OPS-TOPO-001)" in ins_err
    assert "Fix topology schema errors" in ins_err
