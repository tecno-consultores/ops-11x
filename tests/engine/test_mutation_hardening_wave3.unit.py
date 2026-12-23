# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Wave 3 mutation hardening unit tests: dr_restore, _token_econ, audit_hardening, audit_drift."""

from __future__ import annotations

import json
import socket
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from engine._token_econ import (
    SummaryPage,
    dumps_compact,
    ensure_no_color,
    strip_ansi,
    strip_empty_fields,
    summarize_sarif,
    write_sarif_cache,
)
from engine.audit_drift import (
    DriftAuditError,
    DriftOptions,
    _cert_days_remaining,
    _resolve_pinned_ip,
    audit_drift,
)
from engine.audit_drift import main as drift_main
from engine.audit_hardening import audit_workspace
from engine.audit_hardening import main as audit_main
from engine.dr_restore import (
    OPERATOR_DRILL_CMD,
    DrVerifyOptions,
    verify_dr_restore,
)
from engine.dr_restore import main as dr_main

HEX64_A = "a" * 64
HEX64_B = "b" * 64
DIGEST_A = f"sha256:{HEX64_A}"
FIXED_NOW = datetime(2026, 12, 20, 12, 0, 0, tzinfo=UTC)


def _valid_topo(path: Path) -> Path:
    path.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "client": "acme-dr",
                "environment": "production",
                "provider": "ssh_existing",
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
                "nodes": [{"name": "db-01", "stateful": True, "roles": ["postgres17"]}],
            }
        ),
        encoding="utf-8",
    )
    return path


def _valid_dr_report(verified_at: str = "2026-12-20T11:00:00Z") -> dict[str, Any]:
    return {
        "schema_version": "1.0.0",
        "engine": "postgres17",
        "dump_sha256": HEX64_A,
        "source_dataset_sha256": HEX64_A,
        "restored_dataset_sha256": HEX64_A,
        "checksum_match": True,
        "row_count_source": 3,
        "row_count_restored": 3,
        "restore_duration_seconds": 12.5,
        "container_destroyed": True,
        "verified_at_utc": verified_at,
        "image_digest": DIGEST_A,
    }


def _valid_obs_snapshot() -> dict[str, Any]:
    return {
        "target": "https://app.example.org/health",
        "tls_version": "TLSv1.3",
        "cert_days_remaining": 30,
        "headers": {
            "Strict-Transport-Security": "max-age=63072000",
            "X-Content-Type-Options": "NOSNIFF",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "geolocation=()",
            "Content-Security-Policy": "default-src 'self'",
            "Server": "nginx",
        },
        "tofu_drift_resources": [],
        "ansible_changed_tasks": [],
    }


# ---------------------------------------------------------------------------
# engine/dr_restore.py
# ---------------------------------------------------------------------------


def test_dr_restore_schema_integrity_sla_and_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    topo = _valid_topo(tmp_path / "topo.json")
    rep_p = tmp_path / "dr.json"
    rep_p.write_text(json.dumps(_valid_dr_report()), encoding="utf-8")

    ok = verify_dr_restore(topo, DrVerifyOptions(report_path=rep_p, now_utc=FIXED_NOW))
    assert ok["schema_version"] == "1.0.0"
    assert ok["client"] == "acme-dr"
    assert ok["verdict"] == "VERIFIED"
    assert ok["max_age_hours"] == 168
    assert ok["max_rto_seconds"] == 300.0
    assert ok["blockers"] == []
    assert ok["operator_drill_command"] == OPERATOR_DRILL_CMD
    assert ok["evaluated_at_utc"] == "2026-12-20T12:00:00Z"

    # Boundary: exact RTO and exact SLA age and -299s future clock skew are accepted
    boundary_ts = (FIXED_NOW + timedelta(seconds=299)).strftime("%Y-%m-%dT%H:%M:%SZ")
    rep_b = _valid_dr_report(boundary_ts)
    rep_b["restore_duration_seconds"] = 300.0
    rep_b["row_count_source"] = 1
    rep_b["row_count_restored"] = 1
    rep_b.pop("image_digest")
    rep_p.write_text(json.dumps(rep_b), encoding="utf-8")
    assert (
        verify_dr_restore(topo, DrVerifyOptions(report_path=rep_p, now_utc=FIXED_NOW))[
            "verdict"
        ]
        == "VERIFIED"
    )

    # CLI pass + fail
    assert (
        dr_main(
            [
                "--topology",
                str(topo),
                "--report",
                str(rep_p),
                "--max-age-hours",
                "99999",
                "--human",
            ]
        )
        == 0
    )
    assert "[PASS] engine.dr_restore (OPS-DR-000)" in capsys.readouterr().out
    assert dr_main(["--topology", str(topo)]) == 2
    out_fail = json.loads(capsys.readouterr().out)
    assert out_fail["verdict"] == "UNVERIFIED"
    assert any("No dr_restore_report.json provided" in b for b in out_fail["blockers"])


def test_dr_restore_failure_matrix(tmp_path: Path) -> None:
    topo = _valid_topo(tmp_path / "topo.json")
    bad_topo = tmp_path / "missing-topo.json"
    res_topo = verify_dr_restore(bad_topo, DrVerifyOptions(now_utc=FIXED_NOW))
    assert res_topo["client"] == "unknown"
    assert any(b.startswith("Topology invalid:") for b in res_topo["blockers"])

    rep_p = tmp_path / "dr.json"
    sym_p = tmp_path / "sym.json"
    rep_p.write_text("{}", encoding="utf-8")
    sym_p.symlink_to(rep_p)
    assert any(
        "SEC-PATH-01 symlink DR report rejected" in b
        for b in verify_dr_restore(
            topo, DrVerifyOptions(report_path=sym_p, now_utc=FIXED_NOW)
        )["blockers"]
    )
    assert any(
        "DR restore report not found" in b
        for b in verify_dr_restore(
            topo, DrVerifyOptions(report_path=tmp_path / "nope.json", now_utc=FIXED_NOW)
        )["blockers"]
    )

    big_p = tmp_path / "big.json"
    with big_p.open("wb") as fh:
        fh.truncate(2 * 1024 * 1024 + 1)
    assert any(
        "byte limit" in b
        for b in verify_dr_restore(
            topo, DrVerifyOptions(report_path=big_p, now_utc=FIXED_NOW)
        )["blockers"]
    )

    rep_p.write_text("{bad", encoding="utf-8")
    assert any(
        "Malformed DR report JSON" in b
        for b in verify_dr_restore(
            topo, DrVerifyOptions(report_path=rep_p, now_utc=FIXED_NOW)
        )["blockers"]
    )

    rep_p.write_text("[]", encoding="utf-8")
    assert verify_dr_restore(
        topo, DrVerifyOptions(report_path=rep_p, now_utc=FIXED_NOW)
    )["blockers"] == ["DR report root must be a JSON object"]

    bad_schema = _valid_dr_report()
    bad_schema["extra"] = 1
    bad_schema.pop("engine")
    bad_schema["schema_version"] = "2.0.0"
    bad_schema["image_digest"] = "bad"
    rep_p.write_text(json.dumps(bad_schema), encoding="utf-8")
    s_errs = verify_dr_restore(
        topo, DrVerifyOptions(report_path=rep_p, now_utc=FIXED_NOW)
    )["blockers"]
    assert any("Unknown keys in DR report: extra" in e for e in s_errs)
    assert any("Missing required keys in DR report: engine" in e for e in s_errs)
    assert any("schema_version must equal '1.0.0'" in e for e in s_errs)
    assert any("engine must be 'postgres17' or 'mysql'" in e for e in s_errs)
    assert any("image_digest must match" in e for e in s_errs)

    bad_int = _valid_dr_report("2026-02-30T00:00:00Z")
    bad_int["dump_sha256"] = "short"
    bad_int["restored_dataset_sha256"] = HEX64_B
    bad_int["checksum_match"] = False
    bad_int["container_destroyed"] = False
    bad_int["row_count_source"] = True
    bad_int["restore_duration_seconds"] = -1
    rep_p.write_text(json.dumps(bad_int), encoding="utf-8")
    i_errs = verify_dr_restore(
        topo, DrVerifyOptions(report_path=rep_p, now_utc=FIXED_NOW)
    )["blockers"]
    assert any("Invalid 64-hex SHA-256 in dump_sha256" in e for e in i_errs)
    assert any("checksum_match must be true" in e for e in i_errs)
    assert any(
        "source_dataset_sha256 and restored_dataset_sha256 mismatch" in e
        for e in i_errs
    )
    assert any("container was not confirmed destroyed" in e for e in i_errs)
    assert any("row_count_source must be an integer >= 1" in e for e in i_errs)
    assert any("non-negative number" in e for e in i_errs)
    assert any("valid UTC RFC-3339 timestamp" in e for e in i_errs)

    bad_sla = _valid_dr_report("2026-12-20T12:06:00Z")
    bad_sla["row_count_restored"] = 2
    bad_sla["restore_duration_seconds"] = 301.0
    rep_p.write_text(json.dumps(bad_sla), encoding="utf-8")
    sla_errs = verify_dr_restore(
        topo, DrVerifyOptions(report_path=rep_p, now_utc=FIXED_NOW)
    )["blockers"]
    assert any("row_count_restored must equal row_count_source" in e for e in sla_errs)
    assert any("exceeds RTO bound 300.0s" in e for e in sla_errs)
    assert any("unexpectedly in the future" in e for e in sla_errs)

    stale = _valid_dr_report("2026-12-01T00:00:00Z")
    rep_p.write_text(json.dumps(stale), encoding="utf-8")
    assert any(
        "stale (> 168h SLA)" in e
        for e in verify_dr_restore(
            topo, DrVerifyOptions(report_path=rep_p, now_utc=FIXED_NOW)
        )["blockers"]
    )


# ---------------------------------------------------------------------------
# engine/_token_econ.py
# ---------------------------------------------------------------------------


def test_token_econ_compact_summarize_and_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert strip_ansi("\x1b[31mred\x1b[0m") == "red"
    monkeypatch.delenv("NO_COLOR", raising=False)
    ensure_no_color(json_mode=True)
    assert "NO_COLOR" in __import__("os").environ

    cleaned = strip_empty_fields(
        {"a": None, "b": "", "c": 0, "d": False, "e": ["\x1b[32mok\x1b[0m", {"x": ""}]}
    )
    assert cleaned == {"c": 0, "d": False, "e": ["ok", {}]}
    assert (
        dumps_compact({"z": 1, "a": "\x1b[1mhi\x1b[0m", "n": None})
        == '{"a":"hi","z":1}'
    )

    assert summarize_sarif({"runs": []}) == {"total": 0, "blocking": 0}
    long_msg = "x" * 141
    sarif = {
        "runs": [
            {
                "results": [
                    "not-dict",
                    {
                        "ruleId": "R1",
                        "level": "error",
                        "message": {"text": f"\x1b[31m{long_msg}\x1b[0m"},
                    },
                    {
                        "ruleId": "R2",
                        "level": "warning",
                        "properties": {"severity": "CRITICAL"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "a.yml"},
                                    "region": {"startLine": 9},
                                }
                            }
                        ],
                        "message": {"text": "line1\n  line2"},
                    },
                    {"level": "note", "message": {"text": "info"}},
                ]
            }
        ]
    }
    page0 = summarize_sarif(
        sarif, SummaryPage(limit=0, offset=-3, report_path="r.sarif")
    )
    assert page0["total"] == 3
    assert page0["blocking"] == 2
    assert page0["limit"] == 1
    assert "offset" not in page0
    assert page0["truncated"] is True
    assert page0["remaining"] == 2
    assert page0["report_path"] == "r.sarif"
    assert page0["findings"][0] == {
        "rule_id": "R1",
        "severity": "error",
        "location": "unknown:1",
        "remediation": "x" * 139 + "…",
    }

    page1 = summarize_sarif(sarif, SummaryPage(limit=999, offset=1))
    assert page1["limit"] == 50
    assert page1["offset"] == 1
    assert "truncated" not in page1
    assert page1["findings"][0] == {
        "rule_id": "R2",
        "severity": "CRITICAL",
        "location": "a.yml:9",
        "remediation": "line1 line2",
    }
    assert page1["findings"][1]["rule_id"] == "OPS-UNKNOWN"

    rel = write_sarif_cache(tmp_path, "../../out.sarif", sarif)
    assert rel == ".agents/.cache/sarif/out.sarif"
    written = tmp_path / rel
    assert stat.S_IMODE(written.stat().st_mode) == 0o600
    assert written.read_text(encoding="utf-8").endswith("\n")

    sym_target = tmp_path / ".agents" / ".cache" / "sarif" / "sym.sarif"
    sym_target.symlink_to(written)
    fb = Path(write_sarif_cache(tmp_path, "sym.sarif", sarif))
    assert fb.is_file()
    assert fb.name == "sym.sarif"
    assert stat.S_IMODE(fb.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(fb.stat().st_mode) == 0o600


# ---------------------------------------------------------------------------
# engine/audit_hardening.py
# ---------------------------------------------------------------------------


def test_audit_hardening_workspace_compose_rules_and_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / ".git").mkdir()
    (ws / ".git" / "config.yml").write_text("privileged: true\n", encoding="utf-8")
    (ws / "readme.txt").write_text("privileged: true\n", encoding="utf-8")
    (ws / "bad-compose.yml").write_text("services: &bad\n  a: 1\n", encoding="utf-8")
    (ws / "docker-compose.yml").write_text(
        "services:\n  web:\n    image: nginx@sha256:" + HEX64_A + "\n",
        encoding="utf-8",
    )
    (ws / "Dockerfile.prod").write_text("FROM alpine:latest\n", encoding="utf-8")
    ext_p = ws / "ext.sarif.json"
    ext_p.write_text(
        json.dumps(
            {
                "runs": [
                    {
                        "results": [
                            {
                                "ruleId": "CUSTOM-EXT-9",
                                "level": "note",
                                "message": {"text": "note"},
                            }
                        ]
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    sarif = audit_workspace(ws, [ext_p], confine_external=True)
    assert sarif["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert sarif["version"] == "2.1.0"
    driver = sarif["runs"][0]["tool"]["driver"]
    assert driver["name"] == "ops-11x-hardening-auditor"
    assert driver["version"] == "1.2.0"
    rules_map = {r["id"]: r["shortDescription"]["text"] for r in driver["rules"]}
    assert rules_map["CUSTOM-EXT-9"] == "External rule CUSTOM-EXT-9"
    assert "read_only: true" in rules_map["OPS-CNT-002"]
    msgs = [r["message"]["text"] for r in sarif["runs"][0]["results"]]
    assert any("could not be parsed safely" in m for m in msgs)
    assert any("Service 'web' missing read_only: true" in m for m in msgs)
    assert any("Service 'web' missing cap_drop: [ALL]" in m for m in msgs)

    out_rel = ws / "reports" / "out.sarif"
    assert audit_main(["--workspace", str(ws), "--output", "reports/out.sarif"]) == 1
    assert out_rel.is_file()
    assert out_rel.read_text(encoding="utf-8").endswith("\n")

    assert (
        audit_main(
            ["--workspace", str(ws), "--summary", "--limit", "2", "--offset", "1"]
        )
        == 1
    )
    summ = json.loads(capsys.readouterr().out)
    assert summ["limit"] == 2
    assert summ["offset"] == 1
    assert summ["report_path"].endswith("ops-11x-hardening.sarif")

    clean_ws = tmp_path / "clean"
    clean_ws.mkdir()
    assert audit_main(["--workspace", str(clean_ws), "--human"]) == 0
    assert "[PASS] engine.audit_hardening (OPS-AUDIT-000)" in capsys.readouterr().out

    for bad_out in (
        "   ",
        "../escape.sarif",
        str(tmp_path / "outside.sarif"),
        str(ws),
    ):
        assert audit_main(["--workspace", str(ws), "--output", bad_out]) == 2
        err = json.loads(capsys.readouterr().err)
        assert err["diagnostic_code"] == "OPS-CLI-001"


# ---------------------------------------------------------------------------
# engine/audit_drift.py
# ---------------------------------------------------------------------------


def test_audit_drift_tls_oshp_iac_errors_and_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    topo = _valid_topo(tmp_path / "topo.json")
    snap = tmp_path / "obs.json"
    snap.write_text(json.dumps(_valid_obs_snapshot()), encoding="utf-8")

    clean = audit_drift(topo, DriftOptions(observed_state_path=snap))
    assert clean["runs"][0]["tool"]["driver"]["name"] == "ops-11x-audit-drift"
    assert clean["runs"][0]["tool"]["driver"]["version"] == "1.2.0"
    assert clean["runs"][0]["results"] == []

    dirty_obs: dict[str, Any] = {
        "target": "/custom-target",
        "tls_version": "",
        "cert_days_remaining": 0,
        "headers": {"x-content-type-options": "wrong", "server": "nginx/1.27"},
        "tofu_drift_resources": ["aws_instance.app"],
        "ansible_changed_tasks": ["configure-ssh"],
    }
    snap.write_text(json.dumps(dirty_obs), encoding="utf-8")
    dirty = audit_drift(topo, DriftOptions(observed_state_path=snap))
    by_rule = {r["ruleId"]: r for r in dirty["runs"][0]["results"]}
    assert "OPS-DRIFT-TLS" in by_rule
    assert by_rule["OPS-DRIFT-XCTO"]["properties"]["severity"] == "HIGH"
    assert by_rule["OPS-DRIFT-SERVER"]["properties"]["severity"] == "LOW"
    assert "aws_instance.app" in by_rule["OPS-DRIFT-TOFU"]["message"]["text"]
    assert "configure-ssh" in by_rule["OPS-DRIFT-ANSIBLE"]["message"]["text"]
    assert (
        by_rule["OPS-DRIFT-SERVER"]["locations"][0]["physicalLocation"][
            "artifactLocation"
        ]["uri"]
        == "custom-target"
    )

    warn_obs = _valid_obs_snapshot()
    warn_obs["cert_days_remaining"] = 13
    snap.write_text(json.dumps(warn_obs), encoding="utf-8")
    w_res = audit_drift(topo, DriftOptions(observed_state_path=snap))["runs"][0][
        "results"
    ]
    assert len(w_res) == 1
    assert w_res[0]["properties"]["severity"] == "MEDIUM"

    # Error paths
    with pytest.raises(DriftAuditError, match="observed_state_path is required"):
        audit_drift(topo, DriftOptions())
    with pytest.raises(
        DriftAuditError, match="target_url is required when allow_live_ro=true"
    ):
        audit_drift(topo, DriftOptions(allow_live_ro=True))
    with pytest.raises(DriftAuditError, match="Invalid topology:"):
        audit_drift(tmp_path / "missing.json", DriftOptions(observed_state_path=snap))
    with pytest.raises(DriftAuditError, match="missing or symlink rejected"):
        audit_drift(topo, DriftOptions(observed_state_path=tmp_path / "nope.json"))

    bad_arr = _valid_obs_snapshot()
    bad_arr["tofu_drift_resources"] = "not-a-list"
    snap.write_text(json.dumps(bad_arr), encoding="utf-8")
    with pytest.raises(DriftAuditError, match="must be a JSON array"):
        audit_drift(topo, DriftOptions(observed_state_path=snap))

    snap.write_text('{"target": "a/../b"}', encoding="utf-8")
    with pytest.raises(DriftAuditError, match="Path traversal forbidden"):
        audit_drift(topo, DriftOptions(observed_state_path=snap))

    snap.write_text("[]", encoding="utf-8")
    with pytest.raises(DriftAuditError, match="must be a JSON object"):
        audit_drift(topo, DriftOptions(observed_state_path=snap))

    assert _cert_days_remaining(None) is None
    assert isinstance(
        _cert_days_remaining({"notAfter": "Dec 31 23:59:59 2030 GMT"}), int
    )

    def _raise_gai(*_a: Any, **_kw: Any) -> Any:
        raise socket.gaierror("fail")

    monkeypatch.setattr(socket, "getaddrinfo", _raise_gai)
    with pytest.raises(DriftAuditError, match="DNS resolution failed"):
        _resolve_pinned_ip("example.org", 443)
    monkeypatch.setattr(socket, "getaddrinfo", lambda *_a, **_kw: [])
    with pytest.raises(DriftAuditError, match="No DNS records resolved"):
        _resolve_pinned_ip("example.org", 443)

    # CLI summary + error
    snap.write_text(json.dumps(warn_obs), encoding="utf-8")
    assert (
        drift_main(
            ["--topology", str(topo), "--observed-state", str(snap), "--summary"]
        )
        == 0
    )
    drift_out = json.loads(capsys.readouterr().out)
    assert drift_out["total"] == 1
    assert drift_out["report_path"].endswith("ops-11x-drift.sarif")
    assert drift_main(["--topology", str(topo)]) == 2
    assert json.loads(capsys.readouterr().out)["diagnostic_code"] == "OPS-DRIFT-002"
