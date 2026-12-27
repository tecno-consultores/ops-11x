# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""OPS-AI-TOKEN-ECON-01 (REQ-075..REQ-079): Strict AI token-economy unit & budget tests."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from engine._cli_ux import (
    EXIT_FAIL,
    EXIT_PASS,
    CliOutcome,
    build_envelope,
    render_human_envelope,
)
from engine._token_econ import (
    SummaryPage,
    dumps_compact,
    ensure_no_color,
    strip_ansi,
    strip_empty_fields,
    summarize_sarif,
    write_sarif_cache,
)
from engine.audit_drift import main as drift_main
from engine.audit_hardening import main as audit_main
from engine.cli import main as ops_cli_main


def _find_repo_root() -> Path:
    for parent in Path(__file__).resolve().parents:
        if (parent / "llms.txt").is_file():
            return parent
    return Path(__file__).resolve().parents[2]


REPO_ROOT = _find_repo_root()


def test_req075_req076_compact_json_ansi_stripping_and_sarif_pagination(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """REQ-075, REQ-076: Minified JSON drops null/empty keys, strips ANSI, paginates SARIF & caches fallback."""
    monkeypatch.delenv("NO_COLOR", raising=False)
    ensure_no_color(json_mode=True)
    assert os.environ.get("NO_COLOR") == "1"

    assert strip_ansi("\x1b[31mFAIL\x1b[0m clean") == "FAIL clean"
    cleaned = strip_empty_fields(
        {"a": 1, "b": None, "c": "", "d": False, "e": [{"x": None, "y": "ok"}]}
    )
    assert cleaned == {"a": 1, "d": False, "e": [{"y": "ok"}]}

    raw = dumps_compact({"z": "\x1b[32mok\x1b[0m", "empty": "", "none": None})
    assert raw == '{"z":"ok"}'
    assert "\x1b[" not in raw
    assert "\n" not in raw

    # Summarize empty SARIF & malformed SARIF
    assert summarize_sarif({"runs": []}) == {"total": 0, "blocking": 0}
    assert summarize_sarif(
        {"runs": [{"results": []}]}, SummaryPage(report_path="r.sarif")
    ) == {
        "total": 0,
        "blocking": 0,
        "report_path": "r.sarif",
    }

    # Summarize 30 findings -> top 15 + truncated: true + remaining: 15, long message truncated
    long_msg = "A" * 200
    many_results = [
        {
            "ruleId": f"OPS-SEC-{i:03d}",
            "level": "error",
            "message": {"text": long_msg},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f"f{i}.yml"},
                        "region": {"startLine": i + 1},
                    }
                }
            ],
            "properties": {"severity": "HIGH"},
        }
        for i in range(30)
    ]
    many_results.append(
        {"ruleId": "OPS-MISC", "level": "note", "message": {"text": "no loc"}}
    )
    sarif = {"version": "2.1.0", "runs": [{"results": many_results}]}

    page1 = summarize_sarif(
        sarif,
        SummaryPage(limit=15, offset=0, report_path=".agents/.cache/sarif/a.sarif"),
    )
    assert page1["total"] == 31
    assert page1["blocking"] == 30
    assert len(page1["findings"]) == 15
    assert page1["truncated"] is True
    assert page1["remaining"] == 16
    assert page1["findings"][0]["location"] == "f0.yml:1"
    assert len(page1["findings"][0]["remediation"]) <= 140

    page2 = summarize_sarif(sarif, SummaryPage(limit=5, offset=28))
    assert page2["offset"] == 28
    assert len(page2["findings"]) == 3
    assert "truncated" not in page2
    assert page2["findings"][-1]["location"] == "unknown:1"

    # Human Fail-Verbose rendering includes finding lines & truncation footer
    env = build_envelope(
        "ops-11x audit", CliOutcome("FAIL", 1, "OPS-SEC-000", "Fix issues."), page1
    )
    human = render_human_envelope(env)
    assert "f0.yml:1 [OPS-SEC-000]" in human
    assert "+16 more; full report: .agents/.cache/sarif/a.sarif" in human

    # Cache writer handles writable workspace & read-only fallback cleanly
    rel = write_sarif_cache(tmp_path, "test.sarif", sarif)
    assert rel == ".agents/.cache/sarif/test.sarif"
    assert (tmp_path / rel).is_file()

    ro_file = tmp_path / "not-a-dir"
    ro_file.write_text("x", encoding="utf-8")
    fallback = write_sarif_cache(ro_file, "fallback.sarif", sarif)
    assert Path(fallback).is_file()


def test_req075_req076_req079_cli_token_budgets_pass_fail_and_full_mode(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """REQ-075, REQ-076, REQ-079: PASS --json <= 2 KB, massive FAIL --json <= 8 KB with truncated:true, 0 ANSI."""
    clean_ws = tmp_path / "clean"
    clean_ws.mkdir()
    (clean_ws / "docker-compose.yml").write_text(
        'services:\n  app:\n    image: "registry.internal/app@sha256:'
        "85751f9af446c134c026868b32e38a75e1819ed0c7e51f35d3bef46cac344569"
        '"\n    read_only: true\n    cap_drop: ["ALL"]\n',
        encoding="utf-8",
    )

    # Pass-Quiet: human <= 3 lines, --json <= 2048 bytes, 0 ANSI
    assert ops_cli_main(["audit", "--workspace", str(clean_ws)]) == EXIT_PASS
    human_pass = capsys.readouterr().out
    assert len(human_pass.strip().splitlines()) <= 3
    assert "\x1b[" not in human_pass

    assert ops_cli_main(["audit", "--workspace", str(clean_ws), "--json"]) == EXIT_PASS
    json_pass = capsys.readouterr().out
    assert len(json_pass.encode("utf-8")) <= 2048
    assert "\x1b[" not in json_pass
    assert len(json_pass.strip().splitlines()) == 1
    parsed_pass = json.loads(json_pass)
    assert parsed_pass["result"]["total"] == 0
    assert "remediation" not in parsed_pass

    # Massive FAIL (25 insecure services -> 75+ SARIF findings): FAIL --json <= 8192 B, truncated: true, full report cached
    dirty_ws = tmp_path / "dirty"
    dirty_ws.mkdir()
    compose_lines = ["services:"]
    for i in range(25):
        compose_lines.extend(
            [f"  svc{i}:", '    image: "nginx:latest"', "    privileged: true"]
        )
    (dirty_ws / "docker-compose.yml").write_text(
        "\n".join(compose_lines) + "\n", encoding="utf-8"
    )

    assert ops_cli_main(["audit", "--workspace", str(dirty_ws), "--json"]) == EXIT_FAIL
    json_fail = capsys.readouterr().out
    assert "\x1b[" not in json_fail
    assert len(json_fail.encode("utf-8")) <= 8192
    parsed_fail = json.loads(json_fail)
    assert parsed_fail["result"]["truncated"] is True
    assert parsed_fail["result"]["remaining"] > 0
    assert len(parsed_fail["result"]["findings"]) == 15
    cached_sarif_path = dirty_ws / parsed_fail["result"]["report_path"]
    assert cached_sarif_path.is_file()
    cached_sarif = json.loads(cached_sarif_path.read_text(encoding="utf-8"))
    assert cached_sarif["version"] == "2.1.0"
    assert len(cached_sarif["runs"][0]["results"]) == parsed_fail["result"]["total"]

    # Opt-in --full returns full SARIF directly; module --summary returns compact summary
    assert (
        ops_cli_main(["audit", "--workspace", str(clean_ws), "--full", "--json"])
        == EXIT_PASS
    )
    full_out = json.loads(capsys.readouterr().out)
    assert full_out["result"]["version"] == "2.1.0"

    assert (
        audit_main(
            ["--workspace", str(dirty_ws), "--summary", "--limit", "5", "--offset", "2"]
        )
        == 1
    )
    mod_sum = json.loads(capsys.readouterr().out)
    assert len(mod_sum["findings"]) == 5
    assert mod_sum["offset"] == 2
    assert mod_sum["truncated"] is True

    # drift summary-first + --summary on module CLI
    topo_path = clean_ws / "client-topology.json"
    topo_path.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "client": "acme-tok",
                "environment": "production",
                "provider": "ssh_existing",
                "deploy_trigger": {
                    "mode": "ssh_forced_command",
                    "require_manual_gate": True,
                },
                "artifact_delivery": {
                    "profile": "gitlab_registry",
                    "require_qa11x_verdict": False,
                },
                "proxy": {
                    "engine": "traefik",
                    "tls_mode": "corporate_ca",
                    "oshp_headers": True,
                },
                "backup": {
                    "engine": "restic",
                    "target": "sftp://backup.internal/acme",
                    "verify_restore_cron": "0 4 * * 0",
                    "logical_dump": "pg_dump",
                },
                "nodes": [
                    {"name": "n1", "address": "10.0.0.10", "roles": ["target_host"]}
                ],
            }
        ),
        encoding="utf-8",
    )
    obs_path = clean_ws / "obs.json"
    obs_path.write_text(
        json.dumps(
            {
                "target": "https://app.example.com",
                "tls_version": "TLSv1.0",
                "headers": {},
            }
        ),
        encoding="utf-8",
    )
    assert (
        drift_main(
            [
                "--topology",
                str(topo_path),
                "--observed-state",
                str(obs_path),
                "--summary",
            ]
        )
        == 1
    )
    drift_sum_raw = capsys.readouterr().out
    assert len(drift_sum_raw.encode("utf-8")) <= 2048
    drift_sum = json.loads(drift_sum_raw)
    assert drift_sum["total"] > 0
    assert (clean_ws / drift_sum["report_path"]).is_file()


def test_req078_req079_ai_docs_byte_budgets_and_lab_gate() -> None:
    """REQ-078, REQ-079: Enforce llms.txt <= 4 KB, AGENTS.md <= 8 KB, and lab token-economy gate."""
    llms_bytes = (REPO_ROOT / "llms.txt").stat().st_size
    agents_bytes = (REPO_ROOT / "AGENTS.md").stat().st_size
    assert 0 < llms_bytes <= 4096
    assert 0 < agents_bytes <= 8192

    lab_script = (REPO_ROOT / "scripts/run_ops_lab_scenarios.py").read_text(
        encoding="utf-8"
    )
    assert "OPS-AI-TOKEN-ECON-01" in lab_script
    assert "<= 2048" in lab_script
    assert "<= 8192" in lab_script
    assert "truncated" in lab_script
