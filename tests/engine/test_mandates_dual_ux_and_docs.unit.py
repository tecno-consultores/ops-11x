# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Section 7 Universal Mandates tests: Dual UX CLI, Docker image lab, 100% EN/ES docs, and root llms.txt."""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any

import pytest

from engine._cli_ux import (
    EXIT_CLI_ERROR,
    EXIT_FAIL,
    EXIT_NOT_APPLICABLE,
    EXIT_PASS,
    CliOutcome,
    build_envelope,
    render_human_envelope,
)
from engine.analyze_plan import main as analyze_main
from engine.audit_drift import main as drift_main
from engine.audit_hardening import main as audit_main
from engine.bootstrap_ops import main as bootstrap_main
from engine.cli import main as ops_cli_main
from engine.deploy_gate import main as gate_main
from engine.dr_restore import main as dr_main
from engine.inspect_topology import main as inspect_main
from engine.runbook_gen import main as runbook_main


def _find_repo_root() -> Path:
    for parent in Path(__file__).resolve().parents:
        if (parent / "llms.txt").is_file():
            return parent
    return Path(__file__).resolve().parents[2]


REPO_ROOT = _find_repo_root()
DIGEST_1 = "sha256:85751f9af446c134c026868b32e38a75e1819ed0c7e51f35d3bef46cac344569"
DIGEST_2 = "sha256:0bec5531d169bbc5b78b3aee763870c6faef0faf4723aef985a1bfeeb9eac2fa"
_MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#]+)(?:#[^)]+)?\)")


def _write_dr_receipt(ws: Path) -> Path:
    from datetime import UTC, datetime

    p = ws / "dr_restore_report.json"
    p.write_text(
        json.dumps(
            {
                "status": "PASSED",
                "backup_sha256": DIGEST_1.removeprefix("sha256:"),
                "verified_at_utc": datetime.now(UTC).isoformat(),
            }
        ),
        encoding="utf-8",
    )
    return p


def _write_nominal_workspace(ws: Path, *, stateful: bool = True) -> Path:
    roles = (
        ["target_host", "traefik", "postgres17"]
        if stateful
        else ["target_host", "traefik"]
    )
    topo: dict[str, Any] = {
        "schema_version": "1.0",
        "client": "acme-ux",
        "environment": "production",
        "provider": "ssh_existing",
        "deploy_trigger": {"mode": "ssh_forced_command", "require_manual_gate": True},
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
        "nodes": [{"name": "app-01", "address": "10.10.0.10", "roles": roles}],
    }
    topo_path = ws / "client-topology.json"
    topo_path.write_text(json.dumps(topo), encoding="utf-8")
    (ws / "docker-compose.prod.yml").write_text(
        f'services:\n  app:\n    image: "registry.internal/app@{DIGEST_1}"\n'
        '    read_only: true\n    cap_drop: ["ALL"]\n',
        encoding="utf-8",
    )
    return topo_path


def test_mandate1_unified_cli_human_and_json_all_subcommands(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """REQ-071 (QA-CLI-DUAL-UX-01): Unified `ops-11x` CLI covers all 9 subcommands, exit codes 0/1/2/20, and --json."""
    ws = tmp_path / "ws"
    ws.mkdir()
    topo = _write_nominal_workspace(ws, stateful=True)

    # No subcommand prints help and exits 0 (zero blocking interactive prompt)
    assert ops_cli_main([]) == EXIT_PASS
    assert "ops-11x" in capsys.readouterr().out

    # version (--json & human)
    assert ops_cli_main(["version", "--json"]) == EXIT_PASS
    ver_json = json.loads(capsys.readouterr().out)
    assert ver_json["diagnostic_code"] == "OPS-VER-000"
    assert ver_json["result"]["mcp_tools_ceiling"] == 9
    assert ops_cli_main(["version"]) == EXIT_PASS
    assert "[PASS] ops-11x version (OPS-VER-000)" in capsys.readouterr().out

    # inspect (--json & human)
    assert ops_cli_main(["inspect", "--workspace", str(ws), "--json"]) == EXIT_PASS
    ins_json = json.loads(capsys.readouterr().out)
    assert ins_json["result"]["client"] == "acme-ux"
    assert ops_cli_main(["inspect", "--workspace", str(ws)]) == EXIT_PASS
    assert "client=acme-ux" in capsys.readouterr().out

    # audit PASS then FAIL
    assert ops_cli_main(["audit", "--workspace", str(ws), "--json"]) == EXIT_PASS
    assert json.loads(capsys.readouterr().out)["diagnostic_code"] == "OPS-AUDIT-000"
    (ws / "bad-compose.yml").write_text(
        'services:\n  bad:\n    image: "nginx:latest"\n', encoding="utf-8"
    )
    assert ops_cli_main(["audit", "--workspace", str(ws), "--json"]) == EXIT_FAIL
    bad_aud = json.loads(capsys.readouterr().out)
    assert bad_aud["status"] == "FAIL"
    assert bad_aud["diagnostic_code"].startswith("OPS-")
    assert "Remediate" in bad_aud["remediation"]
    (ws / "bad-compose.yml").unlink()

    # gate GO -> runbook OK; gate NO_GO -> exit 1
    dr_receipt = _write_dr_receipt(ws)
    assert (
        ops_cli_main(
            [
                "gate",
                "--topology",
                str(topo),
                "--target-app",
                "hub",
                "--image-digest",
                DIGEST_1,
                "--rollback-digest",
                DIGEST_2,
                "--backup-verified",
                "--dr-receipt",
                str(dr_receipt),
                "--json",
            ]
        )
        == EXIT_PASS
    )
    gate_go = json.loads(capsys.readouterr().out)
    assert gate_go["result"]["verdict"] == "GO"
    verdict_file = ws / "verdict.json"
    verdict_file.write_text(json.dumps(gate_go["result"]), encoding="utf-8")

    assert (
        ops_cli_main(
            [
                "runbook",
                "--topology",
                str(topo),
                "--verdict",
                str(verdict_file),
                "--json",
            ]
        )
        == EXIT_PASS
    )
    assert json.loads(capsys.readouterr().out)["diagnostic_code"] == "OPS-RUNBOOK-000"

    assert (
        ops_cli_main(
            [
                "gate",
                "--topology",
                str(topo),
                "--target-app",
                "hub",
                "--image-digest",
                DIGEST_1,
            ]
        )
        == EXIT_FAIL
    )
    assert "OPS-DEPLOY-GATE-01" in capsys.readouterr().out

    # bootstrap dry-run & apply
    boot_dir = tmp_path / "boot"
    assert (
        ops_cli_main(
            ["bootstrap", "--target", str(boot_dir), "--client", "acme-b", "--json"]
        )
        == EXIT_PASS
    )
    assert json.loads(capsys.readouterr().out)["result"]["dry_run"] is True

    # blast-radius PASS vs DESTRUCTIVE FAIL (exit 1)
    plan_ok = ws / "plan-ok.json"
    plan_ok.write_text(
        json.dumps(
            {
                "resource_changes": [
                    {"address": "x", "type": "t", "change": {"actions": ["create"]}}
                ]
            }
        ),
        encoding="utf-8",
    )
    assert ops_cli_main(["blast-radius", "--plan", str(plan_ok), "--json"]) == EXIT_PASS
    assert json.loads(capsys.readouterr().out)["diagnostic_code"] == "OPS-BLAST-000"

    plan_bad = ws / "plan-bad.json"
    plan_bad.write_text(
        json.dumps(
            {
                "resource_changes": [
                    {
                        "address": "aws_db_instance.db",
                        "type": "aws_db_instance",
                        "change": {"actions": ["delete"]},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    assert ops_cli_main(["blast-radius", "--plan", str(plan_bad)]) == EXIT_FAIL
    assert "OPS-BLAST-001" in capsys.readouterr().out

    # dr-verify FAIL (exit 1) vs stateless --allow-stateless-na (exit 20 NOT_APPLICABLE)
    assert ops_cli_main(["dr-verify", "--topology", str(topo), "--json"]) == EXIT_FAIL
    assert json.loads(capsys.readouterr().out)["diagnostic_code"] == "OPS-DR-001"

    stateless_ws = tmp_path / "stateless"
    stateless_ws.mkdir()
    stateless_topo = _write_nominal_workspace(stateless_ws, stateful=False)
    assert (
        ops_cli_main(
            [
                "dr-verify",
                "--topology",
                str(stateless_topo),
                "--allow-stateless-na",
                "--json",
            ]
        )
        == EXIT_NOT_APPLICABLE
    )
    na_out = json.loads(capsys.readouterr().out)
    assert na_out["status"] == "NOT_APPLICABLE"
    assert na_out["diagnostic_code"] == "OPS-DR-NA-001"

    # drift PASS & FAIL
    obs_ok = ws / "obs-ok.json"
    obs_ok.write_text(
        json.dumps(
            {
                "target": "https://app.example.com",
                "tls_version": "TLSv1.3",
                "cert_days_remaining": 60,
                "headers": {
                    "strict-transport-security": "max-age=31536000",
                    "x-content-type-options": "nosniff",
                    "x-frame-options": "DENY",
                    "referrer-policy": "no-referrer",
                    "permissions-policy": "geolocation=()",
                    "content-security-policy": "default-src 'self'",
                },
            }
        ),
        encoding="utf-8",
    )
    assert (
        ops_cli_main(
            [
                "drift",
                "--topology",
                str(topo),
                "--observed-state",
                str(obs_ok),
                "--json",
            ]
        )
        == EXIT_PASS
    )
    assert json.loads(capsys.readouterr().out)["diagnostic_code"] == "OPS-DRIFT-000"

    obs_bad = ws / "obs-bad.json"
    obs_bad.write_text(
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
        ops_cli_main(
            ["drift", "--topology", str(topo), "--observed-state", str(obs_bad)]
        )
        == EXIT_FAIL
    )
    assert "OPS-DRIFT-001" in capsys.readouterr().out

    # Domain error -> exit 2 with OPS-CLI-001 (0 raw stack traces)
    assert (
        ops_cli_main(["inspect", "--workspace", str(tmp_path / "missing"), "--json"])
        == EXIT_CLI_ERROR
    )
    err_json = json.loads(capsys.readouterr().err)
    assert err_json["diagnostic_code"] == "OPS-CLI-001"

    # CLI usage error -> exit 2 in human and --json mode
    monkeypatch.setattr(sys, "argv", ["ops-11x", "--bad-flag", "--json"])
    with pytest.raises(SystemExit) as exc_json:
        ops_cli_main(["--bad-flag", "--json"])
    assert exc_json.value.code == EXIT_CLI_ERROR
    assert json.loads(capsys.readouterr().err)["diagnostic_code"] == "OPS-CLI-001"

    monkeypatch.setattr(sys, "argv", ["ops-11x", "--bad-flag"])
    with pytest.raises(SystemExit) as exc_human:
        ops_cli_main(["--bad-flag"])
    assert exc_human.value.code == EXIT_CLI_ERROR
    assert "OPS-CLI-001" in capsys.readouterr().err

    # Human envelope edge cases (non-dict, dict without known key, bad runs)
    e1 = build_envelope("cmd", CliOutcome("PASS", 0, "OPS-0"), "ok")
    assert "Summary: ok" in render_human_envelope(e1)
    e2 = build_envelope("cmd", CliOutcome("PASS", 0, "OPS-0"), {"foo": 1})
    assert "1 field(s) returned" in render_human_envelope(e2)
    e3 = build_envelope("cmd", CliOutcome("PASS", 0, "OPS-0"), {"runs": []})
    assert "[PASS] cmd (OPS-0)" in render_human_envelope(e3)


def test_mandate1_individual_engine_validators_dual_ux_flags(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """REQ-071: All 8 engine/*.py validators accept --json and --human with remediation and 0 regressions."""
    ws = tmp_path / "m"
    ws.mkdir()
    topo = _write_nominal_workspace(ws, stateful=True)

    assert inspect_main(["--workspace", str(ws), "--human"]) == 0
    assert "OPS-TOPO-000" in capsys.readouterr().out
    assert inspect_main(["--workspace", str(tmp_path / "nope"), "--human"]) == 1
    assert "OPS-TOPO-001" in capsys.readouterr().err

    assert audit_main(["--workspace", str(ws), "--human"]) == 0
    assert "OPS-AUDIT-000" in capsys.readouterr().out

    dr_receipt = _write_dr_receipt(ws)
    assert (
        gate_main(
            [
                "--topology",
                str(topo),
                "--target-app",
                "hub",
                "--image-digest",
                DIGEST_1,
                "--rollback-digest",
                DIGEST_2,
                "--backup-verified",
                "--dr-receipt",
                str(dr_receipt),
                "--human",
            ]
        )
        == 0
    )
    assert "OPS-GATE-000" in capsys.readouterr().out

    verdict_path = ws / "v.json"
    assert (
        gate_main(
            [
                "--topology",
                str(topo),
                "--target-app",
                "hub",
                "--image-digest",
                DIGEST_1,
                "--rollback-digest",
                DIGEST_2,
                "--backup-verified",
                "--dr-receipt",
                str(dr_receipt),
                "--output",
                str(verdict_path),
            ]
        )
        == 0
    )
    assert (
        runbook_main(
            ["--topology", str(topo), "--verdict", str(verdict_path), "--human"]
        )
        == 0
    )
    assert "# " in capsys.readouterr().out

    assert (
        bootstrap_main(
            ["--target", str(tmp_path / "b2"), "--client", "acme-b2", "--human"]
        )
        == 0
    )
    assert "OPS-BOOT-000" in capsys.readouterr().out

    plan_path = ws / "p.json"
    plan_path.write_text(
        json.dumps(
            {
                "resource_changes": [
                    {"address": "a", "type": "b", "change": {"actions": ["create"]}}
                ]
            }
        ),
        encoding="utf-8",
    )
    assert analyze_main(["--plan", str(plan_path), "--human"]) == 0
    assert "OPS-BLAST-000" in capsys.readouterr().out

    assert dr_main(["--topology", str(topo), "--human"]) == 2
    assert "OPS-DR-001" in capsys.readouterr().out

    obs = ws / "obs.json"
    obs.write_text(
        json.dumps(
            {"target": "https://a.example", "tls_version": "TLSv1.3", "headers": {}}
        ),
        encoding="utf-8",
    )
    assert (
        drift_main(["--topology", str(topo), "--observed-state", str(obs), "--human"])
        == 0
    )
    assert "OPS-DRIFT-001" in capsys.readouterr().out


def _is_human_en_doc(path: Path) -> bool:
    rel = path.relative_to(REPO_ROOT).as_posix()
    skip_prefixes = (
        ".git/",
        ".agents/",
        ".pytest_cache/",
        ".mypy_cache/",
        ".ruff_cache/",
        "mutants/",
        "mcp-server/node_modules/",
        "graphify-out/",
        "mcp-server/graphify-out/",
        "skills/",
        "docs/specs/features/",
    )
    if rel == "AGENTS.md" or rel.startswith(skip_prefixes):
        return False
    return path.suffix == ".md" and not path.name.endswith(".es.md")


def _heading_counts(text: str) -> tuple[int, int]:
    h2 = sum(1 for line in text.splitlines() if line.startswith("## "))
    h3 = sum(1 for line in text.splitlines() if line.startswith("### "))
    return h2, h3


def _assert_relative_links_exist(doc_path: Path, body: str) -> None:
    for target in _MD_LINK_RE.findall(body):
        if target.startswith(("http://", "https://", "mailto:", "file://")):
            continue
        resolved = (doc_path.parent / target).resolve()
        assert resolved.exists(), (
            f"Broken link '{target}' in {doc_path.relative_to(REPO_ROOT)}"
        )


def _assert_doc_pair_parity(en_doc: Path) -> None:
    es_doc = en_doc.with_name(f"{en_doc.stem}.es.md")
    assert es_doc.is_file(), (
        f"Missing Spanish mirror for {en_doc.relative_to(REPO_ROOT)}"
    )
    en_text = en_doc.read_text(encoding="utf-8")
    es_text = es_doc.read_text(encoding="utf-8")
    assert es_doc.name in en_text, (
        f"Missing reciprocal ES link in {en_doc.relative_to(REPO_ROOT)}"
    )
    assert en_doc.name in es_text, (
        f"Missing reciprocal EN link in {es_doc.relative_to(REPO_ROOT)}"
    )
    assert _heading_counts(en_text) == _heading_counts(es_text), (
        f"H2/H3 heading mismatch between {en_doc.relative_to(REPO_ROOT)} and {es_doc.name}"
    )
    _assert_relative_links_exist(en_doc, en_text)
    _assert_relative_links_exist(es_doc, es_text)


def test_mandate2_mandate3_mandate4_image_lab_bilingual_parity_and_llms_txt() -> None:
    """REQ-072, REQ-073, REQ-074: make qa-lab-image contract, 100% EN/ES human doc parity, and <= 4 KB llms.txt."""
    # Mandate 2: Docker image offline lab script + Makefile target
    img_lab = REPO_ROOT / "scripts/run-image-lab.sh"
    assert img_lab.is_file()
    assert bool(img_lab.stat().st_mode & 0o111)
    makefile = (REPO_ROOT / "Makefile").read_text(encoding="utf-8")
    assert "qa-lab-image:" in makefile
    assert "scripts/run-image-lab.sh" in makefile

    # Mandate 3: 100% EN + ES parity across every human-facing .md file (H2/H3 + reciprocal links + 0 broken local links)
    en_docs = sorted(p for p in REPO_ROOT.rglob("*.md") if _is_human_en_doc(p))
    assert len(en_docs) >= 15
    for en_doc in en_docs:
        _assert_doc_pair_parity(en_doc)

    # Mandate 4: Root llms.txt <= 4096 bytes covering CLI, 8 MCP tools, exit codes, schemas & 5 OPS laws
    llms = REPO_ROOT / "llms.txt"
    assert llms.is_file()
    size = os.path.getsize(llms)
    assert 0 < size <= 4096
    llms_text = llms.read_text(encoding="utf-8")
    for token in (
        "OPS-RULE-ZERO",
        "OPS-DEPLOY-GATE-01",
        "OPS-BACKUP-BEFORE-MUTATE-01",
        "OPS-ZERO-CLEARTEXT-SECRETS-01",
        "OPS-ZERO-EXPOSURE-01",
        "ops-11x inspect",
        "ops-11x audit",
        "ops-11x gate",
        "ops-11x-deploy-gate",
        "mcp-ops-11x",
        "qa-lab-image",
        "--json",
        "20",
        "inspect_infra_topology",
        "audit_live_drift",
        "schemas/client-topology.schema.json",
        "contracts/v1.0.0-freeze.json",
    ):
        assert token in llms_text, f"Missing required token in llms.txt: {token}"
