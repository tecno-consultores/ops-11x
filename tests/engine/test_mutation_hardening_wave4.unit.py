# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Wave 4 mutation hardening unit tests: analyze_plan, bootstrap_ops, inspect_topology, runbook_gen, _cli_ux, cli."""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path
from typing import Any

import pytest

import engine
from engine._cli_ux import (
    EXIT_CLI_ERROR,
    EXIT_NOT_APPLICABLE,
    CliOutcome,
    DualUxArgumentParser,
    build_envelope,
    emit_dual_output,
    outcome_for,
    render_human_envelope,
)
from engine.analyze_plan import PlanAnalysisError, _detect_and_analyze, analyze_plan
from engine.analyze_plan import main as plan_main
from engine.bootstrap_ops import (
    BootstrapError,
    BootstrapOptions,
    bootstrap_workspace,
)
from engine.bootstrap_ops import main as boot_main
from engine.cli import main as cli_main
from engine.inspect_topology import (
    TopologyValidationError,
    inspect_workspace_topology,
    is_topology_stateful,
    load_topology,
)
from engine.inspect_topology import main as inspect_main
from engine.runbook_gen import (
    RunbookBlockedError,
    generate_release_runbook,
)
from engine.runbook_gen import main as runbook_main

HEX64_A = "a" * 64
DIGEST_A = f"sha256:{HEX64_A}"
DIGEST_B = f"sha256:{'b' * 64}"


def _write_topo(
    path: Path,
    *,
    stateful: bool = False,
    trigger_mode: str | None = "ssh_forced_command",
    with_target_host: bool = True,
    with_address: bool = True,
) -> Path:
    node: dict[str, Any] = {
        "name": "srv-01",
        "stateful": stateful,
        "roles": [
            "postgres17"
            if stateful
            else ("target_host" if with_target_host else "runner")
        ],
    }
    if with_address:
        node["address"] = "10.0.0.10"
    doc: dict[str, Any] = {
        "schema_version": "1.0",
        "client": "acme-ops",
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
        "nodes": [node],
    }
    if trigger_mode is not None:
        doc["deploy_trigger"] = {"mode": trigger_mode, "require_manual_gate": True}
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# engine/analyze_plan.py
# ---------------------------------------------------------------------------


def test_analyze_plan_opentofu_ansible_compose_squawk(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    tf_p = tmp_path / "tf.json"
    tf_p.write_text(
        json.dumps(
            {
                "resource_changes": [
                    "skip",
                    {"change": "skip"},
                    {"change": {"actions": "skip"}},
                    {
                        "address": "null_resource.a",
                        "type": "null_resource",
                        "change": {"actions": ["create"]},
                    },
                    {
                        "address": "null_resource.b",
                        "type": "null_resource",
                        "change": {"actions": ["update"]},
                    },
                    {
                        "address": "null_resource.c",
                        "type": "null_resource",
                        "change": {"actions": ["delete"]},
                    },
                    {
                        "address": "null_resource.d",
                        "type": "null_resource",
                        "change": {"actions": ["delete", "create"]},
                    },
                    {
                        "address": "aws_db_instance.main",
                        "type": "aws_db_instance",
                        "change": {"actions": ["delete", "create"]},
                    },
                    {
                        "address": "module.postgres_data",
                        "type": "custom",
                        "change": {"actions": ["delete"]},
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    tf_res = analyze_plan(tf_p)
    assert tf_res["schema_version"] == "1.0.0"
    assert tf_res["source_format"] == "opentofu_plan_json"
    assert tf_res["risk_level"] == "DESTRUCTIVE"
    assert tf_res["blocked"] is True
    assert tf_res["backup_override_verified"] is False
    assert tf_res["resource_counts"] == {
        "create": 1,
        "update": 1,
        "replace": 2,
        "delete": 2,
    }
    assert len(tf_res["destructive_targets"]) == 2
    assert "OPS-BACKUP-BEFORE-MUTATE-01" in tf_res["destructive_targets"][0]["reason"]
    assert any(
        "Non-stateful resource scheduled for delete: null_resource.c" in w
        for w in tf_res["warnings"]
    )
    assert any(
        "Non-stateful resource scheduled for replace: null_resource.d" in w
        for w in tf_res["warnings"]
    )
    assert analyze_plan(tf_p, backup_override_verified=True)["blocked"] is False

    ans_p = tmp_path / "ans.json"
    ans_p.write_text(
        json.dumps(
            {
                "changed_tasks": [
                    "skip",
                    {"name": "remove old temp", "state": "absent"},
                    {"name": "update cfg", "changed": True},
                    {"name": "drop postgres db", "cmd": "dropdb", "state": "present"},
                ]
            }
        ),
        encoding="utf-8",
    )
    ans_res = analyze_plan(ans_p)
    assert ans_res["source_format"] == "ansible_check_diff"
    assert ans_res["risk_level"] == "DESTRUCTIVE"
    assert ans_res["resource_counts"] == {
        "create": 0,
        "update": 1,
        "replace": 0,
        "delete": 2,
    }
    assert ans_res["destructive_targets"][0]["resource_type"] == "ansible_task"

    cmp_p = tmp_path / "cmp.json"
    cmp_p.write_text(
        json.dumps(
            {
                "before": {
                    "services": {
                        "web": {"img": "1"},
                        "postgres": {"img": "17"},
                        "tmp": {"img": "1"},
                    }
                },
                "after": {"services": {"web": {"img": "2"}, "api": {"img": "1"}}},
            }
        ),
        encoding="utf-8",
    )
    cmp_res = analyze_plan(cmp_p)
    assert cmp_res["source_format"] == "compose_config"
    assert cmp_res["resource_counts"] == {
        "create": 1,
        "update": 1,
        "replace": 0,
        "delete": 2,
    }
    assert cmp_res["destructive_targets"][0]["address"] == "service.postgres"

    cmp_solo = tmp_path / "cmp-solo.json"
    cmp_solo.write_text(
        json.dumps({"services": {"web": {}, "api": {}}}), encoding="utf-8"
    )
    solo_res = analyze_plan(cmp_solo)
    assert solo_res["risk_level"] == "LOW"
    assert solo_res["resource_counts"]["create"] == 2

    sq_p = tmp_path / "sq.json"
    sq_p.write_text(
        json.dumps(
            {
                "violations": [
                    "skip",
                    {
                        "rule": "ban-drop-table",
                        "migration": "001.sql",
                        "message": "DROP TABLE users",
                    },
                    {"rule_name": "changing-column-type", "file": "002.sql"},
                    {"rule_name": "prefer-text-field", "file": "003.sql"},
                ]
            }
        ),
        encoding="utf-8",
    )
    sq_res = analyze_plan(sq_p)
    assert sq_res["source_format"] == "squawk_migrations"
    assert sq_res["resource_counts"] == {
        "create": 0,
        "update": 1,
        "replace": 1,
        "delete": 1,
    }
    assert len(sq_res["destructive_targets"]) == 2
    assert sq_res["destructive_targets"][0]["resource_type"] == "postgres17_migration"

    # Risk tiers + errors + CLI
    med_p = tmp_path / "med.json"
    med_p.write_text(json.dumps([{"rule_name": "info-rule"}]), encoding="utf-8")
    assert analyze_plan(med_p)["risk_level"] == "MEDIUM"

    hi_p = tmp_path / "hi.json"
    hi_p.write_text(
        json.dumps({"tasks": [{"name": "rm temp", "state": "absent"}]}),
        encoding="utf-8",
    )
    assert analyze_plan(hi_p)["risk_level"] == "HIGH"

    with pytest.raises(PlanAnalysisError, match="Plan file not found"):
        analyze_plan(tmp_path / "missing.json")
    bad_p = tmp_path / "bad.json"
    bad_p.write_text("{bad", encoding="utf-8")
    with pytest.raises(PlanAnalysisError, match="Invalid plan payload"):
        analyze_plan(bad_p)
    bad_p.write_text("{}", encoding="utf-8")
    with pytest.raises(PlanAnalysisError, match="Unrecognized plan payload format"):
        analyze_plan(bad_p)
    bad_p.write_text('{"resource_changes": "bad"}', encoding="utf-8")
    with pytest.raises(PlanAnalysisError, match="must be a JSON array"):
        analyze_plan(bad_p)
    with pytest.raises(PlanAnalysisError, match="must be a JSON/YAML object or array"):
        _detect_and_analyze("plain-scalar")

    assert plan_main(["--plan", str(tf_p), "--human"]) == 1
    assert "[FAIL] engine.analyze_plan (OPS-BLAST-001)" in capsys.readouterr().out
    assert plan_main(["--plan", str(tf_p), "--backup-override-verified"]) == 0
    assert json.loads(capsys.readouterr().out)["blocked"] is False
    assert plan_main(["--plan", str(tmp_path / "missing.json")]) == 2
    assert json.loads(capsys.readouterr().err)["diagnostic_code"] == "OPS-BLAST-002"


# ---------------------------------------------------------------------------
# engine/bootstrap_ops.py
# ---------------------------------------------------------------------------


def test_bootstrap_workspace_profiles_conflicts_errors_and_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    for bad_opts, match in (
        (BootstrapOptions(client="BAD"), "lowercase slug"),
        (BootstrapOptions(client="acme", provider="gcp"), "Unsupported provider"),
        (BootstrapOptions(client="acme", profile="ftp"), "Unsupported profile"),
    ):
        with pytest.raises(BootstrapError, match=match):
            bootstrap_workspace(tmp_path / "out", bad_opts)

    reg_file = tmp_path / "file.txt"
    reg_file.write_text("x", encoding="utf-8")
    with pytest.raises(BootstrapError, match="Invalid target directory"):
        bootstrap_workspace(reg_file, BootstrapOptions(client="acme"))
    sym_dir = tmp_path / "symdir"
    sym_dir.symlink_to(tmp_path)
    with pytest.raises(BootstrapError, match="Invalid target directory"):
        bootstrap_workspace(sym_dir, BootstrapOptions(client="acme"))

    dest = tmp_path / "proj"
    dry = bootstrap_workspace(
        dest,
        BootstrapOptions(
            client="acme",
            provider="aws",
            profile="zot",
            ci_mode="include",
            dry_run=True,
        ),
    )
    assert dry["schema_version"] == "2.0.0"
    assert dry["dry_run"] is True
    assert not dest.exists()
    assert [f["status"] for f in dry["files"]] == ["would_create"] * 4

    applied = bootstrap_workspace(
        dest,
        BootstrapOptions(
            client="acme",
            provider="aws",
            profile="zot",
            ci_mode="include",
            dry_run=False,
        ),
    )
    assert [f["status"] for f in applied["files"]] == ["created"] * 4
    topo_loaded = load_topology(dest / "client-topology.yaml")
    assert topo_loaded["artifact_delivery"]["registry_host"] == "registry.acme.internal"
    assert topo_loaded["nodes"][0]["spec"]["cpu"] == 4
    assert "profile-b-zot-registry.yml" in (dest / ".gitlab-ci.yml").read_text(
        encoding="utf-8"
    )
    assert 'required_version = ">= 1.8.0"' in (
        dest / "opentofu/backend-gitlab.tf"
    ).read_text(encoding="utf-8")

    # Conflict without overwrite + write_examples_on_conflict
    (dest / "client-topology.yaml").write_text("# custom-keep\n", encoding="utf-8")
    dry_exists = bootstrap_workspace(
        dest, BootstrapOptions(client="acme", dry_run=True)
    )
    assert dry_exists["files"][0]["status"] == "would_skip_existing"
    conflict = bootstrap_workspace(
        dest,
        BootstrapOptions(
            client="acme",
            provider="ssh_existing",
            profile="zero_registry_zstd",
            ci_mode="include",
            dry_run=False,
            write_examples_on_conflict=True,
        ),
    )
    assert conflict["files"][0]["status"] == "skipped_existing"
    assert (dest / "client-topology.yaml").read_text(
        encoding="utf-8"
    ) == "# custom-keep\n"
    assert (dest / "client-topology.yaml.ops-11x.example").is_file()
    assert "profile-c-zero-registry-zstd.yml" in (
        dest / ".gitlab-ci.yml.ops-11x.example"
    ).read_text(encoding="utf-8")

    # CLI
    cli_dir = tmp_path / "cli-boot"
    assert boot_main(["--target", str(cli_dir), "--client", "acme", "--human"]) == 0
    assert "Pass --apply" in capsys.readouterr().out
    assert (
        boot_main(["--target", str(cli_dir), "--client", "acme", "--apply", "--human"])
        == 0
    )
    assert "Pass --apply" not in capsys.readouterr().out
    assert boot_main(["--target", str(cli_dir), "--client", "BAD"]) == 2
    assert json.loads(capsys.readouterr().err)["diagnostic_code"] == "OPS-BOOT-001"


# ---------------------------------------------------------------------------
# engine/inspect_topology.py
# ---------------------------------------------------------------------------


def test_inspect_topology_discovery_contracts_and_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    with pytest.raises(TopologyValidationError, match="No client-topology"):
        inspect_workspace_topology(ws)

    _write_topo(ws / "topology" / "prod.json", stateful=False)
    (ws / "sub").mkdir()
    (ws / "sub" / "secrets.sops.yaml").write_text("sops: {}\n", encoding="utf-8")
    (ws / "architecture").mkdir()
    (ws / "architecture" / "calm.json").write_text("{}", encoding="utf-8")
    (ws / "architecture" / "ops.calm.json").write_text("{}", encoding="utf-8")
    (ws / "architecture" / "ignore.json").write_text("{}", encoding="utf-8")

    att_p = ws / ".agents" / "artifacts" / "pr_verdict_attestation.json"
    att_p.parent.mkdir(parents=True)
    att_p.write_text("{bad", encoding="utf-8")
    (ws / "fleet.lock.json").write_text("{bad", encoding="utf-8")

    rep_bad = inspect_workspace_topology(ws)
    assert rep_bad["sops_configured"] is True
    assert rep_bad["stateful"] is False
    assert rep_bad["qa11x_contracts"]["calm_models"] == [
        "architecture/calm.json",
        "architecture/ops.calm.json",
    ]
    assert rep_bad["qa11x_contracts"]["pr_verdict_attestation"] == {
        "present": True,
        "valid_v1": False,
    }
    assert rep_bad["qa11x_contracts"]["fleet_lock"] == {
        "present": True,
        "valid_v1_0": False,
        "path": "fleet.lock.json",
    }

    att_p.write_text(
        json.dumps(
            {"schema_version": 1, "manifest_sha256": None, "verdict": "APTO PARA MERGE"}
        ),
        encoding="utf-8",
    )
    (ws / "dist").mkdir()
    (ws / "dist" / "fleet.lock.json").write_text(
        '{"schema_version": "1.0"}', encoding="utf-8"
    )
    rep_ok = inspect_workspace_topology(ws)
    assert rep_ok["qa11x_contracts"]["pr_verdict_attestation"] == {
        "present": True,
        "valid_v1": True,
        "verdict": "APTO PARA MERGE",
    }
    assert rep_ok["qa11x_contracts"]["fleet_lock"] == {
        "present": True,
        "valid_v1_0": True,
        "path": "dist/fleet.lock.json",
    }

    assert is_topology_stateful({"nodes": [{"roles": ["keydb"]}]}) is True
    assert (
        is_topology_stateful({"nodes": [{"stateful": True, "roles": ["runner"]}]})
        is True
    )
    assert (
        is_topology_stateful({"nodes": [{"stateful": False, "roles": ["runner"]}]})
        is False
    )

    assert inspect_main(["--workspace", str(ws), "--human"]) == 0
    assert "[PASS] engine.inspect_topology (OPS-TOPO-000)" in capsys.readouterr().out
    assert inspect_main(["--workspace", str(tmp_path / "empty-ws")]) == 2
    assert json.loads(capsys.readouterr().err)["diagnostic_code"] == "OPS-TOPO-001"


# ---------------------------------------------------------------------------
# engine/runbook_gen.py
# ---------------------------------------------------------------------------


def test_runbook_gen_modes_markdown_and_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    topo_ssh = _write_topo(tmp_path / "ssh.json", trigger_mode="ssh_forced_command")
    with pytest.raises(RunbookBlockedError, match="Verdict is not GO"):
        generate_release_runbook(topo_ssh, {"verdict": "NO_GO"})
    with pytest.raises(RunbookBlockedError, match="B1; B2"):
        generate_release_runbook(
            topo_ssh, {"verdict": "NO_GO", "blockers": ["B1", "B2"]}
        )

    verdict_go = {
        "verdict": "GO",
        "target_app": "hub-api",
        "image_digest": DIGEST_A,
        "rollback_digest": DIGEST_B,
    }
    rb_ssh = generate_release_runbook(topo_ssh, verdict_go)
    meta = rb_ssh["metadata"]
    assert meta["schema_version"] == "1.0.0"
    assert meta["target_host"] == "10.0.0.10"
    assert meta["trigger_mode"] == "ssh_forced_command"
    assert meta["live_mutations_executed"] == 0
    assert (
        f"ssh -p 22 -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o BatchMode=yes -o ConnectTimeout=15 ops-deploy@10.0.0.10 'deploy hub-api {DIGEST_A}'"
        == meta["deploy_command"]
    )
    assert (
        f"ssh -p 22 -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o BatchMode=yes -o ConnectTimeout=15 ops-deploy@10.0.0.10 'rollback hub-api {DIGEST_B}'"
        == meta["rollback_command"]
    )
    assert (
        "restic -r s3://backups/acme snapshots --tag ops-11x --latest 3"
        == meta["pre_deploy_backup_cmd"]
    )
    assert "# Operator Release Runbook — `hub-api` (production)" in rb_ssh["markdown"]
    assert "## 4. Deterministic `N-1` Rollback" in rb_ssh["markdown"]
    assert rb_ssh["markdown"].endswith("\n")

    topo_sem = _write_topo(
        tmp_path / "sem.json",
        trigger_mode="semaphore_api",
        with_target_host=False,
        with_address=False,
    )
    rb_sem = generate_release_runbook(
        topo_sem, {"verdict": "GO", "target_app": "web", "image_digest": DIGEST_A}
    )
    assert rb_sem["metadata"]["target_host"] == "srv-01"
    assert rb_sem["metadata"]["trigger_mode"] == "semaphore_api"
    assert "Semaphore API" in rb_sem["metadata"]["deploy_command"]
    assert "Stateless service 'web'" in rb_sem["metadata"]["rollback_command"]

    rb_sem_rb = generate_release_runbook(topo_sem, verdict_go)
    assert "Legacy v1.0 rollback trigger" in rb_sem_rb["metadata"]["rollback_command"]

    verdict_p = tmp_path / "verdict.json"
    verdict_p.write_text(json.dumps(verdict_go), encoding="utf-8")
    assert (
        runbook_main(
            [
                "--topology",
                str(topo_ssh),
                "--verdict",
                str(verdict_p),
                "--format",
                "markdown",
            ]
        )
        == 0
    )
    assert "# Operator Release Runbook" in capsys.readouterr().out
    assert runbook_main(["--topology", str(topo_ssh), "--verdict", str(verdict_p)]) == 0
    assert json.loads(capsys.readouterr().out)["metadata"]["target_app"] == "hub-api"
    verdict_p.write_text('{"verdict": "NO_GO"}', encoding="utf-8")
    assert runbook_main(["--topology", str(topo_ssh), "--verdict", str(verdict_p)]) == 1
    assert json.loads(capsys.readouterr().err)["diagnostic_code"] == "OPS-RUNBOOK-001"


# ---------------------------------------------------------------------------
# engine/_cli_ux.py & engine/cli.py
# ---------------------------------------------------------------------------


def test_cli_ux_helpers_and_parser_errors(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    o_pass = outcome_for(True, "OK-0", (1, "FAIL-1", "fix"))
    o_fail = outcome_for(False, "OK-0", (1, "FAIL-1", "fix"))
    assert o_pass == CliOutcome("PASS", 0, "OK-0", "")
    assert o_fail == CliOutcome("FAIL", 1, "FAIL-1", "fix")

    env_pass = build_envelope("cmd", o_pass, {"verdict": "GO"})
    assert "remediation" not in env_pass
    assert "[PASS] cmd (OK-0)\nSummary: verdict=GO\n" == render_human_envelope(env_pass)

    env_sarif = build_envelope("cmd", o_pass, {"runs": [{"results": [1, 2]}]})
    assert "SARIF 2.1.0 audit produced 2 finding(s)" in render_human_envelope(env_sarif)

    env_page = build_envelope(
        "cmd",
        o_fail,
        {
            "total": 5,
            "blocking": 3,
            "truncated": True,
            "remaining": 4,
            "report_path": "r.sarif",
            "findings": [
                {"location": "a.yml:1", "rule_id": "R1", "remediation": "fix"}
            ],
        },
    )
    rendered = render_human_envelope(env_page)
    assert "Summary: findings=5 blocking=3" in rendered
    assert "  - a.yml:1 [R1] fix" in rendered
    assert "  ... (+4 more; full report: r.sarif)" in rendered
    assert "Remediation: fix" in rendered

    assert "2 field(s) returned" in render_human_envelope(
        build_envelope("c", o_pass, {"x": 1, "y": 2})
    )
    assert "Summary: raw-text" in render_human_envelope(
        build_envelope("c", o_pass, "raw-text")
    )
    assert "Summary:" not in render_human_envelope(build_envelope("c", o_pass, None))

    buf = io.StringIO()
    emit_dual_output(
        human_mode=False, envelope=env_pass, raw_payload={"a": 1}, stream=buf
    )
    assert buf.getvalue() == '{"a":1}\n'

    parser = DualUxArgumentParser(prog="ops-11x")
    monkeypatch.setattr(sys, "argv", ["ops-11x", "--json"])
    with pytest.raises(SystemExit) as exc_j:
        parser.error("bad flag")
    assert exc_j.value.code == EXIT_CLI_ERROR
    err_j = json.loads(capsys.readouterr().err)
    assert err_j["diagnostic_code"] == "OPS-CLI-001"
    assert err_j["result"]["error"] == "bad flag"

    monkeypatch.setattr(sys, "argv", ["ops-11x"])
    with pytest.raises(SystemExit) as exc_h:
        parser.error("bad human")
    assert exc_h.value.code == EXIT_CLI_ERROR
    assert "[ERROR] ops-11x (OPS-CLI-001): bad human" in capsys.readouterr().err


def test_unified_cli_all_subcommands(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli_main([]) == 0
    assert "ops-11x" in capsys.readouterr().out

    assert cli_main(["version", "--json"]) == 0
    ver = json.loads(capsys.readouterr().out)
    assert ver["diagnostic_code"] == "OPS-VER-000"
    assert ver["result"]["version"] == engine.__version__
    assert ver["result"]["mcp_tools_ceiling"] == 9
    assert len(ver["result"]["constitutional_laws"]) == 5

    ws = tmp_path / "ws"
    topo = _write_topo(ws / "client-topology.yaml", stateful=False)
    assert cli_main(["inspect", "--workspace", str(ws), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["diagnostic_code"] == "OPS-TOPO-000"

    assert cli_main(["audit", "--workspace", str(ws), "--full", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["diagnostic_code"] == "OPS-AUDIT-000"

    (ws / "Dockerfile").write_text("image: alpine:latest\n", encoding="utf-8")
    assert cli_main(["audit", "--workspace", str(ws), "--json"]) == 1
    aud_fail = json.loads(capsys.readouterr().out)
    assert aud_fail["diagnostic_code"] == "OPS-IMG-001"
    assert aud_fail["result"]["total"] >= 1

    assert (
        cli_main(
            [
                "gate",
                "--topology",
                str(topo),
                "--target-app",
                "web",
                "--image-digest",
                DIGEST_A,
                "--json",
            ]
        )
        == 0
    )
    gate_ok = json.loads(capsys.readouterr().out)
    assert gate_ok["diagnostic_code"] == "OPS-GATE-000"

    verdict_p = tmp_path / "v.json"
    verdict_p.write_text(json.dumps(gate_ok["result"]), encoding="utf-8")
    assert (
        cli_main(
            ["runbook", "--topology", str(topo), "--verdict", str(verdict_p), "--json"]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["diagnostic_code"] == "OPS-RUNBOOK-000"

    boot_dir = tmp_path / "boot"
    assert (
        cli_main(["bootstrap", "--target", str(boot_dir), "--client", "acme", "--json"])
        == 0
    )
    assert "--apply" in json.loads(capsys.readouterr().out)["remediation"]

    plan_p = tmp_path / "p.json"
    plan_p.write_text(json.dumps({"services": {"web": {}}}), encoding="utf-8")
    assert cli_main(["blast-radius", "--plan", str(plan_p), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["diagnostic_code"] == "OPS-BLAST-000"

    # Stateless dr-verify -> exit 20 NOT_APPLICABLE; stateful -> exit 1 FAIL
    assert (
        cli_main(
            ["dr-verify", "--topology", str(topo), "--allow-stateless-na", "--json"]
        )
        == EXIT_NOT_APPLICABLE
    )
    assert json.loads(capsys.readouterr().out)["diagnostic_code"] == "OPS-DR-NA-001"

    topo_st = _write_topo(tmp_path / "st.json", stateful=True)
    assert (
        cli_main(
            ["dr-verify", "--topology", str(topo_st), "--allow-stateless-na", "--json"]
        )
        == 1
    )
    assert json.loads(capsys.readouterr().out)["diagnostic_code"] == "OPS-DR-001"

    obs_p = tmp_path / "obs.json"
    obs_p.write_text(
        json.dumps(
            {
                "target": "https://app.example.org/",
                "tls_version": "TLSv1.1",
                "headers": {},
            }
        ),
        encoding="utf-8",
    )
    assert (
        cli_main(
            ["drift", "--topology", str(topo), "--observed-state", str(obs_p), "--json"]
        )
        == 1
    )
    assert json.loads(capsys.readouterr().out)["diagnostic_code"] == "OPS-DRIFT-001"

    # Error envelope on stderr
    assert (
        cli_main(["inspect", "--workspace", str(tmp_path / "no-such-ws"), "--json"])
        == EXIT_CLI_ERROR
    )
    err_env = json.loads(capsys.readouterr().err)
    assert err_env["status"] == "ERROR"
    assert err_env["diagnostic_code"] == "OPS-CLI-001"
    assert "ops-11x inspect --help" in err_env["remediation"]
