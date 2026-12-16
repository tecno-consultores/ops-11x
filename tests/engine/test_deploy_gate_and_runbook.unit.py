# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Unit tests for engine.deploy_gate and engine.runbook_gen (REQ-003, REQ-004, REQ-019, REQ-020)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from engine.deploy_gate import DeployGateRequest, evaluate_deploy_gate
from engine.deploy_gate import main as gate_main
from engine.runbook_gen import RunbookBlockedError, generate_release_runbook
from engine.runbook_gen import main as rb_main

DIGEST_NEW = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
DIGEST_OLD = "sha256:2222222222222222222222222222222222222222222222222222222222222222"


def _write_topology(
    tmp_path: Path,
    *,
    require_qa: bool = True,
    stateful: bool = True,
    trigger_mode: str = "semaphore_api",
) -> Path:
    roles = (
        ["target_host", "traefik", "postgres17"]
        if stateful
        else ["target_host", "traefik"]
    )
    doc = {
        "schema_version": "1.0",
        "client": "acme-corp",
        "environment": "production",
        "provider": "ssh_existing",
        "deploy_trigger": {"mode": trigger_mode, "require_manual_gate": True},
        "artifact_delivery": {
            "profile": "gitlab_registry",
            "require_qa11x_verdict": require_qa,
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
        "nodes": [{"name": "prod-01", "address": "10.0.0.10", "roles": roles}],
    }
    path = tmp_path / "client-topology.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def _write_attestation(
    tmp_path: Path,
    *,
    verdict: str = "APTO PARA MERGE",
    schema_version: object = 1,
    manifest_sha256: object = None,
    blocking_reasons: list[str] | None = None,
) -> Path:
    att = tmp_path / "pr_verdict_attestation.json"
    att.write_text(
        json.dumps(
            {
                "schema_version": schema_version,
                "manifest_sha256": manifest_sha256,
                "verdict": verdict,
                "blocking_reasons": blocking_reasons or [],
                "breaker_health": {
                    "blocked": False,
                    "max_streak": 0,
                    "total_oscillations": 0,
                },
                "release_gate": {"decision": "GO", "scope": "full"},
            }
        ),
        encoding="utf-8",
    )
    return att


def test_req_003_req_019_deploy_gate_go_with_qa11x_and_fleet_lock(
    tmp_path: Path,
) -> None:
    """REQ-003 & REQ-019: Emits ops_deploy_verdict v1.0.0 GO when all checks pass."""
    topo = _write_topology(tmp_path, require_qa=True, stateful=True)
    att = _write_attestation(tmp_path, manifest_sha256=None)
    fleet = tmp_path / "fleet.lock.json"
    fleet.write_text(
        json.dumps({"schema_version": "1.0", "images": [{"digest": DIGEST_NEW}]}),
        encoding="utf-8",
    )
    verdict = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=topo,
            target_app="qa-11x-hub",
            image_digest=DIGEST_NEW,
            rollback_digest=DIGEST_OLD,
            attestation_path=att,
            fleet_lock_path=fleet,
            backup_verified=True,
        )
    )
    assert verdict["schema_version"] == "1.0.0"
    assert verdict["verdict"] == "GO"
    assert verdict["blockers"] == []
    assert verdict["qa11x_attestation"]["status"] == "PASSED"
    assert verdict["fleet_lock"]["status"] == "PASSED"


def test_req_019_standalone_stateless_mode_skips_qa11x(tmp_path: Path) -> None:
    """REQ-019: Standalone stateless topology passes GO with require_qa11x_verdict=false."""
    topo = _write_topology(tmp_path, require_qa=False, stateful=False)
    verdict = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=topo,
            target_app="web-portal",
            image_digest=DIGEST_NEW,
            rollback_digest=None,
        )
    )
    assert verdict["verdict"] == "GO"
    assert verdict["qa11x_attestation"]["status"] == "SKIPPED_STANDALONE"


def test_req_019_blocks_missing_backup_rollback_bad_attestation_and_fleet_mismatch(
    tmp_path: Path,
) -> None:
    """REQ-019: Fail-closed NO_GO on missing rollback, unverified backup, rejected QA verdict, fleet mismatch."""
    topo = _write_topology(tmp_path, require_qa=True, stateful=True)
    bad_att = _write_attestation(
        tmp_path, verdict="BLOQUEADO", blocking_reasons=["unit failed"]
    )
    bad_fleet = tmp_path / "fleet.lock.json"
    bad_fleet.write_text(
        json.dumps({"schema_version": "1.0", "images": {"app": DIGEST_OLD}}),
        encoding="utf-8",
    )
    verdict = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=topo,
            target_app="BAD_APP",
            image_digest="latest",
            rollback_digest=None,
            attestation_path=bad_att,
            fleet_lock_path=bad_fleet,
            backup_verified=False,
        )
    )
    assert verdict["verdict"] == "NO_GO"
    assert len(verdict["blockers"]) >= 5


def test_req_019_edge_attestation_and_rollback_failures(tmp_path: Path) -> None:
    """REQ-019: Rejects missing/malformed attestation, bad manifest_sha256, same rollback digest, missing fleet."""
    topo = _write_topology(tmp_path, require_qa=True, stateful=True)
    verdict_missing = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=topo,
            target_app="hub",
            image_digest=DIGEST_NEW,
            rollback_digest=DIGEST_NEW,
            attestation_path=None,
            fleet_lock_path=tmp_path / "missing.lock.json",
        )
    )
    assert verdict_missing["verdict"] == "NO_GO"

    bad_json_att = tmp_path / "bad.json"
    bad_json_att.write_text("{not-json", encoding="utf-8")
    bad_fleet = tmp_path / "bad-fleet.json"
    bad_fleet.write_text('{"schema_version": "2.0"}', encoding="utf-8")
    verdict_bad = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=topo,
            target_app="hub",
            image_digest=DIGEST_NEW,
            rollback_digest=DIGEST_OLD,
            attestation_path=bad_json_att,
            fleet_lock_path=bad_fleet,
        )
    )
    assert verdict_bad["verdict"] == "NO_GO"

    bad_manifest_att = _write_attestation(tmp_path, manifest_sha256="short")
    assert (
        evaluate_deploy_gate(
            DeployGateRequest(
                topology_path=topo,
                target_app="hub",
                image_digest=DIGEST_NEW,
                rollback_digest=DIGEST_OLD,
                attestation_path=bad_manifest_att,
            )
        )["verdict"]
        == "NO_GO"
    )


def test_req_020_runbook_gen_emits_deterministic_commands_and_blocks_no_go(
    tmp_path: Path,
) -> None:
    """REQ-020: Generates deterministic deploy + N-1 rollback runbook for GO, refuses NO_GO."""
    topo_sem = _write_topology(
        tmp_path, require_qa=False, stateful=True, trigger_mode="semaphore_api"
    )
    go_verdict = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=topo_sem,
            target_app="qa-11x-hub",
            image_digest=DIGEST_NEW,
            rollback_digest=DIGEST_OLD,
        )
    )
    bundle = generate_release_runbook(topo_sem, go_verdict)
    assert bundle["metadata"]["live_mutations_executed"] == 0
    assert "Semaphore" in bundle["metadata"]["deploy_command"]
    assert DIGEST_OLD in bundle["markdown"]

    topo_ssh = _write_topology(
        tmp_path, require_qa=False, stateful=True, trigger_mode="ssh_forced_command"
    )
    bundle_ssh = generate_release_runbook(topo_ssh, go_verdict)
    assert f"deploy qa-11x-hub {DIGEST_NEW}" in bundle_ssh["metadata"]["deploy_command"]
    assert (
        f"rollback qa-11x-hub {DIGEST_OLD}"
        in bundle_ssh["metadata"]["rollback_command"]
    )

    no_go = dict(
        go_verdict, verdict="NO_GO", blockers=["RESTIC_BACKUP_POLICY: missing"]
    )
    with pytest.raises(RunbookBlockedError):
        generate_release_runbook(topo_sem, no_go)


def test_req_019_req_020_cli_entrypoints(tmp_path: Path) -> None:
    """REQ-019 & REQ-020: CLI entrypoints write verdict JSON and render markdown/json runbooks."""
    topo = _write_topology(tmp_path, require_qa=False, stateful=True)
    verdict_file = tmp_path / "verdict.json"
    rc = gate_main(
        [
            "--topology",
            str(topo),
            "--target-app",
            "qa-11x-hub",
            "--image-digest",
            DIGEST_NEW,
            "--rollback-digest",
            DIGEST_OLD,
            "--output",
            str(verdict_file),
        ]
    )
    assert rc == 0
    assert (
        rb_main(
            [
                "--topology",
                str(topo),
                "--verdict",
                str(verdict_file),
                "--format",
                "markdown",
            ]
        )
        == 0
    )
    assert (
        rb_main(
            [
                "--topology",
                str(topo),
                "--verdict",
                str(verdict_file),
                "--format",
                "json",
            ]
        )
        == 0
    )
    assert (
        gate_main(
            [
                "--topology",
                str(tmp_path / "nope.json"),
                "--target-app",
                "a",
                "--image-digest",
                DIGEST_NEW,
            ]
        )
        == 1
    )
    assert (
        rb_main(["--topology", str(topo), "--verdict", str(tmp_path / "nope.json")])
        == 1
    )


def test_req_019_req_020_stateless_rollback_and_edge_variants(tmp_path: Path) -> None:
    """REQ-019 & REQ-020: Covers stateless rollback digest validation, non-dict attestation, and fallback runbook defaults."""
    topo_stateless = _write_topology(tmp_path, require_qa=False, stateful=False)
    v_ok = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=topo_stateless,
            target_app="web",
            image_digest=DIGEST_NEW,
            rollback_digest=DIGEST_OLD,
        )
    )
    assert v_ok["verdict"] == "GO"

    v_bad_rb = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=topo_stateless,
            target_app="web",
            image_digest=DIGEST_NEW,
            rollback_digest="bad-digest",
        )
    )
    assert v_bad_rb["verdict"] == "NO_GO"

    qa_dir = tmp_path / "qa_req"
    qa_dir.mkdir()
    topo_qa = _write_topology(qa_dir, require_qa=True, stateful=False)
    for raw_att in ("[]", '{"schema_version": "1"}'):
        fp = tmp_path / "edge_att.json"
        fp.write_text(raw_att, encoding="utf-8")
        assert (
            evaluate_deploy_gate(
                DeployGateRequest(
                    topology_path=topo_qa,
                    target_app="web",
                    image_digest=DIGEST_NEW,
                    attestation_path=fp,
                )
            )["verdict"]
            == "NO_GO"
        )

    bad_fleet_json = tmp_path / "malformed.lock.json"
    bad_fleet_json.write_text("{broken", encoding="utf-8")
    assert (
        evaluate_deploy_gate(
            DeployGateRequest(
                topology_path=topo_stateless,
                target_app="web",
                image_digest=DIGEST_NEW,
                fleet_lock_path=bad_fleet_json,
            )
        )["verdict"]
        == "NO_GO"
    )

    dict_fleet = tmp_path / "dict.lock.json"
    dict_fleet.write_text(
        json.dumps(
            {"schema_version": "1.0", "images": {"svc": {"digest": DIGEST_NEW}}}
        ),
        encoding="utf-8",
    )
    assert (
        evaluate_deploy_gate(
            DeployGateRequest(
                topology_path=topo_stateless,
                target_app="web",
                image_digest=DIGEST_NEW,
                fleet_lock_path=dict_fleet,
            )
        )["verdict"]
        == "GO"
    )

    minimal_topo_doc = json.loads(topo_stateless.read_text(encoding="utf-8"))
    del minimal_topo_doc["deploy_trigger"]
    minimal_topo_doc["nodes"] = [{"name": "runner-01", "roles": ["runner"]}]
    minimal_topo = tmp_path / "minimal.json"
    minimal_topo.write_text(json.dumps(minimal_topo_doc), encoding="utf-8")
    v_min = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=minimal_topo,
            target_app="web",
            image_digest=DIGEST_NEW,
            rollback_digest=None,
        )
    )
    rb = generate_release_runbook(minimal_topo, v_min)
    assert rb["metadata"]["target_host"] == "runner-01"
    assert "Stateless" in rb["metadata"]["rollback_command"]
    assert (
        gate_main(
            [
                "--topology",
                str(minimal_topo),
                "--target-app",
                "web",
                "--image-digest",
                DIGEST_NEW,
            ]
        )
        == 0
    )


def test_req_019_fails_closed_on_empty_fleet_lock_and_missing_logical_dump(
    tmp_path: Path,
) -> None:
    """REQ-019: Fail-closed NO_GO when fleet.lock images is empty or stateful backup omits logical_dump."""
    topo = _write_topology(tmp_path, require_qa=False, stateful=True)
    topo_doc = json.loads(topo.read_text(encoding="utf-8"))
    del topo_doc["backup"]["logical_dump"]
    no_dump_topo = tmp_path / "no-dump-topology.json"
    no_dump_topo.write_text(json.dumps(topo_doc), encoding="utf-8")

    empty_fleet = tmp_path / "empty-fleet.lock.json"
    empty_fleet.write_text(
        json.dumps({"schema_version": "1.0", "images": []}), encoding="utf-8"
    )
    verdict = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=no_dump_topo,
            target_app="qa-11x-hub",
            image_digest=DIGEST_NEW,
            rollback_digest=DIGEST_OLD,
            fleet_lock_path=empty_fleet,
            backup_verified=True,
        )
    )
    assert verdict["verdict"] == "NO_GO"
    assert any("FLEET_LOCK_PARITY" in b for b in verdict["blockers"])
    assert any("RESTIC_BACKUP_POLICY" in b for b in verdict["blockers"])
