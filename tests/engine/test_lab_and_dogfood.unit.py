# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Offline trimodal lab and qa-11x-hub dogfooding contract tests (REQ-023, REQ-024)."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from engine.audit_hardening import audit_workspace
from engine.deploy_gate import DeployGateRequest, evaluate_deploy_gate
from engine.inspect_topology import inspect_workspace_topology
from engine.runbook_gen import RunbookBlockedError, generate_release_runbook

_BASE = Path(__file__).resolve().parents[2]
REPO_ROOT = _BASE.parent if _BASE.name == "mutants" else _BASE
LAB_ROOT = REPO_ROOT / "tests" / "lab"
DIGEST_VIRGIN = (
    "sha256:9999999999999999999999999999999999999999999999999999999999999999"
)
DIGEST_NOMINAL = (
    "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)
DIGEST_HUB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
DIGEST_PREV = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"


def test_req_023_trimodal_virgin_nominal_degraded_fixtures(tmp_path: Path) -> None:
    """REQ-023: Validates Virgin, Nominal, and Degraded fail-closed lab fixtures offline."""
    lab_script = REPO_ROOT / "scripts" / "run-ops-lab.sh"
    assert lab_script.is_file()
    script_text = lab_script.read_text(encoding="utf-8")
    assert "QA_MAX_CONCURRENT_CONTAINERS=1" in script_text
    assert "--internal" in script_text
    assert "--cap-drop=ALL" in script_text

    virgin_dir = LAB_ROOT / "virgin"
    assert inspect_workspace_topology(virgin_dir)["require_qa11x_verdict"] is False
    assert audit_workspace(virgin_dir)["runs"][0]["results"] == []
    v_gate = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=virgin_dir / "client-topology.yaml",
            target_app="virgin-web",
            image_digest=DIGEST_VIRGIN,
        )
    )
    assert v_gate["verdict"] == "GO"

    nominal_dir = LAB_ROOT / "nominal"
    assert inspect_workspace_topology(nominal_dir)["sops_configured"] is True
    assert audit_workspace(nominal_dir)["runs"][0]["results"] == []
    n_gate = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=nominal_dir / "client-topology.yaml",
            target_app="nominal-app",
            image_digest=DIGEST_NOMINAL,
            rollback_digest=DIGEST_PREV,
            attestation_path=nominal_dir
            / ".agents"
            / "artifacts"
            / "pr_verdict_attestation.json",
            fleet_lock_path=nominal_dir / "dist" / "fleet.lock.json",
            backup_verified=True,
        )
    )
    assert n_gate["verdict"] == "GO"

    deg = tmp_path / "degraded"
    shutil.copytree(LAB_ROOT / "degraded", deg)
    (deg / ".env").write_text(
        "API_KEY=fake-lab-degraded-secret-0001\n",  # qa-secret-fixture-ok
        encoding="utf-8",
    )
    d_sarif = audit_workspace(deg)
    rules = {r["ruleId"] for r in d_sarif["runs"][0]["results"]}
    assert {
        "OPS-SEC-001",
        "OPS-IMG-001",
        "OPS-EXP-001",
        "OPS-CNT-001",
        "OPS-CNT-002",
        "OPS-SOC-001",
        "OPS-CI-001",
    }.issubset(rules)
    assert "fake-lab-degraded-secret-0001" not in json.dumps(d_sarif)
    d_gate = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=deg / "client-topology.yaml",
            target_app="degraded-app",
            image_digest=DIGEST_NOMINAL,
            rollback_digest=None,
            attestation_path=deg / "pr_verdict_attestation.rejected.json",
            backup_verified=False,
        )
    )
    assert d_gate["verdict"] == "NO_GO"
    with pytest.raises(RunbookBlockedError):
        generate_release_runbook(deg / "client-topology.yaml", d_gate)


def test_req_024_dogfood_qa11x_hub_topology_audit_gate_and_runbook() -> None:
    """REQ-024: Validates qa-11x-hub ssh_existing dogfooding end-to-end offline with 0 live mutations."""
    hub_dir = LAB_ROOT / "dogfood-qa-11x-hub"
    info = inspect_workspace_topology(hub_dir)
    assert info["provider"] == "ssh_existing"
    assert info["require_qa11x_verdict"] is True
    assert info["qa11x_contracts"]["calm_models"] == [
        "architecture/qa-11x-hub.calm.json"
    ]

    sarif = audit_workspace(hub_dir)
    blocking = [
        r for r in sarif["runs"][0]["results"] if r["level"] in ("error", "warning")
    ]
    assert blocking == []

    verdict = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=hub_dir / "client-topology.yaml",
            target_app="qa-11x-hub",
            image_digest=DIGEST_HUB,
            rollback_digest=DIGEST_PREV,
            attestation_path=hub_dir
            / ".agents"
            / "artifacts"
            / "pr_verdict_attestation.json",
            fleet_lock_path=hub_dir / "dist" / "fleet.lock.json",
            backup_verified=True,
        )
    )
    assert verdict["verdict"] == "GO"
    assert verdict["blockers"] == []

    runbook = generate_release_runbook(hub_dir / "client-topology.yaml", verdict)
    assert runbook["metadata"]["live_mutations_executed"] == 0
    assert DIGEST_HUB in runbook["markdown"]
    assert DIGEST_PREV in runbook["metadata"]["rollback_command"]


def test_c01_lab_adversarial_mutants_and_sidecar_tampering_fail_closed(
    tmp_path: Path,
) -> None:
    """C-01: Adversarial lab mutants (CERTIFIED_CLEAN, dirty worktree, tampered SHA, uncertified fleet, duplicate keys, tampered sidecars) fail closed."""
    nom_dir = LAB_ROOT / "nominal"
    deg_dir = LAB_ROOT / "degraded"
    topo = nom_dir / "client-topology.yaml"
    nom_att = nom_dir / ".agents" / "artifacts" / "pr_verdict_attestation.json"
    nom_fleet = nom_dir / "dist" / "fleet.lock.json"

    for mutant_name in (
        "pr_verdict_attestation.certified_clean.json",
        "pr_verdict_attestation.dirty_worktree.json",
        "pr_verdict_attestation.tampered_sha.json",
    ):
        res = evaluate_deploy_gate(
            DeployGateRequest(
                topology_path=topo,
                target_app="nominal-app",
                image_digest=DIGEST_NOMINAL,
                rollback_digest=DIGEST_PREV,
                attestation_path=deg_dir / mutant_name,
                fleet_lock_path=nom_fleet,
            )
        )
        assert res["verdict"] == "NO_GO", f"Mutant must fail closed: {mutant_name}"

    uncert_res = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=topo,
            target_app="nominal-app",
            image_digest=DIGEST_NOMINAL,
            rollback_digest=DIGEST_PREV,
            attestation_path=nom_att,
            fleet_lock_path=deg_dir / "fleet.lock.uncertified.json",
        )
    )
    assert uncert_res["verdict"] == "NO_GO"

    dup_att = tmp_path / "dup.json"
    dup_att.write_text(
        '{"schema_version": 1, "verdict": "BLOQUEADO", "verdict": "APTO PARA MERGE"}',
        encoding="utf-8",
    )
    assert (
        evaluate_deploy_gate(
            DeployGateRequest(
                topology_path=topo,
                target_app="nominal-app",
                image_digest=DIGEST_NOMINAL,
                rollback_digest=DIGEST_PREV,
                attestation_path=dup_att,
                fleet_lock_path=nom_fleet,
            )
        )["verdict"]
        == "NO_GO"
    )

    # Tampered .sha256, .hmac, and .cosign.bundle sidecars fail closed
    tamp_dir = tmp_path / "tampered_sidecars"
    tamp_dir.mkdir()
    att_copy = tamp_dir / "pr_verdict_attestation.json"
    att_copy.write_bytes(nom_att.read_bytes())
    fleet_copy = tamp_dir / "fleet.lock.json"
    fleet_copy.write_bytes(nom_fleet.read_bytes())

    (tamp_dir / "fleet.lock.json.sha256").write_text(
        f"{'0' * 64}  fleet.lock.json\n", encoding="utf-8"
    )
    assert (
        evaluate_deploy_gate(
            DeployGateRequest(
                topology_path=topo,
                target_app="nominal-app",
                image_digest=DIGEST_NOMINAL,
                rollback_digest=DIGEST_PREV,
                attestation_path=att_copy,
                fleet_lock_path=fleet_copy,
            )
        )["verdict"]
        == "NO_GO"
    )
    (tamp_dir / "fleet.lock.json.sha256").unlink()

    (tamp_dir / "pr_verdict_attestation.json.hmac").write_text(
        f"hmac-sha256:{'0' * 64}  pr_verdict_attestation.json\n", encoding="utf-8"
    )
    assert (
        evaluate_deploy_gate(
            DeployGateRequest(
                topology_path=topo,
                target_app="nominal-app",
                image_digest=DIGEST_NOMINAL,
                rollback_digest=DIGEST_PREV,
                attestation_path=att_copy,
                fleet_lock_path=fleet_copy,
                hmac_key="lab-test-hmac-key",
            )
        )["verdict"]
        == "NO_GO"
    )
    (tamp_dir / "pr_verdict_attestation.json.hmac").unlink()

    (tamp_dir / "pr_verdict_attestation.json.cosign.bundle").write_text(
        '{"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json"}',
        encoding="utf-8",
    )
    assert (
        evaluate_deploy_gate(
            DeployGateRequest(
                topology_path=topo,
                target_app="nominal-app",
                image_digest=DIGEST_NOMINAL,
                rollback_digest=DIGEST_PREV,
                attestation_path=att_copy,
                fleet_lock_path=fleet_copy,
            )
        )["verdict"]
        == "NO_GO"
    )
