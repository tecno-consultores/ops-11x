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

    import hashlib
    import hmac
    from datetime import UTC, datetime

    from engine._deploy_crypto import compute_attestation_hmac

    nominal_dir = LAB_ROOT / "nominal"
    assert inspect_workspace_topology(nominal_dir)["sops_configured"] is True
    assert audit_workspace(nominal_dir)["runs"][0]["results"] == []
    nom_key = "lab-nominal-hmac-key-0123456789abcdef"  # qa-secret-fixture-ok
    nom_att_doc = json.loads(
        (
            nominal_dir / ".agents" / "artifacts" / "pr_verdict_attestation.json"
        ).read_text(encoding="utf-8")
    )
    nom_att_doc["hmac_sha256"] = compute_attestation_hmac(nom_att_doc, nom_key)
    nom_att = tmp_path / "nom_att.json"
    nom_att.write_text(json.dumps(nom_att_doc), encoding="utf-8")
    nom_fleet = tmp_path / "nom_fleet.lock.json"
    nom_fleet_bytes = (nominal_dir / "dist" / "fleet.lock.json").read_bytes()
    nom_fleet.write_bytes(nom_fleet_bytes)
    nom_sig = hmac.new(
        nom_key.encode("utf-8"), nom_fleet_bytes, hashlib.sha256
    ).hexdigest()
    (tmp_path / "nom_fleet.lock.json.hmac").write_text(
        f"{nom_sig}  nom_fleet.lock.json\n",
        encoding="utf-8",
    )
    nom_dr = tmp_path / "nom_dr.json"
    nom_dr.write_text(
        json.dumps(
            {
                "status": "PASSED",
                "backup_sha256": "85751f9af446c134c026868b32e38a75e1819ed0c7e51f35d3bef46cac344569",
                "verified_at_utc": datetime.now(UTC).isoformat(),
            }
        ),
        encoding="utf-8",
    )
    n_gate = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=nominal_dir / "client-topology.yaml",
            target_app="nominal-app",
            image_digest=DIGEST_NOMINAL,
            rollback_digest=DIGEST_PREV,
            attestation_path=nom_att,
            fleet_lock_path=nom_fleet,
            backup_verified=True,
            dr_receipt_path=nom_dr,
            hmac_key=nom_key,
            fleet_hmac_key=nom_key,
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


def test_req_024_dogfood_qa11x_hub_topology_audit_gate_and_runbook(
    tmp_path: Path,
) -> None:
    """REQ-024: Validates qa-11x-hub ssh_existing dogfooding end-to-end offline with 0 live mutations."""
    import hashlib
    import hmac
    from datetime import UTC, datetime

    from engine._deploy_crypto import compute_attestation_hmac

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

    hub_key = "lab-hub-hmac-key-0123456789abcdef"  # qa-secret-fixture-ok
    hub_att_doc = json.loads(
        (hub_dir / ".agents" / "artifacts" / "pr_verdict_attestation.json").read_text(
            encoding="utf-8"
        )
    )
    hub_att_doc["hmac_sha256"] = compute_attestation_hmac(hub_att_doc, hub_key)
    hub_att = tmp_path / "hub_att.json"
    hub_att.write_text(json.dumps(hub_att_doc), encoding="utf-8")
    hub_fleet = tmp_path / "hub_fleet.lock.json"
    hub_fleet_bytes = (hub_dir / "dist" / "fleet.lock.json").read_bytes()
    hub_fleet.write_bytes(hub_fleet_bytes)
    hub_sig = hmac.new(
        hub_key.encode("utf-8"), hub_fleet_bytes, hashlib.sha256
    ).hexdigest()
    (tmp_path / "hub_fleet.lock.json.hmac").write_text(
        f"{hub_sig}  hub_fleet.lock.json\n",
        encoding="utf-8",
    )
    hub_dr = tmp_path / "hub_dr.json"
    hub_dr.write_text(
        json.dumps(
            {
                "status": "PASSED",
                "backup_sha256": "0bec5531d169bbc5b78b3aee763870c6faef0faf4723aef985a1bfeeb9eac2fa",
                "verified_at_utc": datetime.now(UTC).isoformat(),
            }
        ),
        encoding="utf-8",
    )
    verdict = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=hub_dir / "client-topology.yaml",
            target_app="qa-11x-hub",
            image_digest=DIGEST_HUB,
            rollback_digest=DIGEST_PREV,
            attestation_path=hub_att,
            fleet_lock_path=hub_fleet,
            backup_verified=True,
            dr_receipt_path=hub_dr,
            hmac_key=hub_key,
            fleet_hmac_key=hub_key,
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


def test_aud5_005_nominal_v20_github_fixture_and_zero_orphan_lab_dirs(
    tmp_path: Path,
) -> None:
    """AUD5-005: Wire nominal-v20-github into lab tests & verify every tests/lab/* dir is exercised."""
    from datetime import UTC, datetime

    gh_dir = LAB_ROOT / "nominal-v20-github"
    info = inspect_workspace_topology(gh_dir)
    assert info["schema_version"] == "2.0"
    assert info["client"] == "acme-v20-gh"
    assert info["provider"] == "ssh_existing"
    assert info["artifact_profile"] == "ghcr"
    assert info["stateful"] is True
    assert info["require_qa11x_verdict"] is False
    assert audit_workspace(gh_dir)["runs"][0]["results"] == []

    dr_receipt = tmp_path / "dr_receipt.json"
    dr_receipt.write_text(
        json.dumps(
            {
                "status": "PASSED",
                "backup_sha256": "85751f9af446c134c026868b32e38a75e1819ed0c7e51f35d3bef46cac344569",
                "verified_at_utc": datetime.now(UTC).isoformat(),
            }
        ),
        encoding="utf-8",
    )
    verdict = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=gh_dir / "client-topology.yaml",
            target_app="acme-v20-gh",
            image_digest=DIGEST_NOMINAL,
            rollback_digest=DIGEST_PREV,
            backup_verified=True,
            dr_receipt_path=dr_receipt,
        )
    )
    assert verdict["verdict"] == "GO"

    rb = generate_release_runbook(gh_dir / "client-topology.yaml", verdict)
    assert rb["metadata"]["live_mutations_executed"] == 0
    assert rb["metadata"]["trigger_mode"] == "ssh_forced_command"
    assert "--observed-file" in rb["metadata"]["post_deploy_verify_cmd"]

    lab_runner = (REPO_ROOT / "scripts" / "run_ops_lab_scenarios.py").read_text(
        encoding="utf-8"
    )
    lab_subdirs = sorted(p.name for p in LAB_ROOT.iterdir() if p.is_dir())
    for dirname in lab_subdirs:
        assert dirname in lab_runner, f"Orphan lab fixture directory: {dirname}"
    assert '"scenarios_passed": scenarios_passed' in lab_runner
