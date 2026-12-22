# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Unit tests for engine.deploy_gate, engine._deploy_crypto, and engine.runbook_gen (REQ-003, REQ-004, REQ-019, REQ-020, C-01)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from pathlib import Path
from typing import Any

import pytest

from engine._deploy_crypto import compute_attestation_hmac, compute_attestation_sha256
from engine.cli import main as ops_cli_main
from engine.deploy_gate import DeployGateRequest, evaluate_deploy_gate
from engine.deploy_gate import main as gate_main
from engine.runbook_gen import RunbookBlockedError, generate_release_runbook
from engine.runbook_gen import main as rb_main

DIGEST_NEW = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
DIGEST_OLD = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
MANIFEST_DIGEST = (
    "sha256:4444444444444444444444444444444444444444444444444444444444444444"
)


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


def _build_attestation_dict(
    *,
    verdict: Any = "APTO PARA MERGE",
    schema_version: Any = 1,
    manifest_sha256: Any = None,
    worktree_clean: Any = True,
    blocking_reasons: list[str] | None = None,
    breaker_blocked: bool = False,
    gate_decision: str = "GO",
    hmac_key: str | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema_version": schema_version,
        "generated_at_utc": "2026-12-15T20:00:00Z",
        "git_head_sha": "f0f0d45",
        "git_tree_sha": "a" * 40,
        "worktree_clean": worktree_clean,
        "manifest_sha256": manifest_sha256,
        "verdict": verdict,
        "risk_level": "BAJO",
        "changed_files": ["src/app.py"],
        "ast_dependents": [],
        "qa_evidence_stages": ["lint", "unit"],
        "blocking_reasons": blocking_reasons or [],
        "breaker_health": {
            "blocked": breaker_blocked,
            "max_streak": 0,
            "total_oscillations": 0,
        },
        "diff_coverage": {
            "status": "PASSED",
            "line_coverage_pct": 98.0,
            "branch_coverage_pct": 96.0,
        },
        "release_gate": {"decision": gate_decision, "scope": "full"},
    }
    payload["attestation_sha256"] = compute_attestation_sha256(payload)
    if hmac_key is not None:
        payload["hmac_sha256"] = compute_attestation_hmac(payload, hmac_key)
    return payload


def _write_attestation(
    tmp_path: Path,
    *,
    filename: str = "pr_verdict_attestation.json",
    verdict: Any = "APTO PARA MERGE",
    schema_version: Any = 1,
    manifest_sha256: Any = None,
    worktree_clean: Any = True,
    blocking_reasons: list[str] | None = None,
    breaker_blocked: bool = False,
    gate_decision: str = "GO",
    hmac_key: str | None = None,
) -> Path:
    payload = _build_attestation_dict(
        verdict=verdict,
        schema_version=schema_version,
        manifest_sha256=manifest_sha256,
        worktree_clean=worktree_clean,
        blocking_reasons=blocking_reasons,
        breaker_blocked=breaker_blocked,
        gate_decision=gate_decision,
        hmac_key=hmac_key,
    )
    att = tmp_path / filename
    att.write_text(json.dumps(payload), encoding="utf-8")
    return att


def _write_fleet_lock(
    tmp_path: Path,
    *,
    filename: str = "fleet.lock.json",
    digest: str = DIGEST_NEW,
    certified: Any = True,
) -> Path:
    doc = {
        "schema_version": "1.0",
        "manifest_sha256": MANIFEST_DIGEST,
        "certified_at": "2026-12-15T20:00:00Z" if certified is True else None,
        "images": [
            {
                "id": "qa-11x-hub",
                "group": "qa-11x",
                "repo": "registry.internal/qa-11x-hub",
                "tag": "1.0.0",
                "digest": digest,
                "platforms": ["linux/amd64", "linux/arm64"],
                "certified": certified,
            }
        ],
    }
    fleet = tmp_path / filename
    fleet.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return fleet


def _make_cosign_bundle(raw_bytes: bytes) -> dict[str, Any]:
    digest_b64 = base64.b64encode(hashlib.sha256(raw_bytes).digest()).decode("ascii")
    sig_b64 = base64.b64encode(b"offline-ecdsa-signature-bytes-0123456789").decode(
        "ascii"
    )
    return {
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": {"publicKey": {"hint": "ops-11x-test"}},
        "messageSignature": {
            "messageDigest": {"algorithm": "SHA2_256", "digest": digest_b64},
            "signature": sig_b64,
        },
    }


def _write_dr_receipt(tmp_path: Path, name: str = "dr_restore_report.json") -> Path:
    from datetime import UTC, datetime

    p = tmp_path / name
    p.write_text(
        json.dumps(
            {
                "status": "PASSED",
                "backup_sha256": "85751f9af446c134c026868b32e38a75e1819ed0c7e51f35d3bef46cac344569",
                "verified_at_utc": datetime.now(UTC).isoformat(),
            }
        ),
        encoding="utf-8",
    )
    return p


def test_req_003_req_019_deploy_gate_go_with_qa11x_and_fleet_lock(
    tmp_path: Path,
) -> None:
    """REQ-003 & REQ-019: Emits ops_deploy_verdict v1.0.0 GO when all checks pass."""
    hmac_key = "unit-test-deploy-gate-hmac-0123456789"  # qa-secret-fixture-ok
    topo = _write_topology(tmp_path, require_qa=True, stateful=True)
    att = _write_attestation(tmp_path, manifest_sha256=None, hmac_key=hmac_key)
    fleet = _write_fleet_lock(tmp_path, digest=DIGEST_NEW, certified=True)
    fleet_sig = hmac.new(
        hmac_key.encode("utf-8"), fleet.read_bytes(), hashlib.sha256
    ).hexdigest()
    (fleet.parent / f"{fleet.name}.hmac").write_text(
        f"{fleet_sig}  {fleet.name}\n",
        encoding="utf-8",
    )
    dr = _write_dr_receipt(tmp_path)
    verdict = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=topo,
            target_app="qa-11x-hub",
            image_digest=DIGEST_NEW,
            rollback_digest=DIGEST_OLD,
            attestation_path=att,
            fleet_lock_path=fleet,
            backup_verified=True,
            dr_receipt_path=dr,
            hmac_key=hmac_key,
            fleet_hmac_key=hmac_key,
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
    bad_fleet = _write_fleet_lock(tmp_path, digest=DIGEST_OLD, certified=True)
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

    valid_manifest = "a" * 64
    hmac_key = "unit-test-manifest-hmac-0123456789"  # qa-secret-fixture-ok
    ok_manifest_att = _write_attestation(
        tmp_path, manifest_sha256=valid_manifest, hmac_key=hmac_key
    )
    v_ok_m = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=topo,
            target_app="hub",
            image_digest=DIGEST_NEW,
            rollback_digest=DIGEST_OLD,
            attestation_path=ok_manifest_att,
            backup_verified=True,
            dr_receipt_path=_write_dr_receipt(tmp_path),
            hmac_key=hmac_key,
        )
    )
    assert v_ok_m["verdict"] == "GO"
    assert v_ok_m["qa11x_attestation"]["manifest_sha256"] == valid_manifest


def test_c01_rejects_certified_clean_dirty_worktree_and_tampered_sha(
    tmp_path: Path,
) -> None:
    """C-01: Strictly rejects CERTIFIED_CLEAN, worktree_clean=false, and tampered/missing sha256."""
    topo = _write_topology(tmp_path, require_qa=True, stateful=False)

    att_legacy = _write_attestation(
        tmp_path, filename="legacy.json", verdict="CERTIFIED_CLEAN"
    )
    res_legacy = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=topo,
            target_app="hub",
            image_digest=DIGEST_NEW,
            attestation_path=att_legacy,
        )
    )
    assert res_legacy["verdict"] == "NO_GO"
    assert "Non-canonical" in " ".join(res_legacy["blockers"])

    att_list_verdict = _write_attestation(
        tmp_path, filename="list_verdict.json", verdict=["APTO PARA MERGE"]
    )
    assert (
        evaluate_deploy_gate(
            DeployGateRequest(
                topology_path=topo,
                target_app="hub",
                image_digest=DIGEST_NEW,
                attestation_path=att_list_verdict,
            )
        )["verdict"]
        == "NO_GO"
    )

    att_dirty = _write_attestation(
        tmp_path, filename="dirty.json", worktree_clean=False
    )
    res_dirty = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=topo,
            target_app="hub",
            image_digest=DIGEST_NEW,
            attestation_path=att_dirty,
        )
    )
    assert res_dirty["verdict"] == "NO_GO"
    assert "worktree_clean" in " ".join(res_dirty["blockers"])

    no_wt_doc = _build_attestation_dict()
    del no_wt_doc["worktree_clean"]
    no_wt_doc["attestation_sha256"] = compute_attestation_sha256(no_wt_doc)
    att_no_wt = tmp_path / "no_wt.json"
    att_no_wt.write_text(json.dumps(no_wt_doc), encoding="utf-8")
    assert (
        evaluate_deploy_gate(
            DeployGateRequest(
                topology_path=topo,
                target_app="hub",
                image_digest=DIGEST_NEW,
                attestation_path=att_no_wt,
            )
        )["verdict"]
        == "NO_GO"
    )

    tampered_doc = _build_attestation_dict()
    tampered_doc["attestation_sha256"] = "0" * 64
    att_tampered = tmp_path / "tampered.json"
    att_tampered.write_text(json.dumps(tampered_doc), encoding="utf-8")
    res_tamp = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=topo,
            target_app="hub",
            image_digest=DIGEST_NEW,
            attestation_path=att_tampered,
        )
    )
    assert res_tamp["verdict"] == "NO_GO"
    assert "mismatch" in " ".join(res_tamp["blockers"])

    missing_sha_doc = _build_attestation_dict()
    del missing_sha_doc["attestation_sha256"]
    att_no_sha = tmp_path / "no_sha.json"
    att_no_sha.write_text(json.dumps(missing_sha_doc), encoding="utf-8")
    assert (
        evaluate_deploy_gate(
            DeployGateRequest(
                topology_path=topo,
                target_app="hub",
                image_digest=DIGEST_NEW,
                attestation_path=att_no_sha,
            )
        )["verdict"]
        == "NO_GO"
    )


def test_c01_rejects_gate_blockers_duplicate_json_keys_and_symlinks(
    tmp_path: Path,
) -> None:
    """C-01: Rejects blocking_reasons, blocked breaker, NO_GO gate, duplicate JSON keys, and symlinks."""
    topo = _write_topology(tmp_path, require_qa=True, stateful=False)

    for bad_att in (
        _write_attestation(tmp_path, filename="blk.json", blocking_reasons=["fail"]),
        _write_attestation(tmp_path, filename="brk.json", breaker_blocked=True),
        _write_attestation(tmp_path, filename="nogo.json", gate_decision="NO_GO"),
    ):
        assert (
            evaluate_deploy_gate(
                DeployGateRequest(
                    topology_path=topo,
                    target_app="hub",
                    image_digest=DIGEST_NEW,
                    attestation_path=bad_att,
                )
            )["verdict"]
            == "NO_GO"
        )

    dup_att = tmp_path / "dup_att.json"
    dup_att.write_text(
        '{"schema_version": 1, "verdict": "BLOQUEADO", "verdict": "APTO PARA MERGE"}',
        encoding="utf-8",
    )
    dup_fleet = tmp_path / "dup_fleet.json"
    dup_fleet.write_text(
        '{"schema_version": "1.0", "schema_version": "1.0", "images": []}',
        encoding="utf-8",
    )
    res_dup = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=topo,
            target_app="hub",
            image_digest=DIGEST_NEW,
            attestation_path=dup_att,
            fleet_lock_path=dup_fleet,
        )
    )
    assert res_dup["verdict"] == "NO_GO"
    assert " ".join(res_dup["blockers"]).count("Duplicate JSON key") == 2

    real_att = _write_attestation(tmp_path, filename="real_att.json")
    sym_att = tmp_path / "sym_att.json"
    sym_att.symlink_to(real_att)
    real_fleet = _write_fleet_lock(tmp_path, filename="real_fleet.json")
    sym_fleet = tmp_path / "sym_fleet.json"
    sym_fleet.symlink_to(real_fleet)
    res_sym = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=topo,
            target_app="hub",
            image_digest=DIGEST_NEW,
            attestation_path=sym_att,
            fleet_lock_path=sym_fleet,
        )
    )
    assert res_sym["verdict"] == "NO_GO"
    assert " ".join(res_sym["blockers"]).count("SEC-PATH-01") == 2


def test_c01_hmac_sha256_and_cosign_sidecars_pass_and_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """C-01: Verifies embedded HMAC, .hmac, .sha256, and .cosign.bundle sidecars pass and fail closed on tamper."""
    monkeypatch.delenv("QA11X_ATTESTATION_HMAC_KEY", raising=False)
    monkeypatch.delenv("QA11X_ATTESTATION_KEY", raising=False)
    monkeypatch.delenv("FLEET_SIGNING_KEY", raising=False)

    topo = _write_topology(tmp_path, require_qa=True, stateful=False)
    att_secret = "unit-test-attestation-hmac-material"  # qa-secret-fixture-ok
    fleet_secret = "unit-test-fleet-hmac-material"  # qa-secret-fixture-ok

    # Embedded HMAC + signed fleet.lock passes when QA11X_ATTESTATION_HMAC_KEY is set
    att_hmac = _write_attestation(tmp_path, filename="att_h.json", hmac_key=att_secret)
    fleet = _write_fleet_lock(tmp_path, filename="fleet_u.json")
    fleet_sig = hmac.new(
        att_secret.encode("utf-8"), fleet.read_bytes(), hashlib.sha256
    ).hexdigest()
    (fleet.parent / f"{fleet.name}.hmac").write_text(
        f"{fleet_sig}  {fleet.name}\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("QA11X_ATTESTATION_HMAC_KEY", att_secret)
    assert (
        evaluate_deploy_gate(
            DeployGateRequest(
                topology_path=topo,
                target_app="hub",
                image_digest=DIGEST_NEW,
                attestation_path=att_hmac,
                fleet_lock_path=fleet,
            )
        )["verdict"]
        == "GO"
    )

    # Embedded HMAC fails with wrong key, missing key, malformed tag, or key set on unsigned file
    assert (
        evaluate_deploy_gate(
            DeployGateRequest(
                topology_path=topo,
                target_app="hub",
                image_digest=DIGEST_NEW,
                attestation_path=att_hmac,
                hmac_key="wrong-key",
            )
        )["verdict"]
        == "NO_GO"
    )
    monkeypatch.delenv("QA11X_ATTESTATION_HMAC_KEY", raising=False)
    assert (
        evaluate_deploy_gate(
            DeployGateRequest(
                topology_path=topo,
                target_app="hub",
                image_digest=DIGEST_NEW,
                attestation_path=att_hmac,
            )
        )["verdict"]
        == "NO_GO"
    )

    bad_emb = _build_attestation_dict()
    bad_emb["hmac_sha256"] = "not-64-hex"
    att_bad_emb = tmp_path / "att_bad_emb.json"
    att_bad_emb.write_text(json.dumps(bad_emb), encoding="utf-8")
    assert (
        evaluate_deploy_gate(
            DeployGateRequest(
                topology_path=topo,
                target_app="hub",
                image_digest=DIGEST_NEW,
                attestation_path=att_bad_emb,
                hmac_key=att_secret,
            )
        )["verdict"]
        == "NO_GO"
    )

    att_unsigned = _write_attestation(tmp_path, filename="att_unsigned.json")
    assert (
        evaluate_deploy_gate(
            DeployGateRequest(
                topology_path=topo,
                target_app="hub",
                image_digest=DIGEST_NEW,
                attestation_path=att_unsigned,
                hmac_key=att_secret,
            )
        )["verdict"]
        == "NO_GO"
    )

    # Detached .sha256, .hmac, and .cosign.bundle sidecars on both attestation and fleet.lock
    att_bytes = att_unsigned.read_bytes()
    att_sha = hashlib.sha256(att_bytes).hexdigest()
    att_sha_file = tmp_path / "att_unsigned.json.sha256"
    att_sha_file.write_text(f"{att_sha}  att_unsigned.json\n", encoding="utf-8")
    att_hmac_tag = hmac.new(
        att_secret.encode("utf-8"), att_bytes, hashlib.sha256
    ).hexdigest()
    att_hmac_file = tmp_path / "att_unsigned.json.hmac"
    att_hmac_file.write_text(
        f"hmac-sha256:{att_hmac_tag}  att_unsigned.json\n", encoding="utf-8"
    )
    att_cosign_file = tmp_path / "att_unsigned.json.cosign.bundle"
    att_cosign_file.write_text(
        json.dumps(_make_cosign_bundle(att_bytes)), encoding="utf-8"
    )

    fleet_bytes = fleet.read_bytes()
    fleet_sha = hashlib.sha256(fleet_bytes).hexdigest()
    fleet_sha_file = tmp_path / "fleet_u.json.sha256"
    fleet_sha_file.write_text(f"{fleet_sha}\n", encoding="utf-8")
    fleet_hmac_tag = hmac.new(
        fleet_secret.encode("utf-8"), fleet_bytes, hashlib.sha256
    ).hexdigest()
    fleet_hmac_file = tmp_path / "fleet_u.json.hmac"
    fleet_hmac_file.write_text(
        f"hmac-sha256:{fleet_hmac_tag}  fleet_u.json\n", encoding="utf-8"
    )
    fleet_cosign_file = tmp_path / "fleet_u.json.cosign.bundle"
    fleet_cosign_file.write_text(
        json.dumps(_make_cosign_bundle(fleet_bytes)), encoding="utf-8"
    )

    # SEG-21 fail-closed: .cosign.bundle without key/OIDC identity MUST reject
    assert (
        evaluate_deploy_gate(
            DeployGateRequest(
                topology_path=topo,
                target_app="hub",
                image_digest=DIGEST_NEW,
                attestation_path=att_unsigned,
                fleet_lock_path=fleet,
                hmac_key=att_secret,
                fleet_hmac_key=fleet_secret,
            )
        )["verdict"]
        == "NO_GO"
    )

    import subprocess as _sp

    def _fake_cosign_ok(cmd: list[str], **_kwargs: object) -> _sp.CompletedProcess[str]:
        return _sp.CompletedProcess(cmd, returncode=0, stdout="Verified OK", stderr="")

    cosign_pub = tmp_path / "cosign.pub"
    cosign_pub.write_text("FAKE_TEST_ONLY_COSIGN_PUB\n", encoding="utf-8")
    monkeypatch.setattr(_sp, "run", _fake_cosign_ok)
    monkeypatch.setenv("OPS11X_COSIGN_BIN", "/usr/bin/cosign")
    monkeypatch.setenv("OPS11X_COSIGN_PUBLIC_KEY", str(cosign_pub))

    assert (
        evaluate_deploy_gate(
            DeployGateRequest(
                topology_path=topo,
                target_app="hub",
                image_digest=DIGEST_NEW,
                attestation_path=att_unsigned,
                fleet_lock_path=fleet,
                hmac_key=att_secret,
                fleet_hmac_key=fleet_secret,
            )
        )["verdict"]
        == "GO"
    )

    # REQ-083: CLI flags --hmac-key-file and --fleet-hmac-key-file (0600) replace argv secrets
    att_key_file = tmp_path / "att.key"
    fleet_key_file = tmp_path / "fleet.key"
    att_key_file.write_text(att_secret, encoding="utf-8")
    fleet_key_file.write_text(fleet_secret, encoding="utf-8")
    att_key_file.chmod(0o600)
    fleet_key_file.chmod(0o600)
    assert (
        gate_main(
            [
                "--topology",
                str(topo),
                "--target-app",
                "hub",
                "--image-digest",
                DIGEST_NEW,
                "--attestation",
                str(att_unsigned),
                "--fleet-lock",
                str(fleet),
                "--hmac-key-file",
                str(att_key_file),
                "--fleet-hmac-key-file",
                str(fleet_key_file),
                "--backup-verified",
            ]
        )
        == 0
    )
    assert (
        ops_cli_main(
            [
                "gate",
                "--topology",
                str(topo),
                "--target-app",
                "hub",
                "--image-digest",
                DIGEST_NEW,
                "--attestation",
                str(att_unsigned),
                "--fleet-lock",
                str(fleet),
                "--hmac-key-file",
                str(att_key_file),
                "--fleet-hmac-key-file",
                str(fleet_key_file),
                "--backup-verified",
                "--json",
            ]
        )
        == 0
    )

    # Missing keys fail closed when .hmac sidecars exist
    assert (
        evaluate_deploy_gate(
            DeployGateRequest(
                topology_path=topo,
                target_app="hub",
                image_digest=DIGEST_NEW,
                attestation_path=att_unsigned,
                fleet_lock_path=fleet,
            )
        )["verdict"]
        == "NO_GO"
    )

    # Tampered .hmac sidecar fails closed (and wrong filename / multiline / symlink)
    att_hmac_file.write_text(
        f"hmac-sha256:{'0' * 64}  att_unsigned.json\n", encoding="utf-8"
    )
    assert (
        evaluate_deploy_gate(
            DeployGateRequest(
                topology_path=topo,
                target_app="hub",
                image_digest=DIGEST_NEW,
                attestation_path=att_unsigned,
                hmac_key=att_secret,
            )
        )["verdict"]
        == "NO_GO"
    )
    att_hmac_file.unlink()

    # FLEET_SIGNING_KEY set while fleet.lock.json.hmac is missing fails closed
    fleet_hmac_file.unlink()
    monkeypatch.setenv("FLEET_SIGNING_KEY", fleet_secret)
    assert (
        evaluate_deploy_gate(
            DeployGateRequest(
                topology_path=topo,
                target_app="hub",
                image_digest=DIGEST_NEW,
                attestation_path=att_hmac,
                fleet_lock_path=fleet,
                hmac_key=att_secret,
            )
        )["verdict"]
        == "NO_GO"
    )
    monkeypatch.delenv("FLEET_SIGNING_KEY", raising=False)

    # Tampered .sha256 sidecar variants (wrong digest, wrong filename, multiline, unreadable dir, symlink)
    for bad_sha_text in (
        f"{'0' * 64}  att_unsigned.json\n",
        f"{att_sha}  wrong_name.json\n",
        f"{att_sha}  att_unsigned.json\nsecond-line\n",
        f"{att_sha}  att_unsigned.json  extra\n",
    ):
        att_sha_file.write_text(bad_sha_text, encoding="utf-8")
        assert (
            evaluate_deploy_gate(
                DeployGateRequest(
                    topology_path=topo,
                    target_app="hub",
                    image_digest=DIGEST_NEW,
                    attestation_path=att_unsigned,
                )
            )["verdict"]
            == "NO_GO"
        )
    att_sha_file.unlink()
    att_sha_file.mkdir()
    assert (
        evaluate_deploy_gate(
            DeployGateRequest(
                topology_path=topo,
                target_app="hub",
                image_digest=DIGEST_NEW,
                attestation_path=att_unsigned,
            )
        )["verdict"]
        == "NO_GO"
    )
    att_sha_file.rmdir()

    outside = tmp_path / "outside.sha256"
    outside.write_text(f"{att_sha}  att_unsigned.json\n", encoding="utf-8")
    att_sha_file.symlink_to(outside)
    assert (
        evaluate_deploy_gate(
            DeployGateRequest(
                topology_path=topo,
                target_app="hub",
                image_digest=DIGEST_NEW,
                attestation_path=att_unsigned,
            )
        )["verdict"]
        == "NO_GO"
    )
    att_sha_file.unlink()
    fleet_sha_file.unlink()
    fleet_cosign_file.unlink()

    # Tampered .cosign.bundle variants (all structural + digest + base64 + duplicate-key guards)
    bad_bundles = [
        "",
        "{broken",
        '{"mediaType": "x", "mediaType": "y"}',
        "[]",
        json.dumps({"mediaType": "application/json"}),
        json.dumps(
            {
                "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                "verificationMaterial": {},
            }
        ),
        json.dumps(
            {
                "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                "verificationMaterial": {"publicKey": {}},
                "messageSignature": "not-a-dict",
            }
        ),
        json.dumps(
            {
                "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                "verificationMaterial": {"publicKey": {}},
                "messageSignature": {"signature": 123},
            }
        ),
        json.dumps(
            {
                "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                "verificationMaterial": {"publicKey": {}},
                "messageSignature": {"signature": "%%%not-b64%%%"},
            }
        ),
        json.dumps(
            {
                "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                "verificationMaterial": {"publicKey": {}},
                "messageSignature": {"signature": "c2ln", "messageDigest": "bad"},
            }
        ),
        json.dumps(
            {
                "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                "verificationMaterial": {"publicKey": {}},
                "messageSignature": {
                    "signature": "c2ln",
                    "messageDigest": {"algorithm": "SHA2_512", "digest": "c2ln"},
                },
            }
        ),
        json.dumps(_make_cosign_bundle(b"tampered-different-bytes")),
    ]
    for raw_bundle in bad_bundles:
        att_cosign_file.write_text(raw_bundle, encoding="utf-8")
        assert (
            evaluate_deploy_gate(
                DeployGateRequest(
                    topology_path=topo,
                    target_app="hub",
                    image_digest=DIGEST_NEW,
                    attestation_path=att_unsigned,
                )
            )["verdict"]
            == "NO_GO"
        )

    # Symlink .hmac sidecar fails closed on both attestation and fleet.lock
    att_cosign_file.unlink()
    sym_att_hmac = tmp_path / "att_unsigned.json.hmac"
    sym_att_hmac.symlink_to(outside)
    sym_fleet_hmac = tmp_path / "fleet_u.json.hmac"
    sym_fleet_hmac.symlink_to(outside)
    res_sym_h = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=topo,
            target_app="hub",
            image_digest=DIGEST_NEW,
            attestation_path=att_unsigned,
            fleet_lock_path=fleet,
            hmac_key=att_secret,
            fleet_hmac_key=fleet_secret,
        )
    )
    assert res_sym_h["verdict"] == "NO_GO"
    assert " ".join(res_sym_h["blockers"]).count("SEC-PATH-01") == 2


def test_c01_fleet_lock_canonical_certification_and_shape_guards(
    tmp_path: Path,
) -> None:
    """C-01: Rejects uncertified fleet.lock, missing certified, bad manifest_sha256, and invented shapes."""
    topo = _write_topology(tmp_path, require_qa=False, stateful=False)

    valid_fleet = _write_fleet_lock(tmp_path, filename="sidecar_fleet.json")
    bad_fleet_sha = tmp_path / "sidecar_fleet.json.sha256"
    bad_fleet_sha.write_text(f"{'0' * 64}  sidecar_fleet.json\n", encoding="utf-8")
    assert (
        evaluate_deploy_gate(
            DeployGateRequest(
                topology_path=topo,
                target_app="web",
                image_digest=DIGEST_NEW,
                fleet_lock_path=valid_fleet,
            )
        )["verdict"]
        == "NO_GO"
    )
    bad_fleet_sha.unlink()
    bad_fleet_cosign = tmp_path / "sidecar_fleet.json.cosign.bundle"
    bad_fleet_cosign.write_text(
        json.dumps(_make_cosign_bundle(b"wrong-fleet-bytes")), encoding="utf-8"
    )
    assert (
        evaluate_deploy_gate(
            DeployGateRequest(
                topology_path=topo,
                target_app="web",
                image_digest=DIGEST_NEW,
                fleet_lock_path=valid_fleet,
            )
        )["verdict"]
        == "NO_GO"
    )
    bad_fleet_cosign.unlink()

    bad_locks: list[dict[str, Any]] = [
        # certified: false on image
        {
            "schema_version": "1.0",
            "manifest_sha256": MANIFEST_DIGEST,
            "certified_at": None,
            "images": [
                {
                    "id": "app",
                    "repo": "registry.internal/app",
                    "digest": DIGEST_NEW,
                    "certified": False,
                }
            ],
        },
        # certified missing on image
        {
            "schema_version": "1.0",
            "images": [
                {"id": "app", "repo": "registry.internal/app", "digest": DIGEST_NEW}
            ],
        },
        # top-level certified: false
        {
            "schema_version": "1.0",
            "certified": False,
            "images": [
                {
                    "id": "app",
                    "repo": "registry.internal/app",
                    "digest": DIGEST_NEW,
                    "certified": True,
                }
            ],
        },
        # bad manifest_sha256 format
        {
            "schema_version": "1.0",
            "manifest_sha256": "not-a-sha256",
            "images": [
                {
                    "id": "app",
                    "repo": "registry.internal/app",
                    "digest": DIGEST_NEW,
                    "certified": True,
                }
            ],
        },
        # invented {"name": ...} shape without id/repo
        {
            "schema_version": "1.0",
            "images": [{"name": "registry.internal/app", "digest": DIGEST_NEW}],
        },
        # non-dict entry inside images list
        {"schema_version": "1.0", "images": [DIGEST_NEW]},
        # non-list images (legacy dict shape)
        {
            "schema_version": "1.0",
            "images": {"svc": {"digest": DIGEST_NEW, "certified": True}},
        },
    ]
    for idx, doc in enumerate(bad_locks):
        fp = tmp_path / f"bad_fleet_{idx}.json"
        fp.write_text(json.dumps(doc), encoding="utf-8")
        res = evaluate_deploy_gate(
            DeployGateRequest(
                topology_path=topo,
                target_app="web",
                image_digest=DIGEST_NEW,
                fleet_lock_path=fp,
            )
        )
        assert res["verdict"] == "NO_GO", f"Expected NO_GO for case {idx}: {doc}"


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
            backup_verified=True,
            dr_receipt_path=_write_dr_receipt(tmp_path),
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
    dr_file = _write_dr_receipt(tmp_path)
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
            "--backup-verified",
            "--dr-receipt",
            str(dr_file),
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
