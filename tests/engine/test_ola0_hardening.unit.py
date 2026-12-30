# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Ola 0 fail-closed hardening & coverage tests for ops-11x (REQ-105, REQ-106, REQ-107)."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from engine._deploy_crypto import compute_attestation_hmac, compute_attestation_sha256
from engine._deploy_dr import validate_dr_receipt
from engine._deploy_sidecars import (
    is_hmac_required,
    verify_optional_cosign_bundle,
)
from engine._sarif_rules import HardeningFinding, is_synthetic_sha256_hex
from engine.audit_hardening import audit_workspace
from engine.deploy_gate import DeployGateRequest, evaluate_deploy_gate


def _find_repo_root() -> Path:
    for parent in Path(__file__).resolve().parents:
        if (parent / "schemas").is_dir() and (parent / "blueprints").is_dir():
            return parent
    raise RuntimeError("Could not locate ops-11x repository root")


REPO_ROOT = _find_repo_root()
REAL_DIGEST_A = (
    "sha256:85751f9af446c134c026868b32e38a75e1819ed0c7e51f35d3bef46cac344569"
)
REAL_DIGEST_B = (
    "sha256:0bec5531d169bbc5b78b3aee763870c6faef0faf4723aef985a1bfeeb9eac2fa"
)


def _write_stateful_topology(tmp_path: Path, env: str = "production") -> Path:
    doc = {
        "schema_version": "1.0",
        "client": "acme-corp",
        "environment": env,
        "provider": "ssh_existing",
        "deploy_trigger": {"mode": "semaphore_api", "require_manual_gate": True},
        "artifact_delivery": {
            "profile": "gitlab_registry",
            "require_qa11x_verdict": True,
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
            {
                "name": "prod-01",
                "address": "10.0.0.10",
                "roles": ["target_host", "traefik", "postgres17"],
            }
        ],
    }
    p = tmp_path / "client-topology.json"
    p.write_text(json.dumps(doc), encoding="utf-8")
    return p


def _write_signed_attestation(tmp_path: Path, hmac_key: str) -> Path:
    payload: dict[str, Any] = {
        "schema_version": 1,
        "generated_at_utc": "2026-12-22T12:00:00Z",
        "git_head_sha": "f0f0d45",
        "git_tree_sha": "a" * 40,
        "worktree_clean": True,
        "manifest_sha256": None,
        "verdict": "APTO PARA MERGE",
        "risk_level": "BAJO",
        "changed_files": ["src/app.py"],
        "ast_dependents": [],
        "qa_evidence_stages": ["lint", "unit"],
        "blocking_reasons": [],
        "breaker_health": {
            "blocked": False,
            "max_streak": 0,
            "total_oscillations": 0,
        },
        "diff_coverage": {
            "status": "PASSED",
            "line_coverage_pct": 98.0,
            "branch_coverage_pct": 96.0,
        },
        "release_gate": {"decision": "GO", "scope": "full"},
    }
    payload["attestation_sha256"] = compute_attestation_sha256(payload)
    payload["hmac_sha256"] = compute_attestation_hmac(payload, hmac_key)
    p = tmp_path / "pr_verdict_attestation.json"
    p.write_text(json.dumps(payload), encoding="utf-8")
    return p


def test_req_080_hmac_and_cosign_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """REQ-105 / SEG-21: HMAC defaults to True (unconditional in production); Cosign fails closed without key/OIDC."""
    monkeypatch.delenv("OPS11X_REQUIRE_HMAC", raising=False)
    assert is_hmac_required() is True
    assert is_hmac_required(environment="staging") is True

    monkeypatch.setenv("OPS11X_REQUIRE_HMAC", "0")
    assert is_hmac_required(environment="staging") is False
    assert is_hmac_required(environment="production") is True

    artifact = tmp_path / "artifact.json"
    raw = b'{"ok":true}'
    artifact.write_bytes(raw)
    digest_b64 = base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii")
    valid_bundle = {
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": {"publicKey": {"hint": "fake-test-only"}},
        "messageSignature": {
            "signature": base64.b64encode(b"fake-sig-bytes").decode("ascii"),
            "messageDigest": {"algorithm": "SHA2_256", "digest": digest_b64},
        },
    }
    bundle = tmp_path / "artifact.json.cosign.bundle"
    bundle.write_text(json.dumps(valid_bundle), encoding="utf-8")
    for env_var in (
        "OPS11X_COSIGN_PUBLIC_KEY",
        "OPS11X_COSIGN_CERT_IDENTITY",
        "OPS11X_COSIGN_CERT_OIDC_ISSUER",
        "OPS11X_COSIGN_BIN",
    ):
        monkeypatch.delenv(env_var, raising=False)

    err = verify_optional_cosign_bundle(artifact, raw)
    assert err is not None
    assert "OPS11X_COSIGN_PUBLIC_KEY" in err

    monkeypatch.setenv("OPS11X_COSIGN_PUBLIC_KEY", str(tmp_path / "pub.pem"))
    monkeypatch.setenv("OPS11X_COSIGN_BIN", "/bin/sh")
    err_bin = verify_optional_cosign_bundle(artifact, raw)
    assert err_bin is not None
    assert "OPS11X_COSIGN_BIN" in err_bin

    # Also test invalid cosign binary characters (space) & DR receipt malformed JSON / non-dict / bad status / bad digest / bad ts
    monkeypatch.setenv("OPS11X_COSIGN_BIN", "/usr/bin/cosign --evil")
    assert verify_optional_cosign_bundle(artifact, raw) is not None

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not-json", encoding="utf-8")
    assert validate_dr_receipt(bad_json) is not None
    list_json = tmp_path / "list.json"
    list_json.write_text("[]", encoding="utf-8")
    assert validate_dr_receipt(list_json) is not None
    bad_status = tmp_path / "bad_status.json"
    bad_status.write_text(json.dumps({"status": "FAILED"}), encoding="utf-8")
    assert validate_dr_receipt(bad_status) is not None
    bad_digest = tmp_path / "bad_digest.json"
    bad_digest.write_text(
        json.dumps({"status": "PASSED", "backup_sha256": "short"}), encoding="utf-8"
    )
    assert validate_dr_receipt(bad_digest) is not None
    bad_ts = tmp_path / "bad_ts.json"
    bad_ts.write_text(
        json.dumps(
            {
                "status": "PASSED",
                "backup_sha256": "a" * 64,
                "verified_at_utc": "not-a-timestamp",
            }
        ),
        encoding="utf-8",
    )
    assert validate_dr_receipt(bad_ts) is not None
    missing_ts = tmp_path / "missing_ts.json"
    missing_ts.write_text(
        json.dumps({"status": "PASSED", "backup_sha256": "a" * 64}), encoding="utf-8"
    )
    assert validate_dr_receipt(missing_ts) is not None


def test_req_106_dr_receipt_and_synthetic_digest_detection(tmp_path: Path) -> None:
    """REQ-106 / SEG-21 & ARQ-05: Stateful deploy requires verifiable DR receipt; synthetic digests are flagged."""
    topo = _write_stateful_topology(tmp_path)
    hmac_key = secrets.token_hex(24)
    att = _write_signed_attestation(tmp_path, hmac_key)

    # Bare backup_verified=True without dr_receipt_path MUST fail closed
    blocked = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=topo,
            target_app="api",
            image_digest=REAL_DIGEST_A,
            rollback_digest=REAL_DIGEST_B,
            attestation_path=att,
            backup_verified=True,
            hmac_key=hmac_key,
        )
    )
    assert blocked["verdict"] == "NO_GO"

    # Stale receipt (>24h) MUST fail
    stale_receipt = tmp_path / "dr-stale.json"
    stale_ts = (datetime.now(UTC) - timedelta(hours=48)).isoformat()
    stale_receipt.write_text(
        json.dumps(
            {
                "status": "PASSED",
                "backup_sha256": REAL_DIGEST_A.removeprefix("sha256:"),
                "verified_at_utc": stale_ts,
            }
        ),
        encoding="utf-8",
    )
    blocked_stale = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=topo,
            target_app="api",
            image_digest=REAL_DIGEST_A,
            rollback_digest=REAL_DIGEST_B,
            attestation_path=att,
            backup_verified=True,
            dr_receipt_path=stale_receipt,
            hmac_key=hmac_key,
        )
    )
    assert blocked_stale["verdict"] == "NO_GO"

    # Fresh valid receipt MUST pass
    fresh_receipt = tmp_path / "dr-fresh.json"
    fresh_receipt.write_text(
        json.dumps(
            {
                "status": "PASSED",
                "backup_sha256": REAL_DIGEST_A.removeprefix("sha256:"),
                "verified_at_utc": datetime.now(UTC).isoformat(),
            }
        ),
        encoding="utf-8",
    )
    passed = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=topo,
            target_app="api",
            image_digest=REAL_DIGEST_A,
            rollback_digest=REAL_DIGEST_B,
            attestation_path=att,
            backup_verified=True,
            dr_receipt_path=fresh_receipt,
            hmac_key=hmac_key,
        )
    )
    assert passed["verdict"] == "GO"

    # Synthetic digest detector
    assert is_synthetic_sha256_hex("0" * 63 + "1") is True
    assert is_synthetic_sha256_hex("1" * 64) is True
    assert is_synthetic_sha256_hex("4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e" * 2) is True
    assert is_synthetic_sha256_hex(REAL_DIGEST_A.removeprefix("sha256:")) is False

    # audit_workspace flags synthetic digest in Compose
    bad_dir = tmp_path / "synth_ws"
    bad_dir.mkdir()
    (bad_dir / "docker-compose.yml").write_text(
        "services:\n  app:\n    image: alpine@sha256:" + ("0" * 63 + "1") + "\n",
        encoding="utf-8",
    )
    sarif = audit_workspace(bad_dir)
    rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
    assert "OPS-IMG-SYNTHETIC-DIGEST" in rule_ids

    finding = HardeningFinding(
        rule_id="OPS-IMG-SYNTHETIC-DIGEST",
        severity="HIGH",
        message="Synthetic digest detected",
        uri="docker-compose.yml",
        start_line=3,
    )
    assert finding.rule_id == "OPS-IMG-SYNTHETIC-DIGEST"


def test_req_107_pinned_dockerfile_real_healthchecks_and_tofu_test() -> None:
    """REQ-107 / SEG-22 & QA-10: Zero TOFU checksums in Dockerfile, real healthchecks, and OpenTofu test."""
    df = (REPO_ROOT / "docker/base-ops-11x/Dockerfile").read_text(encoding="utf-8")
    assert "VERIFY_UPSTREAM_CHECKSUMS" not in df
    assert "verify_sha()" not in df
    for arg in (
        "OPENTOFU_SHA256_AMD64=",
        "TFLINT_SHA256_AMD64=",
        "SOPS_SHA256_AMD64=",
        "CONFTEST_SHA256_AMD64=",
        "TRIVY_SHA256_AMD64=",
        "RESTIC_SHA256_AMD64=",
        "COSIGN_SHA256_AMD64=",
        "GITLEAKS_SHA256_AMD64=",
    ):
        assert arg in df

    ai_compose = (REPO_ROOT / "blueprints/ai-gateway/docker-compose.ai.yml").read_text(
        encoding="utf-8"
    )
    assert "test -r /etc/bifrost/config.json" not in ai_compose
    obs_compose = (
        REPO_ROOT / "blueprints/observability-lite/docker-compose.obs.yml"
    ).read_text(encoding="utf-8")
    assert "test -d /" not in obs_compose
    # Human-approved Delta Spec (REQ-087 / Curia D-03 OPT-A): FROM scratch Victoria* omit broken CMD-SHELL wget
    assert "wget -qO- http://127.0.0.1:8428/health" not in obs_compose
    assert "wget -qO- http://127.0.0.1:9428/health" not in obs_compose
    assert obs_compose.count("    healthcheck:") == 3
    assert (
        REPO_ROOT
        / "blueprints/opentofu/modules/inventory_output/tests/inventory_output.tftest.hcl"
    ).is_file()
    assert (REPO_ROOT / ".dockerignore").is_file()


def test_req_107_scripts_kcov_and_governance_specs_helpers(tmp_path: Path) -> None:
    """REQ-107 / QA-10: Direct unit coverage for scripts/run-bash-kcov.py and scripts/_governance_specs.py."""
    import importlib.util

    from scripts._governance_specs import check_living_roadmap

    spec = importlib.util.spec_from_file_location(
        "run_bash_kcov_mod", REPO_ROOT / "scripts/run-bash-kcov.py"
    )
    assert spec is not None
    assert spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    runner, kcov_out = mod._prepare_kcov_wrappers(tmp_path)
    assert runner.is_file()
    assert kcov_out == tmp_path / "kcov-out"
    assert mod._extract_line_rate_pct('<coverage line-rate="0.975">') == 97.5
    with pytest.raises(RuntimeError):
        mod._extract_line_rate_pct("<coverage/>")
    with pytest.raises(RuntimeError):
        mod._pick_cobertura_src(tmp_path)
    merged = tmp_path / "kcov-merged"
    merged.mkdir()
    cob = merged / "cobertura.xml"
    cob.write_text('<coverage line-rate="0.98"/>', encoding="utf-8")
    assert mod._pick_cobertura_src(tmp_path) == cob

    # Check living roadmap helper on clean and ungraduated fixtures
    assert check_living_roadmap(REPO_ROOT) == []
    bad_ws = tmp_path / "bad_rm"
    bad_ws.mkdir()
    (bad_ws / "ROADMAP.md").write_text("## ✅ Done\n", encoding="utf-8")
    (bad_ws / "ROADMAP.es.md").write_text("# Clean\n", encoding="utf-8")
    errs = check_living_roadmap(bad_ws)
    assert any("ungraduated" in e for e in errs)
