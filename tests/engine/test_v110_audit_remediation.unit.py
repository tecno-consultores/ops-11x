# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-080..REQ-091: Regression tests covering v1.1.0 adversarial audit remediations."""

from __future__ import annotations

import base64
import hashlib
import json
import stat
from pathlib import Path
from typing import Any

import mutmut_gates
import pytest

from engine._deploy_sidecars import verify_optional_cosign_bundle
from engine._drift_ssrf import DriftAuditError, validate_safe_ro_url
from engine._external_scanners import load_external_findings
from engine._gitlab_rules import audit_gitlab_ci
from engine._k8s_rules import audit_k8s_manifest
from engine._sarif_rules import redact_sec06_text, scan_file_lines
from engine._token_econ import write_sarif_cache
from engine.audit_drift import _load_offline_snapshot
from engine.audit_hardening import audit_workspace
from engine.deploy_gate import DeployGateRequest, evaluate_deploy_gate
from engine.deploy_gate import main as gate_main
from engine.dr_restore import DrVerifyOptions, verify_dr_restore
from scripts import _governance_specs


def _find_repo_root() -> Path:
    for parent in Path(__file__).resolve().parents:
        if (parent / "llms.txt").is_file():
            return parent
    return Path(__file__).resolve().parents[2]


REPO_ROOT = _find_repo_root()
DIGEST_A = "sha256:" + "a" * 64
DIGEST_B = "sha256:" + "b" * 64


def test_req082_sarif_rule_bypasses_and_sec06_redaction(tmp_path: Path) -> None:
    """REQ-082: Block ENC/unix/tag/port/secret bypasses and scan .sh/Dockerfile/.tf."""
    yml = "\n".join(
        [
            'db_pass: "real_secret_1234" # ENC[AES256_GCM,dummy]',
            'sops_ok: "ENC[AES256_GCM,data:abc123456789,type:str]"',
            'image: "nginx:${TAG}"',
            "ports:",
            '  - "[::]:5432:5432"',
            '  - "5432:5432"',
            '  - "127.0.0.1:27017:27017"',
            "volumes:",
            '  - "unix:///var/run/docker.sock"',
        ]
    )
    hits = scan_file_lines("docker-compose.yml", yml)
    rule_ids = {h.rule_id for h in hits}
    assert "OPS-SEC-001" in rule_ids
    assert "OPS-IMG-001" in rule_ids
    assert "OPS-EXP-001" in rule_ids
    assert "OPS-SOC-001" in rule_ids

    leaked = 'password: "my very secret passphrase" pypi-AbCdEfGhIjKlMnOpQrSt12'  # qa-secret-fixture-ok
    redacted = redact_sec06_text(leaked)
    assert "passphrase" not in redacted
    assert "pypi-" not in redacted

    age_leak = (
        "AGE-SECRET-KEY-1ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"  # qa-secret-fixture-ok
    )
    assert "AGE-SECRET-KEY-1" not in redact_sec06_text(age_leak)

    (tmp_path / "Dockerfile").write_text("image: nginx:latest\n", encoding="utf-8")
    (tmp_path / "run.sh").write_text(
        "token=pypi-AbCdEfGhIjKlMnOpQrSt123456\n",  # qa-secret-fixture-ok
        encoding="utf-8",
    )
    sarif = audit_workspace(tmp_path)
    uris = {
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        for r in sarif["runs"][0]["results"]
    }
    assert "Dockerfile" in uris
    assert "run.sh" in uris


def test_req083_deploy_gate_defaults_fail_closed_and_confines_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """REQ-083: backup_verified defaults False, key file requires 0600, output rejects symlinks."""
    topo = REPO_ROOT / "tests/lab/nominal/client-topology.yaml"
    res = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=topo,
            target_app="hub",
            image_digest=DIGEST_A,
            rollback_digest=DIGEST_B,
        )
    )
    assert res["verdict"] == "NO_GO"
    assert any("RESTIC_BACKUP_POLICY" in b for b in res["blockers"])

    dogfood_topo = REPO_ROOT / "tests/lab/dogfood-qa-11x-hub/client-topology.yaml"
    att_dummy = tmp_path / "att.json"
    att_dummy.write_text('{"schema_version":1}', encoding="utf-8")
    monkeypatch.setenv("OPS11X_REQUIRE_HMAC", "1")
    monkeypatch.delenv("QA11X_ATTESTATION_HMAC_KEY", raising=False)
    monkeypatch.delenv("QA11X_ATTESTATION_KEY", raising=False)
    assert (
        gate_main(
            [
                "--topology",
                str(dogfood_topo),
                "--target-app",
                "hub",
                "--image-digest",
                DIGEST_A,
                "--rollback-digest",
                DIGEST_B,
                "--attestation",
                str(att_dummy),
                "--backup-verified",
            ]
        )
        == 1
    )
    monkeypatch.delenv("OPS11X_REQUIRE_HMAC", raising=False)

    # Weak permissions (0644) key file rejected
    weak_key = tmp_path / "weak.key"
    weak_key.write_text("secret-key", encoding="utf-8")
    weak_key.chmod(0o644)
    assert (
        gate_main(
            [
                "--topology",
                str(topo),
                "--target-app",
                "hub",
                "--image-digest",
                DIGEST_A,
                "--rollback-digest",
                DIGEST_B,
                "--hmac-key-file",
                str(weak_key),
                "--backup-verified",
            ]
        )
        == 2
    )

    # Legacy argv --hmac-key rejected by argparse
    with pytest.raises(SystemExit):
        gate_main(
            [
                "--topology",
                str(topo),
                "--target-app",
                "hub",
                "--image-digest",
                DIGEST_A,
                "--hmac-key",
                "leaked-in-argv",
            ]
        )

    # Symlink output rejected fail-closed
    real_out = tmp_path / "real.json"
    sym_out = tmp_path / "link.json"
    sym_out.symlink_to(real_out)
    assert (
        gate_main(
            [
                "--topology",
                str(topo),
                "--target-app",
                "hub",
                "--image-digest",
                DIGEST_A,
                "--rollback-digest",
                DIGEST_B,
                "--backup-verified",
                "--output",
                str(sym_out),
            ]
        )
        == 2
    )


def test_req084_under_review_not_suppressed_and_external_sarif_confined(
    tmp_path: Path,
) -> None:
    """REQ-084: status='underReview' stays active; symlink ancestors & escapes rejected."""
    sarif_in = tmp_path / "ext.sarif"
    sarif_in.write_text(
        json.dumps(
            {
                "version": "2.1.0",
                "runs": [
                    {
                        "results": [
                            {
                                "ruleId": "EXT-001",
                                "level": "error",
                                "message": {"text": "active underReview finding"},
                                "suppressions": [{"status": "underReview"}],
                                "locations": [
                                    {
                                        "physicalLocation": {
                                            "artifactLocation": {"uri": "a.yml"},
                                            "region": {"startLine": 1},
                                        }
                                    }
                                ],
                            },
                            {
                                "ruleId": "EXT-002",
                                "level": "error",
                                "message": {"text": "accepted finding"},
                                "suppressions": [{"status": "accepted"}],
                            },
                        ]
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    findings = load_external_findings([sarif_in], workspace_root=tmp_path)
    assert [f.rule_id for f in findings] == ["EXT-001"]

    outside = tmp_path.parent / f"{tmp_path.name}-outside.sarif"
    outside.write_text("{}", encoding="utf-8")
    try:
        with pytest.raises(ValueError, match="SEC-PATH-01"):
            load_external_findings([outside], workspace_root=tmp_path)
    finally:
        outside.unlink(missing_ok=True)


def test_req085_cosign_verify_blob_delegation_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """REQ-085: Reject forged signature ZmFrZQ== when cosign verifier key is configured."""
    art = tmp_path / "fleet.lock.json"
    raw = b'{"schema_version":"1.0"}'
    art.write_bytes(raw)
    bundle = tmp_path / "fleet.lock.json.cosign.bundle"
    bundle.write_text(
        json.dumps(
            {
                "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                "verificationMaterial": {"publicKey": {"hint": "test"}},
                "messageSignature": {
                    "signature": base64.b64encode(b"fake").decode("ascii"),
                    "messageDigest": {
                        "algorithm": "SHA2_256",
                        "digest": base64.b64encode(hashlib.sha256(raw).digest()).decode(
                            "ascii"
                        ),
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    # Without verifier env configured, Cosign bundle MUST fail closed (Ola 0 security gate)
    monkeypatch.delenv("OPS11X_COSIGN_PUBLIC_KEY", raising=False)
    monkeypatch.delenv("OPS11X_COSIGN_CERT_IDENTITY", raising=False)
    err_no_key = verify_optional_cosign_bundle(art, raw)
    assert err_no_key is not None
    assert (
        "neither OPS11X_COSIGN_PUBLIC_KEY nor OIDC identity/issuer configured"
        in err_no_key
    )

    # With verifier env configured and failing cosign run, fails closed (works on noexec /tmp)
    import subprocess as _sp

    calls: list[list[str]] = []

    def _fake_fail(cmd: list[str], **_kwargs: Any) -> _sp.CompletedProcess[str]:
        calls.append(cmd)
        return _sp.CompletedProcess(cmd, returncode=1, stdout="", stderr="bad sig")

    monkeypatch.setattr(_sp, "run", _fake_fail)
    monkeypatch.setenv("OPS11X_COSIGN_PUBLIC_KEY", str(tmp_path / "cosign.pub"))
    monkeypatch.setenv("OPS11X_COSIGN_BIN", "/usr/bin/cosign")
    err = verify_optional_cosign_bundle(art, raw)
    assert err is not None
    assert "verification failed" in err
    assert calls[0][:4] == [
        "/usr/bin/cosign",
        "verify-blob",
        "--key",
        str(tmp_path / "cosign.pub"),
    ]


def test_req088_token_econ_ssrf_gitlab_k8s_dr_hardening(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """REQ-088: Private SARIF cache, NAT64/port/shorthand SSRF, GitLab/K8s rules, DR symlink/dup."""
    ro_ws = tmp_path / "nonexistent-parent-file"
    ro_ws.write_text("not-a-dir", encoding="utf-8")
    fallback_path = Path(
        write_sarif_cache(ro_ws, "test.sarif", {"version": "2.1.0", "runs": []})
    )
    assert fallback_path.parent.name.startswith("ops11x-sarif-")
    assert stat.S_IMODE(fallback_path.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(fallback_path.stat().st_mode) == 0o600
    fallback_path.unlink(missing_ok=True)
    fallback_path.parent.rmdir()

    for bad_url in (
        "https://[64:ff9b::127.0.0.1]/health",
        "https://127.1/health",
        "https://example.com:8443/health",
    ):
        with pytest.raises(DriftAuditError):
            validate_safe_ro_url(bad_url)

    monkeypatch.setenv("OPS11X_DRIFT_ALLOW_PORTS", "8443")
    host, port, _path = validate_safe_ro_url("https://example.com:8443/health")
    assert (host, port) == ("example.com", 8443)
    monkeypatch.delenv("OPS11X_DRIFT_ALLOW_PORTS", raising=False)

    big_snap = tmp_path / "big.json"
    big_snap.write_bytes(b" " * (10 * 1024 * 1024 + 10))
    with pytest.raises(DriftAuditError, match="byte limit"):
        _load_offline_snapshot(big_snap)

    ci_bypass = "\n".join(
        [
            "deploy_prod:",
            "  stage: deploy",
            "  when: manual",
            "  variables:",
            '    TOKEN: "$SEMAPHORE_API_TOKEN"',
            "  rules:",
            '    - if: "$CI_COMMIT_REF_PROTECTED == true"',
            "      when: never",
            "    - when: always",
        ]
    )
    ci_rules = {h.rule_id for h in audit_gitlab_ci(".gitlab-ci.yml", ci_bypass)}
    assert "OPS-GL-003" in ci_rules
    assert "OPS-GL-004" in ci_rules

    ns_missing = "\n".join(
        [
            "apiVersion: v1",
            "kind: Namespace",
            "metadata:",
            "  name: prod",
            "  labels:",
            "    pod-security.kubernetes.io/enforce: restricted",
        ]
    )
    assert any(
        h.rule_id == "OPS-K8S-001"
        for h in audit_k8s_manifest(Path("k8s/ns.yaml"), "k8s/ns.yaml", ns_missing)
    )

    argo_multi = "\n".join(
        [
            "apiVersion: argoproj.io/v1alpha1",
            "kind: Application",
            "metadata:",
            "  name: billing-prod",
            "  labels:",
            "    environment: dev",
            "spec:",
            "  sources:",
            "    - repoURL: https://example.com/repo.git",
            "      targetRevision: main",
        ]
    )
    assert any(
        h.rule_id == "OPS-K8S-003"
        for h in audit_k8s_manifest(
            Path("gitops/app.yaml"), "gitops/app.yaml", argo_multi
        )
    )

    topo = REPO_ROOT / "tests/lab/nominal/client-topology.yaml"
    dup_rep = tmp_path / "dup.json"
    dup_rep.write_text(
        '{"schema_version":"1.0.0","checksum_match":false,"checksum_match":true}',
        encoding="utf-8",
    )
    dr_dup: dict[str, Any] = verify_dr_restore(
        topo, DrVerifyOptions(report_path=dup_rep)
    )
    assert dr_dup["verdict"] == "UNVERIFIED"
    sym_rep = tmp_path / "sym.json"
    sym_rep.symlink_to(dup_rep)
    dr_sym = verify_dr_restore(topo, DrVerifyOptions(report_path=sym_rep))
    assert dr_sym["verdict"] == "UNVERIFIED"


def test_req089_req090_req091_mutmut_gate_governance_and_freeze(tmp_path: Path) -> None:
    """REQ-089, REQ-090, REQ-091: mutmut timeout/not_checked fail, MUST rejects SKIPPED, freeze v1.1.0."""
    mixed = "engine.a.x: killed\nkilled: 1\ntimeout: 1\nnot_checked: 2\n"
    summary = mutmut_gates.parse_mutmut_results(mixed)
    assert summary.killed == 1
    assert summary.timeout == 1
    assert summary.not_checked == 2
    assert summary.evaluable == 4
    passed, msi, msg = mutmut_gates.evaluate_mutation_score(summary, 80.0)
    assert not passed
    assert msi == 25.0
    assert "timeout=1" in msg
    assert "not_checked=2" in msg

    errs = _governance_specs._check_matrix_entry(
        tmp_path, "REQ-999", ("MUST", "SKIPPED", "a.py", "t.py")
    )
    assert errs
    assert "incomplete" in errs[0]

    # Verify historical v1.0.0, v1.1.0 & v2.0.0 freeze snapshots stay untouched alongside active v2.1.0
    freeze_v11 = json.loads(
        (REPO_ROOT / "contracts/v1.1.0-freeze.json").read_text(encoding="utf-8")
    )
    assert freeze_v11["release"] == "v1.1.0"
    assert (REPO_ROOT / "contracts/v1.0.0-freeze.json").is_file()
    assert (REPO_ROOT / "contracts/v2.0.0-freeze.json").is_file()

    freeze_path = REPO_ROOT / "contracts/v2.1.0-freeze.json"
    freeze = json.loads(freeze_path.read_text(encoding="utf-8"))
    assert freeze["release"] == "v2.1.0"
    for rel_path, expected_sha in freeze["artifacts_sha256"].items():
        actual = hashlib.sha256((REPO_ROOT / rel_path).read_bytes()).hexdigest()
        assert actual == expected_sha, f"v2.1.0 freeze drift: {rel_path}"

    assert not (REPO_ROOT / "scripts/audit-edge.sh").exists()
