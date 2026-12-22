# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Wave 2 mutation hardening unit tests: _deploy_crypto, _deploy_sidecars, deploy_gate."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import stat
import subprocess
from pathlib import Path
from typing import Any

import pytest

from engine._deploy_crypto import (
    APPROVED_QA11X_VERDICT,
    validate_attestation_fields,
    validate_fleet_lock_data,
    verify_attestation_sidecars,
    verify_fleet_lock_sidecars,
)
from engine._deploy_sidecars import (
    canonical_attestation_core,
    compute_attestation_hmac,
    compute_attestation_sha256,
    is_hex64,
    is_hmac_required,
    is_non_empty_str,
    is_valid_digest,
    read_strict_json_file,
    resolve_attestation_hmac_key,
    resolve_fleet_hmac_key,
    strict_json_loads,
    verify_attestation_hmac,
    verify_fleet_hmac_sidecar,
    verify_optional_cosign_bundle,
    verify_optional_sha256_sidecar,
)
from engine.deploy_gate import (
    DeployGateRequest,
    evaluate_deploy_gate,
    read_secret_key_file,
)
from engine.deploy_gate import main as gate_main

HEX64_A = "a" * 64
HEX64_B = "b" * 64
DIGEST_A = f"sha256:{HEX64_A}"
DIGEST_B = f"sha256:{HEX64_B}"


def _valid_attestation() -> dict[str, Any]:
    att: dict[str, Any] = {
        "schema_version": 1,
        "verdict": APPROVED_QA11X_VERDICT,
        "worktree_clean": True,
        "blocking_reasons": [],
        "manifest_sha256": HEX64_A,
        "breaker_health": {"blocked": False},
        "release_gate": {"decision": "GO"},
    }
    att["attestation_sha256"] = compute_attestation_sha256(att)
    return att


def _valid_fleet_lock() -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "manifest_sha256": DIGEST_A,
        "certified": True,
        "images": [
            {
                "id": "ops-app",
                "repo": "registry.internal/ops-app",
                "digest": DIGEST_A,
                "certified": True,
            }
        ],
    }


def _valid_cosign_bundle(raw_bytes: bytes) -> dict[str, Any]:
    digest_b64 = base64.b64encode(hashlib.sha256(raw_bytes).digest()).decode("ascii")
    sig_b64 = base64.b64encode(b"valid-sig-bytes").decode("ascii")
    return {
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": {"publicKey": {"hint": "k1"}},
        "messageSignature": {
            "signature": sig_b64,
            "messageDigest": {"algorithm": "SHA2_256", "digest": digest_b64},
        },
    }


def _write_topology(
    path: Path,
    *,
    stateful: bool = False,
    require_qa: bool = False,
    logical_dump: str = "pg_dump",
) -> Path:
    role = "postgres17" if stateful else "target_host"
    doc = {
        "schema_version": "1.0",
        "client": "acme-ops",
        "environment": "production",
        "provider": "ssh_existing",
        "artifact_delivery": {
            "profile": "gitlab_registry",
            "require_qa11x_verdict": require_qa,
        },
        "proxy": {"engine": "traefik", "tls_mode": "internal"},
        "backup": {
            "engine": "restic",
            "target": "s3://backups/acme",
            "verify_restore_cron": "0 3 * * 0",
            "logical_dump": logical_dump,
        },
        "nodes": [{"name": "app-01", "stateful": stateful, "roles": [role]}],
    }
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# engine/_deploy_crypto.py
# ---------------------------------------------------------------------------


def test_crypto_validate_attestation_fields_all_branches() -> None:
    assert validate_attestation_fields(_valid_attestation()) is None

    att_null_m = _valid_attestation()
    att_null_m["manifest_sha256"] = None
    att_null_m["attestation_sha256"] = compute_attestation_sha256(att_null_m)
    assert validate_attestation_fields(att_null_m) is None

    assert validate_attestation_fields([]) == "Attestation root must be a JSON object"
    for bad_ver in (True, "1", 2):
        d = _valid_attestation()
        d["schema_version"] = bad_ver
        assert validate_attestation_fields(d) == "schema_version must equal integer 1"

    d_man = _valid_attestation()
    d_man["manifest_sha256"] = "A" * 64
    assert (
        validate_attestation_fields(d_man)
        == "manifest_sha256 must be 64-hex string or null (R1)"
    )

    cases: list[tuple[dict[str, Any], str]] = [
        ({"verdict": "OTHER"}, "Non-canonical QA-11X verdict 'OTHER'"),
        ({"verdict": "BLOQUEADO"}, "QA-11X verdict 'BLOQUEADO' is not approved"),
        ({"worktree_clean": False}, "QA-11X attestation requires worktree_clean=true"),
        ({"blocking_reasons": ["x"]}, "non-empty blocking_reasons"),
        ({"breaker_health": {"blocked": True}}, "QA-11X circuit breaker is blocked"),
        (
            {"release_gate": {"decision": "NO_GO"}},
            "QA-11X release_gate decision is NO_GO",
        ),
        (
            {"attestation_sha256": "short"},
            "attestation_sha256 missing or not a 64-hex lowercase digest",
        ),
        (
            {"attestation_sha256": HEX64_B},
            "attestation_sha256 cryptographic digest mismatch",
        ),
    ]
    for patch, expected in cases:
        d = _valid_attestation()
        d.update(patch)
        err = validate_attestation_fields(d)
        assert err is not None
        assert expected in err


def test_crypto_validate_fleet_lock_all_branches() -> None:
    assert validate_fleet_lock_data(_valid_fleet_lock(), DIGEST_A) is None

    cases: list[tuple[Any, str]] = [
        ("bad", "fleet.lock.json schema_version must be '1.0' (R2)"),
        (
            {"schema_version": "2.0"},
            "fleet.lock.json schema_version must be '1.0' (R2)",
        ),
        (
            {**_valid_fleet_lock(), "manifest_sha256": "bad"},
            "fleet.lock.json manifest_sha256 must match sha256:<64-hex>",
        ),
        (
            {**_valid_fleet_lock(), "certified": False},
            "fleet.lock.json certified flag must be true",
        ),
        (
            {**_valid_fleet_lock(), "images": []},
            "fleet.lock.json images must be a non-empty list (R2)",
        ),
        (
            {**_valid_fleet_lock(), "images": ["bad"]},
            "fleet.lock.json images entries must declare canonical id, repo, and digest",
        ),
        (
            {
                **_valid_fleet_lock(),
                "images": [{"id": "", "repo": "r", "digest": DIGEST_A}],
            },
            "fleet.lock.json images entries must declare canonical id, repo, and digest",
        ),
        (
            {
                **_valid_fleet_lock(),
                "images": [
                    {"id": "a", "repo": "r", "digest": DIGEST_B, "certified": True}
                ],
            },
            "image_digest not present in certified fleet.lock.json (fail-closed)",
        ),
        (
            {
                **_valid_fleet_lock(),
                "images": [
                    {"id": "a", "repo": "r", "digest": DIGEST_A, "certified": False}
                ],
            },
            "Matched fleet.lock.json image must declare certified=true",
        ),
    ]
    for data, expected in cases:
        assert validate_fleet_lock_data(data, DIGEST_A) == expected


def test_crypto_sidecar_aggregators(tmp_path: Path) -> None:
    att = _valid_attestation()
    raw = json.dumps(att).encode("utf-8")
    att_p = tmp_path / "att.json"
    att_p.write_bytes(raw)
    assert verify_attestation_sidecars(att_p, raw, att, None) is None
    assert verify_fleet_lock_sidecars(att_p, raw, None, False) is None

    sha_p = tmp_path / "att.json.sha256"
    sha_p.write_text(f"{HEX64_B}  att.json\n", encoding="utf-8")
    err_att = verify_attestation_sidecars(att_p, raw, att, None)
    err_flt = verify_fleet_lock_sidecars(att_p, raw, None, False)
    assert err_att is not None
    assert "SHA-256 sidecar mismatch" in err_att
    assert err_flt is not None
    assert "SHA-256 sidecar mismatch" in err_flt


# ---------------------------------------------------------------------------
# engine/_deploy_sidecars.py
# ---------------------------------------------------------------------------


def test_sidecars_strict_json_helpers_and_env_resolution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(ValueError, match="Duplicate JSON key rejected: 'a'"):
        strict_json_loads('{"a": 1, "a": 2}')

    real_f = tmp_path / "f.json"
    real_f.write_text('{"k": "ñ"}', encoding="utf-8")
    sym_f = tmp_path / "sym.json"
    sym_f.symlink_to(real_f)
    with pytest.raises(ValueError, match=r"SEC-PATH-01 symlink rejected: sym\.json"):
        read_strict_json_file(sym_f)
    raw, parsed = read_strict_json_file(real_f)
    assert raw == b'{"k": "\xc3\xb1"}'
    assert parsed == {"k": "ñ"}

    assert is_hex64(HEX64_A) is True
    assert is_hex64("G" * 64) is False
    assert is_hex64(1) is False
    assert is_non_empty_str("x") is True
    assert is_non_empty_str("") is False
    assert is_non_empty_str(1) is False
    assert is_valid_digest(DIGEST_A) is True
    assert is_valid_digest("sha256:bad") is False

    for env_k in (
        "QA11X_ATTESTATION_HMAC_KEY",
        "QA11X_ATTESTATION_KEY",
        "FLEET_SIGNING_KEY",
        "OPS11X_REQUIRE_HMAC",
    ):
        monkeypatch.delenv(env_k, raising=False)
    assert is_hmac_required() is True
    assert is_hmac_required(environment="staging") is True
    for truthy in ("1", "true", "yes", " 1 "):
        monkeypatch.setenv("OPS11X_REQUIRE_HMAC", truthy)
        assert is_hmac_required() is True
    monkeypatch.setenv("OPS11X_REQUIRE_HMAC", "0")
    assert is_hmac_required(environment="staging") is False
    assert is_hmac_required(environment="production") is True

    monkeypatch.setenv("QA11X_ATTESTATION_KEY", "  k-legacy  ")
    assert resolve_attestation_hmac_key("  ") == "k-legacy"
    monkeypatch.setenv("QA11X_ATTESTATION_HMAC_KEY", " k-primary ")
    assert resolve_attestation_hmac_key(None) == "k-primary"
    assert resolve_attestation_hmac_key(" k-explicit ") == "k-explicit"

    assert resolve_fleet_hmac_key(None, " fb ") == ("fb", False)
    monkeypatch.setenv("FLEET_SIGNING_KEY", " flt-env ")
    assert resolve_fleet_hmac_key(None, "fb") == ("flt-env", True)
    assert resolve_fleet_hmac_key(" flt-arg ", "fb") == ("flt-arg", True)

    core = canonical_attestation_core(
        {"b": "ñ", "a": 1, "attestation_sha256": "x", "hmac_sha256": "y"}
    )
    assert core == '{"a":1,"b":"ñ"}'


def test_sidecars_sha256_and_hmac_verification(tmp_path: Path) -> None:
    art = tmp_path / "lock.json"
    raw = b'{"ok":true}'
    art.write_bytes(raw)
    good_sha = hashlib.sha256(raw).hexdigest()
    key = "unit-hmac-secret-key"  # qa-secret-fixture-ok
    good_hmac = hmac.new(key.encode("utf-8"), raw, hashlib.sha256).hexdigest()

    sha_p = tmp_path / "lock.json.sha256"
    sha_p.write_text(f"{good_sha}\n", encoding="utf-8")
    assert verify_optional_sha256_sidecar(art, raw) is None
    sha_p.write_text(f"{good_sha} *lock.json\n", encoding="utf-8")
    assert verify_optional_sha256_sidecar(art, raw) is None
    sha_p.write_text(f"{good_sha} other.json\n", encoding="utf-8")
    assert (
        verify_optional_sha256_sidecar(art, raw)
        == "SHA-256 sidecar mismatch or malformed: lock.json.sha256"
    )
    sha_p.write_text(f"{good_sha}\n{good_sha}\n", encoding="utf-8")
    assert (
        verify_optional_sha256_sidecar(art, raw)
        == "SHA-256 sidecar mismatch or malformed: lock.json.sha256"
    )
    sha_p.write_bytes(b"\xff\xfe")
    err_bin = verify_optional_sha256_sidecar(art, raw)
    assert err_bin is not None
    assert err_bin.startswith("Unreadable sidecar lock.json.sha256:")
    sha_p.unlink()
    sha_p.symlink_to(art)
    assert (
        verify_optional_sha256_sidecar(art, raw)
        == "SEC-PATH-01 symlink sidecar rejected: lock.json.sha256"
    )
    sha_p.unlink()

    assert verify_fleet_hmac_sidecar(art, raw, None, False) is None
    assert (
        verify_fleet_hmac_sidecar(art, raw, key, True)
        == "Missing required HMAC sidecar: lock.json.hmac"
    )
    hmac_p = tmp_path / "lock.json.hmac"
    hmac_p.write_text(f"hmac-sha256:{good_hmac} lock.json\n", encoding="utf-8")
    assert (
        verify_fleet_hmac_sidecar(art, raw, None, False)
        == "HMAC key required to verify sidecar: lock.json.hmac"
    )
    assert verify_fleet_hmac_sidecar(art, raw, key, True) is None
    hmac_p.write_text(f"hmac-sha256:{HEX64_B} lock.json\n", encoding="utf-8")
    assert (
        verify_fleet_hmac_sidecar(art, raw, key, True)
        == "HMAC sidecar mismatch or malformed: lock.json.hmac"
    )
    hmac_p.unlink()

    att = _valid_attestation()
    att["hmac_sha256"] = "not-hex"
    assert (
        verify_attestation_hmac(art, raw, att, key)
        == "Embedded hmac_sha256 must be a 64-hex lowercase string"
    )
    att["hmac_sha256"] = compute_attestation_hmac(att, key)
    assert (
        verify_attestation_hmac(art, raw, att, None)
        == "HMAC key required to verify embedded hmac_sha256"
    )
    assert (
        verify_attestation_hmac(art, raw, att, "wrong-key")
        == "Embedded hmac_sha256 verification mismatch"
    )
    assert verify_attestation_hmac(art, raw, att, key) is None
    att.pop("hmac_sha256")
    assert (
        verify_attestation_hmac(art, raw, att, key)
        == "HMAC key supplied but neither hmac_sha256 nor .hmac sidecar found"
    )
    hmac_p.write_text(f"{good_hmac}\n", encoding="utf-8")
    assert (
        verify_attestation_hmac(art, raw, att, None)
        == "HMAC key required to verify sidecar: lock.json.hmac"
    )
    assert verify_attestation_hmac(art, raw, att, key) is None


def test_sidecars_cosign_bundle_and_exec(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    art = tmp_path / "art.json"
    raw = b'{"hello":"world"}'
    art.write_bytes(raw)
    bundle_p = tmp_path / "art.json.cosign.bundle"

    for env_k in (
        "OPS11X_COSIGN_PUBLIC_KEY",
        "OPS11X_COSIGN_CERT_IDENTITY",
        "OPS11X_COSIGN_CERT_OIDC_ISSUER",
        "OPS11X_COSIGN_BIN",
    ):
        monkeypatch.delenv(env_k, raising=False)

    assert verify_optional_cosign_bundle(art, raw) is None

    bundle_p.write_text("{bad", encoding="utf-8")
    err_bad = verify_optional_cosign_bundle(art, raw)
    assert err_bad is not None
    assert err_bad.startswith("Malformed Cosign bundle art.json.cosign.bundle:")

    invalid_docs: list[tuple[Any, str]] = [
        ([], "Cosign bundle must be a JSON object: art.json.cosign.bundle"),
        (
            {"mediaType": "bad+json"},
            "Invalid Cosign bundle mediaType: art.json.cosign.bundle",
        ),
        (
            {"mediaType": "application/vnd.dev.sigstore.bundle.v0.3"},
            "Invalid Cosign bundle mediaType: art.json.cosign.bundle",
        ),
        (
            {
                "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                "verificationMaterial": {},
            },
            "Cosign bundle missing verificationMaterial: art.json.cosign.bundle",
        ),
        (
            {
                "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                "verificationMaterial": {"k": 1},
            },
            "Cosign bundle missing messageSignature: art.json.cosign.bundle",
        ),
        (
            {
                "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                "verificationMaterial": {"k": 1},
                "messageSignature": {"signature": "!!!not-b64!!!"},
            },
            "Cosign bundle missing or invalid base64 signature: art.json.cosign.bundle",
        ),
        (
            {
                "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                "verificationMaterial": {"k": 1},
                "messageSignature": {"signature": base64.b64encode(b"s").decode()},
            },
            "Cosign bundle missing messageDigest: art.json.cosign.bundle",
        ),
        (
            {
                "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                "verificationMaterial": {"k": 1},
                "messageSignature": {
                    "signature": base64.b64encode(b"s").decode(),
                    "messageDigest": {
                        "algorithm": "SHA1",
                        "digest": base64.b64encode(b"x").decode(),
                    },
                },
            },
            "Cosign bundle requires SHA2_256 algorithm: art.json.cosign.bundle",
        ),
        (
            {
                "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                "verificationMaterial": {"k": 1},
                "messageSignature": {
                    "signature": base64.b64encode(b"s").decode(),
                    "messageDigest": {
                        "algorithm": "SHA2_256",
                        "digest": base64.b64encode(b"wrong").decode(),
                    },
                },
            },
            "Cosign bundle SHA-256 digest mismatch: art.json.cosign.bundle",
        ),
    ]
    for doc, expected in invalid_docs:
        bundle_p.write_text(json.dumps(doc), encoding="utf-8")
        assert verify_optional_cosign_bundle(art, raw) == expected

    bundle_p.write_text(json.dumps(_valid_cosign_bundle(raw)), encoding="utf-8")
    err_unverified = verify_optional_cosign_bundle(art, raw)
    assert err_unverified is not None
    assert "OPS11X_COSIGN_PUBLIC_KEY" in err_unverified


def test_sidecars_cosign_verify_blob_exec(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    art = tmp_path / "art.json"
    raw = b'{"hello":"world"}'
    art.write_bytes(raw)
    bundle_p = tmp_path / "art.json.cosign.bundle"
    bundle_p.write_text(json.dumps(_valid_cosign_bundle(raw)), encoding="utf-8")
    for env_k in (
        "OPS11X_COSIGN_PUBLIC_KEY",
        "OPS11X_COSIGN_CERT_IDENTITY",
        "OPS11X_COSIGN_CERT_OIDC_ISSUER",
        "OPS11X_COSIGN_BIN",
    ):
        monkeypatch.delenv(env_k, raising=False)

    recorded_cmds: list[list[str]] = []

    def _ok_run(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        recorded_cmds.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, "", "")

    def _fail_run(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(cmd, 1, "", "bad sig")

    def _err_run(_cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        raise OSError("exec boom")

    monkeypatch.setattr(subprocess, "run", _ok_run)
    pub_key = str(tmp_path / "pub.key")
    monkeypatch.setenv("OPS11X_COSIGN_PUBLIC_KEY", pub_key)
    monkeypatch.setenv("OPS11X_COSIGN_BIN", "/usr/bin/cosign")
    assert verify_optional_cosign_bundle(art, raw) is None
    assert recorded_cmds[-1] == [
        "/usr/bin/cosign",
        "verify-blob",
        "--key",
        pub_key,
        "--bundle",
        str(bundle_p),
        str(art),
    ]

    monkeypatch.delenv("OPS11X_COSIGN_PUBLIC_KEY")
    monkeypatch.setenv("OPS11X_COSIGN_CERT_IDENTITY", "ci@example.org")
    monkeypatch.setenv("OPS11X_COSIGN_CERT_OIDC_ISSUER", "https://issuer.example.org")
    assert verify_optional_cosign_bundle(art, raw) is None
    assert recorded_cmds[-1] == [
        "/usr/bin/cosign",
        "verify-blob",
        "--certificate-identity",
        "ci@example.org",
        "--certificate-oidc-issuer",
        "https://issuer.example.org",
        "--bundle",
        str(bundle_p),
        str(art),
    ]

    monkeypatch.setattr(subprocess, "run", _fail_run)
    assert (
        verify_optional_cosign_bundle(art, raw)
        == "Cosign cryptographic signature verification failed: art.json.cosign.bundle"
    )

    monkeypatch.setattr(subprocess, "run", _err_run)
    err_exec = verify_optional_cosign_bundle(art, raw)
    assert err_exec is not None
    assert err_exec.startswith("Cosign verify-blob execution failed:")

    monkeypatch.delenv("OPS11X_COSIGN_BIN")
    monkeypatch.setenv("PATH", "")
    assert (
        verify_optional_cosign_bundle(art, raw)
        == "Cosign cryptographic verification requested but 'cosign' binary not found"
    )


# ---------------------------------------------------------------------------
# engine/deploy_gate.py
# ---------------------------------------------------------------------------


def test_deploy_gate_evaluate_full_checks_and_blockers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("OPS11X_REQUIRE_HMAC", raising=False)
    topo_stateless = _write_topology(
        tmp_path / "s.json", stateful=False, require_qa=False
    )
    res_go = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=topo_stateless,
            target_app="hub-api",
            image_digest=DIGEST_A,
            rollback_digest=DIGEST_B,
        )
    )
    assert res_go["schema_version"] == "1.0.0"
    assert res_go["verdict"] == "GO"
    assert res_go["stateful"] is False
    assert res_go["qa11x_attestation"] == {
        "required": False,
        "status": "SKIPPED_STANDALONE",
        "manifest_sha256": None,
    }
    assert res_go["fleet_lock"] == {"evaluated": False, "status": "SKIPPED"}
    checks_map = {c["id"]: c for c in res_go["checks"]}
    assert (
        checks_map["TOPOLOGY_SCHEMA"]["detail"]
        == "Topology validated for provider 'ssh_existing'"
    )
    assert checks_map["TARGET_APP_SLUG"]["detail"] == "Valid app slug 'hub-api'"
    assert checks_map["IMAGE_DIGEST_PINNED"]["status"] == "PASSED"
    assert checks_map["RESTIC_BACKUP_POLICY"]["status"] == "SKIPPED"
    assert checks_map["ROLLBACK_N_MINUS_1"]["status"] == "PASSED"

    res_bad = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=topo_stateless,
            target_app="BAD_APP",
            image_digest="latest",
            rollback_digest="bad-rb",
            fleet_lock_path=tmp_path / "missing-fleet.json",
        )
    )
    assert res_bad["verdict"] == "NO_GO"
    assert any(
        "TARGET_APP_SLUG: target_app must be a lowercase slug" in b
        for b in res_bad["blockers"]
    )
    assert any(
        "IMAGE_DIGEST_PINNED: image_digest must match sha256:<64-hex>" in b
        for b in res_bad["blockers"]
    )
    assert any(
        "ROLLBACK_N_MINUS_1: rollback_digest must match sha256:<64-hex>" in b
        for b in res_bad["blockers"]
    )
    assert any(
        "FLEET_LOCK_PARITY: fleet.lock.json not found" in b for b in res_bad["blockers"]
    )


def test_deploy_gate_stateful_attestation_and_hmac_required(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    topo = _write_topology(tmp_path / "st.json", stateful=True, require_qa=True)
    att_p = tmp_path / "att.json"
    att_p.write_text("{bad", encoding="utf-8")
    flt_p = tmp_path / "fleet.lock.json"
    flt_p.write_text("{bad", encoding="utf-8")

    res_parse = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=topo,
            target_app="db-app",
            image_digest=DIGEST_A,
            rollback_digest=DIGEST_A,
            attestation_path=att_p,
            fleet_lock_path=flt_p,
            backup_verified=False,
        )
    )
    assert res_parse["verdict"] == "NO_GO"
    assert any("Invalid attestation JSON:" in b for b in res_parse["blockers"])
    assert any("Invalid fleet.lock.json:" in b for b in res_parse["blockers"])
    assert any("OPS-BACKUP-BEFORE-MUTATE-01" in b for b in res_parse["blockers"])
    assert any(
        "rollback_digest must differ from target image_digest" in b
        for b in res_parse["blockers"]
    )

    att_p.write_text(json.dumps(_valid_attestation()), encoding="utf-8")
    flt_p.write_text(json.dumps(_valid_fleet_lock()), encoding="utf-8")
    monkeypatch.setenv("OPS11X_REQUIRE_HMAC", "1")
    for env_k in (
        "QA11X_ATTESTATION_HMAC_KEY",
        "QA11X_ATTESTATION_KEY",
        "FLEET_SIGNING_KEY",
    ):
        monkeypatch.delenv(env_k, raising=False)

    res_req_hmac = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=topo,
            target_app="db-app",
            image_digest=DIGEST_A,
            rollback_digest=DIGEST_B,
            attestation_path=att_p,
            fleet_lock_path=flt_p,
            backup_verified=True,
        )
    )
    assert res_req_hmac["verdict"] == "NO_GO"
    assert any(
        "OPS11X_REQUIRE_HMAC=1 requires an attestation HMAC key" in b
        for b in res_req_hmac["blockers"]
    )
    assert any(
        "OPS11X_REQUIRE_HMAC=1 requires a fleet HMAC signing key" in b
        for b in res_req_hmac["blockers"]
    )
    assert res_req_hmac["qa11x_attestation"]["manifest_sha256"] == HEX64_A


def test_deploy_gate_key_file_and_cli_main(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("OPS11X_REQUIRE_HMAC", raising=False)
    assert read_secret_key_file(None) is None
    with pytest.raises(ValueError, match="SEC-PATH-01 unsafe key file path"):
        read_secret_key_file("../secret.key")
    with pytest.raises(ValueError, match="must be a regular non-symlink file"):
        read_secret_key_file(str(tmp_path))

    loose_key = tmp_path / "loose.key"
    loose_key.write_text("my-key\n", encoding="utf-8")
    loose_key.chmod(0o644)
    with pytest.raises(ValueError, match="permissions must be 0600 or stricter"):
        read_secret_key_file(str(loose_key))

    empty_key = tmp_path / "empty.key"
    empty_key.write_text("   \n", encoding="utf-8")
    empty_key.chmod(0o600)
    with pytest.raises(ValueError, match="Key file is empty"):
        read_secret_key_file(str(empty_key))

    good_key = tmp_path / "good.key"
    good_key.write_text("  k-secret  \n", encoding="utf-8")
    good_key.chmod(0o600)
    assert read_secret_key_file(str(good_key)) == "k-secret"

    topo = _write_topology(tmp_path / "cli.json", stateful=False, require_qa=False)
    out_file = tmp_path / "sub" / "verdict.json"
    rc_out = gate_main(
        [
            "--topology",
            str(topo),
            "--target-app",
            "web-1",
            "--image-digest",
            DIGEST_A,
            "--output",
            str(out_file),
        ]
    )
    assert rc_out == 0
    assert out_file.is_file()
    assert stat.S_IMODE(out_file.stat().st_mode) == 0o600
    assert out_file.read_text(encoding="utf-8").endswith("\n")

    rc_human = gate_main(
        [
            "--topology",
            str(topo),
            "--target-app",
            "web-1",
            "--image-digest",
            DIGEST_A,
            "--human",
        ]
    )
    assert rc_human == 0
    assert "[PASS] engine.deploy_gate (OPS-GATE-000)" in capsys.readouterr().out

    rc_bad_out = gate_main(
        [
            "--topology",
            str(topo),
            "--target-app",
            "web-1",
            "--image-digest",
            DIGEST_A,
            "--output",
            "../escape.json",
        ]
    )
    assert rc_bad_out == 1
    err_payload = json.loads(capsys.readouterr().err)
    assert err_payload["verdict"] == "NO_GO"
    assert err_payload["diagnostic_code"] == "OPS-DEPLOY-GATE-01"
    assert "SEC-PATH-01 path traversal rejected" in err_payload["error"]
    assert "0600" in err_payload["remediation"]

    sym_out = tmp_path / "sym-out.json"
    sym_out.symlink_to(out_file)
    rc_sym = gate_main(
        [
            "--topology",
            str(topo),
            "--target-app",
            "web-1",
            "--image-digest",
            DIGEST_A,
            "--output",
            str(sym_out),
        ]
    )
    assert rc_sym == 1
    assert "symlink output rejected" in capsys.readouterr().err
