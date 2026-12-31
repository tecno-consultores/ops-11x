# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Round 1 convergence remediation proof tests (F1-01..F1-11, FA4-003, AUD5-001/002/007)."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import stat
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from engine._ai_governance import check_virtual_key_budgets, has_valid_top_budget
from engine._ai_rules import audit_ai_config
from engine._deploy_crypto import (
    compute_attestation_hmac,
    compute_attestation_sha256,
)
from engine._deploy_dr import read_secret_key_file
from engine._deploy_sidecars import verify_optional_sha256_sidecar
from engine._external_scanners import load_external_findings
from engine._fs_safe import (
    assert_no_symlink_ancestors,
    read_regular_nofollow_bytes,
    write_regular_nofollow_text,
)
from engine._github_rules import audit_github_workflow
from engine._gitlab_rules import audit_gitlab_ci
from engine._k8s_security import check_container_security
from engine._obs_ports import OBS_PORTS, token_hits_port
from engine._obs_rules import audit_observability_compose
from engine._sarif_rules import scan_file_lines
from engine._verify_checks import check_listening_ports
from engine.analyze_plan import PlanAnalysisError, analyze_plan
from engine.audit_drift import DriftAuditError, DriftOptions, audit_drift
from engine.audit_hardening import audit_workspace
from engine.bootstrap_ops import BootstrapError, BootstrapOptions, bootstrap_workspace
from engine.cli import main as cli_main
from engine.deploy_gate import DeployGateRequest, evaluate_deploy_gate
from engine.deploy_gate import main as gate_main
from engine.dr_restore import DrVerifyOptions, verify_dr_restore
from engine.inspect_topology import (
    TopologyValidationError,
    load_topology,
)
from engine.inspect_topology import main as inspect_main
from engine.runbook_gen import RunbookBlockedError, generate_release_runbook
from engine.runbook_gen import main as runbook_main

_BASE = Path(__file__).resolve().parents[2]
REPO_ROOT = _BASE.parent if _BASE.name == "mutants" else _BASE
REAL_HEX_A = "9aa9aff39303b33268917378585f1706cfec079a02aaabc6bf29c8df2cd5059d"
REAL_HEX_B = "806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c"
REAL_DIG_A = f"sha256:{REAL_HEX_A}"
REAL_DIG_B = f"sha256:{REAL_HEX_B}"
BASE_OPS_IMG = (
    "sinfallas/base-ops-11x:2.1.1"
    "@sha256:8b5751ca67ca731d7453166fa0b7cbff49d5494f235ea322b2f652d86962d849"
)
HMAC_KEY = "round1-proof-hmac-key-0123456789abcdef"  # qa-secret-fixture-ok


def _write_topo(
    path: Path,
    *,
    stateful: bool = True,
    require_qa: bool = True,
    environment: str = "production",
    provider: str = "ssh_existing",
) -> Path:
    roles = ["target_host", "postgres17"] if stateful else ["target_host"]
    node: dict[str, Any] = {
        "name": "app-01",
        "address": "10.30.0.10",
        "ssh_user": "ops-deploy",
        "ssh_port": 22,
        "stateful": stateful,
        "roles": roles,
    }
    if provider != "ssh_existing":
        node["spec"] = {"cpu": 4, "ram_mb": 4096, "disk_gb": 50}
    doc: dict[str, Any] = {
        "schema_version": "2.0",
        "client": "acme-r1",
        "environment": environment,
        "provider": provider,
        "deploy_trigger": {
            "mode": "ssh_forced_command",
            "protected_branch": "main",
            "require_manual_gate": True,
        },
        "artifact_delivery": {
            "profile": "ghcr",
            "require_qa11x_verdict": require_qa,
        },
        "proxy": {"engine": "traefik", "tls_mode": "internal", "oshp_headers": True},
        "backup": {
            "engine": "restic",
            "target": "sftp://backup.internal/acme-r1",
            "verify_restore_cron": "0 4 * * 0",
            "logical_dump": "pg_dump" if stateful else "none",
            "sops_encrypted": True,
        },
        "nodes": [node],
    }
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def _seal_att(extra: dict[str, Any], hmac_key: str | None = HMAC_KEY) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "schema_version": 1,
        "verdict": "APTO PARA MERGE",
        "worktree_clean": True,
        "manifest_sha256": None,
        **extra,
    }
    doc["attestation_sha256"] = compute_attestation_sha256(doc)
    if hmac_key is not None:
        doc["hmac_sha256"] = compute_attestation_hmac(doc, hmac_key)
    return doc


def _write_key_0600(path: Path, secret: str = HMAC_KEY) -> Path:
    path.write_text(secret + "\n", encoding="utf-8")
    path.chmod(0o600)
    return path


def _write_valid_bundle(tmp_path: Path) -> dict[str, Path]:
    topo = _write_topo(tmp_path / "topo.json", stateful=True, require_qa=True)
    key_f = _write_key_0600(tmp_path / "hmac.key")
    att = tmp_path / "att.json"
    att.write_text(json.dumps(_seal_att({})), encoding="utf-8")
    fleet = tmp_path / "fleet.lock.json"
    fleet_bytes = json.dumps(
        {
            "schema_version": "1.0",
            "images": [
                {
                    "id": "app",
                    "repo": "ghcr.io/example/app",
                    "digest": REAL_DIG_A,
                    "certified": True,
                }
            ],
        }
    ).encode("utf-8")
    fleet.write_bytes(fleet_bytes)
    mac = hmac.new(HMAC_KEY.encode("utf-8"), fleet_bytes, hashlib.sha256).hexdigest()
    (tmp_path / "fleet.lock.json.hmac").write_text(
        f"hmac-sha256:{mac}  fleet.lock.json\n", encoding="utf-8"
    )
    dr = tmp_path / "dr.json"
    dr.write_text(
        json.dumps(
            {
                "status": "PASSED",
                "backup_sha256": REAL_HEX_A,
                "verified_at_utc": datetime.now(UTC).isoformat(),
            }
        ),
        encoding="utf-8",
    )
    return {"topo": topo, "key": key_f, "att": att, "fleet": fleet, "dr": dr}


def _gate_argv(files: dict[str, Path], **overrides: Path) -> list[str]:
    merged = {**files, **overrides}
    return [
        "--topology",
        str(merged["topo"]),
        "--target-app",
        "acme-app",
        "--image-digest",
        REAL_DIG_A,
        "--rollback-digest",
        REAL_DIG_B,
        "--attestation",
        str(merged["att"]),
        "--fleet-lock",
        str(merged["fleet"]),
        "--dr-receipt",
        str(merged["dr"]),
        "--hmac-key-file",
        str(merged["key"]),
        "--backup-verified",
    ]


# ---------------------------------------------------------------------------
# F1-01: SEC-PATH-01 CLI symlink rejection without premature .resolve()
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("field", ["att", "fleet", "dr"])
def test_f1_01_cli_rejects_symlink_gate_inputs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], field: str
) -> None:
    """F1-01: deploy_gate.main and cli.main(['gate', ...]) reject symlinked inputs with SEC-PATH-01."""
    files = _write_valid_bundle(tmp_path)
    sym = tmp_path / f"sym-{field}.json"
    sym.symlink_to(files[field])
    argv = _gate_argv(files, **{field: sym})

    rc_direct = gate_main(argv)
    out_direct = capsys.readouterr()
    assert rc_direct == 1
    assert "SEC-PATH-01" in out_direct.out

    rc_cli = cli_main(["gate", *argv, "--json"])
    out_cli = capsys.readouterr()
    assert rc_cli == 1
    assert "SEC-PATH-01" in out_cli.out


def test_f1_01_cli_rejects_symlink_topology_and_oversized_topology(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """F1-01: Symlinked --topology rejected across gate/cli/inspect/runbook; oversized topology rejected."""
    files = _write_valid_bundle(tmp_path)
    sym_topo = tmp_path / "sym-topo.json"
    sym_topo.symlink_to(files["topo"])
    argv = _gate_argv(files, topo=sym_topo)

    assert gate_main(argv) == 2
    assert "SEC-PATH-01" in capsys.readouterr().err

    assert cli_main(["gate", *argv, "--json"]) == 2
    assert "SEC-PATH-01" in capsys.readouterr().err

    assert (
        inspect_main(["--workspace", str(tmp_path), "--topology", str(sym_topo)]) == 2
    )
    assert "SEC-PATH-01" in capsys.readouterr().err

    assert (
        cli_main(
            [
                "inspect",
                "--workspace",
                str(tmp_path),
                "--topology",
                str(sym_topo),
                "--json",
            ]
        )
        == 2
    )
    assert "SEC-PATH-01" in capsys.readouterr().err

    verdict_p = tmp_path / "verdict.json"
    verdict_p.write_text(
        json.dumps(
            {
                "verdict": "GO",
                "target_app": "acme-app",
                "image_digest": REAL_DIG_A,
                "rollback_digest": REAL_DIG_B,
            }
        ),
        encoding="utf-8",
    )
    assert runbook_main(["--topology", str(sym_topo), "--verdict", str(verdict_p)]) == 1
    assert "SEC-PATH-01" in capsys.readouterr().err
    assert (
        cli_main(
            [
                "runbook",
                "--topology",
                str(sym_topo),
                "--verdict",
                str(verdict_p),
                "--json",
            ]
        )
        == 2
    )
    assert "SEC-PATH-01" in capsys.readouterr().err

    big_topo = tmp_path / "big-topo.yaml"
    big_topo.write_bytes(b"a" * (2 * 1024 * 1024 + 16))
    with pytest.raises(TopologyValidationError, match="byte limit"):
        load_topology(big_topo)


# ---------------------------------------------------------------------------
# F1-02: STIG SEC-04 TOCTOU-free _fs_safe.py and callers
# ---------------------------------------------------------------------------


def test_f1_02_fs_safe_rejects_symlinks_fifo_mode_and_oversized(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F1-02: _fs_safe rejects symlink leaf, symlink ancestor, FIFO, 0640 key, oversized, and growth."""
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    real_file = real_dir / "data.txt"
    real_file.write_text("hello", encoding="utf-8")
    real_file.chmod(0o600)

    assert (
        read_regular_nofollow_bytes(
            real_file, max_bytes=1024, require_mode_0600=True, check_ancestors=True
        )
        == b"hello"
    )

    # Relative path ancestor check coverage
    monkeypatch.chdir(tmp_path)
    assert_no_symlink_ancestors(Path("real/data.txt"))

    # Symlink leaf
    sym_leaf = tmp_path / "leaf.txt"
    sym_leaf.symlink_to(real_file)
    with pytest.raises(ValueError, match="SEC-PATH-01 symlink rejected"):
        read_regular_nofollow_bytes(sym_leaf, max_bytes=1024)
    with pytest.raises(ValueError, match="SEC-PATH-01 symlink"):
        write_regular_nofollow_text(sym_leaf, "x")

    # Symlink ancestor dir
    sym_dir = tmp_path / "symdir"
    sym_dir.symlink_to(real_dir)
    with pytest.raises(ValueError, match="SEC-PATH-01 symlink in path rejected"):
        read_regular_nofollow_bytes(
            sym_dir / "data.txt", max_bytes=1024, check_ancestors=True
        )
    with pytest.raises(ValueError, match="SEC-PATH-01 symlink in path rejected"):
        write_regular_nofollow_text(sym_dir / "out.txt", "x")

    # POSIX FIFO (must NOT block!)
    fifo = tmp_path / "pipe.fifo"
    os.mkfifo(fifo)
    with pytest.raises(ValueError, match="regular non-symlink file"):
        read_regular_nofollow_bytes(fifo, max_bytes=1024)
    with pytest.raises(ValueError, match="regular non-symlink file"):
        write_regular_nofollow_text(fifo, "x")

    # 0640 key file rejected
    k0640 = tmp_path / "k0640.key"
    k0640.write_text("secret\n", encoding="utf-8")
    k0640.chmod(0o640)
    with pytest.raises(ValueError, match="0600 or stricter"):
        read_secret_key_file(str(k0640))

    # Missing key file & oversized key file
    with pytest.raises(ValueError, match="regular non-symlink file"):
        read_secret_key_file(str(tmp_path / "missing.key"))
    big_key = tmp_path / "big.key"
    big_key.write_text("k" * 20000, encoding="utf-8")
    big_key.chmod(0o600)
    with pytest.raises(ValueError, match="byte limit"):
        read_secret_key_file(str(big_key))

    # Concurrent file growth past max_bytes (simulated via fstat st_size=0)
    grown = tmp_path / "grown.txt"
    grown.write_bytes(b"x" * 64)
    real_fstat = os.fstat

    class _FakeStat:
        def __init__(self, orig: os.stat_result) -> None:
            self.st_mode = orig.st_mode
            self.st_size = 0

    monkeypatch.setattr(os, "fstat", lambda fd: _FakeStat(real_fstat(fd)))
    with pytest.raises(ValueError, match="byte limit"):
        read_regular_nofollow_bytes(grown, max_bytes=16)


def test_f1_02_fs_safe_callers_reject_fifo_and_oversized(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F1-02: Sidecars, external scanners, plan, drift, DR report, bootstrap route via _fs_safe."""
    fifo = tmp_path / "p.fifo"
    os.mkfifo(fifo)
    topo = _write_topo(tmp_path / "t.json", stateful=False, require_qa=False)

    # Oversized sidecar rejected
    art = tmp_path / "art.json"
    art.write_bytes(b"{}")
    (tmp_path / "art.json.sha256").write_bytes(b"0" * (1024 * 1024 + 32))
    sidecar_err = verify_optional_sha256_sidecar(art, b"{}")
    assert sidecar_err is not None
    assert "Unreadable sidecar" in sidecar_err

    # External scanner missing & FIFO
    with pytest.raises(ValueError, match="not a regular file"):
        load_external_findings([tmp_path / "missing.sarif"])
    with pytest.raises(ValueError, match="regular non-symlink file"):
        load_external_findings([fifo])

    # Plan, drift, DR report reject FIFO without blocking
    with pytest.raises(PlanAnalysisError, match="regular non-symlink file"):
        analyze_plan(fifo)
    with pytest.raises(DriftAuditError, match="missing or symlink rejected"):
        audit_drift(topo, DriftOptions(observed_state_path=fifo))
    dr_res = verify_dr_restore(topo, DrVerifyOptions(report_path=fifo))
    assert dr_res["verdict"] == "UNVERIFIED"

    # Write mode 0600 atomic check & bootstrap ValueError -> BootstrapError wrap
    out = tmp_path / "sub" / "secret.json"
    write_regular_nofollow_text(out, "{}", mode=0o600)
    assert stat.S_IMODE(out.stat().st_mode) == 0o600

    def _boom(*_a: Any, **_kw: Any) -> None:
        raise ValueError("SEC-PATH-01 symlink race")

    monkeypatch.setattr("engine.bootstrap_ops.write_regular_nofollow_text", _boom)
    with pytest.raises(BootstrapError, match="SEC-PATH-01 symlink race"):
        bootstrap_workspace(
            tmp_path / "boot-race",
            BootstrapOptions(client="acme-r1", dry_run=False),
        )


# ---------------------------------------------------------------------------
# F1-03: STIG SEC-12 fail-closed attestation gate fields
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "mutated_fields",
    [
        {"blocking_reasons": False},
        {"blocking_reasons": 0},
        {"blocking_reasons": ""},
        {"blocking_reasons": {}},
        {"blocking_reasons": None},
        {"breaker_health": "BLOCKED"},
        {"breaker_health": True},
        {"breaker_health": {"blocked": "true"}},
        {"breaker_health": {"blocked": None}},
        {"breaker_health": {}},
        {"release_gate": "NO_GO"},
        {"release_gate": False},
        {"release_gate": None},
        {"release_gate": {}},
    ],
)
def test_f1_03_sealed_attestation_malformed_optional_fields_fail_closed(
    tmp_path: Path, mutated_fields: dict[str, Any]
) -> None:
    """F1-03: Sealed attestations with wrong-typed blocking_reasons/breaker_health/release_gate return NO_GO."""
    topo = _write_topo(tmp_path / "topo.json", stateful=False, require_qa=True)
    att = tmp_path / "att.json"
    att.write_text(json.dumps(_seal_att(mutated_fields)), encoding="utf-8")
    res = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=topo,
            target_app="acme-app",
            image_digest=REAL_DIG_A,
            attestation_path=att,
            hmac_key=HMAC_KEY,
        )
    )
    assert res["verdict"] == "NO_GO"


def test_f1_03_omitted_optional_attestation_keys_preserve_v1_compat(
    tmp_path: Path,
) -> None:
    """F1-03: When optional keys are absent, sealed v1 attestation still passes GO."""
    topo = _write_topo(tmp_path / "topo.json", stateful=False, require_qa=True)
    att = tmp_path / "att.json"
    att.write_text(json.dumps(_seal_att({})), encoding="utf-8")
    res = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=topo,
            target_app="acme-app",
            image_digest=REAL_DIG_A,
            attestation_path=att,
            hmac_key=HMAC_KEY,
        )
    )
    assert res["verdict"] == "GO"


# ---------------------------------------------------------------------------
# F1-04 + FA4-003: Bootstrap full matrix self-audit == [] & base-ops-11x image
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("forge", ["gitlab_ci", "github_actions"])
@pytest.mark.parametrize("ci_mode", ["standalone", "include"])
@pytest.mark.parametrize(
    "profile", ["gitlab_registry", "ghcr", "zot", "zero_registry_zstd"]
)
def test_f1_04_bootstrap_all_matrix_combinations_audit_clean(
    tmp_path: Path, forge: str, ci_mode: str, profile: str
) -> None:
    """F1-04 + FA4-003: Every (forge, ci_mode, profile) hydrates cleanly and passes audit_workspace == []."""
    dest = tmp_path / f"{forge}-{ci_mode}-{profile}"
    bootstrap_workspace(
        dest,
        BootstrapOptions(
            client="acme-r1",
            provider="ssh_existing",
            profile=profile,
            forge=forge,
            ci_mode=ci_mode,
            dry_run=False,
        ),
    )
    sarif = audit_workspace(dest)
    assert sarif["runs"][0]["results"] == []


def test_f1_04_fa4_003_github_include_inputs_and_gitlab_base_ops_image(
    tmp_path: Path,
) -> None:
    """F1-04 + FA4-003: GitHub include pins ops-11x-templates SHA-40 + inputs; GitLab standalone uses base-ops-11x."""
    gl_dir = tmp_path / "gl-std"
    bootstrap_workspace(
        gl_dir,
        BootstrapOptions(
            client="acme-r1",
            provider="ssh_existing",
            profile="gitlab_registry",
            forge="gitlab_ci",
            ci_mode="standalone",
            dry_run=False,
        ),
    )
    gl_yml = (gl_dir / ".gitlab-ci.yml").read_text(encoding="utf-8")
    assert BASE_OPS_IMG in gl_yml
    assert "base-bash-qa" not in gl_yml

    pve_zot = tmp_path / "pve-zot-inc"
    bootstrap_workspace(
        pve_zot,
        BootstrapOptions(
            client="acme-r1",
            provider="proxmox",
            profile="zot",
            forge="github_actions",
            ci_mode="include",
            dry_run=False,
        ),
    )
    wf_zot = (pve_zot / ".github/workflows/ops-11x-deploy.yml").read_text(
        encoding="utf-8"
    )
    assert (
        "tecno-consultores/ops-11x-templates/.github/workflows/profile-b-zot.yml@"
        in wf_zot
    )
    assert "deploy-ssh-forced-command.yml@" in wf_zot
    assert 'zot_registry_host: "registry.acme-r1.internal"' in wf_zot
    assert 'runs_on_mode: "lan_self_hosted"' in wf_zot
    assert 'lan_runner_label: "acme-r1-lan"' in wf_zot
    assert audit_workspace(pve_zot)["runs"][0]["results"] == []


# ---------------------------------------------------------------------------
# F1-05: Bifrost OPS-AI-003 non-sk cleartext & dangling budget_id / non-dict vkeys
# ---------------------------------------------------------------------------


def test_f1_05_bifrost_cleartext_key_values_and_budget_id_integrity() -> None:
    """F1-05: Non-sk cleartext in keys/virtual_keys, dangling budget_id, non-dict vkeys fail closed."""
    live_bp = REPO_ROOT / "blueprints/ai-gateway/bifrost-config.json"
    assert (
        audit_ai_config(
            live_bp,
            "blueprints/ai-gateway/bifrost-config.json",
            live_bp.read_text(encoding="utf-8"),
        )
        == []
    )

    plain_prov = json.dumps(
        {
            "providers": {
                "ollama": {"keys": [{"name": "local", "value": "plain-cleartext-key"}]}
            },
            "governance": {
                "budgets": [{"id": "b1", "max_limit": 100.0}],
                "virtual_keys": [{"name": "vk", "value": "env.VK", "budget_id": "b1"}],
            },
        }
    )
    assert any(
        h.rule_id == "OPS-AI-003"
        for h in audit_ai_config(Path("bifrost.json"), "bifrost.json", plain_prov)
    )

    plain_vk = json.dumps(
        {
            "providers": {"ollama": {"keys": [{"value": "env.OLLAMA_KEY"}]}},
            "governance": {
                "budgets": [{"id": "b1", "max_limit": 100.0}],
                "virtual_keys": [
                    {"name": "vk", "value": "plain-team-secret", "budget_id": "b1"}
                ],
            },
        }
    )
    assert any(
        h.rule_id == "OPS-AI-003"
        for h in audit_ai_config(Path("bifrost.json"), "bifrost.json", plain_vk)
    )

    dangling = {
        "governance": {
            "budgets": [{"id": "b1", "max_limit": 100.0}],
            "virtual_keys": [{"name": "vk", "budget_id": "missing-budget"}],
        }
    }
    assert len(check_virtual_key_budgets("bifrost.json", dangling)) == 1
    assert not has_valid_top_budget(
        {"governance": {"budgets": [{"id": " ", "max_limit": 50}]}}
    )
    assert (
        len(
            check_virtual_key_budgets(
                "bifrost.json", {"governance": {"virtual_keys": "bad"}}
            )
        )
        == 1
    )
    assert (
        len(
            check_virtual_key_budgets("bifrost.json", {"virtual_keys": {"not": "list"}})
        )
        == 1
    )


# ---------------------------------------------------------------------------
# F1-06 + AUD5-002: Runbook anti-replay, Dual-UX envelope, --observed-file
# ---------------------------------------------------------------------------


def test_f1_06_aud5_002_runbook_replay_guards_envelope_and_verify_cmd(
    tmp_path: Path,
) -> None:
    """F1-06 + AUD5-002: Rejects cross-env/provider/stateless replay; accepts Dual-UX gate envelope."""
    topo_prod = _write_topo(
        tmp_path / "prod.json",
        stateful=True,
        require_qa=False,
        environment="production",
        provider="ssh_existing",
    )
    base_go = {
        "verdict": "GO",
        "target_app": "acme-app",
        "environment": "production",
        "provider": "ssh_existing",
        "stateful": True,
        "image_digest": REAL_DIG_A,
        "rollback_digest": REAL_DIG_B,
    }
    for bad_verdict in (
        {**base_go, "environment": "staging"},
        {**base_go, "provider": "aws"},
        {**base_go, "stateful": False},
        {**base_go, "rollback_digest": None},
    ):
        with pytest.raises(RunbookBlockedError):
            generate_release_runbook(topo_prod, bad_verdict)

    # Dual-UX ops-11x gate envelope accepted when GO, rejected when NO_GO
    go_env = {
        "schema_version": "1.0.0",
        "command": "ops-11x gate",
        "status": "PASS",
        "exit_code": 0,
        "result": base_go,
    }
    bundle = generate_release_runbook(topo_prod, go_env)
    assert (
        "--observed-file /var/lib/ops-11x/observed-state.json"
        in (bundle["metadata"]["post_deploy_verify_cmd"])
    )
    nogo_env = {
        "schema_version": "1.0.0",
        "command": "ops-11x gate",
        "status": "FAIL",
        "exit_code": 1,
        "result": {**base_go, "verdict": "NO_GO", "blockers": ["B1"]},
    }
    with pytest.raises(RunbookBlockedError, match="B1"):
        generate_release_runbook(topo_prod, nogo_env)


# ---------------------------------------------------------------------------
# F1-07..F1-11 + AUD5-001: GitLab, Obs, SARIF, GitHub, ASCII int, CLI --output
# ---------------------------------------------------------------------------


def test_f1_07_f1_08_gitlab_and_obs_bypasses() -> None:
    """F1-07 & F1-08: GitLab local include bypass and POSIX //var/run bypass fail closed."""
    gl_local_only = (
        "include:\n"
        '  - local: ".gitlab/fake.yml"\n'
        "deploy_prod:\n"
        "  stage: deploy\n"
        "  extends: .ops11x_deploy_ssh_forced_command\n"
    )
    assert any(
        h.rule_id == "OPS-GL-004"
        for h in audit_gitlab_ci(".gitlab-ci.yml", gl_local_only)
    )

    obs_compose = (
        "services:\n"
        "  crowdsec:\n"
        f'    image: "crowdsecurity/crowdsec@sha256:{REAL_HEX_A}"\n'
        '    mem_limit: "256m"\n'
        "    volumes:\n"
        '      - "//var/run:/var/run:ro"\n'
    )
    obs_hits = audit_observability_compose(
        Path("docker-compose.obs.yml"), "docker-compose.obs.yml", obs_compose
    )
    assert any(h.rule_id == "OPS-OBS-001" for h in obs_hits)


def test_f1_09_sarif_dockerfile_and_inline_comment_bypasses() -> None:
    """F1-09: Self-alias FROM, synthetic FROM digest, and inline # comments on scope/loopback fail closed."""
    df_hits = scan_file_lines(
        "Dockerfile",
        f"FROM alpine:3.20 AS alpine\nFROM alpine@sha256:{'0' * 64}\n",
    )
    assert {h.rule_id for h in df_hits} == {
        "OPS-IMG-DOCKERFILE",
        "OPS-IMG-SYNTHETIC-DIGEST",
    }

    compose_bypass = (
        "services:\n"
        "  docker-socket-proxy:\n"
        "    volumes:\n"
        "      - /var/run/docker.sock:/var/run/docker.sock:ro\n"
        "  evil-app: # comment trying to hold proxy scope\n"
        "    volumes:\n"
        "      - /var/run/docker.sock:/var/run/docker.sock:ro\n"
        "    ports:\n"
        '      - "0.0.0.0:5432:5432" # not 127.0.0.1:5432\n'
        "      - 6379 # bare redis port\n"
    )
    c_rules = {h.rule_id for h in scan_file_lines("docker-compose.yml", compose_bypass)}
    assert {"OPS-SOC-001", "OPS-EXP-001"} <= c_rules


def test_f1_10_github_docker_digest_comments_and_env_block() -> None:
    """F1-10: docker:// requires real @sha256; trailing comments caught; safe env: passes OPS-GH-003."""
    safe_wf = (
        "name: safe\n"
        "on: [pull_request]\n"
        "permissions:\n"
        "  contents: read\n"
        "jobs:\n"
        "  review:\n"
        "    runs-on: ubuntu-24.04\n"
        "    steps:\n"
        f"      - uses: docker://alpine@sha256:{REAL_HEX_A}\n"
        "      - env:\n"
        "          PR_TITLE: ${{ github.event.pull_request.title }}\n"
        '        run: echo "$PR_TITLE"\n'
    )
    assert audit_github_workflow(".github/workflows/safe.yml", safe_wf) == []

    bad_wf = (
        "name: bad\n"
        "on: [pull_request]\n"
        "permissions: write-all # comment\n"
        "jobs:\n"
        "  deploy_prod: # comment\n"
        "    runs-on: ubuntu-latest # comment\n"
        "    steps:\n"
        f"      - uses: docker://alpine@sha256:{'a' * 64}\n"
        "      - env:\n"
        "          SAFE_T: ${{ github.event.pull_request.title }}\n"
        "        run: echo ${{ github.event.pull_request.title }}\n"
        "      - uses: ./local\n"
        "        with:\n"
        "          msg: ${{ github.event.comment.body }}\n"
    )
    hits = audit_github_workflow(".github/workflows/bad.yml", bad_wf)
    rids = [h.rule_id for h in hits]
    assert "OPS-GH-001" in rids
    assert "OPS-GH-002" in rids
    assert rids.count("OPS-GH-003") == 2
    assert rids.count("OPS-GH-004") == 2


def test_f1_11_ascii_digit_guards_prevent_valueerror_crashes() -> None:
    """F1-11: Malformed '--1000' and Unicode superscript digits never raise ValueError."""
    c_hits = check_container_security(
        "deploy.yaml",
        1,
        {
            "name": "app",
            "securityContext": {
                "runAsNonRoot": True,
                "runAsUser": "--1000",
                "runAsGroup": "\u00b2",
                "allowPrivilegeEscalation": False,
                "readOnlyRootFilesystem": True,
                "capabilities": {"drop": ["ALL"]},
                "seccompProfile": {"type": "RuntimeDefault"},
            },
        },
        {},
    )
    assert any("non-zero UID/GID" in h.message for h in c_hits)
    assert token_hits_port("\u00b2", OBS_PORTS) is False
    assert token_hits_port("\u00b2-\u00b3", OBS_PORTS) is False
    wildcard_host = "0.0.0.0"  # noqa: S104
    ok_u, errs_u = check_listening_ports(
        {
            "listening_ports": [
                f"{wildcard_host}:\u00b2",
                {"host": wildcard_host, "port": "\u00b2"},
            ]
        }
    )
    assert ok_u is False
    assert len(errs_u) == 2
    assert all("unparseable" in err for err in errs_u)


def test_aud5_001_cli_audit_output_flag_confined_0600(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """AUD5-001: ops-11x audit --output writes confined 0600 SARIF and rejects escapes/symlinks."""
    ws = tmp_path / "client-ops"
    bootstrap_workspace(ws, BootstrapOptions(client="acme-r1", dry_run=False))
    rel_out = ".agents/.cache/sarif/ops-11x.sarif"
    rc = cli_main(["audit", "--workspace", str(ws), "--output", rel_out, "--json"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert out["status"] == "PASS"
    out_file = ws / rel_out
    assert out_file.is_file()
    assert stat.S_IMODE(out_file.stat().st_mode) == 0o600
    assert json.loads(out_file.read_text(encoding="utf-8"))["version"] == "2.1.0"
    assert out["result"]["report_path"] == str(out_file)

    # --full + --output also writes file and emits full SARIF
    rc_full = cli_main(
        ["audit", "--workspace", str(ws), "--output", "full.sarif", "--full", "--json"]
    )
    full_env = json.loads(capsys.readouterr().out)
    assert rc_full == 0
    assert full_env["result"]["version"] == "2.1.0"
    assert (ws / "full.sarif").is_file()

    # Escaping --output rejected fail-closed with exit 2
    assert (
        cli_main(
            ["audit", "--workspace", str(ws), "--output", "../escape.sarif", "--json"]
        )
        == 2
    )
    assert "SEC-PATH-01" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# FA4-001..004, FA4-006..010, AUD5-003..004: Blueprint, CI & Contract Proofs
# ---------------------------------------------------------------------------


def test_fa4_001_002_004_github_and_gitlab_qa_gate_contracts(tmp_path: Path) -> None:
    """FA4-001/002/004: GitHub & GitLab QA gates pass canonical HMAC vars, --backup-verified, and execute fleet.lock check."""
    import hmac as _hmac
    import subprocess
    import sys
    import textwrap

    gh_gate = (
        REPO_ROOT / "blueprints/github-cd-workflows/ops-11x-qa-gate.yml"
    ).read_text(encoding="utf-8")
    assert (
        "QA11X_ATTESTATION_HMAC_KEY: ${{ secrets.OPS11X_ATTESTATION_HMAC_KEY }}"
        in gh_gate
    )
    assert "FLEET_SIGNING_KEY: ${{ secrets.OPS11X_FLEET_HMAC_KEY }}" in gh_gate
    assert "-e QA11X_ATTESTATION_HMAC_KEY" in gh_gate
    assert "-e FLEET_SIGNING_KEY" in gh_gate
    assert 'python3 -c "' not in gh_gate
    assert "validate_fleet_lock_data" in gh_gate
    assert "verify_fleet_lock_sidecars" in gh_gate
    assert '--dr-receipt "${OPS11X_DR_RECEIPT_PATH}" --backup-verified' in gh_gate

    # Real execution proof of extracted GitHub QA gate fallback Python script
    py_block = textwrap.dedent(
        gh_gate.split("python3 - <<'PY'\n", 1)[1].split("\n          PY\n", 1)[0]
    )
    att = tmp_path / "att.json"
    att_bytes = json.dumps(_seal_att({})).encode("utf-8")
    att.write_bytes(att_bytes)
    (tmp_path / "att.json.hmac").write_text(
        _hmac.new(HMAC_KEY.encode("utf-8"), att_bytes, hashlib.sha256).hexdigest()
        + "\n",
        encoding="utf-8",
    )
    fleet = tmp_path / "fleet.lock.json"
    fleet_bytes = json.dumps(
        {
            "schema_version": "1.0",
            "images": [
                {
                    "id": "app",
                    "repo": "ghcr.io/a/b",
                    "digest": REAL_DIG_A,
                    "certified": True,
                }
            ],
        }
    ).encode("utf-8")
    fleet.write_bytes(fleet_bytes)
    fleet_key = "fleet-hmac-secret-test-key"  # qa-secret-fixture-ok
    (tmp_path / "fleet.lock.json.hmac").write_text(
        _hmac.new(fleet_key.encode("utf-8"), fleet_bytes, hashlib.sha256).hexdigest()
        + "\n",
        encoding="utf-8",
    )
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "PYTHONPATH": str(REPO_ROOT),
        "QA11X_ATTESTATION_PATH": str(att),
        "QA11X_FLEET_LOCK_PATH": str(fleet),
        "OPS11X_REQUIRE_HMAC": "1",
        "QA11X_ATTESTATION_HMAC_KEY": HMAC_KEY,
        "FLEET_SIGNING_KEY": fleet_key,
    }
    ok_proc = subprocess.run(
        [sys.executable, "-c", py_block],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert ok_proc.returncode == 0, ok_proc.stderr
    assert "PASSED" in ok_proc.stdout

    fleet.write_bytes(fleet_bytes + b" ")
    bad_proc = subprocess.run(
        [sys.executable, "-c", py_block],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_proc.returncode == 1
    assert "BLOCKED" in bad_proc.stderr

    gl_gate = (
        REPO_ROOT / "blueprints/gitlab-cd-components/ops-11x-qa-gate.yml"
    ).read_text(encoding="utf-8")
    assert '--dr-receipt "${OPS11X_DR_RECEIPT_PATH}" --backup-verified' in gl_gate

    gl_ssh = (
        REPO_ROOT / "blueprints/gitlab-cd-components/deploy-ssh-forced-command.yml"
    ).read_text(encoding="utf-8")
    assert BASE_OPS_IMG in gl_ssh
    assert "base-bash-qa" not in gl_ssh


def test_fa4_006_007_008_and_aud5_003_ci_profile_c_rego_and_qa_compose() -> None:
    """FA4-006/007/008 & AUD5-003: PR CI Trivy/Py3.12, Profile C cold cache, Azure Rego fail-closed, QA services."""
    pr_yml = (REPO_ROOT / ".github/workflows/qa-11x-pr.yml").read_text(encoding="utf-8")
    assert "./scripts/auditar-infra.sh\n" in pr_yml
    assert "--static-only" not in pr_yml
    assert "--tmpfs /tmp:rw,noexec,nosuid,nodev,size=2g" in pr_yml
    assert "size=128m" not in pr_yml
    assert "pytest==8.3.5" in pr_yml
    assert "qa-payloads" in pr_yml
    assert "kubeconform:v0.7.0@sha256:" in pr_yml
    assert "blueprints/ --full --json" in pr_yml

    nightly_yml = (
        REPO_ROOT / ".github/workflows/qa-11x-mutation-nightly.yml"
    ).read_text(encoding="utf-8")
    assert "timeout-minutes: 90" in nightly_yml

    prof_c = (
        REPO_ROOT / "blueprints/gitlab-cd-components/profile-c-zero-registry-zstd.yml"
    ).read_text(encoding="utf-8")
    assert "[ -f .buildkit-cache/index.json ]" in prof_c
    assert "^[a-z0-9][a-z0-9-]{0,62}$" in prof_c

    rego = (
        REPO_ROOT / "blueprints/opentofu/policies/no_public_datastores.rego"
    ).read_text(encoding="utf-8")
    assert (
        'object.get(rc.change.after, "public_network_access_enabled", true) != false'
        in rego
    )

    compose_qa = (REPO_ROOT / "docker-compose.qa.yml").read_text(encoding="utf-8")
    assert "qa-trivy:" not in compose_qa
    assert "qa-kubeconform:" in compose_qa
    makefile = (REPO_ROOT / "Makefile").read_text(encoding="utf-8")
    for svc in (
        "qa-python",
        "qa-node",
        "qa-bash",
        "qa-ops-tools",
        "qa-helm",
        "qa-actionlint",
        "qa-host-syntax",
        "qa-kubeconform",
    ):
        assert svc in compose_qa
        assert svc in makefile

    v210_spec = (
        REPO_ROOT / "docs/specs/features/v210-audit-remediation-and-real-qa.spec.md"
    ).read_text(encoding="utf-8")
    assert "/home/sinfallas/" not in v210_spec


def test_fa4_010_ai_gateway_env_and_stdio_parity() -> None:
    """FA4-010: Every env.<VAR> in bifrost-config.json is declared in docker-compose.ai.yml and stdio has command."""
    ai_cfg = json.loads(
        (REPO_ROOT / "blueprints/ai-gateway/bifrost-config.json").read_text(
            encoding="utf-8"
        )
    )
    ai_compose = (REPO_ROOT / "blueprints/ai-gateway/docker-compose.ai.yml").read_text(
        encoding="utf-8"
    )
    env_refs = [
        str(k.get("value", "")).removeprefix("env.")
        for prov in ai_cfg["providers"].values()
        for k in prov.get("keys", [])
        if str(k.get("value", "")).startswith("env.")
    ]
    assert env_refs
    for var_name in env_refs:
        assert f"{var_name}:" in ai_compose
    stdio_clients = [
        c
        for c in ai_cfg["mcp"]["client_configs"]
        if c.get("connection_type") == "stdio"
    ]
    assert stdio_clients
    assert all(bool(c["stdio_config"]["command"]) for c in stdio_clients)
