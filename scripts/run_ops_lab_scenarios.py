#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-023, REQ-024, REQ-079, REQ-100, REQ-101, REQ-117: Offline trimodal lab & dogfooding scenarios."""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import io
import json
import os
import shutil
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from engine.analyze_plan import analyze_plan
from engine.audit_drift import DriftOptions, audit_drift
from engine.audit_hardening import audit_workspace
from engine.bootstrap_ops import BootstrapOptions, bootstrap_workspace
from engine.cli import main as ops_cli_main
from engine.deploy_gate import DeployGateRequest, evaluate_deploy_gate
from engine.dr_restore import DrVerifyOptions, verify_dr_restore
from engine.inspect_topology import inspect_workspace_topology
from engine.runbook_gen import RunbookBlockedError, generate_release_runbook

LAB = Path("/app/tests/lab")
DIGEST_VIRGIN = "sha256:" + "9" * 64
DIGEST_NOMINAL = "sha256:" + "a" * 64
DIGEST_PREV = "sha256:" + "c" * 64
DIGEST_HUB = "sha256:" + "b" * 64
LAB_HMAC_KEY = "FAKE_TEST_ONLY_OPS_LAB_HMAC_KEY"  # secret-scan-ignore


def _require(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def _signed_artifacts(
    src_dir: Path, tmp_root: Path, app_name: str
) -> tuple[Path, Path, Path]:
    dest = tmp_root / f"signed-{app_name}"
    dest.mkdir(parents=True, exist_ok=True)
    att_dst = dest / "pr_verdict_attestation.json"
    fleet_dst = dest / "fleet.lock.json"
    att_bytes = (src_dir / ".agents/artifacts/pr_verdict_attestation.json").read_bytes()
    fleet_bytes = (src_dir / "dist/fleet.lock.json").read_bytes()
    att_dst.write_bytes(att_bytes)
    fleet_dst.write_bytes(fleet_bytes)
    att_mac = hmac.new(
        LAB_HMAC_KEY.encode("utf-8"), att_bytes, hashlib.sha256
    ).hexdigest()
    fleet_mac = hmac.new(
        LAB_HMAC_KEY.encode("utf-8"), fleet_bytes, hashlib.sha256
    ).hexdigest()
    (dest / "pr_verdict_attestation.json.hmac").write_text(
        f"hmac-sha256:{att_mac}  pr_verdict_attestation.json\n", encoding="utf-8"
    )
    (dest / "fleet.lock.json.hmac").write_text(
        f"hmac-sha256:{fleet_mac}  fleet.lock.json\n", encoding="utf-8"
    )
    receipt = dest / "dr_restore_report.json"
    receipt.write_text(
        json.dumps(
            {
                "status": "PASSED",
                "backup_sha256": hashlib.sha256(
                    f"{app_name}-backup".encode()
                ).hexdigest(),
                "verified_at_utc": datetime.now(tz=UTC).isoformat(),
            }
        ),
        encoding="utf-8",
    )
    return att_dst, fleet_dst, receipt


def _capture_cli(argv: list[str]) -> tuple[int, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = ops_cli_main(argv)
    return rc, buf.getvalue()


def _scenario_virgin_and_nominal() -> int:
    virgin_dir = LAB / "virgin"
    v_info = inspect_workspace_topology(virgin_dir)
    _require(
        v_info["provider"] == "ssh_existing"
        and v_info["require_qa11x_verdict"] is False,
        "Virgin topology mismatch",
    )
    _require(audit_workspace(virgin_dir)["runs"][0]["results"] == [], "Virgin audit")
    v_gate = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=virgin_dir / "client-topology.yaml",
            target_app="virgin-web",
            image_digest=DIGEST_VIRGIN,
            rollback_digest=None,
        )
    )
    _require(v_gate["verdict"] == "GO", "Virgin gate expected GO")
    v_rb = generate_release_runbook(virgin_dir / "client-topology.yaml", v_gate)
    _require(v_rb["metadata"]["live_mutations_executed"] == 0, "Virgin mutations != 0")

    nom_dir = LAB / "nominal"
    n_info = inspect_workspace_topology(nom_dir)
    _require(
        n_info["sops_configured"] is True and n_info["stateful"] is True,
        "Nominal topology mismatch",
    )
    _require(audit_workspace(nom_dir)["runs"][0]["results"] == [], "Nominal audit")
    with tempfile.TemporaryDirectory(prefix="ops11x-nominal-") as nom_tmp:
        n_att, n_fleet, n_receipt = _signed_artifacts(
            nom_dir, Path(nom_tmp), "nominal-app"
        )
        n_gate = evaluate_deploy_gate(
            DeployGateRequest(
                topology_path=nom_dir / "client-topology.yaml",
                target_app="nominal-app",
                image_digest=DIGEST_NOMINAL,
                rollback_digest=DIGEST_PREV,
                attestation_path=n_att,
                fleet_lock_path=n_fleet,
                backup_verified=True,
                dr_receipt_path=n_receipt,
                hmac_key=LAB_HMAC_KEY,
            )
        )
    _require(n_gate["verdict"] == "GO", "Nominal gate expected GO")
    n_rb = generate_release_runbook(nom_dir / "client-topology.yaml", n_gate)
    _require(DIGEST_PREV in n_rb["markdown"], "Rollback digest missing in runbook")
    return 2


def _check_degraded_sarif(deg: Path) -> None:
    d_sarif = audit_workspace(
        deg, external_sarif_paths=[deg / "gitleaks-redacted.json"]
    )
    rule_ids = {r["ruleId"] for r in d_sarif["runs"][0]["results"]}
    expected = {
        "OPS-SEC-001",
        "OPS-IMG-001",
        "OPS-EXP-001",
        "OPS-CNT-001",
        "OPS-CNT-002",
        "OPS-SOC-001",
        "OPS-CI-001",
        "OPS-GL-001",
        "OPS-GL-002",
        "OPS-GL-003",
        "OPS-GL-004",
        "OPS-PII-001",
        "OPS-PII-002",
        "OPS-OBS-001",
        "OPS-OBS-002",
        "OPS-OBS-003",
        "OPS-K8S-001",
        "OPS-K8S-002",
        "OPS-K8S-003",
        "OPS-AI-001",
        "OPS-AI-002",
        "OPS-AI-003",
        "GITLEAKS-generic-api-key",
    }
    _require(expected.issubset(rule_ids), f"Missing rules: {expected - rule_ids}")
    d_sarif_json = json.dumps(d_sarif)
    for forbidden in (
        "fake-lab-degraded-secret-0001",
        "insecure-cleartext-seed",
        "leaked.user@corp-test.io",
        "123-45-6789",
        "4532-0151-1283-0366",
        "example_placeholder",
    ):
        _require(forbidden not in d_sarif_json, f"SEC-06 leak detected: {forbidden}")


def _check_c01_mutants(deg: Path, nom_dir: Path, tmp_dir: Path) -> None:
    for mutant in (
        "pr_verdict_attestation.certified_clean.json",
        "pr_verdict_attestation.dirty_worktree.json",
        "pr_verdict_attestation.tampered_sha.json",
    ):
        res = evaluate_deploy_gate(
            DeployGateRequest(
                topology_path=nom_dir / "client-topology.yaml",
                target_app="nominal-app",
                image_digest=DIGEST_NOMINAL,
                rollback_digest=DIGEST_PREV,
                attestation_path=deg / mutant,
                fleet_lock_path=nom_dir / "dist/fleet.lock.json",
            )
        )
        _require(res["verdict"] == "NO_GO", f"C-01 mutant failed open: {mutant}")

    sidecar_dir = tmp_dir / "c01-sidecars"
    sidecar_dir.mkdir()
    att_copy = sidecar_dir / "pr_verdict_attestation.json"
    att_copy.write_bytes(
        (nom_dir / ".agents/artifacts/pr_verdict_attestation.json").read_bytes()
    )
    fleet_copy = sidecar_dir / "fleet.lock.json"
    fleet_copy.write_bytes((nom_dir / "dist/fleet.lock.json").read_bytes())
    (sidecar_dir / "fleet.lock.json.sha256").write_text(
        f"{'0' * 64}  fleet.lock.json\n", encoding="utf-8"
    )
    _require(
        evaluate_deploy_gate(
            DeployGateRequest(
                topology_path=nom_dir / "client-topology.yaml",
                target_app="nominal-app",
                image_digest=DIGEST_NOMINAL,
                rollback_digest=DIGEST_PREV,
                attestation_path=att_copy,
                fleet_lock_path=fleet_copy,
            )
        )["verdict"]
        == "NO_GO",
        "Tampered fleet.lock.json.sha256 must fail closed",
    )


def _scenario_degraded() -> int:
    nom_dir = LAB / "nominal"
    with tempfile.TemporaryDirectory(prefix="ops11x-degraded-") as tmp:
        tmp_dir = Path(tmp)
        deg = tmp_dir / "degraded"
        shutil.copytree(LAB / "degraded", deg)
        (deg / ".env").write_text(
            "API_KEY=fake-lab-degraded-secret-0001\n",  # secret-scan-ignore
            encoding="utf-8",
        )
        _check_degraded_sarif(deg)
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
        _require(
            d_gate["verdict"] == "NO_GO" and len(d_gate["blockers"]) >= 3,
            "Degraded gate must be NO_GO with >=3 blockers",
        )
        blocked = False
        try:
            generate_release_runbook(deg / "client-topology.yaml", d_gate)
        except RunbookBlockedError:
            blocked = True
        _require(blocked, "Expected RunbookBlockedError on NO_GO")
        _check_c01_mutants(deg, nom_dir, tmp_dir)
    return 1


def _scenario_dogfood_hub() -> int:
    hub_dir = LAB / "dogfood-qa-11x-hub"
    h_info = inspect_workspace_topology(hub_dir)
    _require(h_info["provider"] == "ssh_existing", "Hub provider mismatch")
    _require(h_info["require_qa11x_verdict"] is True, "Hub QA verdict mismatch")
    h_sarif = audit_workspace(hub_dir)
    blocking = [
        r for r in h_sarif["runs"][0]["results"] if r["level"] in ("error", "warning")
    ]
    _require(blocking == [], f"Unexpected hub findings: {blocking}")
    with tempfile.TemporaryDirectory(prefix="ops11x-hub-") as hub_tmp:
        h_att, h_fleet, h_receipt = _signed_artifacts(
            hub_dir, Path(hub_tmp), "qa-11x-hub"
        )
        h_gate = evaluate_deploy_gate(
            DeployGateRequest(
                topology_path=hub_dir / "client-topology.yaml",
                target_app="qa-11x-hub",
                image_digest=DIGEST_HUB,
                rollback_digest=DIGEST_PREV,
                attestation_path=h_att,
                fleet_lock_path=h_fleet,
                backup_verified=True,
                dr_receipt_path=h_receipt,
                hmac_key=LAB_HMAC_KEY,
            )
        )
    _require(h_gate["verdict"] == "GO", "Hub gate expected GO")
    h_rb = generate_release_runbook(hub_dir / "client-topology.yaml", h_gate)
    _require(
        DIGEST_PREV in h_rb["metadata"]["rollback_command"],
        "Hub rollback command missing digest",
    )
    return 1


def _scenario_proxmox_and_milestones() -> int:
    pz_dir = LAB / "nominal-proxmox-zot"
    pz_info = inspect_workspace_topology(pz_dir)
    _require(pz_info["provider"] == "proxmox", "Proxmox provider mismatch")
    _require(pz_info["artifact_profile"] == "zot", "Zot profile mismatch")
    _require(
        analyze_plan(LAB / "degraded/tfplan-destructive-db.json")["blocked"] is True,
        "Destructive tfplan must block",
    )
    _require(
        analyze_plan(LAB / "degraded/squawk-unsafe-migration.json")["blocked"] is True,
        "Destructive squawk must block",
    )
    drift_sarif = audit_drift(
        pz_dir / "client-topology.yaml",
        DriftOptions(observed_state_path=LAB / "degraded/observed-drift.json"),
    )
    drift_rules = {r["ruleId"] for r in drift_sarif["runs"][0]["results"]}
    _require(
        {"OPS-DRIFT-TLS", "OPS-DRIFT-HSTS", "OPS-DRIFT-TOFU"}.issubset(drift_rules),
        f"Drift rules missing: {drift_rules}",
    )
    _require(
        verify_dr_restore(pz_dir / "client-topology.yaml", DrVerifyOptions())["verdict"]
        == "UNVERIFIED",
        "Missing DR report must be UNVERIFIED",
    )
    _require(
        audit_workspace(LAB / "nominal-observability-greenmask")["runs"][0]["results"]
        == [],
        "Observability+Greenmask must audit clean",
    )
    _require(
        audit_workspace(LAB / "nominal-k8s-ai-gateway")["runs"][0]["results"] == [],
        "K8s+AI Gateway must audit clean",
    )
    return 3


def _scenario_nominal_v20_github() -> int:
    gh_dir = LAB / "nominal-v20-github"
    gh_info = inspect_workspace_topology(gh_dir)
    _require(
        gh_info["schema_version"] == "2.0"
        and gh_info["artifact_profile"] == "ghcr"
        and gh_info["stateful"] is True,
        "nominal-v20-github topology mismatch",
    )
    _require(
        audit_workspace(gh_dir)["runs"][0]["results"] == [],
        "nominal-v20-github must audit clean",
    )
    with tempfile.TemporaryDirectory(prefix="ops11x-gh20-") as gh_tmp:
        receipt = Path(gh_tmp) / "dr_restore_report.json"
        receipt.write_text(
            json.dumps(
                {
                    "status": "PASSED",
                    "backup_sha256": hashlib.sha256(b"acme-v20-gh-backup").hexdigest(),
                    "verified_at_utc": datetime.now(tz=UTC).isoformat(),
                }
            ),
            encoding="utf-8",
        )
        gh_gate = evaluate_deploy_gate(
            DeployGateRequest(
                topology_path=gh_dir / "client-topology.yaml",
                target_app="acme-v20-gh",
                image_digest=DIGEST_NOMINAL,
                rollback_digest=DIGEST_PREV,
                backup_verified=True,
                dr_receipt_path=receipt,
            )
        )
    _require(gh_gate["verdict"] == "GO", "nominal-v20-github gate expected GO")
    gh_rb = generate_release_runbook(gh_dir / "client-topology.yaml", gh_gate)
    _require(
        gh_rb["metadata"]["trigger_mode"] == "ssh_forced_command"
        and "--observed-file" in gh_rb["metadata"]["post_deploy_verify_cmd"],
        "nominal-v20-github runbook mismatch",
    )
    return 1


def _scenario_token_economy() -> int:
    """OPS-AI-TOKEN-ECON-01 (<= 2048 PASS, <= 8192 FAIL truncated)."""
    rc_pass, pass_out = _capture_cli(
        ["audit", "--workspace", str(LAB / "nominal"), "--json"]
    )
    _require(rc_pass == 0, "PASS audit CLI failed")
    _require("\x1b[" not in pass_out, "Unexpected ANSI escape")
    _require(len(pass_out.encode("utf-8")) <= 2048, "PASS --json exceeded 2048 bytes")

    with tempfile.TemporaryDirectory(prefix="ops11x-tok-econ-") as tok_tmp:
        tok_dir = Path(tok_tmp)
        lines = ["services:"]
        for idx in range(25):
            lines.extend(
                [f"  svc{idx}:", '    image: "nginx:latest"', "    privileged: true"]
            )
        (tok_dir / "docker-compose.yml").write_text(
            "\n".join(lines) + "\n", encoding="utf-8"
        )
        rc_fail, fail_out = _capture_cli(
            ["audit", "--workspace", str(tok_dir), "--json"]
        )
        _require(rc_fail == 1, "Massive FAIL expected exit 1")
        _require(len(fail_out.encode("utf-8")) <= 8192, "FAIL > 8192 bytes")
        fail_json = json.loads(fail_out)
        _require(fail_json["result"]["truncated"] is True, "Expected truncated FAIL")
        _require(fail_json["result"]["remaining"] > 0, "Expected remaining > 0")

    _require(Path("/app/llms.txt").stat().st_size <= 4096, "llms.txt > 4096")
    _require(Path("/app/AGENTS.md").stat().st_size <= 8192, "AGENTS.md > 8192")
    return 1


def _scenario_wave3_verify() -> int:
    """Wave 3 verify-deploy offline lab scenario."""
    with tempfile.TemporaryDirectory(prefix="ops11x-wave3-") as w3_tmp:
        w3_dir = Path(w3_tmp) / "acme-lan"
        boot_out = bootstrap_workspace(
            w3_dir,
            BootstrapOptions(
                client="acme-lan",
                provider="proxmox",
                profile="ghcr",
                forge="github_actions",
                ci_mode="standalone",
                dry_run=False,
            ),
        )
        _require(boot_out["provisioner"] == "mcp-proxmox-rest", "Proxmox provisioner")
        obs_file = w3_dir / "observed.json"
        obs_file.write_text(
            json.dumps(
                {
                    "containers": [
                        {
                            "name": "acme-lan-app",
                            "status": "running",
                            "health": "healthy",
                            "restart_count": 0,
                            "image_digest": DIGEST_NOMINAL,
                        }
                    ],
                    "rollback_digest": DIGEST_PREV,
                    "http": {
                        "status_code": 200,
                        "tls_version": "TLSv1.3",
                        "cert_days_remaining": 30,
                        "headers": {
                            "Strict-Transport-Security": "max-age=63072000",
                            "X-Content-Type-Options": "nosniff",
                            "X-Frame-Options": "DENY",
                        },
                    },
                    "listening_ports": [{"host": "127.0.0.1", "port": 5432}],
                    "backup_evidence": {
                        "pbs_backup_coverage": {"covered": True, "status": "COVERED"}
                    },
                }
            ),
            encoding="utf-8",
        )
        rc_vd, vd_out = _capture_cli(
            [
                "verify-deploy",
                "--topology",
                str(w3_dir / "client-topology.yaml"),
                "--app",
                "acme-lan",
                "--expected-digest",
                DIGEST_NOMINAL,
                "--observed-file",
                str(obs_file),
                "--json",
            ]
        )
        _require(
            rc_vd == 0 and len(vd_out.encode("utf-8")) <= 2048, "verify-deploy FAIL"
        )
        _require(json.loads(vd_out)["result"]["verdict"] == "PASS", "verdict != PASS")
    return 1


def main() -> int:
    """Execute all offline trimodal lab scenarios dynamically and emit Dual-UX output."""
    runners = (
        _scenario_virgin_and_nominal,
        _scenario_degraded,
        _scenario_dogfood_hub,
        _scenario_proxmox_and_milestones,
        _scenario_nominal_v20_github,
        _scenario_token_economy,
        _scenario_wave3_verify,
    )
    scenarios_passed = sum(runner() for runner in runners)
    if os.environ.get("OPS11X_LAB_JSON") == "1":
        print(
            json.dumps(
                {
                    "schema_version": "1.0.0",
                    "command": "run-ops-lab.sh",
                    "status": "PASS",
                    "exit_code": 0,
                    "diagnostic_code": "OPS-LAB-000",
                    "scenarios_passed": scenarios_passed,
                    "live_mutations": 0,
                },
                separators=(",", ":"),
                sort_keys=True,
            )
        )
    else:
        print(
            f"✅ Trimodal offline lab ({scenarios_passed} scenarios incl. nominal-v20-github, Wave 3 verify-deploy & OPS-AI-TOKEN-ECON-01) + qa-11x-hub dogfooding PASSED (0 live mutations)"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
