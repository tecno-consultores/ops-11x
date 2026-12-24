#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-023 & REQ-024: Host-orchestrated offline trimodal lab + qa-11x-hub dogfooding.
# Enforces QA_MAX_CONCURRENT_CONTAINERS=1, internal: true Docker network, non-root, 0 docker.sock.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT_DIR
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
readonly REPO_ROOT
readonly QA_PYTHON_IMAGE="${QA_PYTHON_IMAGE:-sinfallas/base-python-uv:3.15@sha256:b7b2fe03853e3e26229d3f61bb0a92ccfae3251b450eb402cd5f9c57e0e530f7}"
export QA_MAX_CONCURRENT_CONTAINERS=1
export COMPOSE_PARALLEL_LIMIT=1

LAB_NET="ops11x-lab-internal-$$"
JSON_MODE=0

usage() {
  cat <<'EOF'
Usage: run-ops-lab.sh [--json] [--help]
Runs the host-orchestrated offline trimodal lab (9 scenarios + qa-11x-hub dogfooding)
on a Docker --internal network (non-root, --cap-drop=ALL, 0 docker.sock, 0 live mutations).

Exit codes (QA-CLI-DUAL-UX-01):
  0  PASS (all 9 trimodal lab scenarios verified)
  1  FAIL (lab assertion failed)
  2  CLI usage error (OPS-CLI-001; run with --help)
EOF
}

parse_args() {
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --json)
        JSON_MODE=1
        shift
        ;;
      --help | -h)
        usage
        exit 0
        ;;
      *)
        printf '{"schema_version":"1.0.0","command":"run-ops-lab.sh","status":"ERROR","exit_code":2,"diagnostic_code":"OPS-CLI-001","error":"Unknown argument: %s","remediation":"Run ./scripts/run-ops-lab.sh --help"}\n' "$1" >&2
        exit 2
        ;;
    esac
  done
}

cleanup() {
  docker network rm "${LAB_NET}" >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

main() {
  parse_args "$@"
  docker network create --driver bridge --internal "${LAB_NET}" >/dev/null

  docker run --rm -i --restart=no --init \
    --name "ops11x-lab-runner-$$" \
    --cpus=2 --memory=2g --pids-limit=256 \
    --cap-drop=ALL --security-opt=no-new-privileges:true \
    --network "${LAB_NET}" \
    -u "$(id -u):$(id -g)" \
    -e HOME=/tmp \
    -e PYTHONDONTWRITEBYTECODE=1 \
    -e PYTHONPATH=/app \
    -e QA_OFFLINE=1 \
    -e NO_COLOR=1 \
    -e OPS11X_LAB_JSON="${JSON_MODE}" \
    -v "${REPO_ROOT}:/app:ro" \
    -w /app \
    "${QA_PYTHON_IMAGE}" \
    python3 - <<'PY'
import hashlib
import hmac
import json
import shutil
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from engine.analyze_plan import analyze_plan
from engine.audit_drift import DriftOptions, audit_drift
from engine.audit_hardening import audit_workspace
from engine.bootstrap_ops import BootstrapOptions, bootstrap_workspace
from engine.deploy_gate import DeployGateRequest, evaluate_deploy_gate
from engine.dr_restore import DrVerifyOptions, verify_dr_restore
from engine.inspect_topology import inspect_workspace_topology
from engine.runbook_gen import RunbookBlockedError, generate_release_runbook

LAB = Path("/app/tests/lab")
DIGEST_VIRGIN = "sha256:9999999999999999999999999999999999999999999999999999999999999999"
DIGEST_NOMINAL = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
DIGEST_PREV = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
DIGEST_HUB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
LAB_HMAC_KEY = "FAKE_TEST_ONLY_OPS_LAB_HMAC_KEY"


def _signed_artifacts(src_dir: Path, tmp_root: Path, app_name: str) -> tuple[Path, Path, Path]:
    dest = tmp_root / f"signed-{app_name}"
    dest.mkdir(parents=True, exist_ok=True)
    att_dst = dest / "pr_verdict_attestation.json"
    fleet_dst = dest / "fleet.lock.json"
    att_bytes = (src_dir / ".agents/artifacts/pr_verdict_attestation.json").read_bytes()
    fleet_bytes = (src_dir / "dist/fleet.lock.json").read_bytes()
    att_dst.write_bytes(att_bytes)
    fleet_dst.write_bytes(fleet_bytes)
    att_mac = hmac.new(LAB_HMAC_KEY.encode("utf-8"), att_bytes, hashlib.sha256).hexdigest()
    fleet_mac = hmac.new(LAB_HMAC_KEY.encode("utf-8"), fleet_bytes, hashlib.sha256).hexdigest()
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
                "backup_sha256": hashlib.sha256(f"{app_name}-backup".encode()).hexdigest(),
                "verified_at_utc": datetime.now(tz=UTC).isoformat(),
            }
        ),
        encoding="utf-8",
    )
    return att_dst, fleet_dst, receipt

# 1. Virgin (REQ-023)
virgin_dir = LAB / "virgin"
v_info = inspect_workspace_topology(virgin_dir)
assert v_info["provider"] == "ssh_existing" and v_info["require_qa11x_verdict"] is False
v_sarif = audit_workspace(virgin_dir)
assert v_sarif["runs"][0]["results"] == []
v_gate = evaluate_deploy_gate(
    DeployGateRequest(
        topology_path=virgin_dir / "client-topology.yaml",
        target_app="virgin-web",
        image_digest=DIGEST_VIRGIN,
        rollback_digest=None,
    )
)
assert v_gate["verdict"] == "GO"
v_rb = generate_release_runbook(virgin_dir / "client-topology.yaml", v_gate)
assert v_rb["metadata"]["live_mutations_executed"] == 0

# 2. Nominal (REQ-023)
nom_dir = LAB / "nominal"
n_info = inspect_workspace_topology(nom_dir)
assert n_info["sops_configured"] is True and n_info["stateful"] is True
n_sarif = audit_workspace(nom_dir)
assert n_sarif["runs"][0]["results"] == []
with tempfile.TemporaryDirectory(prefix="ops11x-nominal-") as nom_tmp:
    n_att, n_fleet, n_receipt = _signed_artifacts(nom_dir, Path(nom_tmp), "nominal-app")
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
assert n_gate["verdict"] == "GO"
n_rb = generate_release_runbook(nom_dir / "client-topology.yaml", n_gate)
assert DIGEST_PREV in n_rb["markdown"]

# 3. Degraded fail-closed (REQ-023)
with tempfile.TemporaryDirectory(prefix="ops11x-degraded-") as tmp:
    deg = Path(tmp) / "degraded"
    shutil.copytree(LAB / "degraded", deg)
    (deg / ".env").write_text("API_KEY=fake-lab-degraded-secret-0001\n", encoding="utf-8")  # secret-scan-ignore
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
    assert expected.issubset(rule_ids), f"Missing rules: {expected - rule_ids}"
    d_sarif_json = json.dumps(d_sarif)
    for forbidden_leak in (
        "fake-lab-degraded-secret-0001",
        "insecure-cleartext-seed",
        "leaked.user@corp-test.io",
        "123-45-6789",
        "4532-0151-1283-0366",
        "example_placeholder",
    ):
        assert forbidden_leak not in d_sarif_json, f"SEC-06 leak detected: {forbidden_leak}"
    assert "REDACTED" not in d_sarif_json or "REDACTED_SEC06" in d_sarif_json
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
    assert d_gate["verdict"] == "NO_GO" and len(d_gate["blockers"]) >= 3
    try:
        generate_release_runbook(deg / "client-topology.yaml", d_gate)
        raise AssertionError("Expected RunbookBlockedError on NO_GO")
    except RunbookBlockedError:
        pass

    # C-01 adversarial fail-closed mutants (CERTIFIED_CLEAN, dirty worktree, tampered sha256,
    # uncertified fleet.lock, duplicate JSON keys, tampered .sha256/.hmac/.cosign.bundle)
    for mutant in (
        "pr_verdict_attestation.certified_clean.json",
        "pr_verdict_attestation.dirty_worktree.json",
        "pr_verdict_attestation.tampered_sha.json",
    ):
        m_gate = evaluate_deploy_gate(
            DeployGateRequest(
                topology_path=nom_dir / "client-topology.yaml",
                target_app="nominal-app",
                image_digest=DIGEST_NOMINAL,
                rollback_digest=DIGEST_PREV,
                attestation_path=deg / mutant,
                fleet_lock_path=nom_dir / "dist/fleet.lock.json",
            )
        )
        assert m_gate["verdict"] == "NO_GO", f"C-01 mutant failed open: {mutant}"

    u_gate = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=nom_dir / "client-topology.yaml",
            target_app="nominal-app",
            image_digest=DIGEST_NOMINAL,
            rollback_digest=DIGEST_PREV,
            attestation_path=nom_dir / ".agents/artifacts/pr_verdict_attestation.json",
            fleet_lock_path=deg / "fleet.lock.uncertified.json",
        )
    )
    assert u_gate["verdict"] == "NO_GO", "C-01 uncertified fleet.lock failed open"

    dup_att = deg / "dup_att.json"
    dup_att.write_text(
        '{"schema_version":1,"verdict":"BLOQUEADO","verdict":"APTO PARA MERGE"}',
        encoding="utf-8",
    )
    assert (
        evaluate_deploy_gate(
            DeployGateRequest(
                topology_path=nom_dir / "client-topology.yaml",
                target_app="nominal-app",
                image_digest=DIGEST_NOMINAL,
                rollback_digest=DIGEST_PREV,
                attestation_path=dup_att,
                fleet_lock_path=nom_dir / "dist/fleet.lock.json",
            )
        )["verdict"]
        == "NO_GO"
    )

    sidecar_dir = Path(tmp) / "c01-sidecars"
    sidecar_dir.mkdir()
    att_copy = sidecar_dir / "pr_verdict_attestation.json"
    att_copy.write_bytes((nom_dir / ".agents/artifacts/pr_verdict_attestation.json").read_bytes())
    fleet_copy = sidecar_dir / "fleet.lock.json"
    fleet_copy.write_bytes((nom_dir / "dist/fleet.lock.json").read_bytes())
    (sidecar_dir / "fleet.lock.json.sha256").write_text(f"{'0' * 64}  fleet.lock.json\n", encoding="utf-8")
    assert (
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
        == "NO_GO"
    )
    (sidecar_dir / "fleet.lock.json.sha256").unlink()
    (sidecar_dir / "pr_verdict_attestation.json.hmac").write_text(
        f"hmac-sha256:{'0' * 64}  pr_verdict_attestation.json\n", encoding="utf-8"
    )
    assert (
        evaluate_deploy_gate(
            DeployGateRequest(
                topology_path=nom_dir / "client-topology.yaml",
                target_app="nominal-app",
                image_digest=DIGEST_NOMINAL,
                rollback_digest=DIGEST_PREV,
                attestation_path=att_copy,
                fleet_lock_path=fleet_copy,
                hmac_key="lab-test-hmac",
            )
        )["verdict"]
        == "NO_GO"
    )
    (sidecar_dir / "pr_verdict_attestation.json.hmac").unlink()
    (sidecar_dir / "pr_verdict_attestation.json.cosign.bundle").write_text(
        '{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"}', encoding="utf-8"
    )
    assert (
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
        == "NO_GO"
    )

# 4. Dogfooding qa-11x-hub (REQ-024)
hub_dir = LAB / "dogfood-qa-11x-hub"
h_info = inspect_workspace_topology(hub_dir)
assert h_info["provider"] == "ssh_existing" and h_info["require_qa11x_verdict"] is True
assert h_info["qa11x_contracts"]["calm_models"] == ["architecture/qa-11x-hub.calm.json"]
h_sarif = audit_workspace(hub_dir)
blocking = [r for r in h_sarif["runs"][0]["results"] if r["level"] in ("error", "warning")]
assert blocking == [], f"Unexpected hub findings: {blocking}"
with tempfile.TemporaryDirectory(prefix="ops11x-hub-") as hub_tmp:
    h_att, h_fleet, h_receipt = _signed_artifacts(hub_dir, Path(hub_tmp), "qa-11x-hub")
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
assert h_gate["verdict"] == "GO"
h_rb = generate_release_runbook(hub_dir / "client-topology.yaml", h_gate)
assert h_rb["metadata"]["live_mutations_executed"] == 0
assert DIGEST_PREV in h_rb["metadata"]["rollback_command"]

# 5. Milestone 2 (v0.2.0): Proxmox + Zot, OpenTofu/Squawk blast radius, Bootstrap, DR, Drift (REQ-045)
pz_dir = LAB / "nominal-proxmox-zot"
pz_info = inspect_workspace_topology(pz_dir)
assert pz_info["provider"] == "proxmox" and pz_info["artifact_profile"] == "zot"

tf_blast = analyze_plan(LAB / "degraded/tfplan-destructive-db.json")
assert tf_blast["risk_level"] == "DESTRUCTIVE" and tf_blast["blocked"] is True

sq_blast = analyze_plan(LAB / "degraded/squawk-unsafe-migration.json")
assert sq_blast["risk_level"] == "DESTRUCTIVE" and sq_blast["blocked"] is True

drift_sarif = audit_drift(
    pz_dir / "client-topology.yaml",
    DriftOptions(observed_state_path=LAB / "degraded/observed-drift.json"),
)
drift_rules = {r["ruleId"] for r in drift_sarif["runs"][0]["results"]}
assert {"OPS-DRIFT-TLS", "OPS-DRIFT-HSTS", "OPS-DRIFT-TOFU", "OPS-DRIFT-ANSIBLE"}.issubset(drift_rules)

dr_unverified = verify_dr_restore(pz_dir / "client-topology.yaml", DrVerifyOptions())
assert dr_unverified["verdict"] == "UNVERIFIED"

with tempfile.TemporaryDirectory(prefix="ops11x-bootstrap-") as boot_tmp:
    boot_plan = bootstrap_workspace(
        Path(boot_tmp),
        BootstrapOptions(client="lab-boot", provider="proxmox", profile="zot", dry_run=True),
    )
    assert boot_plan["dry_run"] is True and not (Path(boot_tmp) / "client-topology.yaml").exists()

# 6. Milestone 3 (v0.3.0): Greenmask + observability-lite (< 1 GB RAM, 0 docker.sock, 0 PII) (REQ-057)
obs_dir = LAB / "nominal-observability-greenmask"
obs_info = inspect_workspace_topology(obs_dir)
assert obs_info["observability"]["ram_budget_mb"] == 928
assert obs_info["anonymization"]["engine"] == "greenmask"
assert obs_info["anonymization"]["target_environment"] == "staging"
obs_sarif = audit_workspace(obs_dir)
assert obs_sarif["runs"][0]["results"] == [], f"Unexpected M3 findings: {obs_sarif['runs'][0]['results']}"

# 7. Milestone 4 (v1.0.0): k8s-helm (restricted) + sovereign ai-gateway (Ollama/Bifrost) (REQ-070)
k8s_ai_dir = LAB / "nominal-k8s-ai-gateway"
k8s_ai_info = inspect_workspace_topology(k8s_ai_dir)
assert k8s_ai_info["kubernetes"]["pod_security_standard"] == "restricted"
assert k8s_ai_info["ai_gateway"]["gateway_engine"] == "bifrost"
k8s_ai_sarif = audit_workspace(k8s_ai_dir)
assert k8s_ai_sarif["runs"][0]["results"] == [], f"Unexpected M4 findings: {k8s_ai_sarif['runs'][0]['results']}"

# 8. AI Token Economy Gate (OPS-AI-TOKEN-ECON-01 / REQ-079): PASS <= 2 KB, massive FAIL <= 8 KB + truncated, 0 ANSI, docs budgets
import contextlib
import io
import os
from engine.cli import main as ops_cli_main

def _capture_cli(argv):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = ops_cli_main(argv)
    return rc, buf.getvalue()

rc_pass, pass_out = _capture_cli(["audit", "--workspace", str(LAB / "nominal"), "--json"])
assert rc_pass == 0, f"Expected PASS rc=0, got {rc_pass}"
assert "\x1b[" not in pass_out
assert len(pass_out.encode("utf-8")) <= 2048, f"PASS --json exceeded 2 KB: {len(pass_out.encode('utf-8'))}"

with tempfile.TemporaryDirectory(prefix="ops11x-tok-econ-") as tok_tmp:
    tok_dir = Path(tok_tmp)
    lines = ["services:"]
    for idx in range(25):
        lines.extend([f"  svc{idx}:", '    image: "nginx:latest"', "    privileged: true"])
    (tok_dir / "docker-compose.yml").write_text("\n".join(lines) + "\n", encoding="utf-8")
    rc_fail, fail_out = _capture_cli(["audit", "--workspace", str(tok_dir), "--json"])
    assert rc_fail == 1
    assert "\x1b[" not in fail_out
    assert len(fail_out.encode("utf-8")) <= 8192, f"FAIL --json exceeded 8 KB: {len(fail_out.encode('utf-8'))}"
    fail_json = json.loads(fail_out)
    assert fail_json["result"]["truncated"] is True
    assert fail_json["result"]["remaining"] > 0
    assert len(fail_json["result"]["findings"]) == 15
    assert (tok_dir / fail_json["result"]["report_path"]).is_file()

assert Path("/app/llms.txt").stat().st_size <= 4096
assert Path("/app/AGENTS.md").stat().st_size <= 8192

# 9. Wave 3 Simplified Hybrid Stack (REQ-100 / REQ-101): dual-forge bootstrap + read-only verify-deploy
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
    assert boot_out["provisioner"] == "mcp-proxmox-rest"
    assert (w3_dir / ".github/workflows/ops-11x-deploy.yml").is_file()
    assert not (w3_dir / "opentofu/backend-gitlab.tf").exists()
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
    assert rc_vd == 0, f"Expected verify-deploy PASS, got {rc_vd}: {vd_out}"
    assert len(vd_out.encode("utf-8")) <= 2048
    assert json.loads(vd_out)["result"]["verdict"] == "PASS"

if os.environ.get("OPS11X_LAB_JSON") == "1":
    print(
        json.dumps(
            {
                "schema_version": "1.0.0",
                "command": "run-ops-lab.sh",
                "status": "PASS",
                "exit_code": 0,
                "diagnostic_code": "OPS-LAB-000",
                "scenarios_passed": 9,
                "live_mutations": 0,
            },
            separators=(",", ":"),
            sort_keys=True,
        )
    )
else:
    print("✅ Trimodal offline lab (9 scenarios incl. Wave 3 verify-deploy & OPS-AI-TOKEN-ECON-01) + qa-11x-hub dogfooding PASSED (0 live mutations)")
PY
}

main "$@"
