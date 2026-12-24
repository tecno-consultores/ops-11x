# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-026, REQ-033..REQ-037, REQ-043: Comprehensive unit & branch tests for Milestone 2 engine modules."""

from __future__ import annotations

import json
import socket
import ssl
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from engine._deploy_crypto import compute_attestation_sha256
from engine._gitlab_rules import audit_gitlab_ci
from engine.analyze_plan import PlanAnalysisError, analyze_plan
from engine.analyze_plan import main as analyze_main
from engine.audit_drift import (
    DriftAuditError,
    DriftOptions,
    audit_drift,
    validate_safe_ro_url,
)
from engine.audit_drift import main as drift_main
from engine.audit_hardening import audit_workspace
from engine.bootstrap_ops import BootstrapError, BootstrapOptions, bootstrap_workspace
from engine.bootstrap_ops import main as bootstrap_main
from engine.deploy_gate import DeployGateRequest, evaluate_deploy_gate
from engine.dr_restore import DrVerifyOptions, verify_dr_restore
from engine.dr_restore import main as dr_main

HEX64_A = "a" * 64
HEX64_B = "b" * 64
DIGEST_A = f"sha256:{HEX64_A}"
DIGEST_B = f"sha256:{HEX64_B}"

VALID_TOPO_YAML = """
schema_version: "1.0"
client: "acme-m2"
environment: "production"
provider: "proxmox"
topology_mode: "separated"
artifact_delivery:
  profile: "zot"
  registry_host: "zot.acme.internal"
  require_qa11x_verdict: true
proxy:
  engine: "traefik"
  tls_mode: "internal"
  traefik_provider_mode: "file_provider"
  oshp_headers: true
backup:
  engine: "restic"
  target: "sftp://nas.internal/backups/acme-m2"
  verify_restore_cron: "0 4 * * 0"
  logical_dump: "pg_dump"
  sops_encrypted: true
nodes:
  - name: "app-prod-01"
    address: "10.30.0.10"
    ssh_user: "ops-deploy"
    ssh_port: 22
    stateful: true
    roles: ["target_host", "traefik", "postgres17"]
    spec:
      cpu: 8
      ram_mb: 16384
      disk_gb: 200
      vlan: 30
"""


def _write_topo(tmp_path: Path, name: str = "client-topology.yaml") -> Path:
    path = tmp_path / name
    path.write_text(VALID_TOPO_YAML, encoding="utf-8")
    return path


def test_req_026_deploy_gate_accepts_waves4_5_additive_attestation_fields(
    tmp_path: Path,
) -> None:
    """REQ-026: deploy_gate preserves compatibility with QA-11X Waves 4-5 additive fields."""
    topo = _write_topo(tmp_path)
    att = tmp_path / "pr_verdict_attestation.json"
    payload: dict[str, Any] = {
        "schema_version": 1,
        "verdict": "APTO PARA MERGE",
        "worktree_clean": True,
        "manifest_sha256": None,
        "blocking_reasons": [],
        "mutation_msi_pct": 87.5,
        "mutation_mode": "incremental",
        "cosign_signature": {"tlog_upload": False, "verified": True},
    }
    from datetime import UTC, datetime

    from engine._deploy_crypto import compute_attestation_hmac

    hmac_key = "m2-unit-test-hmac-key-0123456789abcdef"  # qa-secret-fixture-ok
    payload["attestation_sha256"] = compute_attestation_sha256(payload)
    payload["hmac_sha256"] = compute_attestation_hmac(payload, hmac_key)
    att.write_text(json.dumps(payload), encoding="utf-8")
    dr_receipt = tmp_path / "dr_restore_report.json"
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
            topology_path=topo,
            target_app="acme-api",
            image_digest=DIGEST_A,
            rollback_digest=DIGEST_B,
            attestation_path=att,
            backup_verified=True,
            dr_receipt_path=dr_receipt,
            hmac_key=hmac_key,
        )
    )
    assert verdict["verdict"] == "GO"


def test_req_043_gitleaks_redacted_ingestion_and_ops_gl_rules(tmp_path: Path) -> None:
    """REQ-043: Ingests Gitleaks MIT JSON stripping raw Secret/Match and enforces OPS-GL-001..004."""
    ci_bad = tmp_path / ".gitlab-ci.yml"
    ci_bad.write_text(
        """
include:
  - project: "random-group/templates"
    ref: "main"
    file: "deploy.yml"
  - remote: "https://untrusted.example/ci.yml"
  - "plain-string-include.yml"

build_bad:
  stage: build
  executor: shell
  tags:
    - target_host
  script:
    - echo "unsafe"

deploy_prod:
  stage: deploy
  script:
    - echo "$SEMAPHORE_API_TOKEN"
""",
        encoding="utf-8",
    )
    gitleaks = tmp_path / "gitleaks.json"
    raw_secret_val = "fake_gitleaks_raw_value_must_not_appear_9911"
    gitleaks.write_text(
        json.dumps(
            [
                {
                    "RuleID": "gitlab-pat",
                    "Description": "GitLab Personal Access Token",
                    "File": "ops/vars.yml",
                    "StartLine": 7,
                    "Secret": raw_secret_val,
                    "Match": f"token={raw_secret_val}",
                    "Fingerprint": "ops/vars.yml:gitlab-pat:7",
                }
            ]
        ),
        encoding="utf-8",
    )
    sarif = audit_workspace(tmp_path, [gitleaks])
    rules = {r["ruleId"] for r in sarif["runs"][0]["results"]}
    assert {
        "OPS-GL-001",
        "OPS-GL-002",
        "OPS-GL-003",
        "OPS-GL-004",
        "GITLEAKS-gitlab-pat",
    }.issubset(rules)
    assert raw_secret_val not in json.dumps(sarif)

    # Clean GitLab CI passes OPS-GL-* with zero findings
    clean_ci = """
include:
  - project: "ops-11x-templates/cd-components"
    ref: "v0.2.0"
    file: "deploy-semaphore-manual.yml"
  - local: ".gitlab/extra.yml"

.hidden_template:
  stage: deploy
  script:
    - echo "template"

deploy_prod_safe:
  stage: deploy
  tags:
    - ops-11x-docker-runner
  rules:
    - if: '$CI_COMMIT_REF_PROTECTED == "true"'
      when: manual
  script:
    - echo "$SEMAPHORE_API_TOKEN"
"""
    assert audit_gitlab_ci(".gitlab-ci.yml", clean_ci) == []
    # Exotic anchors/tabs trigger fail-closed fallback (never silent 0 findings!)
    fallback_hits = audit_gitlab_ci(
        ".gitlab-ci.yml", "deploy_prod:\n\tscript: $SEMAPHORE_API_TOKEN\n"
    )
    assert {"OPS-GL-001", "OPS-GL-003", "OPS-GL-004"}.issubset(
        {h.rule_id for h in fallback_hits}
    )

    # Adversarial bypass regressions (#2, #3): block scalar `- |`, !reference, fake group, false guard, mixed rules, default tags
    adversarial_ci = """
include:
  - project: "attacker/fake-ops-11x-templates"
    ref: "v1.0.0"
    file: "evil.yml"

default:
  tags:
    - target_host

deploy_prod_sneaky:
  stage: deploy
  rules:
    - if: '$CI_COMMIT_REF_PROTECTED == "false"'
      when: always
    - if: '$CI_PIPELINE_SOURCE == "web"'
      when: manual
  before_script:
    - !reference [.shared, before_script]
  script:
    - |
      echo "deploying with $SEMAPHORE_API_TOKEN"
"""
    adv_rules = {
        h.rule_id for h in audit_gitlab_ci("app.gitlab-ci.yaml", adversarial_ci)
    }
    assert {"OPS-GL-001", "OPS-GL-002", "OPS-GL-003", "OPS-GL-004"}.issubset(adv_rules)


def test_req_034_analyze_plan_opentofu_ansible_compose_and_squawk(
    tmp_path: Path,
) -> None:
    """REQ-034: Classifies OpenTofu/Ansible/Compose/Squawk plans and blocks destructive DB changes."""
    tf_plan = tmp_path / "tfplan.json"
    tf_plan.write_text(
        json.dumps(
            {
                "resource_changes": [
                    "ignored",
                    {"address": "no_actions", "type": "x", "change": {}},
                    {
                        "address": "aws_db_instance.prod_pg",
                        "type": "aws_db_instance",
                        "change": {"actions": ["delete"]},
                    },
                    {
                        "address": "proxmox_virtual_environment_vm.stateful_db",
                        "type": "proxmox_virtual_environment_vm",
                        "change": {"actions": ["delete", "create"]},
                    },
                    {
                        "address": "aws_instance.stateless_web",
                        "type": "aws_instance",
                        "change": {"actions": ["delete"]},
                    },
                    {
                        "address": "aws_security_group.web",
                        "type": "aws_security_group",
                        "change": {"actions": ["create"]},
                    },
                    {
                        "address": "aws_route.app",
                        "type": "aws_route",
                        "change": {"actions": ["update"]},
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    res = analyze_plan(tf_plan)
    assert res["risk_level"] == "DESTRUCTIVE"
    assert res["blocked"] is True
    assert len(res["destructive_targets"]) == 2
    assert analyze_main(["--plan", str(tf_plan)]) == 2
    assert analyze_main(["--plan", str(tf_plan), "--backup-override-verified"]) == 0

    # Low / Medium / High OpenTofu plans
    low_plan = tmp_path / "low.json"
    low_plan.write_text(
        json.dumps(
            {
                "resource_changes": [
                    {
                        "address": "aws_route.r",
                        "type": "aws_route",
                        "change": {"actions": ["create"]},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    assert analyze_plan(low_plan)["risk_level"] == "LOW"

    med_plan = tmp_path / "med.json"
    med_plan.write_text(
        json.dumps(
            {
                "resource_changes": [
                    {
                        "address": "aws_route.r",
                        "type": "aws_route",
                        "change": {"actions": ["update"]},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    assert analyze_plan(med_plan)["risk_level"] == "MEDIUM"

    high_plan = tmp_path / "high.json"
    high_plan.write_text(
        json.dumps(
            {
                "resource_changes": [
                    {
                        "address": "aws_instance.stateless",
                        "type": "aws_instance",
                        "change": {"actions": ["delete"]},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    assert analyze_plan(high_plan)["risk_level"] == "HIGH"

    # Ansible check diff
    ans = tmp_path / "ansible.json"
    ans.write_text(
        json.dumps(
            {
                "tasks": [
                    "skip",
                    {"name": "Remove postgres volume", "state": "absent"},
                    {"name": "Remove temp cache", "state": "absent"},
                    {"name": "Update nginx conf", "changed": True},
                ]
            }
        ),
        encoding="utf-8",
    )
    ans_res = analyze_plan(ans)
    assert ans_res["source_format"] == "ansible_check_diff"
    assert ans_res["risk_level"] == "DESTRUCTIVE"

    # Compose diff and snapshot
    comp_diff = tmp_path / "compose-diff.json"
    comp_diff.write_text(
        json.dumps(
            {
                "before": {"services": {"postgres17": {"v": 1}, "api": {"v": 1}}},
                "after": {"services": {"api": {"v": 2}, "worker": {"v": 1}}},
            }
        ),
        encoding="utf-8",
    )
    assert analyze_plan(comp_diff)["risk_level"] == "DESTRUCTIVE"

    comp_snap = tmp_path / "compose-snap.yml"
    comp_snap.write_text("services:\n  api:\n    read_only: true\n", encoding="utf-8")
    assert analyze_plan(comp_snap)["risk_level"] == "LOW"

    # Squawk PG17 migrations (list and wrapped dict)
    squawk = tmp_path / "squawk.json"
    squawk.write_text(
        json.dumps(
            {
                "squawk_violations": [
                    "ignore",
                    {
                        "file": "001_drop.sql",
                        "rule_name": "ban-drop-table",
                        "message": "DROP TABLE users",
                    },
                    {
                        "file": "002_lock.sql",
                        "rule_name": "adding-field-with-default",
                        "message": "table lock",
                    },
                    {
                        "file": "003_note.sql",
                        "rule_name": "prefer-bigint",
                        "message": "use bigint",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    sq_res = analyze_plan(squawk)
    assert sq_res["source_format"] == "squawk_migrations"
    assert sq_res["risk_level"] == "DESTRUCTIVE"

    # Squawk lock-only migration (table-locking rewrite) MUST block as DESTRUCTIVE (REQ-034)
    squawk_lock = tmp_path / "squawk-lock.json"
    squawk_lock.write_text(
        json.dumps(
            [
                {
                    "file": "002_lock.sql",
                    "rule_name": "changing-column-type",
                    "message": "ALTER COLUMN rewrites table under ACCESS EXCLUSIVE lock",
                }
            ]
        ),
        encoding="utf-8",
    )
    lock_res = analyze_plan(squawk_lock)
    assert lock_res["risk_level"] == "DESTRUCTIVE"
    assert lock_res["blocked"] is True
    assert analyze_main(["--plan", str(squawk_lock)]) == 2

    # Null resource_changes fails closed with PlanAnalysisError
    null_rc = tmp_path / "null-rc.json"
    null_rc.write_text(json.dumps({"resource_changes": None}), encoding="utf-8")
    with pytest.raises(PlanAnalysisError):
        analyze_plan(null_rc)

    # Error cases
    assert analyze_main(["--plan", str(tmp_path / "missing.json")]) == 2
    bad_fmt = tmp_path / "bad.json"
    bad_fmt.write_text(json.dumps({"unknown_key": 1}), encoding="utf-8")
    with pytest.raises(PlanAnalysisError):
        analyze_plan(bad_fmt)
    bad_yaml = tmp_path / "broken.yml"
    bad_yaml.write_text("a:\n\tb: 1\n", encoding="utf-8")
    with pytest.raises(PlanAnalysisError):
        analyze_plan(bad_yaml)
    bad_scalar = tmp_path / "scalar.json"
    bad_scalar.write_text("42", encoding="utf-8")
    with pytest.raises(PlanAnalysisError):
        analyze_plan(bad_scalar)


def test_req_035_bootstrap_workspace_dry_run_no_overwrite_and_sec_path(
    tmp_path: Path,
) -> None:
    """REQ-035: Defaults to dry_run=True, never overwrites existing configs, enforces SEC-PATH-01."""
    ws = tmp_path / "client-ops"
    dry = bootstrap_workspace(
        ws, BootstrapOptions(client="acme-ops", provider="proxmox", profile="zot")
    )
    assert dry["dry_run"] is True
    assert not ws.exists()
    assert all(f["status"] == "would_create" for f in dry["files"])

    # Apply creates files
    applied = bootstrap_workspace(
        ws,
        BootstrapOptions(
            client="acme-ops", provider="proxmox", profile="zot", dry_run=False
        ),
    )
    assert all(f["status"] == "created" for f in applied["files"])
    topo_file = ws / "client-topology.yaml"
    topo_file.write_text("# custom production content\n", encoding="utf-8")

    # Second apply skips existing without overwriting + writes optional sidecar
    reapply = bootstrap_workspace(
        ws,
        BootstrapOptions(
            client="acme-ops",
            provider="proxmox",
            profile="zot",
            dry_run=False,
            write_examples_on_conflict=True,
        ),
    )
    assert all(f["status"] == "skipped_existing" for f in reapply["files"])
    assert topo_file.read_text(encoding="utf-8") == "# custom production content\n"
    assert (ws / "client-topology.yaml.ops-11x.example").is_file()

    # Dry-run on existing dir reports would_skip_existing
    dry2 = bootstrap_workspace(
        ws, BootstrapOptions(client="acme-ops", provider="proxmox")
    )
    assert all(f["status"] == "would_skip_existing" for f in dry2["files"])

    # Rejects invalid inputs, non-directory target, and symlink targets
    with pytest.raises(BootstrapError, match="slug"):
        bootstrap_workspace(ws, BootstrapOptions(client="INVALID!"))
    with pytest.raises(BootstrapError, match="provider"):
        bootstrap_workspace(ws, BootstrapOptions(client="acme-ops", provider="gcp"))
    with pytest.raises(BootstrapError, match="profile"):
        bootstrap_workspace(ws, BootstrapOptions(client="acme-ops", profile="ftp"))
    file_not_dir = tmp_path / "regular-file"
    file_not_dir.write_text("x", encoding="utf-8")
    with pytest.raises(BootstrapError, match="Invalid target"):
        bootstrap_workspace(file_not_dir, BootstrapOptions(client="acme-ops"))

    sym_ws = tmp_path / "sym-ws"
    sym_ws.mkdir()
    outside = tmp_path / "outside.yaml"
    outside.write_text("outside", encoding="utf-8")
    (sym_ws / "client-topology.yaml").symlink_to(outside)
    with pytest.raises(BootstrapError, match="Symlink"):
        bootstrap_workspace(sym_ws, BootstrapOptions(client="acme-ops", dry_run=False))

    assert (
        bootstrap_main(["--target", str(tmp_path / "cli-ws"), "--client", "cli-ok"])
        == 0
    )
    assert (
        bootstrap_main(["--target", str(tmp_path / "cli-ws"), "--client", "BAD"]) == 2
    )


def test_req_036_dr_restore_verified_and_fail_closed_cases(tmp_path: Path) -> None:
    """REQ-036: Validates dr_restore_report.json schema/checksums/SLA offline and fails closed."""
    topo = _write_topo(tmp_path)
    now = datetime.now(UTC)

    def make_report(**overrides: Any) -> Path:
        base: dict[str, Any] = {
            "schema_version": "1.0.0",
            "engine": "postgres17",
            "image_digest": DIGEST_A,
            "dump_sha256": HEX64_A,
            "source_dataset_sha256": HEX64_B,
            "restored_dataset_sha256": HEX64_B,
            "checksum_match": True,
            "row_count_source": 3,
            "row_count_restored": 3,
            "restore_duration_seconds": 4.2,
            "container_destroyed": True,
            "verified_at_utc": (now - timedelta(hours=2)).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            ),
        }
        base.update(overrides)
        rep = tmp_path / f"rep-{len(overrides)}-{id(base)}.json"
        rep.write_text(json.dumps(base), encoding="utf-8")
        return rep

    ok_rep = make_report()
    ok = verify_dr_restore(topo, DrVerifyOptions(report_path=ok_rep, now_utc=now))
    assert ok["verdict"] == "VERIFIED"
    assert ok["blockers"] == []
    assert dr_main(["--topology", str(topo), "--report", str(ok_rep)]) == 0

    # Missing report
    miss = verify_dr_restore(topo, DrVerifyOptions(now_utc=now))
    assert miss["verdict"] == "UNVERIFIED"
    assert "run-dr-restore-drill.sh" in miss["operator_drill_command"]
    assert dr_main(["--topology", str(topo)]) == 2

    # Nonexistent report file + malformed JSON + non-object + invalid topology
    assert (
        verify_dr_restore(
            tmp_path / "missing-topo.yaml",
            DrVerifyOptions(report_path=tmp_path / "missing.json", now_utc=now),
        )["verdict"]
        == "UNVERIFIED"
    )
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not-json", encoding="utf-8")
    assert (
        verify_dr_restore(topo, DrVerifyOptions(report_path=bad_json, now_utc=now))[
            "verdict"
        ]
        == "UNVERIFIED"
    )
    not_obj = tmp_path / "list.json"
    not_obj.write_text("[]", encoding="utf-8")
    assert (
        verify_dr_restore(topo, DrVerifyOptions(report_path=not_obj, now_utc=now))[
            "verdict"
        ]
        == "UNVERIFIED"
    )

    # Schema / integrity / SLA / secret violations (including explicit null image_digest)
    bad_cases = [
        make_report(
            schema_version="2.0.0", engine="oracle", image_digest="bad", extra="x"
        ),
        make_report(image_digest=None),
        make_report(
            dump_sha256="short", checksum_match=False, restored_dataset_sha256=HEX64_A
        ),
        make_report(row_count_source=0, container_destroyed=False),
        make_report(row_count_restored=1),
        make_report(restore_duration_seconds=-1, verified_at_utc="not-a-date"),
        make_report(restore_duration_seconds=999),
        make_report(
            verified_at_utc=(now + timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        ),
        make_report(
            verified_at_utc=(now - timedelta(hours=400)).strftime("%Y-%m-%dT%H:%M:%SZ")
        ),
    ]
    for case in bad_cases:
        res = verify_dr_restore(topo, DrVerifyOptions(report_path=case, now_utc=now))
        assert res["verdict"] == "UNVERIFIED", f"Expected UNVERIFIED for {case}"

    # Cleartext secret marker inside report fails SEC-06
    leaked = tmp_path / "leaked.json"
    leaked_text = ok_rep.read_text(encoding="utf-8").replace(
        "postgres17", "postgres17", 1
    )
    leaked.write_text(leaked_text + " # " + "ghp_" + "A" * 24, encoding="utf-8")
    assert (
        verify_dr_restore(topo, DrVerifyOptions(report_path=leaked, now_utc=now))[
            "verdict"
        ]
        == "UNVERIFIED"
    )


def test_req_037_audit_drift_offline_sarif_and_anti_ssrf(tmp_path: Path) -> None:
    """REQ-037: Emits SEC-06 SARIF 2.1.0 for drift and blocks SSRF targets before any socket."""
    topo = _write_topo(tmp_path)
    clean_obs = tmp_path / "clean-obs.json"
    clean_obs.write_text(
        json.dumps(
            {
                "target": "https://app.acme.example",
                "tls_version": "TLSv1.3",
                "cert_days_remaining": 45,
                "headers": {
                    "Strict-Transport-Security": "max-age=31536000",
                    "X-Content-Type-Options": "nosniff",
                    "X-Frame-Options": "DENY",
                    "Referrer-Policy": "no-referrer",
                    "Permissions-Policy": "camera=()",
                    "Content-Security-Policy": "default-src 'self'",
                },
            }
        ),
        encoding="utf-8",
    )
    sarif_ok = audit_drift(topo, DriftOptions(observed_state_path=clean_obs))
    assert sarif_ok["version"] == "2.1.0"
    assert sarif_ok["runs"][0]["results"] == []
    assert (
        drift_main(["--topology", str(topo), "--observed-state", str(clean_obs)]) == 0
    )

    degraded_obs = tmp_path / "bad-obs.json"
    degraded_obs.write_text(
        json.dumps(
            {
                "target": "https://bad.acme.example",
                "tls_version": "TLSv1.0",
                "cert_days_remaining": 0,
                "headers": {"server": "nginx/1.27.0"},
                "tofu_drift_resources": ["aws_instance.app"],
                "ansible_changed_tasks": ["cis : sshd"],
            }
        ),
        encoding="utf-8",
    )
    sarif_bad = audit_drift(topo, DriftOptions(observed_state_path=degraded_obs))
    rule_ids = {r["ruleId"] for r in sarif_bad["runs"][0]["results"]}
    assert {
        "OPS-DRIFT-TLS",
        "OPS-DRIFT-HSTS",
        "OPS-DRIFT-SERVER",
        "OPS-DRIFT-TOFU",
        "OPS-DRIFT-ANSIBLE",
    }.issubset(rule_ids)
    assert "snippet" not in json.dumps(sarif_bad)

    # OWASP anti-SSRF fail-closed checks (IPv4-mapped IPv6, ULA IMDS, Alibaba IMDS, bad port)
    forbidden_urls = [
        "http://app.acme.example/",
        "https://user:pass@app.acme.example/",
        "https://localhost/admin",
        "https://sub.localhost/",
        "https://127.0.0.1/",
        "https://[::1]/",
        "https://[::ffff:127.0.0.1]/",
        "https://[::ffff:169.254.169.254]/latest/meta-data/",
        "https://[2002:7f00:0001::1]/",
        "https://[2001:0000:4136:e378:8000:63bf:80ff:fffe]/",
        "https://[fd00:ec2::254]/latest/meta-data/",
        "https://100.100.100.200/latest/meta-data/",
        "https://169.254.169.254/latest/meta-data/",
        "https://[fe80::1]/",
        "https://metadata.google.internal/",
        "https://metadata.goog/",
        "https://example.com:99999/",
    ]
    for url in forbidden_urls:
        with pytest.raises(DriftAuditError, match="SSRF_BLOCKED"):
            validate_safe_ro_url(url)

    # SEC-06 traversal guard on observed target URI + non-list drift guard
    trav_obs = tmp_path / "trav-obs.json"
    trav_obs.write_text(
        json.dumps({"target": "../../etc/passwd", "tls_version": "TLSv1.3"}),
        encoding="utf-8",
    )
    with pytest.raises(DriftAuditError, match="traversal"):
        audit_drift(topo, DriftOptions(observed_state_path=trav_obs))

    bad_list_obs = tmp_path / "bad-list-obs.json"
    bad_list_obs.write_text(
        json.dumps(
            {
                "target": "https://app.acme.example",
                "tls_version": "TLSv1.3",
                "tofu_drift_resources": "oops",
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(DriftAuditError, match="JSON array"):
        audit_drift(topo, DriftOptions(observed_state_path=bad_list_obs))

    # Mocked safe live RO HTTPS probe + DNS rebinding SSRF block
    fake_sock = MagicMock(spec=ssl.SSLSocket)
    fake_sock.version.return_value = "TLSv1.3"
    fake_sock.getpeercert.return_value = {"notAfter": "Dec 31 23:59:59 2030 GMT"}
    fake_resp = MagicMock()
    fake_resp.getheaders.return_value = [
        ("Strict-Transport-Security", "max-age=31536000"),
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "no-referrer"),
        ("Permissions-Policy", "camera=()"),
        ("Content-Security-Policy", "default-src 'self'"),
    ]
    fake_conn = MagicMock()
    fake_conn.sock = fake_sock
    fake_conn.getresponse.return_value = fake_resp

    with (
        patch(
            "engine.audit_drift.socket.getaddrinfo",
            return_value=[
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
            ],
        ),
        patch("engine.audit_drift._PinnedHTTPSConnection", return_value=fake_conn),
    ):
        live_sarif = audit_drift(
            topo,
            DriftOptions(target_url="https://example.com/", allow_live_ro=True),
        )
        assert live_sarif["runs"][0]["results"] == []

    # Network OSError inside live probe fails closed as DriftAuditError
    fake_conn_err = MagicMock()
    fake_conn_err.request.side_effect = OSError("connection refused")
    with (
        patch(
            "engine.audit_drift.socket.getaddrinfo",
            return_value=[
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
            ],
        ),
        patch("engine.audit_drift._PinnedHTTPSConnection", return_value=fake_conn_err),
    ):
        with pytest.raises(DriftAuditError, match="probe failed"):
            audit_drift(
                topo,
                DriftOptions(target_url="https://example.com/", allow_live_ro=True),
            )

    # DNS rebinding to metadata IP blocked fail-closed
    with patch(
        "engine.audit_drift.socket.getaddrinfo",
        return_value=[
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))
        ],
    ):
        with pytest.raises(DriftAuditError, match="SSRF_BLOCKED"):
            audit_drift(
                topo,
                DriftOptions(
                    target_url="https://rebind.example.com/", allow_live_ro=True
                ),
            )

    # Error handling branches + CLI error
    with pytest.raises(DriftAuditError):
        audit_drift(tmp_path / "missing.yaml", DriftOptions())
    with pytest.raises(DriftAuditError):
        audit_drift(topo, DriftOptions(allow_live_ro=True, target_url=None))
    with pytest.raises(DriftAuditError):
        audit_drift(topo, DriftOptions(observed_state_path=None))
    with pytest.raises(DriftAuditError):
        audit_drift(topo, DriftOptions(observed_state_path=tmp_path / "missing.json"))
    bad_arr = tmp_path / "arr.json"
    bad_arr.write_text("[]", encoding="utf-8")
    with pytest.raises(DriftAuditError):
        audit_drift(topo, DriftOptions(observed_state_path=bad_arr))
    assert (
        drift_main(
            [
                "--topology",
                str(topo),
                "--allow-live-ro",
                "--target-url",
                "http://127.0.0.1",
            ]
        )
        == 2
    )
