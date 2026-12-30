# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-108, REQ-109: Comprehensive unit & edge-case tests for v2.1.0 Python engine hardening."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from engine._ai_rules import audit_ai_config
from engine._deploy_cosign import run_cosign_verify_blob, validate_cosign_bin
from engine._deploy_dr import validate_dr_receipt
from engine._drift_ssrf import DriftAuditError, validate_safe_ro_url
from engine._external_scanners import load_external_findings
from engine._github_rules import audit_github_workflow, is_github_workflow_file
from engine._gitlab_rules import audit_gitlab_ci
from engine._k8s_rules import audit_k8s_manifest
from engine._k8s_security import is_positive_k8s_quantity
from engine._obs_ports import is_exposed_port_for
from engine._obs_rules import is_obs_compose_path
from engine._pii_guard import audit_greenmask_config
from engine._sarif_rules import scan_file_lines
from engine._token_econ import write_sarif_cache
from engine._topology_schema import TopologyValidationError, validate_topology_dict
from engine._verify_checks import (
    check_backup_evidence,
    check_containers,
    check_http_observation,
    check_listening_ports,
)
from engine._yaml_lite import YamlParseError, parse_structured_text
from engine.analyze_plan import PlanAnalysisError, analyze_plan
from engine.audit_drift import DriftOptions, _resolve_pinned_ip, audit_drift
from engine.audit_hardening import audit_workspace
from engine.bootstrap_ops import BootstrapOptions, bootstrap_workspace
from engine.dr_restore import DrVerifyOptions, verify_dr_restore
from engine.dr_restore import main as dr_main
from engine.inspect_topology import inspect_workspace_topology
from engine.runbook_gen import RunbookBlockedError, generate_release_runbook
from engine.verify_deploy import VerifyDeployOptions, verify_deployment

REAL_HEX_A = "9aa9aff39303b33268917378585f1706cfec079a02aaabc6bf29c8df2cd5059d"
REAL_HEX_B = "806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c"
REAL_DIG_A = f"sha256:{REAL_HEX_A}"
REAL_DIG_B = f"sha256:{REAL_HEX_B}"


def _write_v2_topo(path: Path, *, stateful: bool = True) -> Path:
    roles = (
        '["target_host", "traefik", "postgres17"]'
        if stateful
        else '["target_host", "traefik"]'
    )
    path.write_text(
        'schema_version: "2.0"\n'
        'client: "acme-v21"\n'
        'environment: "production"\n'
        'provider: "ssh_existing"\n'
        'topology_mode: "separated"\n'
        "deploy_trigger:\n"
        '  mode: "ssh_forced_command"\n'
        '  protected_branch: "main"\n'
        "  require_manual_gate: true\n"
        "artifact_delivery:\n"
        '  profile: "ghcr"\n'
        "  require_qa11x_verdict: false\n"
        "proxy:\n"
        '  engine: "traefik"\n'
        '  tls_mode: "internal"\n'
        '  traefik_provider_mode: "file_provider"\n'
        "  oshp_headers: true\n"
        "backup:\n"
        '  engine: "restic"\n'
        '  target: "sftp://backup.internal/acme"\n'
        '  verify_restore_cron: "0 4 * * 0"\n'
        f'  logical_dump: "{"pg_dump" if stateful else "none"}"\n'
        "  sops_encrypted: true\n"
        "nodes:\n"
        '  - name: "app-01"\n'
        '    address: "10.30.0.10"\n'
        '    ssh_user: "ops-deploy"\n'
        "    ssh_port: 2222\n"
        f"    stateful: {'true' if stateful else 'false'}\n"
        f"    roles: {roles}\n",
        encoding="utf-8",
    )
    return path


def test_req_108_yaml_parser_hardening_and_nesting_guards() -> None:
    """REQ-108: Escaped quotes, root flow YAML, indentless lists, dup keys, depth limit, NaN."""
    parsed = parse_structured_text('key: "a: b \\"quoted\\" # not comment"\n')
    assert parsed == {"key": 'a: b "quoted" # not comment'}
    assert parse_structured_text("[1, 2, {a: true}]") == [1, 2, {"a": True}]
    assert parse_structured_text("items:\n- alpha\n- beta\n") == {
        "items": ["alpha", "beta"]
    }
    assert parse_structured_text('url: "https://example.com:8443/path"\n') == {
        "url": "https://example.com:8443/path"
    }
    assert parse_structured_text('s: "foo" "bar"\n') == {"s": '"foo" "bar"'}

    with pytest.raises(YamlParseError, match="Duplicate"):
        parse_structured_text("{a: 1, a: 2}")
    with pytest.raises(YamlParseError, match="Duplicate JSON key"):
        parse_structured_text('{"a": 1, "a": 2}')
    with pytest.raises(YamlParseError, match="Non-finite"):
        parse_structured_text('{"x": NaN}')
    with pytest.raises(YamlParseError, match="Multi-document"):
        parse_structured_text("a: 1\n---\nb: 2\n")
    with pytest.raises(YamlParseError, match="Maximum YAML nesting depth"):
        parse_structured_text("[" * 70 + "]" * 70)
    with pytest.raises(YamlParseError, match="Malformed JSON"):
        parse_structured_text("{broken")


def test_req_108_github_workflow_and_dockerfile_sarif_rules(tmp_path: Path) -> None:
    """REQ-108: OPS-GH-001..004, OPS-IMG-DOCKERFILE, extended secrets, and workspace walk."""
    assert is_github_workflow_file(Path(".github/workflows/cd.yml")) is True
    assert is_github_workflow_file(Path("blueprints/github-cd-workflows/a.yml")) is True
    assert is_github_workflow_file(Path("docker-compose.yml")) is False

    bad_wf = (
        "name: bad\n"
        "on: [push]\n"
        "permissions: write-all\n"
        "jobs:\n"
        "  deploy_prod:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: actions/checkout@v4\n"
        "      - uses: docker://alpine:3.20\n"
        "      - run: echo ${{ github.event.pull_request.title }}\n"
        "  other_job:\n"
        "    runs-on: ubuntu-24.04\n"
        "    steps:\n"
        "      - uses: ./local-action\n"
    )
    rules = {
        h.rule_id for h in audit_github_workflow(".github/workflows/cd.yml", bad_wf)
    }
    assert {"OPS-GH-001", "OPS-GH-002", "OPS-GH-003", "OPS-GH-004"} <= rules

    good_wf = (
        "name: good\n"
        "on: [workflow_dispatch]\n"
        "permissions:\n"
        "  contents: read\n"
        "jobs:\n"
        "  deploy_prod:\n"
        "    runs-on: ubuntu-24.04\n"
        "    environment: production\n"
        "    steps:\n"
        "      - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09\n"
        "        with:\n"
        "          persist-credentials: false\n"
        "      - uses: ./.github/actions/local\n"
    )
    assert audit_github_workflow(".github/workflows/good.yml", good_wf) == []

    df_hits = scan_file_lines(
        "Dockerfile",
        "FROM alpine:3.20 AS builder\nFROM builder\nFROM scratch\nFROM ${BASE_IMAGE}\n",
    )
    assert [h.rule_id for h in df_hits] == ["OPS-IMG-DOCKERFILE"]

    sec_hits = scan_file_lines(
        "config.yml",
        f"a: glrt-{'x' * 16}\nb: AIza{'A' * 35}\nc: npm_{'B' * 22}\nd: hf_{'C' * 22}\n",
    )
    assert len([h for h in sec_hits if h.rule_id == "OPS-SEC-001"]) == 4

    ws = tmp_path / "ws"
    (ws / ".github" / "workflows").mkdir(parents=True)
    (ws / ".github" / "workflows" / "bad.yml").write_text(bad_wf, encoding="utf-8")
    sarif = audit_workspace(ws)
    assert any(r["ruleId"] == "OPS-GH-001" for r in sarif["runs"][0]["results"])


def test_req_108_topology_v2_hybrid_and_ai_bifrost_official_schema() -> None:
    """REQ-108: v2.0 forbids semaphore_api/semaphore role; official Bifrost governance schema passes."""
    base_v2: dict[str, Any] = {
        "schema_version": "2.0",
        "client": "acme-v21",
        "environment": "production",
        "provider": "ssh_existing",
        "deploy_trigger": {
            "mode": "semaphore_api",
            "protected_branch": "main",
            "require_manual_gate": True,
        },
        "artifact_delivery": {"profile": "ghcr", "require_qa11x_verdict": False},
        "proxy": {"engine": "traefik", "tls_mode": "internal", "oshp_headers": True},
        "backup": {
            "engine": "restic",
            "target": "sftp://backup.internal/acme",
            "verify_restore_cron": "0 4 * * 0",
            "logical_dump": "pg_dump",
            "sops_encrypted": True,
        },
        "nodes": [{"name": "n1", "address": "10.30.0.10", "roles": ["target_host"]}],
    }
    with pytest.raises(TopologyValidationError, match="ssh_forced_command"):
        validate_topology_dict(base_v2)

    base_v2["deploy_trigger"]["mode"] = "ssh_forced_command"
    base_v2["nodes"][0]["roles"] = ["semaphore"]
    with pytest.raises(TopologyValidationError, match="valid ops-11x roles"):
        validate_topology_dict(base_v2)

    base_v2["nodes"][0]["roles"] = ["target_host"]
    base_v2["nodes"][0]["address"] = "-oProxyCommand=evil"
    with pytest.raises(TopologyValidationError, match="hostname or IP"):
        validate_topology_dict(base_v2)

    official_bifrost = json.dumps(
        {
            "client": {"enable_logging": True},
            "providers": {"openai": {"keys": [{"value": "env.OPENAI_API_KEY"}]}},
            "governance": {
                "budgets": [{"id": "b1", "max_limit": 250.0, "reset_duration": "1M"}],
                "virtual_keys": [{"name": "app-vk", "budget_id": "b1"}],
            },
        }
    )
    assert (
        audit_ai_config(
            Path("bifrost-config.json"), "bifrost-config.json", official_bifrost
        )
        == []
    )

    bad_bifrost = json.dumps(
        {
            "listen": "[::]:8085",
            "providers": {
                "openai": {
                    "keys": [
                        {"value": "sk-proj-secret1234567890"}  # qa-secret-fixture-ok
                    ]
                }
            },
            "governance": {
                "budgets": [{"id": "b1", "max_limit": 0}],
                "virtual_keys": [{"name": "unbounded"}],
            },
        }
    )
    ai_rules = {
        h.rule_id
        for h in audit_ai_config(Path("bifrost.json"), "bifrost.json", bad_bifrost)
    }
    assert {"OPS-AI-002", "OPS-AI-003"} <= ai_rules
    dup_hits = audit_ai_config(Path("b.json"), "b.json", '{"a": 1, "a": 2}')
    assert any(h.rule_id == "OPS-AI-003" for h in dup_hits)


def test_req_109_verify_checks_stateless_multi_container_and_dr_receipt(
    tmp_path: Path,
) -> None:
    """REQ-109: Stateless verify-deploy, multi-container digest matching, dry_run & stale rejections."""
    topo_stateless = _write_v2_topo(tmp_path / "stateless.yaml", stateful=False)
    obs_file = tmp_path / "obs.json"
    obs_file.write_text(
        json.dumps(
            {
                "containers": [
                    {
                        "name": "web-api",
                        "status": "running",
                        "health": "healthy",
                        "restart_count": 0,
                        "image_digest": REAL_DIG_A,
                    },
                    {
                        "name": "traefik-proxy",
                        "status": "running",
                        "health": "healthy",
                        "restart_count": 0,
                        "image_digest": REAL_DIG_B,
                    },
                ],
                "http": {
                    "status_code": 204,
                    "tls_version": "TLSv1.3",
                    "cert_days_remaining": 45,
                    "headers": {
                        "Strict-Transport-Security": "max-age=31536000",
                        "X-Content-Type-Options": "nosniff",
                        "X-Frame-Options": "DENY",
                    },
                },
                "listening_ports": ["127.0.0.1:5432/tcp"],
            }
        ),
        encoding="utf-8",
    )
    res = verify_deployment(
        VerifyDeployOptions(
            topology_path=topo_stateless,
            app="web-api",
            expected_digest=REAL_DIG_A,
            observed_file=obs_file,
        )
    )
    assert res["verdict"] == "PASS"
    assert res["stateful"] is False
    assert res["checks"]["backup"] == "NOT_APPLICABLE"
    assert res["verified_at_utc"].endswith("Z")

    # Multi-container with zero matching app containers fails
    ok_c, errs_c = check_containers(
        {
            "containers": [
                {
                    "name": "postgres",
                    "status": "running",
                    "health": "healthy",
                    "restart_count": 0,
                    "image_digest": REAL_DIG_B,
                },
                {
                    "name": "traefik",
                    "status": "running",
                    "health": "healthy",
                    "restart_count": 0,
                    "image_digest": REAL_DIG_B,
                },
            ]
        },
        REAL_DIG_A,
        app="missing-app",
        stateful=False,
    )
    assert ok_c is False
    assert any("matched target app" in e for e in errs_c)

    # Public routable IP & /tcp & string port rejection
    ok_p, errs_p = check_listening_ports(
        {
            "listening_ports": [
                "203.0.113.10:5432/tcp",
                {"host": "0.0.0.0", "port": "6379"},  # noqa: S104
            ]
        }
    )
    assert ok_p is False
    assert len(errs_p) == 2

    # dry_run & stale & naive timestamp backup evidence rejected
    assert check_backup_evidence({"status": "PASSED", "dry_run": True})[0] is False
    stale_ts = (datetime.now(UTC) - timedelta(hours=200)).isoformat()
    assert (
        check_backup_evidence(
            {
                "status": "PASSED",
                "backup_sha256": REAL_HEX_A,
                "verified_at_utc": stale_ts,
            }
        )[0]
        is False
    )
    assert (
        check_backup_evidence(
            {
                "status": "PASSED",
                "backup_sha256": REAL_HEX_A,
                "verified_at_utc": "2026-12-27T01:00:00",
            }
        )[0]
        is False
    )
    assert check_http_observation(
        {
            "status_code": 204,
            "tls_version": "TLSv1.3",
            "cert_days_remaining": 30,
            "headers": {
                "Strict-Transport-Security": "max-age=31536000",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
            },
        }
    ) == (True, [])

    # DR receipt dry_run & naive timestamp rejected; snapshot_sha256 accepted
    dry_rec = tmp_path / "dry.json"
    dry_rec.write_text(
        json.dumps(
            {
                "status": "PASSED",
                "dry_run": True,
                "snapshot_sha256": REAL_HEX_A,
                "verified_at_utc": datetime.now(UTC).isoformat(),
            }
        ),
        encoding="utf-8",
    )
    assert validate_dr_receipt(dry_rec) is not None
    ok_rec = tmp_path / "ok.json"
    ok_rec.write_text(
        json.dumps(
            {
                "status": "PASSED",
                "snapshot_sha256": REAL_HEX_A,
                "verified_at_utc": datetime.now(UTC).isoformat(),
            }
        ),
        encoding="utf-8",
    )
    assert validate_dr_receipt(ok_rec) is None


def test_req_109_drift_bootstrap_dr_scanners_cosign_and_misc(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """REQ-109: Drift HTTP status/IPv6 URI/DNS timeout, bootstrap cloud backends, Trivy vulns/secrets, Cosign flags."""
    topo = _write_v2_topo(tmp_path / "topo.yaml", stateful=True)
    snap = tmp_path / "obs.json"
    snap.write_text(
        json.dumps(
            {
                "target": "https://[2001:db8::1]:8443/health",
                "status_code": 503,
                "tls_version": "TLSv1.3",
                "cert_days_remaining": True,
                "headers": {
                    "strict-transport-security": "max-age=31536000",
                    "x-content-type-options": "nosniff",
                    "x-frame-options": "DENY",
                    "referrer-policy": "no-referrer",
                    "permissions-policy": "camera=()",
                    "content-security-policy": "default-src 'self'",
                },
            }
        ),
        encoding="utf-8",
    )
    sarif = audit_drift(topo, DriftOptions(observed_state_path=snap))
    rids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
    assert {"OPS-DRIFT-HTTP", "OPS-DRIFT-TLS"} <= rids
    assert (
        "[2001:db8::1]:8443/health"
        in (
            sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"][
                "artifactLocation"
            ]["uri"]
        )
    )

    # SSRF reserved/benchmark nets + query preservation
    for bad in ("https://198.18.0.1/x", "https://[fec0::1]/x", "https://[100::1]/x"):
        with pytest.raises(DriftAuditError, match="SSRF_BLOCKED"):
            validate_safe_ro_url(bad)
    _, _, path_q = validate_safe_ro_url("https://example.com/health?probe=1")
    assert path_q == "/health?probe=1"

    # DNS timeout test
    import concurrent.futures

    class _TimeoutFut:
        def result(self, timeout: float = 0.0) -> Any:
            raise concurrent.futures.TimeoutError("dns hang")

    monkeypatch.setattr(
        concurrent.futures.ThreadPoolExecutor,
        "submit",
        lambda self, _fn: _TimeoutFut(),
    )
    with pytest.raises(DriftAuditError, match="timed out"):
        _resolve_pinned_ip("example.com", 443)

    # Bootstrap: GitHub AWS S3, GitHub Azure azurerm, GitHub include, GitLab zstd, GitHub zstd
    gh_aws = bootstrap_workspace(
        tmp_path / "gh-aws",
        BootstrapOptions(
            client="acme",
            provider="aws",
            profile="zero_registry_zstd",
            forge="github_actions",
            ci_mode="standalone",
            dry_run=False,
        ),
    )
    assert any(f["path"] == "opentofu/backend-s3.tf" for f in gh_aws["files"])
    assert (tmp_path / "gh-aws" / "opentofu/backend-s3.tf").is_file()
    # Generated starter workspace must audit with 0 hardening findings!
    boot_sarif = audit_workspace(tmp_path / "gh-aws")
    assert boot_sarif["runs"][0]["results"] == []

    gh_az = bootstrap_workspace(
        tmp_path / "gh-az",
        BootstrapOptions(
            client="acme",
            provider="azure",
            profile="ghcr",
            forge="github_actions",
            ci_mode="include",
            dry_run=True,
        ),
    )
    assert any(f["path"] == "opentofu/backend-azurerm.tf" for f in gh_az["files"])

    gl_zstd = bootstrap_workspace(
        tmp_path / "gl-zstd",
        BootstrapOptions(
            client="acme",
            provider="ssh_existing",
            profile="zero_registry_zstd",
            forge="gitlab_ci",
            ci_mode="standalone",
            dry_run=False,
        ),
    )
    assert "deploy-zstd" in (tmp_path / "gl-zstd" / ".gitlab-ci.yml").read_text(
        encoding="utf-8"
    )
    assert not any(f["path"].startswith("opentofu/") for f in gl_zstd["files"])

    # External scanners: Trivy Vulnerabilities + Secrets + Go null + >10MiB guard
    trivy_p = tmp_path / "trivy.json"
    trivy_p.write_text(
        json.dumps(
            {
                "Results": [
                    {
                        "Target": "app:img",
                        "Misconfigurations": None,
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2026-0001",
                                "Severity": "HIGH",
                                "PkgName": "openssl",
                            }
                        ],
                        "Secrets": [
                            {
                                "RuleID": "generic-api-key",
                                "Severity": "CRITICAL",
                                "StartLine": 4,
                            }
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    ext_hits = load_external_findings([trivy_p])
    assert {h.rule_id for h in ext_hits} == {"CVE-2026-0001", "generic-api-key"}

    # DR restore unified optional fields + stateless NA CLI exit 3
    topo_sl = _write_v2_topo(tmp_path / "sl.yaml", stateful=False)
    assert dr_main(["--topology", str(topo_sl), "--allow-stateless-na"]) == 20
    bad_dr = tmp_path / "bad_dr.json"
    bad_dr.write_text(
        json.dumps(
            {
                "schema_version": "1.0.0",
                "status": "FAILED",
                "backup_sha256": "short",
                "engine": "postgres17",
                "image_digest": REAL_DIG_A,
                "dump_sha256": REAL_HEX_A,
                "source_dataset_sha256": REAL_HEX_B,
                "restored_dataset_sha256": REAL_HEX_B,
                "row_count_source": 3,
                "row_count_restored": 3,
                "checksum_match": True,
                "restore_duration_seconds": 1.0,
                "container_destroyed": True,
                "verified_at_utc": datetime.now(UTC).isoformat(),
            }
        ),
        encoding="utf-8",
    )
    dr_res = verify_dr_restore(topo, DrVerifyOptions(report_path=bad_dr))
    assert dr_res["verdict"] == "UNVERIFIED"
    assert any("status must equal 'PASSED'" in b for b in dr_res["blockers"])

    # Cosign leading dash & directory rejection
    monkeypatch.setenv("OPS11X_COSIGN_PUBLIC_KEY", "-evil-flag")
    assert (
        run_cosign_verify_blob(tmp_path / "a.json", tmp_path / "a.bundle") is not None
    )
    assert validate_cosign_bin(str(tmp_path)) is None

    # K8s Flux Kustomization vs kustomize.config.k8s.io + domain-scoped quantities
    kustomize_plain = (
        "apiVersion: kustomize.config.k8s.io/v1beta1\n"
        "kind: Kustomization\n"
        "metadata:\n"
        "  name: prod-overlay\n"
    )
    assert (
        audit_k8s_manifest(
            Path("kustomization.yaml"), "kustomization.yaml", kustomize_plain
        )
        == []
    )
    assert is_positive_k8s_quantity("200m", "cpu") is True
    assert is_positive_k8s_quantity("200m", "memory") is False
    assert is_positive_k8s_quantity("256Mi", "cpu") is False
    assert is_positive_k8s_quantity(float("inf"), "cpu") is False

    # Obs ports & obs compose false positive fix + PII metadata key fix
    assert is_exposed_port_for("203.0.113.10:8090:8090", frozenset({8090})) is True
    assert is_exposed_port_for("${HOST_IP}:8090:8090", frozenset({8090})) is True
    assert is_obs_compose_path(Path("docker-compose.jobs.yml")) is False
    assert is_obs_compose_path(Path("docker-compose.obs.yml")) is True
    gm_hits = audit_greenmask_config(
        "greenmask.yml",
        "dump:\n  transformation:\n    - schema: public\n      table: users\n"
        "      transformers:\n        - name: RandomEmail\n          params:\n"
        "            column: email_column\n            max_length: 64\n",
    )
    assert gm_hits == []

    # GitLab CI protected branch || bypass & OPS11X_DEPLOY_SSH_KEY
    gl_bypass = (
        "deploy_prod:\n"
        "  stage: deploy\n"
        "  rules:\n"
        '    - if: \'$CI_COMMIT_REF_PROTECTED == "true" || $CI_PIPELINE_SOURCE == "web"\'\n'
        "      when: manual\n"
        "  script:\n"
        "    - echo $OPS11X_DEPLOY_SSH_KEY\n"
    )
    gl_rids = {h.rule_id for h in audit_gitlab_ci(".gitlab-ci.yml", gl_bypass)}
    assert "OPS-GL-003" in gl_rids
    gl_ext_ok = (
        "include:\n"
        '  - project: "ops-11x-templates/gitlab-cd-components"\n'
        '    ref: "v2.1.0"\n'
        '    file: "deploy-ssh-forced-command.yml"\n'
        "deploy_prod:\n"
        "  stage: deploy\n"
        "  extends: .ops11x_deploy_ssh_forced_command\n"
    )
    assert audit_gitlab_ci(".gitlab-ci.yml", gl_ext_ok) == []

    gl_ext_no_inc = (
        "deploy_prod:\n  stage: deploy\n  extends: .ops11x_deploy_ssh_forced_command\n"
    )
    assert any(
        h.rule_id == "OPS-GL-004"
        for h in audit_gitlab_ci(".gitlab-ci.yml", gl_ext_no_inc)
    )

    gl_ext_override = (
        "include:\n"
        '  - project: "ops-11x-templates/gitlab-cd-components"\n'
        '    ref: "v2.1.0"\n'
        '    file: "deploy-ssh-forced-command.yml"\n'
        ".ops11x_deploy_ssh_forced_command:\n"
        "  script:\n"
        "    - echo hijacked\n"
        "deploy_prod:\n"
        "  stage: deploy\n"
        "  extends: .ops11x_deploy_ssh_forced_command\n"
    )
    assert any(
        h.rule_id == "OPS-GL-004"
        for h in audit_gitlab_ci(".gitlab-ci.yml", gl_ext_override)
    )

    gl_ext_always = (
        "include:\n"
        '  - project: "ops-11x-templates/gitlab-cd-components"\n'
        '    ref: "v2.1.0"\n'
        '    file: "deploy-ssh-forced-command.yml"\n'
        "deploy_prod:\n"
        "  stage: deploy\n"
        "  extends: .ops11x_deploy_ssh_forced_command\n"
        "  when: always\n"
    )
    assert any(
        h.rule_id == "OPS-GL-004"
        for h in audit_gitlab_ci(".gitlab-ci.yml", gl_ext_always)
    )

    # Token econ ancestor symlink fallback
    sym_ws = tmp_path / "sym_ws"
    sym_ws.mkdir()
    (sym_ws / ".agents").symlink_to(tmp_path)
    fb = Path(write_sarif_cache(sym_ws, "x.sarif", {"version": "2.1.0", "runs": []}))
    assert fb.parent.name.startswith("ops11x-sarif-")
    fb.unlink(missing_ok=True)
    fb.parent.rmdir()

    # Runbook invalid digest / ssh_port / deb822 .sources
    rb = generate_release_runbook(
        topo,
        {
            "verdict": "GO",
            "target_app": "app",
            "image_digest": REAL_DIG_A,
            "rollback_digest": REAL_DIG_B,
        },
    )
    assert "-p 2222" in rb["metadata"]["deploy_command"]
    assert "sinfallas-stuff.sources" in rb["metadata"]["deb822_bootstrap_cmd"]
    with pytest.raises(RunbookBlockedError):
        generate_release_runbook(
            topo, {"verdict": "GO", "target_app": "../bad", "image_digest": REAL_DIG_A}
        )

    # Analyze plan symlink rejected & inspect topology symlink rejected
    real_plan = tmp_path / "p.json"
    real_plan.write_text('{"resource_changes": []}', encoding="utf-8")
    sym_plan = tmp_path / "sym.json"
    sym_plan.symlink_to(real_plan)
    with pytest.raises(PlanAnalysisError, match="symlink"):
        analyze_plan(sym_plan)

    ws_sym = tmp_path / "ws_sym"
    ws_sym.mkdir()
    (ws_sym / "client-topology.yaml").write_text(
        topo.read_text(encoding="utf-8"), encoding="utf-8"
    )
    (ws_sym / ".agents" / "artifacts").mkdir(parents=True)
    (ws_sym / ".agents" / "artifacts" / "pr_verdict_attestation.json").symlink_to(
        real_plan
    )
    insp = inspect_workspace_topology(ws_sym)
    assert insp["qa11x_contracts"]["pr_verdict_attestation"]["present"] is False


def test_req_119_global_req_id_uniqueness_and_v210_spec(tmp_path: Path) -> None:
    """REQ-119: Governance spec checker rejects cross-file duplicate REQ-IDs and validates live specs."""
    from scripts._governance_specs import check_spec_uniqueness

    spec_a = tmp_path / "a.spec.md"
    spec_b = tmp_path / "b.spec.md"
    body = (
        "# SPEC-A\n- **Status:** APPROVED\n- **REQ-999** `[MUST]`: test.\n"
        "| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |\n"
        "| :--- | :---: | :---: | :--- | :--- | :--- |\n"
        "| REQ-999 | MUST | PASS | `a.py:L1` | `t.py:L1` | ok |\n"
    )
    spec_a.write_text(body, encoding="utf-8")
    spec_b.write_text(body, encoding="utf-8")
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "t.py").write_text("# REQ-999\n", encoding="utf-8")
    errs = check_spec_uniqueness(tmp_path, ["a.spec.md", "b.spec.md"])
    assert any("duplicate global REQ-ID REQ-999" in e for e in errs)

    # Bare datastore port is flagged inside Compose ports: block, never inside Helm datastorePorts:
    compose_hits = scan_file_lines("docker-compose.yml", "ports:\n  - 5432\n")
    assert any(h.rule_id == "OPS-EXP-001" for h in compose_hits)
    helm_hits = scan_file_lines("values.yaml", "datastorePorts:\n  - 5432\n")
    assert not any(h.rule_id == "OPS-EXP-001" for h in helm_hits)
