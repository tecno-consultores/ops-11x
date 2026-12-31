# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Round 2 convergence remediation proof tests (R2A-H01..H03, R2A-M01..M02, F1-12..F1-21, AUD5-012)."""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import mutmut_gates
import pytest

from engine import audit_drift as audit_drift_mod
from engine import verify_deploy as verify_deploy_mod
from engine._ai_rules import audit_ai_config
from engine._deploy_cosign import run_cosign_verify_blob
from engine._github_rules import audit_github_workflow
from engine._gitlab_rules import audit_gitlab_ci
from engine._k8s_rules import audit_k8s_manifest
from engine._sarif_rules import is_synthetic_sha256_hex, scan_file_lines
from engine._token_econ import _write_private_file, write_sarif_cache
from engine._topology_schema import TopologyValidationError, validate_topology_dict
from engine._verify_checks import (
    check_backup_evidence,
    check_http_observation,
    check_listening_ports,
)
from engine._yaml_lite import parse_structured_text
from engine._yaml_scalars import is_quoted
from engine.analyze_plan import PlanAnalysisError, analyze_plan
from engine.audit_drift import main as drift_main
from engine.audit_hardening import _scan_single_file, audit_workspace
from engine.audit_hardening import main as audit_main
from engine.cli import main as cli_main
from engine.dr_restore import DrVerifyOptions, _node_db_roles, verify_dr_restore
from engine.inspect_topology import load_topology
from engine.verify_deploy import VerifyDeployOptions, verify_deployment

_BASE = Path(__file__).resolve().parents[2]
REPO_ROOT = _BASE.parent if _BASE.name == "mutants" else _BASE
REAL_HEX_A = "9aa9aff39303b33268917378585f1706cfec079a02aaabc6bf29c8df2cd5059d"
REAL_HEX_B = "806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c"
REAL_DIG_A = f"sha256:{REAL_HEX_A}"
REAL_DIG_B = f"sha256:{REAL_HEX_B}"
SHA40_GOOD = "a1b2c3d4e5f60718293a4b5c6d7e8f9a0b1c2d3e"
WILDCARD_IPV4 = ".".join(("0", "0", "0", "0"))
FIXED_NOW = datetime(2026, 12, 30, 12, 0, 0, tzinfo=UTC)


def _base_v2_topology(
    *, logical_dump: str = "pg_dump", roles: list[str] | None = None
) -> dict[str, Any]:
    return {
        "schema_version": "2.0",
        "client": "acme-r2",
        "environment": "production",
        "provider": "ssh_existing",
        "topology_mode": "separated",
        "deploy_trigger": {
            "mode": "ssh_forced_command",
            "protected_branch": "main",
            "require_manual_gate": True,
        },
        "artifact_delivery": {"profile": "ghcr", "require_qa11x_verdict": False},
        "proxy": {
            "engine": "traefik",
            "tls_mode": "internal",
            "traefik_provider_mode": "file_provider",
            "oshp_headers": True,
        },
        "backup": {
            "engine": "restic",
            "target": "sftp://backup.internal/acme-r2",
            "verify_restore_cron": "0 4 * * 0",
            "logical_dump": logical_dump,
            "sops_encrypted": True,
        },
        "nodes": [
            {
                "name": "app-01",
                "address": "10.30.0.10",
                "ssh_user": "ops-deploy",
                "ssh_port": 22,
                "stateful": True,
                "roles": roles or ["target_host", "postgres17"],
                "spec": {"cpu": 4, "ram_mb": 4096, "disk_gb": 50},
            }
        ],
    }


def _dr_report_payload(engine_name: str) -> dict[str, Any]:
    return {
        "schema_version": "1.0.0",
        "engine": engine_name,
        "dump_sha256": REAL_HEX_A,
        "source_dataset_sha256": REAL_HEX_B,
        "restored_dataset_sha256": REAL_HEX_B,
        "checksum_match": True,
        "row_count_source": 5,
        "row_count_restored": 5,
        "restore_duration_seconds": 4.0,
        "container_destroyed": True,
        "verified_at_utc": "2026-12-30T11:00:00Z",
    }


def _valid_k8s_deploy(cpu: str, memory: str) -> str:
    return (
        "apiVersion: apps/v1\n"
        "kind: Deployment\n"
        "metadata:\n"
        "  name: app\n"
        "spec:\n"
        "  template:\n"
        "    spec:\n"
        "      automountServiceAccountToken: false\n"
        "      containers:\n"
        "        - name: api\n"
        f'          image: "ghcr.io/example/api@sha256:{REAL_HEX_A}"\n'
        "          securityContext:\n"
        "            runAsNonRoot: true\n"
        "            runAsUser: 10001\n"
        "            runAsGroup: 10001\n"
        "            allowPrivilegeEscalation: false\n"
        "            readOnlyRootFilesystem: true\n"
        "            capabilities:\n"
        '              drop: ["ALL"]\n'
        "            seccompProfile:\n"
        "              type: RuntimeDefault\n"
        "          resources:\n"
        "            limits:\n"
        f'              cpu: "{cpu}"\n'
        f'              memory: "{memory}"\n'
    )


def _flux_git_repo_yaml(ref_line: str) -> str:
    return (
        "apiVersion: source.toolkit.fluxcd.io/v1\n"
        "kind: GitRepository\n"
        "metadata:\n"
        "  name: prod-repo\n"
        "spec:\n"
        "  ref:\n"
        f"    {ref_line}\n"
    )


# ---------------------------------------------------------------------------
# R2A-H01: GitLab include file check & extends list override bypasses
# ---------------------------------------------------------------------------


def test_r2a_h01_gitlab_include_must_reference_manual_deploy_file() -> None:
    """R2A-H01: Pinned ops-11x-templates include must actually reference deploy-ssh-forced-command.yml."""
    wrong_file = (
        "include:\n"
        '  - project: "ops-11x-templates/gitlab-cd-components"\n'
        '    ref: "v2.1.0"\n'
        '    file: "profile-a-gitlab-registry.yml"\n'
        "deploy_prod:\n"
        "  stage: deploy\n"
        "  extends: .ops11x_deploy_ssh_forced_command\n"
    )
    assert any(
        h.rule_id == "OPS-GL-004" for h in audit_gitlab_ci(".gitlab-ci.yml", wrong_file)
    )

    non_str_file = (
        "include:\n"
        '  - project: "ops-11x-templates/gitlab-cd-components"\n'
        '    ref: "v2.1.0"\n'
        "    file: 123\n"
        "deploy_prod:\n"
        "  stage: deploy\n"
        "  extends: .ops11x_deploy_ssh_forced_command\n"
    )
    assert any(
        h.rule_id == "OPS-GL-004"
        for h in audit_gitlab_ci(".gitlab-ci.yml", non_str_file)
    )

    list_file_ok = (
        "include:\n"
        '  - project: "ops-11x-templates/gitlab-cd-components"\n'
        '    ref: "v2.1.0"\n'
        "    file:\n"
        '      - "profile-a-gitlab-registry.yml"\n'
        '      - "/cd/deploy-ssh-forced-command.yml"\n'
        "deploy_prod:\n"
        "  stage: deploy\n"
        "  extends: .ops11x_deploy_ssh_forced_command\n"
    )
    assert audit_gitlab_ci(".gitlab-ci.yml", list_file_ok) == []


@pytest.mark.parametrize(
    ("extra_block", "extends_list", "expect_gl004"),
    [
        (
            ".override_auto:\n  when: always\n",
            '  - ".ops11x_deploy_ssh_forced_command"\n  - ".override_auto"\n',
            True,
        ),
        (
            ".override_rules:\n  rules:\n    - when: on_success\n",
            '  - ".ops11x_deploy_ssh_forced_command"\n  - ".override_rules"\n',
            True,
        ),
        (
            ".other_only:\n  variables:\n    X: y\n",
            '  - ".other_only"\n',
            True,
        ),
        (
            ".safe_vars:\n  variables:\n    X: y\n",
            '  - ".ops11x_deploy_ssh_forced_command"\n  - ".safe_vars"\n',
            False,
        ),
        (
            ".safe_manual:\n  when: manual\n",
            '  - ".ops11x_deploy_ssh_forced_command"\n  - ".safe_manual"\n',
            False,
        ),
        (
            ".override_before:\n  when: always\n",
            '  - ".override_before"\n  - ".ops11x_deploy_ssh_forced_command"\n',
            False,
        ),
        (
            '.non_dict_tpl: "scalar"\n',
            '  - ".ops11x_deploy_ssh_forced_command"\n  - ".non_dict_tpl"\n',
            False,
        ),
    ],
)
def test_r2a_h01_gitlab_extends_list_override_matrix(
    extra_block: str, extends_list: str, expect_gl004: bool
) -> None:
    """R2A-H01: Reject extends lists when a later template overrides when/rules unsafely."""
    ci_yaml = (
        "include:\n"
        '  - project: "ops-11x-templates/gitlab-cd-components"\n'
        '    ref: "v2.1.0"\n'
        '    file: "deploy-ssh-forced-command.yml"\n'
        f"{extra_block}"
        "deploy_prod:\n"
        "  stage: deploy\n"
        "  extends:\n"
        f"{extends_list}"
    )
    has_gl004 = any(
        h.rule_id == "OPS-GL-004" for h in audit_gitlab_ci(".gitlab-ci.yml", ci_yaml)
    )
    assert has_gl004 is expect_gl004


# ---------------------------------------------------------------------------
# R2A-H02: SARIF flow-map, anchor, and ports scope exit
# ---------------------------------------------------------------------------


def test_r2a_h02_sarif_flow_map_anchor_and_ports_scope_exit() -> None:
    """R2A-H02: Exit docker-socket-proxy on flow-maps/anchors; handle ports: indentless seqs."""
    flow_bypass = (
        "services:\n"
        "  docker-socket-proxy:\n"
        "    volumes:\n"
        "      - /var/run/docker.sock:/var/run/docker.sock:ro\n"
        '  evil-app: {volumes: ["/var/run/docker.sock:/var/run/docker.sock:ro"]}\n'
    )
    flow_rules = [h.rule_id for h in scan_file_lines("docker-compose.yml", flow_bypass)]
    assert flow_rules == ["OPS-SOC-001"]

    anchor_bypass = (
        "services:\n"
        "  docker-socket-proxy:\n"
        "    volumes:\n"
        "      - /var/run/docker.sock:/var/run/docker.sock:ro\n"
        "  evil-app: &evil\n"
        "    volumes:\n"
        "      - /var/run/docker.sock:/var/run/docker.sock:ro\n"
    )
    anchor_rules = [
        h.rule_id for h in scan_file_lines("docker-compose.yml", anchor_bypass)
    ]
    assert anchor_rules == ["OPS-SOC-001"]

    ports_scope = (
        "services:\n"
        "  db:\n"
        "    ports:\n"
        "    - 5432\n"
        "    other: {x: 1}\n"
        "    - 6379\n"
        "  web:\n"
        "    ports:\n"
        "      - 8080\n"
        "  - 3306\n"
    )
    port_hits = scan_file_lines("docker-compose.yml", ports_scope)
    assert len(port_hits) == 1
    assert port_hits[0].rule_id == "OPS-EXP-001"
    assert port_hits[0].start_line == 4


# ---------------------------------------------------------------------------
# R2A-H03: Legacy top-level virtual_keys[*].value in _ai_rules.py
# ---------------------------------------------------------------------------


def test_r2a_h03_legacy_top_level_virtual_keys_value_checked() -> None:
    """R2A-H03: Cleartext top-level virtual_keys[*].value triggers OPS-AI-003; env ref passes."""
    bad_cfg = json.dumps(
        {
            "budget_usd_monthly": 100.0,
            "virtual_keys": [
                {
                    "name": "legacy-vk",
                    "value": "plain-legacy-secret",
                    "budget_usd_monthly": 25.0,
                }
            ],
        }
    )
    bad_hits = audit_ai_config(Path("bifrost.json"), "bifrost.json", bad_cfg)
    assert any(h.rule_id == "OPS-AI-003" and h.severity == "CRITICAL" for h in bad_hits)

    good_cfg = json.dumps(
        {
            "budget_usd_monthly": 100.0,
            "virtual_keys": [
                {
                    "name": "legacy-vk",
                    "value": "env.LEGACY_VK",
                    "budget_usd_monthly": 25.0,
                }
            ],
        }
    )
    assert audit_ai_config(Path("bifrost.json"), "bifrost.json", good_cfg) == []


# ---------------------------------------------------------------------------
# R2A-M01: _token_econ._write_private_file SEC-04 FIFO/symlink delegation
# ---------------------------------------------------------------------------


def test_r2a_m01_token_econ_rejects_fifo_and_symlink_via_fs_safe(
    tmp_path: Path,
) -> None:
    """R2A-M01: _write_private_file rejects FIFO/symlink as OSError; cache falls back to 0700 dir."""
    fifo = tmp_path / "pipe.sarif"
    os.mkfifo(fifo)
    with pytest.raises(OSError, match="SEC-PATH-01"):
        _write_private_file(fifo, "{}\n")

    real = tmp_path / "real.sarif"
    real.write_text("{}\n", encoding="utf-8")
    sym = tmp_path / "sym.sarif"
    sym.symlink_to(real)
    with pytest.raises(OSError, match="SEC-PATH-01"):
        _write_private_file(sym, "{}\n")

    cache_dir = tmp_path / ".agents" / ".cache" / "sarif"
    cache_dir.mkdir(parents=True)
    os.mkfifo(cache_dir / "blocked.sarif")
    fb = Path(write_sarif_cache(tmp_path, "blocked.sarif", {"runs": []}))
    assert fb.is_file()
    assert stat.S_IMODE(fb.stat().st_mode) == 0o600
    assert stat.S_IMODE(fb.parent.stat().st_mode) == 0o700
    fb.unlink()
    fb.parent.rmdir()


# ---------------------------------------------------------------------------
# R2A-M02: GitHub Actions environment: production scalar & mapping syntax
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("env_snippet", "expect_gh004"),
    [
        ("    environment: production\n", False),
        ('    environment: "production" # manual gate\n', False),
        ("    environment: 'production'\n", False),
        ("    environment:\n      name: production\n", False),
        (
            "    environment:\n"
            "      # comment inside env mapping\n"
            "      url: https://app.example.com\n"
            "      name: 'production' # prod\n",
            False,
        ),
        ("    environment: production-staging\n", True),
        ("    environment: production2\n", True),
        ("    environment:\n      name: production-staging\n", True),
        (
            "    environment:\n"
            "      name: staging\n"
            "    steps:\n"
            "      - name: production\n"
            "        run: echo ok\n",
            True,
        ),
    ],
)
def test_r2a_m02_github_environment_production_gate(
    env_snippet: str, expect_gh004: bool
) -> None:
    """R2A-M02: Anchor scalar environment: production and support mapping environment.name."""
    wf = (
        "name: cd\n"
        "on: [workflow_dispatch]\n"
        "permissions:\n"
        "  contents: read\n"
        "jobs:\n"
        "  deploy_prod:\n"
        "    runs-on: ubuntu-24.04\n"
        f"{env_snippet}"
        "    steps:\n"
        "      - uses: ./local-action\n"
    )
    hits = audit_github_workflow(".github/workflows/cd.yml", wf)
    assert any(h.rule_id == "OPS-GH-004" for h in hits) is expect_gh004


# ---------------------------------------------------------------------------
# F1-12: K8s CPU/memory unit kinds & Flux GitRepository strict refs
# ---------------------------------------------------------------------------


def test_f1_12_k8s_limits_enforce_cpu_and_memory_unit_kinds() -> None:
    """F1-12: Reject Mi on cpu limit and m on memory limit while accepting valid pairs."""
    assert (
        audit_k8s_manifest(
            Path("k8s/ok.yaml"), "k8s/ok.yaml", _valid_k8s_deploy("200m", "256Mi")
        )
        == []
    )
    bad_cpu = audit_k8s_manifest(
        Path("k8s/c.yaml"), "k8s/c.yaml", _valid_k8s_deploy("256Mi", "256Mi")
    )
    assert [h.rule_id for h in bad_cpu] == ["OPS-K8S-002"]

    bad_mem = audit_k8s_manifest(
        Path("k8s/m.yaml"), "k8s/m.yaml", _valid_k8s_deploy("200m", "200m")
    )
    assert [h.rule_id for h in bad_mem] == ["OPS-K8S-002"]


@pytest.mark.parametrize(
    ("ref_line", "expect_ok"),
    [
        (f'commit: "{SHA40_GOOD}"', True),
        ('tag: "v2.1.0"', True),
        ('semver: "v1.2.3"', True),
        ('semver: "1.2.3"', True),
        ('commit: "abcdef123456"', False),
        (f'commit: "{"g" * 40}"', False),
        ("commit: 12345", False),
        ('tag: "latest"', False),
        ('tag: "main"', False),
        ('tag: "v1.*"', False),
        ('tag: "*"', False),
        ("tag: 123", False),
        ('semver: ">=1.0.0"', False),
        ('semver: "^1.2.0"', False),
        ('semver: "1.x"', False),
        ('semver: "*"', False),
        ("semver: 123", False),
    ],
)
def test_f1_12_flux_git_repo_strict_pinning(ref_line: str, expect_ok: bool) -> None:
    """F1-12: Flux GitRepository requires exact 40-hex commit, non-floating tag, or exact semver."""
    hits = audit_k8s_manifest(
        Path("gitops/repo.yaml"), "gitops/repo.yaml", _flux_git_repo_yaml(ref_line)
    )
    assert (hits == []) is expect_ok


# ---------------------------------------------------------------------------
# F1-13: YAML doubled single-quote '' escaping
# ---------------------------------------------------------------------------


def test_f1_13_yaml_scalars_doubled_single_quote_parsing() -> None:
    """F1-13: Doubled single-quote '' parses cleanly in scalars, flow lists, keys, and comments."""
    assert is_quoted("'it''s'") is True
    assert is_quoted("''''") is True
    assert is_quoted("'a''") is False
    assert is_quoted("'a' 'b'") is False

    parsed = parse_structured_text(
        "msg: 'it''s fine' # comment\narr: ['it''s, ok', 'a: b']\n'k''1': 'v''&1'\n"
    )
    assert parsed == {
        "msg": "it's fine",
        "arr": ["it's, ok", "a: b"],
        "k'1": "v'&1",
    }


# ---------------------------------------------------------------------------
# F1-14: audit_hardening *.Dockerfile, empty .env, >10 MiB fail-closed, O_NOFOLLOW
# ---------------------------------------------------------------------------


def test_f1_14_audit_hardening_dockerfile_empty_env_oversized_and_fifo(
    tmp_path: Path,
) -> None:
    """F1-14: Scan *.dockerfile, flag empty .env, emit fail-closed finding on >10 MiB and FIFO."""
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "app.dockerfile").write_text("FROM alpine:3.20\n", encoding="utf-8")
    (ws / ".env").write_text("", encoding="utf-8")
    (ws / "empty.yml").write_text("", encoding="utf-8")
    huge = ws / "huge.yml"
    with huge.open("wb") as fh:
        fh.truncate(10 * 1024 * 1024 + 16)

    sarif = audit_workspace(ws)
    by_uri = {
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]: r["ruleId"]
        for r in sarif["runs"][0]["results"]
    }
    assert by_uri["app.dockerfile"] == "OPS-IMG-DOCKERFILE"
    assert by_uri[".env"] == "OPS-SEC-001"
    assert by_uri["huge.yml"] == "OPS-AUDIT-LIMIT"
    assert "empty.yml" not in by_uri
    assert audit_main(["--workspace", str(ws)]) == 1

    fifo = ws / "race.yml"
    os.mkfifo(fifo)
    fifo_hits = _scan_single_file(fifo, ws)
    assert [h.rule_id for h in fifo_hits] == ["OPS-AUDIT-LIMIT"]


# ---------------------------------------------------------------------------
# F1-15: analyze_plan volumes-only Compose diff & malformed payloads
# ---------------------------------------------------------------------------


def test_f1_15_analyze_plan_volumes_only_compose_diff(tmp_path: Path) -> None:
    """F1-15: Detect removed Compose volumes even when services key is absent."""
    plan = tmp_path / "vols.json"
    plan.write_text(
        json.dumps({"before": {"volumes": {"pgdata": {}}}, "after": {"volumes": {}}}),
        encoding="utf-8",
    )
    res = analyze_plan(plan)
    assert res["risk_level"] == "DESTRUCTIVE"
    assert res["blocked"] is True
    assert res["destructive_targets"][0]["address"] == "volume.pgdata"

    keep_plan = tmp_path / "vols-keep.json"
    keep_doc: dict[str, Any] = {
        "before": {"volumes": {"pgdata": {}}},
        "after": {"volumes": {"pgdata": {}}},
    }
    keep_plan.write_text(json.dumps(keep_doc), encoding="utf-8")
    assert analyze_plan(keep_plan)["risk_level"] == "LOW"


@pytest.mark.parametrize(
    "bad_payload",
    [
        {"before": "not-dict", "after": {}},
        {"before": {}, "after": None},
        {"after": {}},
        {"services": ["not-dict"]},
        {"tasks": "not-list"},
        {"tasks": None},
        {"changed_tasks": {"bad": 1}},
        {"violations": "not-list"},
        {"squawk_violations": 42},
    ],
)
def test_f1_15_analyze_plan_rejects_malformed_payloads(
    tmp_path: Path, bad_payload: dict[str, Any]
) -> None:
    """F1-15: Malformed before/after/services/tasks/violations fail closed with PlanAnalysisError."""
    p = tmp_path / "bad.json"
    p.write_text(json.dumps(bad_payload), encoding="utf-8")
    with pytest.raises(PlanAnalysisError):
        analyze_plan(p)


# ---------------------------------------------------------------------------
# F1-16: _verify_checks HSTS/XFO/ports/restic & verify_deploy malformed http
# ---------------------------------------------------------------------------


def test_f1_16_verify_checks_hsts_xfo_ports_and_backup_receipts() -> None:
    """F1-16: Enforce positive HSTS max-age, valid XFO, /proto port strip, unparseable port & restic receipts."""
    base_http: dict[str, Any] = {
        "status_code": 200,
        "tls_version": "TLSv1.3",
        "cert_days_remaining": 30,
        "headers": {
            "Strict-Transport-Security": "max-age=0; includeSubDomains",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "ALLOWALL",
        },
    }
    ok_bad, errs_bad = check_http_observation(base_http)
    assert ok_bad is False
    assert len(errs_bad) == 2

    ok_same, errs_same = check_http_observation(
        {
            **base_http,
            "headers": {
                "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "sameorigin",
            },
        }
    )
    assert ok_same is True
    assert errs_same == []

    ok_proto_bad, errs_proto_bad = check_listening_ports(
        {"listening_ports": [{"host": WILDCARD_IPV4, "port": "5432/tcp"}]}
    )
    assert ok_proto_bad is False
    assert "sensitive port 5432" in errs_proto_bad[0]

    ok_loop, errs_loop = check_listening_ports(
        {"listening_ports": [{"host": "127.0.0.1", "port": "5432/tcp"}]}
    )
    assert ok_loop is True
    assert errs_loop == []

    ok_unp, errs_unp = check_listening_ports({"listening_ports": ["garbage", 123]})
    assert ok_unp is False
    assert len(errs_unp) == 2

    now_iso = datetime.now(UTC).isoformat()
    stale_iso = (datetime.now(UTC) - timedelta(hours=200)).isoformat()
    assert check_backup_evidence(
        {
            "engine": "restic",
            "status": "VERIFIED",
            "generated_at_utc": now_iso,
            "snapshot_sha256": REAL_HEX_A,
        }
    ) == (True, [])
    assert (
        check_backup_evidence(
            {
                "engine": "restic",
                "status": "VERIFIED",
                "generated_at_utc": stale_iso,
                "snapshot_sha256": REAL_HEX_A,
            }
        )[0]
        is False
    )
    assert (
        check_backup_evidence(
            {"engine": "restic", "status": "VERIFIED", "generated_at_utc": now_iso}
        )[0]
        is False
    )
    assert (
        check_backup_evidence(
            {"engine": "restic", "status": "VERIFIED", "snapshot_sha256": REAL_HEX_A}
        )[0]
        is False
    )


def test_f1_16_verify_deploy_rejects_malformed_observed_http(tmp_path: Path) -> None:
    """F1-16: Present non-dict observed.http fails closed instead of SKIPPED."""
    topo = tmp_path / "topo.json"
    topo.write_text(json.dumps(_base_v2_topology()), encoding="utf-8")
    obs = tmp_path / "obs.json"
    obs.write_text(
        json.dumps(
            {
                "containers": [
                    {
                        "name": "acme-app",
                        "status": "running",
                        "health": "healthy",
                        "restart_count": 0,
                        "image_digest": REAL_DIG_A,
                    }
                ],
                "rollback_digest": REAL_DIG_B,
                "http": "corrupted",
                "listening_ports": [],
                "backup_evidence": {"engine": "pbs", "status": "VERIFIED"},
            }
        ),
        encoding="utf-8",
    )
    res = verify_deployment(
        VerifyDeployOptions(
            topology_path=topo,
            app="acme-app",
            expected_digest=REAL_DIG_A,
            observed_file=obs,
        )
    )
    assert res["verdict"] == "FAIL"
    assert res["checks"]["http_tls_oshp"] == "FAIL"
    assert any("observed.http must be a JSON object" in b for b in res["blockers"])


# ---------------------------------------------------------------------------
# F1-17: Drift blocking-level CLI exit code & timeout threading into DNS
# ---------------------------------------------------------------------------


class _TimeoutProbeResp:
    status = 200

    def read(self, _n: int = 0) -> bytes:
        return b""

    def getheaders(self) -> list[tuple[str, str]]:
        return []


class _TimeoutProbeConn:
    def __init__(self, *_a: Any, **_kw: Any) -> None:
        self.sock = object()

    def request(self, *_a: Any, **_kw: Any) -> None:
        return None

    def getresponse(self) -> _TimeoutProbeResp:
        return _TimeoutProbeResp()

    def close(self) -> None:
        return None


def test_f1_17_drift_note_only_exits_zero(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """F1-17: Note-only OPS-DRIFT-SERVER exits 0 in drift CLI matching blocking=0."""
    topo = tmp_path / "topo.json"
    topo.write_text(json.dumps(_base_v2_topology()), encoding="utf-8")
    obs = tmp_path / "obs-note.json"
    obs.write_text(
        json.dumps(
            {
                "target": "https://app.example.org/health",
                "tls_version": "TLSv1.3",
                "cert_days_remaining": 30,
                "headers": {
                    "Strict-Transport-Security": "max-age=63072000",
                    "X-Content-Type-Options": "nosniff",
                    "X-Frame-Options": "DENY",
                    "Referrer-Policy": "no-referrer",
                    "Permissions-Policy": "geolocation=()",
                    "Content-Security-Policy": "default-src 'self'",
                    "Server": "nginx/1.27.0",
                },
            }
        ),
        encoding="utf-8",
    )

    rc_direct = drift_main(
        ["--topology", str(topo), "--observed-state", str(obs), "--summary"]
    )
    direct_out = json.loads(capsys.readouterr().out)
    assert rc_direct == 0
    assert direct_out["total"] == 1
    assert direct_out["blocking"] == 0

    rc_cli = cli_main(
        ["drift", "--topology", str(topo), "--observed-state", str(obs), "--json"]
    )
    cli_out = json.loads(capsys.readouterr().out)
    assert rc_cli == 0
    assert cli_out["status"] == "PASS"
    assert cli_out["result"]["total"] == 1
    assert cli_out["result"]["blocking"] == 0


def test_f1_17_drift_and_verify_thread_dns_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F1-17: Caller timeout threads into _getaddrinfo_bounded for both drift and verify-deploy."""
    seen_timeouts: list[float] = []

    def _fake_getaddr(_host: str, port: int, timeout: float) -> list[Any]:
        seen_timeouts.append(timeout)
        return [(2, 1, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr(audit_drift_mod, "_getaddrinfo_bounded", _fake_getaddr)
    monkeypatch.setattr(audit_drift_mod, "_PinnedHTTPSConnection", _TimeoutProbeConn)
    monkeypatch.setattr(verify_deploy_mod, "_PinnedHTTPSConnection", _TimeoutProbeConn)

    audit_drift_mod._probe_live_https("https://example.com/", 1.75)
    verify_deploy_mod._probe_live_health(
        "https://example.com/health", 2.25, _base_v2_topology()
    )
    assert seen_timeouts == [1.75, 2.25]


# ---------------------------------------------------------------------------
# F1-18: Topology rejects explicit null on 8 non-nullable optional fields
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "mutator",
    [
        lambda d: d.__setitem__("topology_mode", None),
        lambda d: d.__setitem__("deploy_trigger", None),
        lambda d: d["proxy"].__setitem__("traefik_provider_mode", None),
        lambda d: d["backup"].__setitem__("logical_dump", None),
        lambda d: d["nodes"][0].__setitem__("address", None),
        lambda d: d["nodes"][0].__setitem__("ssh_user", None),
        lambda d: d["nodes"][0].__setitem__("ssh_port", None),
        lambda d: d["nodes"][0].__setitem__("spec", None),
    ],
)
def test_f1_18_topology_rejects_explicit_null_optional_fields(mutator: Any) -> None:
    """F1-18: Explicit null on any of the 8 non-nullable optional fields raises TopologyValidationError."""
    doc = _base_v2_topology()
    mutator(doc)
    with pytest.raises(TopologyValidationError):
        validate_topology_dict(doc)


def test_f1_18_topology_allows_omitted_optional_fields() -> None:
    """F1-18: Omitting all 8 optional keys remains valid on ssh_existing topologies."""
    minimal: dict[str, Any] = {
        "schema_version": "2.0",
        "client": "acme-min",
        "environment": "production",
        "provider": "ssh_existing",
        "artifact_delivery": {"profile": "ghcr", "require_qa11x_verdict": False},
        "proxy": {"engine": "traefik", "tls_mode": "internal"},
        "backup": {
            "engine": "restic",
            "target": "sftp://backup.internal/acme-min",
            "verify_restore_cron": "0 4 * * 0",
        },
        "nodes": [{"name": "app-01", "roles": ["target_host"]}],
    }
    assert validate_topology_dict(minimal)["client"] == "acme-min"


# ---------------------------------------------------------------------------
# F1-19: DR restore DB engine parity vs topology logical_dump & node roles
# ---------------------------------------------------------------------------


def test_f1_19_dr_restore_db_engine_parity_checks(tmp_path: Path) -> None:
    """F1-19: Cross-check report engine against backup.logical_dump and DB node roles."""
    assert _node_db_roles("non-dict") == set()

    pg_topo = tmp_path / "pg-topo.json"
    pg_topo.write_text(
        json.dumps(_base_v2_topology(logical_dump="pg_dump", roles=["postgres17"])),
        encoding="utf-8",
    )
    mysql_rep = tmp_path / "mysql-rep.json"
    mysql_rep.write_text(json.dumps(_dr_report_payload("mysql")), encoding="utf-8")

    mismatch = verify_dr_restore(
        pg_topo, DrVerifyOptions(report_path=mysql_rep, now_utc=FIXED_NOW)
    )
    assert mismatch["verdict"] == "UNVERIFIED"
    assert any("backup.logical_dump" in b for b in mismatch["blockers"])
    assert any("database node roles" in b for b in mismatch["blockers"])

    mysql_topo = tmp_path / "mysql-topo.json"
    mysql_topo.write_text(
        json.dumps(_base_v2_topology(logical_dump="mysqldump", roles=["mysql"])),
        encoding="utf-8",
    )
    ok_mysql = verify_dr_restore(
        mysql_topo, DrVerifyOptions(report_path=mysql_rep, now_utc=FIXED_NOW)
    )
    assert ok_mysql["verdict"] == "VERIFIED"

    role_only_topo = tmp_path / "role-only-topo.json"
    role_only_topo.write_text(
        json.dumps(_base_v2_topology(logical_dump="none", roles=["mysql"])),
        encoding="utf-8",
    )
    pg_rep = tmp_path / "pg-rep.json"
    pg_rep.write_text(json.dumps(_dr_report_payload("postgres17")), encoding="utf-8")
    role_mismatch = verify_dr_restore(
        role_only_topo, DrVerifyOptions(report_path=pg_rep, now_utc=FIXED_NOW)
    )
    assert role_mismatch["verdict"] == "UNVERIFIED"
    assert any("database node roles" in b for b in role_mismatch["blockers"])


# ---------------------------------------------------------------------------
# F1-21: mutmut_gates contract/CLI tests & real subprocess cosign test
# ---------------------------------------------------------------------------


def test_f1_21_mutmut_gates_targets_and_contracts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F1-21: Verify _verify_pyproject_targets and verify_execution_contracts pass/fail paths."""
    with pytest.raises(FileNotFoundError, match="QA-MUT-01"):
        mutmut_gates._verify_pyproject_targets(tmp_path / "missing.toml")

    no_keys = tmp_path / "nokeys.toml"
    no_keys.write_text("[tool.mutmut]\n", encoding="utf-8")
    with pytest.raises(ValueError, match="QA-MUT-01"):
        mutmut_gates._verify_pyproject_targets(no_keys)

    bad_target = tmp_path / "bad.toml"
    bad_target.write_text(
        '[tool.mutmut]\npaths_to_mutate = ["../escape", "tests/"]\n', encoding="utf-8"
    )
    with pytest.raises(ValueError, match="QA-MUT-01"):
        mutmut_gates._verify_pyproject_targets(bad_target)

    str_src = tmp_path / "str.toml"
    str_src.write_text('[tool.mutmut]\npaths_to_mutate = "src/"\n', encoding="utf-8")
    mutmut_gates._verify_pyproject_targets(str_src)

    django_dir = tmp_path / "dj"
    django_dir.mkdir()
    (django_dir / "manage.py").write_text("#!/usr/bin/env python3\n", encoding="utf-8")
    dj_toml = django_dir / "pyproject.toml"
    dj_toml.write_text('[tool.mutmut]\nsource_paths = ["billing/"]\n', encoding="utf-8")
    monkeypatch.delenv("MUTMUT_BASELINE_TIMEOUT_SEC", raising=False)
    assert mutmut_gates.verify_execution_contracts(dj_toml) == 30

    monkeypatch.setenv("MUTMUT_BASELINE_TIMEOUT_SEC", "15")
    assert mutmut_gates.verify_execution_contracts(dj_toml) == 15

    monkeypatch.setenv("MUTMUT_BASELINE_TIMEOUT_SEC", "31")
    with pytest.raises(ValueError, match="QA-MUT-02"):
        mutmut_gates.verify_execution_contracts(dj_toml)


def test_f1_21_mutmut_gates_load_output_zero_mutants_and_main(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F1-21: Verify _load_mutmut_output fallback/error, zero-mutant fail-closed, and main()."""
    rep_pass = tmp_path / "pass.txt"
    rep_pass.write_text("killed: 9\nsurvived: 1\n", encoding="utf-8")
    assert "killed: 9" in mutmut_gates._load_mutmut_output(rep_pass)

    calls: list[list[str]] = []

    def _fake_fallback(cmd: list[str], _t: int) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        if "--all" in cmd:
            return subprocess.CompletedProcess(
                cmd, 2, "", "Error: No such option: --all"
            )
        return subprocess.CompletedProcess(cmd, 0, "killed: 4\n", "")

    monkeypatch.setattr(mutmut_gates, "_run_mutmut_results", _fake_fallback)
    assert "killed: 4" in mutmut_gates._load_mutmut_output(None, timeout_s=10)
    assert len(calls) == 2

    monkeypatch.setattr(
        mutmut_gates,
        "_run_mutmut_results",
        lambda cmd, _t: subprocess.CompletedProcess(cmd, 1, "", "boom"),
    )
    with pytest.raises(RuntimeError, match="QA-MUT-04"):
        mutmut_gates._load_mutmut_output(None, timeout_s=10)

    passed_zero, msi_zero, msg_zero = mutmut_gates.evaluate_mutation_score(
        mutmut_gates.MutationSummary(0, 0, 0, 0, 5, 0)
    )
    assert passed_zero is False
    assert msi_zero == 0.0
    assert "0 mutantes evaluables" in msg_zero

    pyproj = REPO_ROOT / "pyproject.toml"
    monkeypatch.delenv("MUTMUT_BASELINE_TIMEOUT_SEC", raising=False)
    rc_pass = mutmut_gates.main(
        ["--pyproject", str(pyproj), "--report-file", str(rep_pass)]
    )
    assert rc_pass == mutmut_gates.EXIT_OK
    assert "MSI=90.00%" in capsys.readouterr().out

    rep_zero = tmp_path / "zero.txt"
    rep_zero.write_text("skipped: 3\n", encoding="utf-8")
    rc_zero = mutmut_gates.main(
        ["--pyproject", str(pyproj), "--report-file", str(rep_zero)]
    )
    assert rc_zero == mutmut_gates.EXIT_GATE_FAIL
    assert "0 mutantes evaluables" in capsys.readouterr().err


def test_f1_21_cosign_verify_blob_real_subprocess(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F1-21: Real executable subprocess test for run_cosign_verify_blob."""
    import shutil
    import tempfile

    exec_root = REPO_ROOT / ".agents/.cache"
    exec_root.mkdir(parents=True, exist_ok=True)
    exec_dir = Path(tempfile.mkdtemp(prefix="cosign-bin-", dir=str(exec_root)))
    try:
        marker = tmp_path / "argv.log"
        cosign_ok = exec_dir / "cosign-ok"
        cosign_ok.write_text(
            f'#!/bin/sh\nprintf \'%s\\n\' "$@" > "{marker}"\nexit 0\n',
            encoding="utf-8",
        )
        cosign_ok.chmod(0o700)

        cosign_fail = exec_dir / "cosign-fail"
        cosign_fail.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        cosign_fail.chmod(0o700)

        artifact = tmp_path / "artifact.json"
        bundle = tmp_path / "artifact.json.cosign.bundle"
        pubkey = tmp_path / "cosign.pub"
        artifact.write_text("{}\n", encoding="utf-8")
        bundle.write_text("{}\n", encoding="utf-8")
        pubkey.write_text("KEY\n", encoding="utf-8")

        monkeypatch.setenv("OPS11X_COSIGN_BIN", str(cosign_ok))
        monkeypatch.setenv("OPS11X_COSIGN_PUBLIC_KEY", str(pubkey))
        monkeypatch.delenv("OPS11X_COSIGN_CERT_IDENTITY", raising=False)
        monkeypatch.delenv("OPS11X_COSIGN_CERT_OIDC_ISSUER", raising=False)

        assert run_cosign_verify_blob(artifact, bundle) is None
        assert marker.read_text(encoding="utf-8").splitlines() == [
            "verify-blob",
            "--key",
            str(pubkey),
            "--bundle",
            str(bundle),
            str(artifact),
        ]

        monkeypatch.setenv("OPS11X_COSIGN_BIN", str(cosign_fail))
        err_fail = run_cosign_verify_blob(artifact, bundle)
        assert err_fail is not None
        assert "verification failed" in err_fail

        monkeypatch.setenv("OPS11X_COSIGN_BIN", str(cosign_ok))
        monkeypatch.delenv("OPS11X_COSIGN_PUBLIC_KEY", raising=False)
        monkeypatch.setenv("OPS11X_COSIGN_CERT_IDENTITY", "https://ci.example/job")
        monkeypatch.setenv("OPS11X_COSIGN_CERT_OIDC_ISSUER", "https://issuer.example")
        assert run_cosign_verify_blob(artifact, bundle) is None
        assert "--certificate-identity" in marker.read_text(encoding="utf-8")
    finally:
        shutil.rmtree(exec_dir, ignore_errors=True)


# ---------------------------------------------------------------------------
# AUD5-012: Active tests/lab/** fixtures purged of ADR-0002 leftovers
# ---------------------------------------------------------------------------


def test_aud5_012_observed_drift_migrated_to_aws() -> None:
    """AUD5-012: observed-drift.json uses AWS OpenTofu drift and zero Proxmox/Ansible leftovers."""
    drift_doc = json.loads(
        (REPO_ROOT / "tests/lab/degraded/observed-drift.json").read_text(
            encoding="utf-8"
        )
    )
    assert "ansible_changed_tasks" not in drift_doc
    tofu_res = drift_doc["tofu_drift_resources"]
    assert any("aws_instance" in r for r in tofu_res)
    assert any("aws_db_instance" in r for r in tofu_res)
    assert all("proxmox_virtual_environment_vm" not in r for r in tofu_res)


@pytest.mark.parametrize(
    "lab_dir",
    [
        "nominal",
        "nominal-proxmox-zot",
        "dogfood-qa-11x-hub",
        "nominal-observability-greenmask",
        "nominal-k8s-ai-gateway",
    ],
)
def test_aud5_012_active_lab_topologies_are_v2_without_semaphore(lab_dir: str) -> None:
    """AUD5-012: Active lab topologies use v2.0 + ssh_forced_command and zero semaphore role."""
    topo = load_topology(REPO_ROOT / "tests/lab" / lab_dir / "client-topology.yaml")
    assert topo["schema_version"] == "2.0"
    assert topo["deploy_trigger"]["mode"] == "ssh_forced_command"
    all_roles = [r for node in topo["nodes"] for r in node["roles"]]
    assert "semaphore" not in all_roles


def test_req107_dockerfile_all_22_binary_sha256_pins_are_valid_64hex() -> None:
    """REQ-107 / Ground-Truth Lab catch: all 22 *_SHA256_{AMD64,ARM64} ARGs are 64-hex non-synthetic."""
    df = (REPO_ROOT / "docker/base-ops-11x/Dockerfile").read_text(encoding="utf-8")
    binaries = (
        "OPENTOFU",
        "TFLINT",
        "SOPS",
        "AGE",
        "CONFTEST",
        "TRIVY",
        "RESTIC",
        "COSIGN",
        "SQUAWK",
        "GITLEAKS",
        "GREENMASK",
    )
    for binary in binaries:
        for arch in ("AMD64", "ARM64"):
            m = re.search(
                rf"^ARG\s+{binary}_SHA256_{arch}=([a-f0-9]{{64}})\s*$",
                df,
                flags=re.MULTILINE,
            )
            assert m is not None, (
                f"Invalid or truncated SHA-256 pin for {binary}_{arch}"
            )
            assert not is_synthetic_sha256_hex(m.group(1)), (
                f"Synthetic SHA-256 detected for {binary}_{arch}"
            )


def test_base_ops_11x_multiarch_builder_and_dockerfile_cross_arch_smoke() -> None:
    """Multi-arch builder uses BuildKit docker-container (zero privileged binfmt) and verifies target arch."""
    df = (REPO_ROOT / "docker/base-ops-11x/Dockerfile").read_text(encoding="utf-8")
    assert "\nARG TARGETARCH\n" in df
    assert "ARG TARGETARCH=" not in df
    assert 'test "$(id -u)" = "10001"' in df
    assert r"d[\"target_arch\"]==m" in df
    assert "sha256sum -c /opt/ops11x/bin.sha256sums" in df

    builder = REPO_ROOT / "scripts/build-base-ops-11x.sh"
    assert builder.is_file()
    assert bool(builder.stat().st_mode & 0o111)
    src = builder.read_text(encoding="utf-8")
    assert "--driver docker-container --bootstrap" in src
    assert "linux/amd64,linux/arm64" in src
    assert "--privileged" not in src
    assert "tonistiigi/binfmt" not in src
