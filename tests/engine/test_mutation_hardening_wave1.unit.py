# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Wave 1 mutation hardening unit tests: _gitlab_rules, _external_scanners, _topology_schema."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from engine._external_scanners import load_external_findings, sanitize_sarif_uri
from engine._gitlab_rules import (
    _collect_block_body,
    _preprocess_gitlab_yaml,
    audit_gitlab_ci,
    convert_gitleaks_entry,
    is_gitlab_ci_file,
    is_gitleaks_entry,
)
from engine._topology_schema import (
    TopologyValidationError,
    scan_dict_cleartext_secrets,
    scan_raw_cleartext_secrets,
    validate_topology_dict,
)


def _valid_topology() -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "client": "acme-corp",
        "environment": "production",
        "provider": "ssh_existing",
        "topology_mode": "separated",
        "deploy_trigger": {
            "mode": "ssh_forced_command",
            "protected_branch": "main",
            "require_manual_gate": True,
        },
        "artifact_delivery": {
            "profile": "gitlab_registry",
            "require_qa11x_verdict": True,
        },
        "proxy": {
            "engine": "traefik",
            "tls_mode": "letsencrypt",
            "traefik_provider_mode": "file_provider",
            "oshp_headers": True,
        },
        "backup": {
            "engine": "restic",
            "target": "s3://backups/acme",
            "verify_restore_cron": "0 3 * * 0",
            "logical_dump": "pg_dump",
            "sops_encrypted": True,
        },
        "nodes": [
            {
                "name": "app-01",
                "address": "10.0.0.10",
                "ssh_user": "deploy_ops",
                "ssh_port": 22,
                "stateful": False,
                "roles": ["target_host", "traefik"],
                "spec": {"cpu": 4, "ram_mb": 4096, "disk_gb": 80, "vlan": 100},
            }
        ],
    }


# ---------------------------------------------------------------------------
# engine/_gitlab_rules.py
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        (".gitlab-ci.yml", True),
        (".gitlab-ci.yaml", True),
        (".GITLAB-CI.YML", True),
        ("app.gitlab-ci.yml", True),
        ("APP.GITLAB-CI.YAML", True),
        ("deploy.yml", False),
        ("gitlab-ci.yml", False),
    ],
)
def test_gitlab_is_file_detection(name: str, expected: bool) -> None:
    assert is_gitlab_ci_file(Path(name)) is expected


def test_gitlab_block_scalar_and_preprocess_boundaries() -> None:
    lines = ["  script: |", "    echo one", "", '    echo "a\\b"', "  stage: test"]
    body, next_idx = _collect_block_body(lines, 1, 2)
    assert body == 'echo one echo "a\\b"'
    assert next_idx == 4

    eof_body, eof_idx = _collect_block_body(["  x: |", "    only"], 1, 2)
    assert eof_body == "only"
    assert eof_idx == 2

    raw = (
        "job:\n"
        "  before_script: !reference [.base, script]\n"
        "  script: |-\n"
        '    echo "hi\\there"\n'
        "    echo two\n"
        "  stage: build\n"
    )
    processed = _preprocess_gitlab_yaml(raw)
    assert 'before_script: "yaml_tag" [.base, script]' in processed
    assert 'script: "echo \\"hi\\\\there\\" echo two"' in processed
    assert "  stage: build" in processed


def test_gitlab_fallback_raw_findings_exact_fields() -> None:
    uri = ".gitlab-ci.yml"
    hits_plain = audit_gitlab_ci(uri, "job: &anchor\n  stage: test\n")
    assert len(hits_plain) == 1
    assert hits_plain[0].rule_id == "OPS-GL-001"
    assert hits_plain[0].severity == "HIGH"
    assert hits_plain[0].uri == uri
    assert hits_plain[0].start_line == 1
    assert "unsupported anchors/tags" in hits_plain[0].message

    raw_bad = "deploy: &a\n  script: use SEMAPHORE_API_TOKEN\n  stage: deploy\n"
    hits_all = audit_gitlab_ci(uri, raw_bad)
    by_id = {h.rule_id: h for h in hits_all}
    assert set(by_id) == {"OPS-GL-001", "OPS-GL-003", "OPS-GL-004"}
    assert by_id["OPS-GL-003"].severity == "CRITICAL"
    assert "protected-branch guard" in by_id["OPS-GL-003"].message
    assert by_id["OPS-GL-004"].severity == "HIGH"
    assert "when: manual gate" in by_id["OPS-GL-004"].message

    raw_guarded = (
        "deploy: &a\n"
        '  if: ci_commit_ref_protected == "true"\n'
        "  script: use SSH_PRIVATE_KEY\n"
        "  when: MANUAL\n"
    )
    hits_guarded = audit_gitlab_ci(uri, raw_guarded)
    assert [h.rule_id for h in hits_guarded] == ["OPS-GL-001"]


def test_gitlab_includes_and_non_dict_document() -> None:
    assert audit_gitlab_ci(".gitlab-ci.yml", '["not-a-dict"]') == []

    good_single = (
        "include:\n"
        "  project: ops-11x-templates/ci\n"
        "  ref: v1.2.3-rc1\n"
        "  file: /gate.yml\n"
    )
    assert audit_gitlab_ci(".gitlab-ci.yml", good_single) == []

    good_sha = (
        "include:\n"
        "  - local: /ci/base.yml\n"
        "  - project: ops-11x-templates\n"
        "    ref: 0123456789abcdef0123456789abcdef01234567\n"
    )
    assert audit_gitlab_ci(".gitlab-ci.yml", good_sha) == []

    bad_inc = (
        "include:\n"
        "  - https://example.invalid/raw.yml\n"
        "  - remote: https://example.invalid/r.yml\n"
        "  - project: ops-11x-templates-evil/ci\n"
        "    ref: v1.0.0\n"
        "  - project: ops-11x-templates/ci\n"
        "    ref: main\n"
    )
    hits = audit_gitlab_ci("ci.gitlab-ci.yml", bad_inc)
    assert len(hits) == 4
    assert all(h.rule_id == "OPS-GL-002" for h in hits)
    assert all(h.severity == "HIGH" for h in hits)
    assert all(h.uri == "ci.gitlab-ci.yml" for h in hits)
    assert all(h.start_line == 1 for h in hits)
    assert all("ops-11x-templates" in h.message for h in hits)


def test_gitlab_root_defaults_and_variables_exact_messages() -> None:
    doc = (
        "default:\n"
        "  executor: SHELL\n"
        "variables:\n"
        '  KEY: "$OPS11X_DEPLOY_KEY"\n'
        "stages:\n"
        "  - build\n"
        ".deploy-prod:\n"
        "  stage: deploy\n"
    )
    hits = audit_gitlab_ci(".gitlab-ci.yml", doc)
    by_id = {h.rule_id: h for h in hits}
    assert set(by_id) == {"OPS-GL-001", "OPS-GL-003"}
    assert by_id["OPS-GL-001"].severity == "CRITICAL"
    assert "Top-level default section" in by_id["OPS-GL-001"].message
    assert by_id["OPS-GL-003"].severity == "CRITICAL"
    assert "Root variables expose deploy token" in by_id["OPS-GL-003"].message


@pytest.mark.parametrize(
    ("doc", "expected_ids"),
    [
        (
            "j1:\n  tags:\n    - PROD-HOST\n",
            {"OPS-GL-001"},
        ),
        (
            "j1:\n  tags: not-a-list\n",
            set(),
        ),
        (
            "j1:\n  before_script: echo $SSH_PRIVATE_KEY\n  rules:\n    - when: never\n",
            {"OPS-GL-003"},
        ),
        (
            "j1:\n  after_script: echo $SEMAPHORE_API_TOKEN\n  rules:\n    - bad-item\n",
            {"OPS-GL-003"},
        ),
        (
            "j1:\n  variables:\n    A: OPS11X_DEPLOY_KEY\n  rules:\n    - when: never\n    - if: '$CI_COMMIT_REF_PROTECTED == \"true\"'\n      when: manual\n",
            set(),
        ),
        (
            "j1:\n  script: echo OPS11X_DEPLOY_KEY\n  rules:\n    - if: '$CI_COMMIT_REF_PROTECTED == \"true\"'\n    - if: '$CI_PIPELINE_SOURCE == \"push\"'\n",
            {"OPS-GL-003"},
        ),
        (
            "deploy-prod:\n  script: echo hi\n  when: MANUAL\n",
            set(),
        ),
        (
            "deploy-prod:\n  script: echo hi\n  rules:\n    - when: never\n    - when: manual\n",
            set(),
        ),
        (
            "deploy-prod:\n  script: echo hi\n  rules:\n    - when: never\n",
            {"OPS-GL-004"},
        ),
        (
            "deploy-prod:\n  script: echo hi\n  rules:\n    - when: manual\n    - when: on_success\n",
            {"OPS-GL-004"},
        ),
        (
            "deploy-prod:\n  script: echo hi\n  rules:\n    - not-a-dict\n",
            {"OPS-GL-004"},
        ),
        (
            "deploy-staging:\n  stage: build\n  script: echo ok\n",
            set(),
        ),
    ],
)
def test_gitlab_job_rules_matrix(doc: str, expected_ids: set[str]) -> None:
    hits = audit_gitlab_ci(".gitlab-ci.yml", doc)
    assert {h.rule_id for h in hits} == expected_ids


def test_gitlab_job_exact_finding_messages_and_gitleaks_defaults() -> None:
    doc = (
        "prod_deploy:\n"
        "  executor: shell\n"
        "  stage: deploy\n"
        "  script: echo $SEMAPHORE_API_TOKEN\n"
    )
    hits = audit_gitlab_ci("a.gitlab-ci.yml", doc)
    by_id = {h.rule_id: h for h in hits}
    assert by_id["OPS-GL-001"].severity == "CRITICAL"
    assert "Job 'prod_deploy' uses shell executor" in by_id["OPS-GL-001"].message
    assert by_id["OPS-GL-003"].severity == "CRITICAL"
    assert (
        "Job 'prod_deploy' accesses deploy credentials" in by_id["OPS-GL-003"].message
    )
    assert by_id["OPS-GL-004"].severity == "HIGH"
    assert "Production deploy job 'prod_deploy'" in by_id["OPS-GL-004"].message

    assert is_gitleaks_entry({"RuleID": "k", "File": "a.py"}) is True
    assert is_gitleaks_entry({"RuleID": "k", "Fingerprint": "fp"}) is True
    assert is_gitleaks_entry({"RuleID": "k"}) is False
    assert is_gitleaks_entry({"File": "a.py"}) is False

    f_def = convert_gitleaks_entry(
        {"RuleID": "", "File": "", "StartLine": 0, "Secret": "raw-val"},
        sanitize_sarif_uri,
    )
    assert f_def.rule_id == "GITLEAKS-generic-secret"
    assert f_def.severity == "CRITICAL"
    assert f_def.uri == "gitleaks"
    assert f_def.start_line == 1
    assert f_def.message == (
        "Gitleaks redacted secret finding: Potential secret (generic-secret)"
    )

    f_num = convert_gitleaks_entry(
        {
            "RuleID": "aws-key",
            "File": "cfg/app.env",
            "StartLine": 9,
            "Description": "AWS key",
        },
        sanitize_sarif_uri,
    )
    assert f_num.rule_id == "GITLEAKS-aws-key"
    assert f_num.uri == "cfg/app.env"
    assert f_num.start_line == 9
    assert f_num.message == "Gitleaks redacted secret finding: AWS key"


# ---------------------------------------------------------------------------
# engine/_external_scanners.py
# ---------------------------------------------------------------------------


def test_external_sanitize_sarif_uri_boundaries() -> None:
    assert sanitize_sarif_uri("  ./a\\b//./c  ") == "a/b/c"
    assert sanitize_sarif_uri("") == "unknown"
    assert sanitize_sarif_uri("./.") == "unknown"

    with pytest.raises(ValueError, match="SEC-PATH-01 NUL byte forbidden"):
        sanitize_sarif_uri("a\x00b")
    for bad_abs in ("/etc/passwd", "file:///etc/hosts", "FILE://a", "C:\\win", "d:rel"):
        with pytest.raises(ValueError, match="SEC-PATH-01 absolute path forbidden"):
            sanitize_sarif_uri(bad_abs)
    with pytest.raises(ValueError, match="SEC-PATH-01 path traversal forbidden"):
        sanitize_sarif_uri("a/../secret.txt")


def test_external_sarif_levels_locations_and_suppressions(tmp_path: Path) -> None:
    sarif_path = tmp_path / "ext.sarif.json"
    sarif_path.write_text(
        json.dumps(
            {
                "runs": [
                    "not-a-dict",
                    {
                        "results": [
                            "not-a-dict",
                            {
                                "ruleId": "R-ACC",
                                "suppressions": [{"status": "accepted"}],
                            },
                            {
                                "ruleId": "R-REV",
                                "level": "ERROR",
                                "suppressions": [{"status": "underReview"}],
                                "locations": [
                                    {
                                        "physicalLocation": {
                                            "artifactLocation": {"uri": "src/a.py"},
                                            "region": {"startLine": 12},
                                        }
                                    }
                                ],
                                "message": {"text": "err msg"},
                            },
                            {"level": "note", "suppressions": "bad"},
                            {"level": "none", "locations": []},
                            {
                                "ruleId": "R-UNK",
                                "level": "other",
                                "properties": {"severity": "CRITICAL"},
                                "locations": [
                                    {"physicalLocation": {"region": {"startLine": 0}}}
                                ],
                            },
                        ]
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    hits = load_external_findings([sarif_path], workspace_root=tmp_path)
    assert len(hits) == 4
    assert (hits[0].rule_id, hits[0].severity, hits[0].uri, hits[0].start_line) == (
        "R-REV",
        "HIGH",
        "src/a.py",
        12,
    )
    assert hits[0].message == "err msg"
    assert (hits[1].rule_id, hits[1].severity, hits[1].uri, hits[1].start_line) == (
        "OPS-EXT-001",
        "LOW",
        "external",
        1,
    )
    assert hits[1].message == "External finding OPS-EXT-001"
    assert hits[2].severity == "LOW"
    assert (hits[3].rule_id, hits[3].severity, hits[3].uri, hits[3].start_line) == (
        "R-UNK",
        "CRITICAL",
        "external",
        1,
    )


def test_external_trivy_conftest_ansible_and_edge_payloads(tmp_path: Path) -> None:
    trivy_p = tmp_path / "trivy.json"
    trivy_p.write_text(
        json.dumps(
            {
                "Results": [
                    "skip-me",
                    {
                        "Target": "",
                        "Misconfigurations": [
                            "skip-mis",
                            {"ID": "PASS-1", "Status": "PASS"},
                            {
                                "ID": "",
                                "Severity": "",
                                "Title": "From Title",
                                "CauseMetadata": {"StartLine": 0},
                            },
                            {
                                "ID": "AVD-01",
                                "Severity": "LOW",
                                "Message": "Direct Msg",
                                "CauseMetadata": {"StartLine": 7},
                            },
                        ],
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    t_hits = load_external_findings([trivy_p])
    assert len(t_hits) == 2
    assert (
        t_hits[0].rule_id,
        t_hits[0].severity,
        t_hits[0].uri,
        t_hits[0].start_line,
        t_hits[0].message,
    ) == (
        "TRIVY-IAC",
        "HIGH",
        "trivy",
        1,
        "From Title",
    )
    assert (
        t_hits[1].rule_id,
        t_hits[1].severity,
        t_hits[1].start_line,
        t_hits[1].message,
    ) == (
        "AVD-01",
        "LOW",
        7,
        "Direct Msg",
    )

    list_p = tmp_path / "list.json"
    list_p.write_text(
        json.dumps(
            [
                "non-dict",
                {"unrelated": True},
                {"filename": "", "failures": [{"msg": "deny"}], "warnings": ["warn1"]},
                {
                    "check_name": "",
                    "severity": "",
                    "description": "",
                    "location": {"path": "", "lines": {"begin": 0}},
                },
                {
                    "check_name": "no-latest",
                    "severity": "HIGH",
                    "description": "Pin image",
                    "location": {"path": "site.yml", "lines": {"begin": 5}},
                },
            ]
        ),
        encoding="utf-8",
    )
    l_hits = load_external_findings([list_p])
    assert len(l_hits) == 4
    assert (
        l_hits[0].rule_id,
        l_hits[0].severity,
        l_hits[0].uri,
        l_hits[0].start_line,
        l_hits[0].message,
    ) == ("OPA-CONFTEST", "HIGH", "conftest", 1, "deny")
    assert (l_hits[1].severity, l_hits[1].message) == ("MEDIUM", "warn1")
    assert (
        l_hits[2].rule_id,
        l_hits[2].severity,
        l_hits[2].uri,
        l_hits[2].start_line,
        l_hits[2].message,
    ) == (
        "ANSIBLE-LINT",
        "MEDIUM",
        "ansible",
        1,
        "ANSIBLE-LINT",
    )
    assert (
        l_hits[3].rule_id,
        l_hits[3].severity,
        l_hits[3].uri,
        l_hits[3].start_line,
        l_hits[3].message,
    ) == (
        "no-latest",
        "HIGH",
        "site.yml",
        5,
        "Pin image",
    )

    empty_d = tmp_path / "empty.json"
    empty_d.write_text("{}", encoding="utf-8")
    scalar_p = tmp_path / "scalar.json"
    scalar_p.write_text("42", encoding="utf-8")
    assert load_external_findings(None) == []
    assert load_external_findings([empty_d, scalar_p]) == []


def test_external_path_confinement_errors(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    outside = tmp_path / "outside.json"
    outside.write_text("{}", encoding="utf-8")
    rel_file = ws / "ok.json"
    rel_file.write_text("{}", encoding="utf-8")
    assert load_external_findings([Path("ok.json")], workspace_root=ws) == []

    with pytest.raises(ValueError, match="SEC-PATH-01 path traversal rejected"):
        load_external_findings([Path("../outside.json")], workspace_root=ws)
    with pytest.raises(
        ValueError, match="SEC-PATH-01 external SARIF escapes workspace"
    ):
        load_external_findings([outside], workspace_root=ws)

    sym_file = ws / "sym.json"
    sym_file.symlink_to(rel_file)
    with pytest.raises(ValueError, match=r"SEC-PATH-01 symlink rejected: sym\.json"):
        load_external_findings([sym_file], workspace_root=ws)

    sub_real = tmp_path / "real_dir"
    sub_real.mkdir()
    (sub_real / "r.json").write_text("{}", encoding="utf-8")
    sym_dir = ws / "linked"
    sym_dir.symlink_to(sub_real)
    with pytest.raises(ValueError, match="SEC-PATH-01 symlink rejected: linked"):
        load_external_findings([Path("linked/r.json")], workspace_root=ws)


# ---------------------------------------------------------------------------
# engine/_topology_schema.py
# ---------------------------------------------------------------------------


def test_topology_raw_and_dict_secret_scanners() -> None:
    scan_raw_cleartext_secrets(
        "# KEY=val\n- KEY=val\nkey: a=b\nENC[AES256_GCM,abc]=1\n"
    )
    pem_header = "-----BEGIN " + "EC PRIVATE KEY-----"  # qa-secret-fixture-ok
    with pytest.raises(TopologyValidationError, match="OPS-ZERO-CLEARTEXT-SECRETS-01"):
        scan_raw_cleartext_secrets(f"{pem_header}\nabc")
    with pytest.raises(TopologyValidationError, match="at line 2"):
        scan_raw_cleartext_secrets("ok: 1\nFOO=bar\n")

    scan_dict_cleartext_secrets(
        {"sops_secrets_encrypted": True, "api_token": "ENC[AES256_GCM,data:abc]"}
    )
    with pytest.raises(
        TopologyValidationError,
        match=r"Cleartext secret field 'root\.sops_secrets_encrypted'",
    ):
        scan_dict_cleartext_secrets({"sops_secrets_encrypted": "yes"})
    with pytest.raises(
        TopologyValidationError,
        match=r"Cleartext secret field 'root\.items\[0\]\.api_token'",
    ):
        scan_dict_cleartext_secrets({"items": [{"api_token": "raw-plain"}]})


def test_topology_root_and_section_validation_errors() -> None:
    assert validate_topology_dict(_valid_topology())["client"] == "acme-corp"

    with pytest.raises(TopologyValidationError, match="topology must be an object"):
        validate_topology_dict(["not-dict"])

    extra = _valid_topology()
    extra["bogus"] = 1
    with pytest.raises(
        TopologyValidationError, match="Unknown fields in topology: bogus"
    ):
        validate_topology_dict(extra)

    cases: list[tuple[Any, str]] = [
        ({"schema_version": "3.0"}, "schema_version must be '1.0' or '2.0'"),
        ({"client": "A"}, "client must be a lowercase slug"),
        ({"client": 123}, "client must be a lowercase slug"),
        ({"environment": "mars"}, "environment must be one of"),
        ({"topology_mode": "bad"}, "topology_mode must be separated"),
        ({"provider": "gcp"}, "Unsupported provider"),
        ({"deploy_trigger": "bad"}, "deploy_trigger must be an object"),
        (
            {"deploy_trigger": {"mode": "ssh_forced_command", "extra": 1}},
            "Unknown fields in deploy_trigger: extra",
        ),
        ({"deploy_trigger": {"mode": "push"}}, "deploy_trigger.mode must be"),
        (
            {"deploy_trigger": {"mode": "semaphore_api", "require_manual_gate": False}},
            "require_manual_gate must be boolean true",
        ),
        ({"nodes": []}, "nodes must be a non-empty list"),
        ({"nodes": "bad"}, "nodes must be a non-empty list"),
    ]
    for patch, msg in cases:
        doc = _valid_topology()
        doc.update(patch)
        with pytest.raises(TopologyValidationError, match=msg):
            validate_topology_dict(doc)


def test_topology_delivery_proxy_backup_validation_errors() -> None:
    cases: list[tuple[str, Any, str]] = [
        ("artifact_delivery", "bad", "artifact_delivery must be an object"),
        (
            "artifact_delivery",
            {"profile": "zot", "require_qa11x_verdict": True, "x": 1},
            "Unknown fields in artifact_delivery: x",
        ),
        (
            "artifact_delivery",
            {"profile": "ftp", "require_qa11x_verdict": True},
            "Unsupported artifact_delivery.profile",
        ),
        (
            "artifact_delivery",
            {"profile": "zot", "require_qa11x_verdict": True, "registry_host": "   "},
            "registry_host is required",
        ),
        (
            "artifact_delivery",
            {
                "profile": "zot",
                "require_qa11x_verdict": "yes",
                "registry_host": "zot.local",
            },
            "require_qa11x_verdict must be a boolean",
        ),
        ("proxy", "bad", "proxy must be an object"),
        (
            "proxy",
            {"engine": "nginx", "tls_mode": "internal", "x": 1},
            "Unknown fields in proxy: x",
        ),
        (
            "proxy",
            {"engine": "haproxy", "tls_mode": "internal"},
            "proxy.engine must be",
        ),
        ("proxy", {"engine": "nginx", "tls_mode": "none"}, "proxy.tls_mode must be"),
        (
            "proxy",
            {"engine": "nginx", "tls_mode": "internal", "oshp_headers": False},
            "proxy.oshp_headers must be boolean true",
        ),
        (
            "proxy",
            {
                "engine": "traefik",
                "tls_mode": "internal",
                "traefik_provider_mode": "docker",
            },
            "traefik_provider_mode must be",
        ),
        ("backup", "bad", "backup must be an object"),
        (
            "backup",
            {
                "engine": "restic",
                "target": "s3://b",
                "verify_restore_cron": "0 3 * * 0",
                "x": 1,
            },
            "Unknown fields in backup: x",
        ),
        (
            "backup",
            {"engine": "borg", "target": "s3://b", "verify_restore_cron": "0 3 * * 0"},
            "backup.engine must equal 'restic'",
        ),
        (
            "backup",
            {
                "engine": "restic",
                "target": "ftp://b",
                "verify_restore_cron": "0 3 * * 0",
            },
            "backup.target must be a valid",
        ),
        (
            "backup",
            {"engine": "restic", "target": "s3://b", "verify_restore_cron": "0 3 * *"},
            "verify_restore_cron must be a valid cron",
        ),
        (
            "backup",
            {
                "engine": "restic",
                "target": "s3://b",
                "verify_restore_cron": "0 3 * * 0",
                "sops_encrypted": False,
            },
            "sops_encrypted must be boolean true",
        ),
        (
            "backup",
            {
                "engine": "restic",
                "target": "s3://b",
                "verify_restore_cron": "0 3 * * 0",
                "logical_dump": "sqlite",
            },
            "logical_dump must be",
        ),
    ]
    for key, val, msg in cases:
        doc = _valid_topology()
        doc[key] = val
        with pytest.raises(TopologyValidationError, match=msg):
            validate_topology_dict(doc)


def test_topology_node_and_spec_boundaries() -> None:
    doc_ok = _valid_topology()
    doc_ok["provider"] = "proxmox"
    doc_ok["nodes"][0]["ssh_port"] = 1
    doc_ok["nodes"][0]["spec"] = {"cpu": 1, "ram_mb": 256, "disk_gb": 10, "vlan": 1}
    validate_topology_dict(doc_ok)

    doc_hi = copy.deepcopy(doc_ok)
    doc_hi["nodes"][0]["ssh_port"] = 65535
    doc_hi["nodes"][0]["spec"] = {
        "cpu": 1024,
        "ram_mb": 1048576,
        "disk_gb": 65536,
        "vlan": 4094,
    }
    validate_topology_dict(doc_hi)

    node_cases: list[tuple[str, Any, str]] = [
        ("ssh_existing", "bad-node", r"nodes\[0\] must be an object"),
        (
            "ssh_existing",
            {"name": "a1", "roles": ["runner"], "extra": 1},
            r"Unknown fields in nodes\[0\]: extra",
        ),
        (
            "ssh_existing",
            {"name": "BAD", "roles": ["runner"]},
            r"nodes\[0\]\.name must be a valid slug",
        ),
        (
            "ssh_existing",
            {"name": "a1", "roles": []},
            r"nodes\[0\]\.roles must contain unique valid",
        ),
        (
            "ssh_existing",
            {"name": "a1", "roles": ["runner", "runner"]},
            r"nodes\[0\]\.roles must contain unique valid",
        ),
        (
            "ssh_existing",
            {"name": "a1", "roles": ["unknown"]},
            r"nodes\[0\]\.roles must contain unique valid",
        ),
        (
            "ssh_existing",
            {"name": "a1", "roles": ["runner"], "address": "10.0.0.1;rm"},
            r"nodes\[0\]\.address must be",
        ),
        (
            "ssh_existing",
            {"name": "a1", "roles": ["runner"], "ssh_user": "ROOT"},
            r"nodes\[0\]\.ssh_user is invalid",
        ),
        (
            "ssh_existing",
            {"name": "a1", "roles": ["runner"], "ssh_port": 0},
            r"nodes\[0\]\.ssh_port must be 1\.\.65535",
        ),
        (
            "ssh_existing",
            {"name": "a1", "roles": ["runner"], "ssh_port": 65536},
            r"nodes\[0\]\.ssh_port must be 1\.\.65535",
        ),
        (
            "ssh_existing",
            {"name": "a1", "roles": ["runner"], "ssh_port": True},
            r"nodes\[0\]\.ssh_port must be 1\.\.65535",
        ),
        (
            "ssh_existing",
            {"name": "a1", "roles": ["runner"], "stateful": "no"},
            r"nodes\[0\]\.stateful must be a boolean",
        ),
        (
            "proxmox",
            {"name": "a1", "roles": ["runner"]},
            r"nodes\[0\]\.spec \(cpu, ram_mb, disk_gb\) is required",
        ),
        (
            "proxmox",
            {"name": "a1", "roles": ["runner"], "spec": "bad"},
            r"nodes\[0\]\.spec must be an object",
        ),
        (
            "proxmox",
            {
                "name": "a1",
                "roles": ["runner"],
                "spec": {"cpu": 2, "ram_mb": 512, "disk_gb": 20, "gpu": 1},
            },
            r"Unknown fields in nodes\[0\]\.spec: gpu",
        ),
        (
            "proxmox",
            {"name": "a1", "roles": ["runner"], "spec": {"cpu": 2, "ram_mb": 512}},
            r"nodes\[0\]\.spec\.disk_gb is required",
        ),
        (
            "ssh_existing",
            {"name": "a1", "roles": ["runner"], "spec": {"cpu": 0}},
            r"nodes\[0\]\.spec\.cpu must be an integer in 1\.\.1024",
        ),
        (
            "ssh_existing",
            {"name": "a1", "roles": ["runner"], "spec": {"cpu": True}},
            r"nodes\[0\]\.spec\.cpu must be an integer in 1\.\.1024",
        ),
        (
            "ssh_existing",
            {"name": "a1", "roles": ["runner"], "spec": {"ram_mb": 255}},
            r"nodes\[0\]\.spec\.ram_mb must be an integer in 256\.\.1048576",
        ),
        (
            "ssh_existing",
            {"name": "a1", "roles": ["runner"], "spec": {"disk_gb": 65537}},
            r"nodes\[0\]\.spec\.disk_gb must be an integer in 10\.\.65536",
        ),
        (
            "ssh_existing",
            {"name": "a1", "roles": ["runner"], "spec": {"vlan": 4095}},
            r"nodes\[0\]\.spec\.vlan must be an integer in 1\.\.4094",
        ),
    ]
    for provider, node_val, msg in node_cases:
        doc = _valid_topology()
        doc["provider"] = provider
        doc["nodes"] = [node_val]
        with pytest.raises(TopologyValidationError, match=msg):
            validate_topology_dict(doc)
