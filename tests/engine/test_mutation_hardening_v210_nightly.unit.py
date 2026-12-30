# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Targeted mutation-hardening tests for ops-11x v2.1.0 nightly full-engine MSI >= 80%."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from engine import _ai_governance as ai_gov
from engine import _yaml_scalars as ys
from engine import bootstrap_ops as boot
from engine._sarif_rules import HardeningFinding


def test_ai_governance_budget_and_vkey_exact_contracts() -> None:
    assert ai_gov.is_finite_positive_budget(True) is False
    assert ai_gov.is_finite_positive_budget(False) is False
    assert ai_gov.is_finite_positive_budget("10") is False
    assert ai_gov.is_finite_positive_budget(0) is False
    assert ai_gov.is_finite_positive_budget(-1.0) is False
    assert ai_gov.is_finite_positive_budget(float("nan")) is False
    assert ai_gov.is_finite_positive_budget(float("inf")) is False
    assert ai_gov.is_finite_positive_budget(0.5) is True
    assert ai_gov.is_finite_positive_budget(1) is True

    assert ai_gov.has_valid_top_budget({"budget_usd_monthly": 0.25}) is True
    assert ai_gov.has_valid_top_budget({"governance": {"budgets": []}}) is False
    assert ai_gov.has_valid_top_budget({"governance": {"budgets": ["bad"]}}) is False
    assert (
        ai_gov.has_valid_top_budget(
            {"governance": {"budgets": [{"id": "b-0", "max_limit": 0}]}}
        )
        is False
    )
    assert (
        ai_gov.has_valid_top_budget({"governance": {"budgets": [{"max_limit": 0.5}]}})
        is False
    )
    assert (
        ai_gov.has_valid_top_budget(
            {"governance": {"budgets": [{"id": "b-01", "max_limit": 0.5}]}}
        )
        is True
    )
    assert ai_gov.has_valid_top_budget({"governance": "not-dict"}) is False

    cfg = {
        "governance": {
            "budgets": [{"id": "b-01", "max_limit": 10.0}],
            "virtual_keys": [
                "not-a-dict",
                {"budget_id": "b-01"},
                {"budget_id": "dangling-id"},
                {"budget_id": "   ", "budget_usd_monthly": 0.5},
                {"budget_id": "   ", "budget_usd_monthly": 0},
                {"name": "unbounded"},
            ],
        },
        "virtual_keys": [
            "non-dict-entry",
            {"name": "ok", "budget_usd_monthly": 0.5},
            {"name": "bad", "budget_usd_monthly": 0},
        ],
    }
    hits = ai_gov.check_virtual_key_budgets("gw/bifrost.json", cfg)
    assert hits == [
        HardeningFinding(
            "OPS-AI-003",
            "HIGH",
            "gw/bifrost.json",
            1,
            "Bifrost governance.virtual_keys entry missing valid budget_id or positive budget.",
        ),
        HardeningFinding(
            "OPS-AI-003",
            "HIGH",
            "gw/bifrost.json",
            1,
            "Bifrost governance.virtual_keys entry missing valid budget_id or positive budget.",
        ),
        HardeningFinding(
            "OPS-AI-003",
            "HIGH",
            "gw/bifrost.json",
            1,
            "Bifrost governance.virtual_keys entry missing valid budget_id or positive budget.",
        ),
        HardeningFinding(
            "OPS-AI-003",
            "HIGH",
            "gw/bifrost.json",
            1,
            "Bifrost governance.virtual_keys entry missing valid budget_id or positive budget.",
        ),
        HardeningFinding(
            "OPS-AI-003",
            "HIGH",
            "gw/bifrost.json",
            1,
            "AI gateway virtual_keys entry missing finite positive budget_usd_monthly cap.",
        ),
        HardeningFinding(
            "OPS-AI-003",
            "HIGH",
            "gw/bifrost.json",
            1,
            "AI gateway virtual_keys entry missing finite positive budget_usd_monthly cap.",
        ),
    ]
    assert ai_gov.check_virtual_key_budgets("gw.json", {"governance": "bad"}) == []

    assert ai_gov.parse_ai_config(Path("x.JSON"), '{"a": 1}') == (True, {"a": 1})
    assert ai_gov.parse_ai_config(Path("x.json"), '{"a": 1, "a": 2}') == (False, None)
    assert ai_gov.parse_ai_config(Path("x.json"), '{"a": NaN}') == (False, None)
    assert ai_gov.parse_ai_config(Path("x.yaml"), "a: 1\n") == (True, {"a": 1})
    assert ai_gov.parse_ai_config(Path("x.yaml"), "a: 1\na: 2\n") == (False, None)


def test_yaml_scalars_quotes_colons_and_inline_entries() -> None:
    ys.check_depth(64, 7)
    with pytest.raises(ys.YamlParseError, match=r"line 7"):
        ys.check_depth(65, 7)

    assert ys.find_unquoted_colon("no-colon") == -1
    assert ys.find_unquoted_colon('"a\\":b": 1') == 7
    assert ys.find_unquoted_colon("'a:b': 1") == 5
    assert ys.find_unquoted_colon("a\\:b: 1") == 2

    assert ys.looks_like_inline_map_entry("{a: 1}") is False
    assert ys.looks_like_inline_map_entry("[a: 1]") is False
    assert ys.looks_like_inline_map_entry("a{b: 1}") is True
    assert ys.looks_like_inline_map_entry(": val") is False
    assert ys.looks_like_inline_map_entry("a: 1") is True
    assert ys.looks_like_inline_map_entry("a:") is True
    assert ys.looks_like_inline_map_entry("a:b") is False

    assert ys.is_quoted("") is False
    assert ys.is_quoted('"') is False
    assert ys.is_quoted('""') is True
    assert ys.is_quoted("''") is True
    assert ys.is_quoted("ab") is False
    assert ys.is_quoted('"a\\"b"') is True
    assert ys.is_quoted('"a" "b"') is False
    assert ys.is_quoted('"a""') is False

    assert ys.unescape_quoted(r'"a\"b\\c"') == 'a"b\\c'
    assert ys.unescape_quoted("'it''s'") == "it's"

    assert ys.split_key_value('"k\\"1":  val', 4) == ('k"1', "val")
    assert ys.split_key_value("a:val", 4) == ("a", "val")
    with pytest.raises(
        ys.YamlParseError, match=r"Expected 'key: value' mapping entry at line 9"
    ):
        ys.split_key_value(": val", 9)
    with pytest.raises(ys.YamlParseError, match=r"Empty mapping key at line 11"):
        ys.split_key_value('"" : val', 11)


def test_yaml_scalars_flow_collections_and_exact_depth_boundaries() -> None:
    items = ys.split_flow_items('a, "b, [c]", {d: [1, 2]}, "e\\"f,g"')
    assert items == ["a", '"b, [c]"', "{d: [1, 2]}", '"e\\"f,g"']
    assert ys.split_flow_items("'{a', '}b', [1, 2]") == ["'{a'", "'}b'", "[1, 2]"]

    assert ys.parse_scalar_or_flow("{abc", 5) == "{abc"
    assert ys.parse_scalar_or_flow("abc}", 5) == "abc}"
    assert ys.parse_scalar_or_flow("[abc", 5) == "[abc"
    assert ys.parse_scalar_or_flow("abc]", 5) == "abc]"
    assert ys.parse_scalar_or_flow("null", 5) is None
    assert ys.parse_scalar_or_flow("~", 5) is None
    assert ys.parse_scalar_or_flow("true", 5) is True
    assert ys.parse_scalar_or_flow("false", 5) is False
    assert ys.parse_scalar_or_flow("-42", 5) == -42
    assert ys.parse_scalar_or_flow("3.25", 5) == 3.25

    with pytest.raises(ys.YamlParseError, match=r"line 17"):
        ys.parse_flow_dict("badentry", 17, 1)
    with pytest.raises(
        ys.YamlParseError, match=r"Duplicate mapping key 'a' at line 18"
    ):
        ys.parse_flow_dict("a: 1, a: 2", 18, 1)

    deep_list_ok = "[" * 64 + "1" + "]" * 64
    assert isinstance(ys.parse_scalar_or_flow(deep_list_ok, 21), list)
    deep_list_fail = "[" * 65 + "1" + "]" * 65
    with pytest.raises(ys.YamlParseError, match=r"line 22"):
        ys.parse_scalar_or_flow(deep_list_fail, 22)

    deep_dict_ok = "{a: " * 64 + "1" + "}" * 64
    assert isinstance(ys.parse_scalar_or_flow(deep_dict_ok, 23), dict)
    deep_dict_fail = "{a: " * 65 + "1" + "}" * 65
    with pytest.raises(ys.YamlParseError, match=r"line 24"):
        ys.parse_scalar_or_flow(deep_dict_fail, 24)


def _assert_bootstrap_backend(dest: Path, provider: str, forge: str) -> None:
    if provider in ("aws", "azure") and forge == "gitlab_ci":
        tf = (dest / "opentofu/backend-gitlab.tf").read_text(encoding="utf-8")
        assert 'backend "http"' in tf
        assert "retry_wait_min = 5" in tf
        return
    if provider == "aws" and forge == "github_actions":
        tf = (dest / "opentofu/backend-s3.tf").read_text(encoding="utf-8")
        assert 'backend "s3"' in tf
        assert "use_lockfile = true" in tf
        return
    if provider == "azure" and forge == "github_actions":
        tf = (dest / "opentofu/backend-azurerm.tf").read_text(encoding="utf-8")
        assert 'backend "azurerm"' in tf
        assert "use_oidc = true" in tf


def _assert_bootstrap_workflow(
    dest: Path, provider: str, forge: str, ci_mode: str, profile: str
) -> None:
    if forge != "github_actions" or ci_mode != "standalone":
        return
    wf = (dest / ".github/workflows/ops-11x-deploy.yml").read_text(encoding="utf-8")
    assert (provider == "proxmox") == ("[self-hosted, acme-ci-lan]" in wf)
    assert (profile == "zero_registry_zstd") == (
        "ops11x-oci-zstd" in wf and "deploy-zstd" in wf
    )


def _verify_bootstrap_case(
    tmp_path: Path,
    provider: str,
    expected_prov: str,
    case: tuple[str, str, str],
) -> None:
    forge, ci_mode, profile = case
    dest = tmp_path / f"{provider}-{forge}-{ci_mode}-{profile}"
    opts = boot.BootstrapOptions(
        client="acme-ci",
        provider=provider,
        profile=profile,
        forge=forge,
        ci_mode=ci_mode,
        dry_run=False,
    )
    res = boot.bootstrap_workspace(dest, opts)
    assert res["schema_version"] == "2.0.0"
    assert res["dry_run"] is False
    assert res["provisioner"] == expected_prov
    for entry in res["files"]:
        assert entry["status"] == "created"
        body = (dest / entry["path"]).read_text(encoding="utf-8")
        assert entry["sha256"] == hashlib.sha256(body.encode()).hexdigest()

    topo = (dest / "client-topology.yaml").read_text(encoding="utf-8")
    assert (provider == "proxmox") == ("mcp-proxmox-rest" in topo)
    assert (provider != "ssh_existing") == ("    spec:\n" in topo)
    assert (profile == "zot") == ("registry.acme-ci.internal" in topo)
    _assert_bootstrap_backend(dest, provider, forge)
    _assert_bootstrap_workflow(dest, provider, forge, ci_mode, profile)


def test_bootstrap_ops_matrix_templates_and_sha256_contracts(tmp_path: Path) -> None:
    cases = (
        ("gitlab_ci", "standalone", "gitlab_registry"),
        ("gitlab_ci", "standalone", "zero_registry_zstd"),
        ("gitlab_ci", "include", "zot"),
        ("github_actions", "standalone", "ghcr"),
        ("github_actions", "standalone", "zero_registry_zstd"),
        ("github_actions", "include", "ghcr"),
    )
    for provider, expected_prov in (
        ("ssh_existing", "ssh_existing"),
        ("proxmox", "mcp-proxmox-rest"),
        ("aws", "opentofu"),
        ("azure", "opentofu"),
    ):
        for case in cases:
            _verify_bootstrap_case(tmp_path, provider, expected_prov, case)


def test_bootstrap_ops_conflicts_security_guards_and_cli_envelopes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    existing = workspace / "client-topology.yaml"
    existing.write_text("existing-prod: true\n", encoding="utf-8")

    dry = boot.bootstrap_workspace(
        workspace, boot.BootstrapOptions(client="acme-ci", dry_run=True)
    )
    statuses = {f["path"]: f["status"] for f in dry["files"]}
    assert statuses["client-topology.yaml"] == "would_skip_existing"
    assert statuses["docker-compose.prod.yml"] == "would_create"

    applied = boot.bootstrap_workspace(
        workspace,
        boot.BootstrapOptions(
            client="acme-ci", dry_run=False, write_examples_on_conflict=True
        ),
    )
    by_path = {f["path"]: f for f in applied["files"]}
    assert by_path["client-topology.yaml"]["status"] == "skipped_existing"
    assert (
        by_path["client-topology.yaml"]["example_path"]
        == "client-topology.yaml.ops-11x.example"
    )
    assert existing.read_text(encoding="utf-8") == "existing-prod: true\n"
    assert (workspace / "client-topology.yaml.ops-11x.example").is_file()

    for bad_opts in (
        boot.BootstrapOptions(client="BAD"),
        boot.BootstrapOptions(client="acme-ci", provider="gcp"),
        boot.BootstrapOptions(client="acme-ci", profile="dockerhub"),
        boot.BootstrapOptions(client="acme-ci", forge="bitbucket"),
        boot.BootstrapOptions(client="acme-ci", ci_mode="magic"),
    ):
        with pytest.raises(boot.BootstrapError):
            boot.bootstrap_workspace(workspace, bad_opts)

    reg_file = tmp_path / "not-a-dir"
    reg_file.write_text("x", encoding="utf-8")
    with pytest.raises(boot.BootstrapError, match=r"Invalid target directory"):
        boot.bootstrap_workspace(reg_file, boot.BootstrapOptions(client="acme-ci"))

    link_dir = tmp_path / "link-dir"
    link_dir.symlink_to(workspace)
    with pytest.raises(boot.BootstrapError, match=r"Invalid target directory"):
        boot.bootstrap_workspace(link_dir, boot.BootstrapOptions(client="acme-ci"))

    with pytest.raises(boot.BootstrapError, match=r"Path traversal"):
        boot._safe_target_file(workspace, "../escape.yml")
    with pytest.raises(boot.BootstrapError, match=r"Path traversal"):
        boot._safe_target_file(workspace, "/etc/passwd")

    cli_dir = tmp_path / "cli-ws"
    rc_dry_h = boot.main(["--target", str(cli_dir), "--client", "acme-ci", "--human"])
    assert rc_dry_h == 0
    dry_human = capsys.readouterr().out
    assert "OPS-BOOT-000" in dry_human
    assert "Pass --apply to create missing starter files." in dry_human

    rc_dry = boot.main(["--target", str(cli_dir), "--client", "acme-ci", "--json"])
    assert rc_dry == 0
    dry_json = json.loads(capsys.readouterr().out)
    assert dry_json["dry_run"] is True
    assert dry_json["client"] == "acme-ci"

    rc_apply = boot.main(
        ["--target", str(cli_dir), "--client", "acme-ci", "--apply", "--human"]
    )
    assert rc_apply == 0
    apply_human = capsys.readouterr().out
    assert "OPS-BOOT-000" in apply_human
    assert "Pass --apply" not in apply_human

    rc_err = boot.main(["--target", str(cli_dir), "--client", "INVALID", "--json"])
    assert rc_err == 2
    err_env = json.loads(capsys.readouterr().err)
    assert err_env["diagnostic_code"] == "OPS-BOOT-001"
    assert err_env["status"] == "ERROR"
    assert "lowercase client slug" in err_env["remediation"]

    rc_err_h = boot.main(["--target", str(cli_dir), "--client", "INVALID", "--human"])
    assert rc_err_h == 2
    assert "OPS-BOOT-001" in capsys.readouterr().err
