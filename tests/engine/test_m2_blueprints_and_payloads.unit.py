# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-026..REQ-032, REQ-041, REQ-044..REQ-046: Offline contract tests for M2 schemas, OpenTofu, Zot, Launchpad payloads, Dockerfile, CALM & lab."""

from __future__ import annotations

import json
import stat
from pathlib import Path

from engine.analyze_plan import analyze_plan
from engine.audit_drift import DriftOptions, audit_drift
from engine.audit_hardening import audit_workspace
from engine.inspect_topology import inspect_workspace_topology


def _find_repo_root() -> Path:
    here = Path(__file__).resolve()
    for parent in here.parents:
        if (parent / "schemas").is_dir() and (parent / "blueprints").is_dir():
            return parent
    raise RuntimeError("Could not locate ops-11x repository root")


REPO_ROOT = _find_repo_root()


def test_req_026_v020_schemas_are_strict_semver_1_0_0() -> None:
    """REQ-026: Validates ops-blast-radius.schema.json and ops-dr-report.schema.json."""
    blast = json.loads(
        (REPO_ROOT / "schemas/ops-blast-radius.schema.json").read_text(encoding="utf-8")
    )
    assert blast["additionalProperties"] is False
    assert blast["properties"]["schema_version"]["const"] == "1.0.0"
    assert set(blast["properties"]["risk_level"]["enum"]) == {
        "LOW",
        "MEDIUM",
        "HIGH",
        "DESTRUCTIVE",
    }
    assert "squawk_migrations" in blast["properties"]["source_format"]["enum"]

    dr = json.loads(
        (REPO_ROOT / "schemas/ops-dr-report.schema.json").read_text(encoding="utf-8")
    )
    assert dr["additionalProperties"] is False
    assert dr["properties"]["schema_version"]["const"] == "1.0.0"
    assert set(dr["properties"]["engine"]["enum"]) == {"postgres17", "mysql"}


def test_req_027_req_028_unified_opentofu_modules_and_inventory_parity() -> None:
    """REQ-027 & REQ-028: All 4 OpenTofu modules enforce security invariants and identical inventory outputs."""
    tf_root = REPO_ROOT / "blueprints/opentofu"
    inv_out = (tf_root / "modules/inventory_output/outputs.tf").read_text(
        encoding="utf-8"
    )
    assert 'output "ansible_inventory_ini"' in inv_out
    assert 'output "ansible_hosts_json"' in inv_out
    assert "[ops11x_targets:children]" in inv_out

    for provider in ("proxmox", "aws", "azure", "ssh_existing"):
        mod_dir = tf_root / "modules" / provider
        versions = (mod_dir / "versions.tf").read_text(encoding="utf-8")
        main_tf = (mod_dir / "main.tf").read_text(encoding="utf-8")
        outputs = (mod_dir / "outputs.tf").read_text(encoding="utf-8")
        assert 'required_version = ">= 1.8.0"' in versions
        assert 'source        = "../inventory_output"' in main_tf
        assert 'output "ansible_inventory_ini"' in outputs
        assert 'output "ansible_hosts_json"' in outputs
        assert '"latest"' not in main_tf

    pve_main = (tf_root / "modules/proxmox/main.tf").read_text(encoding="utf-8")
    assert "bpg/proxmox" in (tf_root / "modules/proxmox/versions.tf").read_text(
        encoding="utf-8"
    )
    assert "initialization {" in pve_main
    assert "prevent_destroy = true" in pve_main

    aws_main = (tf_root / "modules/aws/main.tf").read_text(encoding="utf-8")
    assert 'http_tokens                 = "required"' in aws_main
    assert "encrypted             = true" in aws_main
    assert "prevent_destroy = true" in aws_main

    az_main = (tf_root / "modules/azure/main.tf").read_text(encoding="utf-8")
    assert "disable_password_authentication = true" in az_main
    assert '"DenyAllInbound"' in az_main
    assert "azurerm_network_interface_security_group_association" in az_main
    assert "prevent_destroy = true" in az_main


def test_req_029_req_030_gitlab_tf_backend_opa_policies_and_mock_provider_tests() -> (
    None
):
    """REQ-029 & REQ-030: GitLab HTTP TF state backend, OPA Rego policies, and offline mock_provider tests."""
    tf_root = REPO_ROOT / "blueprints/opentofu"
    backend = (tf_root / "backend-gitlab.tf.template").read_text(encoding="utf-8")
    assert 'backend "http"' in backend
    assert "password" not in backend.lower() or "TF_HTTP_PASSWORD" in backend

    for rego in (
        "no_public_datastores.rego",
        "require_encryption_and_imds.rego",
        "block_destructive_stateful.rego",
    ):
        text = (tf_root / "policies" / rego).read_text(encoding="utf-8")
        assert "import rego.v1" in text
        assert "deny contains msg if" in text

    for provider in ("proxmox", "aws", "azure", "ssh_existing"):
        test_hcl = (tf_root / "tests" / f"{provider}.tftest.hcl").read_text(
            encoding="utf-8"
        )
        assert "command = plan" in test_hcl
        if provider != "ssh_existing":
            assert "mock_provider" in test_hcl


def test_req_031_req_032_zot_ansible_role_and_gitlab_profile_b() -> None:
    """REQ-031 & REQ-032: Hardened Zot Ansible role, site.yml wiring, and GitLab CD Profile B."""
    zot_dir = REPO_ROOT / "blueprints/ansible-semaphore/roles/zot_registry"
    defaults = (zot_dir / "defaults/main.yml").read_text(encoding="utf-8")
    compose = (zot_dir / "templates/zot-compose.yml.j2").read_text(encoding="utf-8")
    cfg = (zot_dir / "templates/zot-config.json.j2").read_text(encoding="utf-8")
    site = (REPO_ROOT / "blueprints/ansible-semaphore/site.yml").read_text(
        encoding="utf-8"
    )

    assert "@sha256:" in defaults
    assert "read_only: true" in compose
    assert "- ALL" in compose
    assert "no-new-privileges:true" in compose
    assert '"gc": true' in cfg
    assert '"retention"' in cfg
    assert "htpasswd" in cfg
    assert "zot_registry" in site

    prof_b = (
        REPO_ROOT / "blueprints/gitlab-cd-components/profile-b-zot-registry.yml"
    ).read_text(encoding="utf-8")
    assert "moby/buildkit@sha256:" in prof_b
    assert "OPS11X_ZOT_REGISTRY_HOST" in prof_b
    assert "/var/run/docker.sock" not in prof_b
    assert "python3" not in prof_b
    assert "set -euo pipefail" in prof_b


def test_req_041_manual_launchpad_deb_payloads_and_zero_legacy_builders() -> None:
    """REQ-041: Clean packaging/deb-payloads/ manifests verified and zero build-deb-offline/publish-apt scripts."""
    assert not (REPO_ROOT / "packaging/deb").exists()
    assert not (REPO_ROOT / "packaging/deb/build-deb-offline.sh").exists()
    assert not (REPO_ROOT / "packaging/deb/publish-apt-repo.sh").exists()

    payloads_root = REPO_ROOT / "packaging/deb-payloads"
    for role in ("ops-11x-target-host", "ops-11x-runner-host"):
        role_dir = payloads_root / role
        manifest = json.loads((role_dir / "MANIFEST.json").read_text(encoding="utf-8"))
        assert manifest["package"] == role
        assert manifest["architecture"] == "all"
        postinst = role_dir / manifest["postinst_script"]
        assert postinst.is_file()
        assert postinst.stat().st_mode & stat.S_IXUSR
        for entry in manifest["files"]:
            src = role_dir / entry["source"]
            assert src.is_file(), f"Missing payload file: {src}"
            if entry["mode"] == "0755":
                assert src.stat().st_mode & stat.S_IXUSR

    target_manifest = json.loads(
        (payloads_root / "ops-11x-target-host/MANIFEST.json").read_text(
            encoding="utf-8"
        )
    )
    assert "gitlab-runner" in target_manifest["conflicts"]


def test_req_044_base_ops_11x_dockerfile_and_compose_opt_in_profile() -> None:
    """REQ-044: Hardened multi-stage docker/base-ops-11x/Dockerfile + opt-in ops-tools profile."""
    dockerfile = (REPO_ROOT / "docker/base-ops-11x/Dockerfile").read_text(
        encoding="utf-8"
    )
    for tool in (
        "OPENTOFU_VERSION",
        "TFLINT_VERSION",
        "SOPS_VERSION",
        "AGE_VERSION",
        "CONFTEST_VERSION",
        "TRIVY_VERSION",
        "RESTIC_VERSION",
        "COSIGN_VERSION",
        "SQUAWK_VERSION",
        "GITLEAKS_VERSION",
        "GREENMASK_VERSION",
        "ANSIBLE_CORE_VERSION",
        "ANSIBLE_LINT_VERSION",
    ):
        assert tool in dockerfile
    assert "USER 10001:10001" in dockerfile
    assert "HEALTHCHECK" in dockerfile
    assert "sha256sum -c -" in dockerfile
    assert "| sh " not in dockerfile
    assert "| sh\n" not in dockerfile
    assert "| bash" not in dockerfile

    compose = (REPO_ROOT / "docker-compose.qa.yml").read_text(encoding="utf-8")
    assert "qa-ops-tools:" in compose
    assert "- ops-tools" in compose
    assert ":latest" not in compose


def test_req_045_req_046_expanded_lab_calm_and_skill_parity() -> None:
    """REQ-045 & REQ-046: Expanded M2 lab fixtures, updated CALM model, and 8-tool ops-11x-architect skill."""
    lab = REPO_ROOT / "tests/lab"
    pz = inspect_workspace_topology(lab / "nominal-proxmox-zot")
    assert pz["provider"] == "proxmox"
    assert pz["artifact_profile"] == "zot"

    assert analyze_plan(lab / "degraded/tfplan-destructive-db.json")["blocked"] is True
    assert (
        analyze_plan(lab / "degraded/squawk-unsafe-migration.json")["blocked"] is True
    )

    sarif = audit_workspace(
        lab / "degraded", external_sarif_paths=[lab / "degraded/gitleaks-redacted.json"]
    )
    rules = {r["ruleId"] for r in sarif["runs"][0]["results"]}
    assert {
        "OPS-GL-001",
        "OPS-GL-002",
        "OPS-GL-003",
        "OPS-GL-004",
        "GITLEAKS-generic-api-key",
    }.issubset(rules)

    drift = audit_drift(
        lab / "nominal-proxmox-zot/client-topology.yaml",
        DriftOptions(observed_state_path=lab / "degraded/observed-drift.json"),
    )
    assert len(drift["runs"][0]["results"]) >= 4

    calm = json.loads(
        (REPO_ROOT / "architecture/ops-11x.calm.json").read_text(encoding="utf-8")
    )
    node_ids = {n["unique-id"] for n in calm["nodes"]}
    assert {"opentofu-iac-layer", "zot-oci-registry", "dr-ephemeral-verifier"}.issubset(
        node_ids
    )

    skill = (REPO_ROOT / "skills/ops-11x-architect/SKILL.md").read_text(
        encoding="utf-8"
    )
    for tool in (
        "bootstrap_or_merge_ops",
        "analyze_plan_blast_radius",
        "verify_dr_backup_restore",
        "audit_live_drift",
        "Gitleaks",
        "OPS-GL-001",
    ):
        assert tool in skill
