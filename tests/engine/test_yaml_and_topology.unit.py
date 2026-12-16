# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Unit tests for engine._yaml_lite and engine.inspect_topology (REQ-001, REQ-002, REQ-004, REQ-017)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from engine._yaml_lite import YamlParseError, parse_structured_text
from engine.inspect_topology import (
    TopologyValidationError,
    inspect_workspace_topology,
    load_topology,
    main,
)

VALID_YAML = """
# Comment line
---
schema_version: "1.0"
client: "acme-corp"
environment: "production"
provider: "ssh_existing"
artifact_delivery:
  profile: "gitlab_registry"
  require_qa11x_verdict: true
proxy:
  engine: "traefik"
  tls_mode: "corporate_ca"
  traefik_provider_mode: "socket_proxy_ro"
  oshp_headers: true
backup:
  engine: "restic"
  target: "sftp://backup-nas.internal/backups/acme"
  verify_restore_cron: "0 4 * * 0"
  logical_dump: "pg_dump"
nodes:
  - name: "app-prod-01"
    address: "10.20.30.10"
    roles: ["target_host", "traefik", "postgres17"]
    spec: { cpu: 4, ram_mb: 8192, disk_gb: 80, vlan: 30 }
"""


def test_req_017_yaml_lite_parses_json_and_yaml_subset() -> None:
    """REQ-017: Pure stdlib parser handles JSON and bounded YAML-1.2 subset."""
    assert parse_structured_text('{"ok": true, "n": 3}') == {"ok": True, "n": 3}
    parsed = parse_structured_text(VALID_YAML)
    assert parsed["schema_version"] == "1.0"
    assert parsed["artifact_delivery"]["require_qa11x_verdict"] is True
    assert parsed["nodes"][0]["roles"] == ["target_host", "traefik", "postgres17"]
    scalars = parse_structured_text("ratio: 1.5\nnote: null\n")
    assert scalars["ratio"] == 1.5
    assert scalars["note"] is None


def test_req_017_yaml_lite_nested_sequences_and_quoted_hashes() -> None:
    """REQ-017: Handles block sequences, empty children, and # inside quotes."""
    doc = """
items:
  -
    label: "keep # inside quotes"
    flag: false
  - plain_scalar
empty_map:
"""
    parsed = parse_structured_text(doc)
    assert parsed["items"][0]["label"] == "keep # inside quotes"
    assert parsed["items"][0]["flag"] is False
    assert parsed["items"][1] == "plain_scalar"
    assert parsed["empty_map"] is None


@pytest.mark.parametrize(
    "bad_doc",
    [
        "",
        "   # comment only\n",
        '{"broken": ',
        "a:\n\tb: 1\n",
        "base: &anchor\n  x: 1\n",
        "ref: *anchor\n",
        "tagged: !custom val\n",
        "dup: 1\ndup: 2\n",
        "not_a_mapping_entry\n",
        "a: 1\n  b: 2\n",
    ],
)
def test_req_017_yaml_lite_rejects_forbidden_or_malformed_input(bad_doc: str) -> None:
    """REQ-017: Fail-closed rejection of tabs, anchors, aliases, tags, and malformed YAML."""
    with pytest.raises(YamlParseError):
        parse_structured_text(bad_doc)


def test_req_001_load_valid_ssh_existing_topology(tmp_path: Path) -> None:
    """REQ-001: Accepts valid schema_version 1.0 ssh_existing topology."""
    topo = tmp_path / "client-topology.yaml"
    topo.write_text(VALID_YAML, encoding="utf-8")
    loaded = load_topology(topo)
    assert loaded["provider"] == "ssh_existing"
    assert loaded["client"] == "acme-corp"


@pytest.mark.parametrize("provider", ["proxmox", "aws", "azure", "unknown"])
def test_req_002_rejects_v020_or_unknown_providers_fail_closed(
    tmp_path: Path, provider: str
) -> None:
    """REQ-002: Rejects v0.2.0-deferred providers (proxmox/aws/azure) fail-closed in v0.1.0."""
    topo = tmp_path / "client-topology.yaml"
    topo.write_text(
        VALID_YAML.replace('provider: "ssh_existing"', f'provider: "{provider}"'),
        encoding="utf-8",
    )
    with pytest.raises(TopologyValidationError):
        load_topology(topo)


def test_req_002_rejects_zot_profile_and_unknown_fields(tmp_path: Path) -> None:
    """REQ-002: Rejects profile=zot and unknown schema fields fail-closed."""
    zot_file = tmp_path / "zot.yaml"
    zot_file.write_text(
        VALID_YAML.replace('profile: "gitlab_registry"', 'profile: "zot"'),
        encoding="utf-8",
    )
    with pytest.raises(TopologyValidationError, match="UNSUPPORTED_IN_V010"):
        load_topology(zot_file)

    extra_file = tmp_path / "extra.yaml"
    extra_file.write_text(VALID_YAML + "\nextra_undocumented: true\n", encoding="utf-8")
    with pytest.raises(TopologyValidationError, match="Unknown fields"):
        load_topology(extra_file)


def test_req_002_rejects_cleartext_secrets_and_env_lines(tmp_path: Path) -> None:
    """REQ-002: Rejects private key headers, .env assignments, and raw secret keys."""
    priv = tmp_path / "priv.yaml"
    pem_header = "-----BEGIN " + "OPENSSH PRIVATE KEY-----"
    priv.write_text(f"{VALID_YAML}\n# {pem_header}\n", encoding="utf-8")
    with pytest.raises(TopologyValidationError, match="private key"):
        load_topology(priv)

    env_line = tmp_path / "env.yaml"
    env_line.write_text(
        VALID_YAML + "\nDB_PASS=dummy-not-allowed-value\n", encoding="utf-8"
    )
    with pytest.raises(TopologyValidationError, match="\\.env"):
        load_topology(env_line)

    raw_secret = tmp_path / "secret.json"
    raw_secret.write_text(
        json.dumps(
            {"schema_version": "1.0", "api_key": "fake-cleartext-secret-123456"}
        ),
        encoding="utf-8",
    )
    with pytest.raises(TopologyValidationError, match="Cleartext secret"):
        load_topology(raw_secret)


def test_req_002_validates_scalar_and_nested_constraints(tmp_path: Path) -> None:
    """REQ-002: Validates schema_version, client, env, proxy, backup, and nodes."""
    with pytest.raises(TopologyValidationError, match="not found"):
        load_topology(tmp_path / "missing.yaml")

    bad_cases = [
        VALID_YAML.replace('schema_version: "1.0"', 'schema_version: "2.0"'),
        VALID_YAML.replace('client: "acme-corp"', 'client: "INVALID_UPPER"'),
        VALID_YAML.replace('environment: "production"', 'environment: "mars"'),
        VALID_YAML.replace('profile: "gitlab_registry"', 'profile: "ftp"'),
        VALID_YAML.replace(
            "require_qa11x_verdict: true", 'require_qa11x_verdict: "yes"'
        ),
        VALID_YAML.replace('engine: "traefik"', 'engine: "haproxy"'),
        VALID_YAML.replace('tls_mode: "corporate_ca"', 'tls_mode: "plaintext"'),
        VALID_YAML.replace("oshp_headers: true", "oshp_headers: false"),
        VALID_YAML.replace('engine: "restic"', 'engine: "tar"'),
        VALID_YAML.replace("sftp://backup-nas.internal/backups/acme", "http://bad"),
        VALID_YAML.replace(
            'verify_restore_cron: "0 4 * * 0"', 'verify_restore_cron: "bad"'
        ),
        VALID_YAML.replace('name: "app-prod-01"', 'name: "BAD!"'),
        VALID_YAML.replace('"postgres17"', '"unknown_role"'),
    ]
    for idx, content in enumerate(bad_cases):
        fp = tmp_path / f"bad_{idx}.yaml"
        fp.write_text(content, encoding="utf-8")
        with pytest.raises(TopologyValidationError):
            load_topology(fp)

    non_obj = tmp_path / "list.json"
    non_obj.write_text("[1, 2, 3]", encoding="utf-8")
    with pytest.raises(TopologyValidationError):
        load_topology(non_obj)

    empty_nodes = tmp_path / "empty_nodes.json"
    data = parse_structured_text(VALID_YAML)
    data["nodes"] = []
    empty_nodes.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(TopologyValidationError, match="non-empty"):
        load_topology(empty_nodes)


def test_req_004_inspect_workspace_detects_qa11x_contracts_and_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """REQ-004: Detects pr_verdict_attestation v1 (manifest_sha256=null R1), fleet.lock 1.0 (R2), and *.calm.json (R5)."""
    (tmp_path / "topology").mkdir()
    (tmp_path / "topology" / "prod.yaml").write_text(VALID_YAML, encoding="utf-8")
    (tmp_path / ".sops.yaml").write_text("creation_rules: []\n", encoding="utf-8")
    (tmp_path / ".agents" / "artifacts").mkdir(parents=True)
    (tmp_path / ".agents" / "artifacts" / "pr_verdict_attestation.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "manifest_sha256": None,
                "verdict": "APTO PARA MERGE",
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "dist").mkdir()
    (tmp_path / "dist" / "fleet.lock.json").write_text(
        json.dumps({"schema_version": "1.0", "images": []}), encoding="utf-8"
    )
    (tmp_path / "architecture").mkdir()
    (tmp_path / "architecture" / "app.calm.json").write_text("{}", encoding="utf-8")

    report = inspect_workspace_topology(tmp_path)
    assert report["stateful"] is True
    assert report["sops_configured"] is True
    assert report["qa11x_contracts"]["pr_verdict_attestation"]["valid_v1"] is True
    assert report["qa11x_contracts"]["fleet_lock"]["valid_v1_0"] is True
    assert report["qa11x_contracts"]["calm_models"] == ["architecture/app.calm.json"]

    assert main(["--workspace", str(tmp_path)]) == 0
    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["client"] == "acme-corp"

    empty_ws = tmp_path / "empty"
    empty_ws.mkdir()
    assert main(["--workspace", str(empty_ws)]) == 1


def test_req_004_inspect_handles_malformed_optional_contracts(tmp_path: Path) -> None:
    """REQ-004: Gracefully marks malformed optional attestation/fleet files invalid."""
    (tmp_path / "client-topology.yaml").write_text(
        VALID_YAML.replace('"postgres17"', '"target_host"').replace(
            'roles: ["target_host", "traefik", "target_host"]',
            'roles: ["target_host", "traefik"]',
        ),
        encoding="utf-8",
    )
    (tmp_path / ".agents" / "artifacts").mkdir(parents=True)
    (tmp_path / ".agents" / "artifacts" / "pr_verdict_attestation.json").write_text(
        "{bad json", encoding="utf-8"
    )
    (tmp_path / "fleet.lock.json").write_text("{bad json", encoding="utf-8")
    report = inspect_workspace_topology(tmp_path)
    assert report["stateful"] is False
    assert report["qa11x_contracts"]["pr_verdict_attestation"]["valid_v1"] is False
    assert report["qa11x_contracts"]["fleet_lock"]["valid_v1_0"] is False


def test_req_002_validates_deploy_trigger_sops_and_node_spec_strictly(
    tmp_path: Path,
) -> None:
    """REQ-002: Rejects invalid deploy_trigger, sops_encrypted=false, and unknown node spec keys."""
    cases = [
        VALID_YAML + "\ntopology_mode: cluster\n",
        VALID_YAML + "\ndeploy_trigger:\n  mode: auto_magic\n",
        VALID_YAML
        + "\ndeploy_trigger:\n  mode: semaphore_api\n  require_manual_gate: false\n",
        VALID_YAML.replace(
            'traefik_provider_mode: "socket_proxy_ro"',
            'traefik_provider_mode: "direct_socket"',
        ),
        VALID_YAML.replace('logical_dump: "pg_dump"', 'logical_dump: "sqlite"\n'),
        VALID_YAML.replace(
            'logical_dump: "pg_dump"',
            'logical_dump: "pg_dump"\n  sops_encrypted: false',
        ),
        VALID_YAML.replace("vlan: 30", "vlan: 30, bogus_key: 1"),
        VALID_YAML.replace("cpu: 4", "cpu: 0"),
    ]
    for idx, content in enumerate(cases):
        fp = tmp_path / f"strict_{idx}.yaml"
        fp.write_text(content, encoding="utf-8")
        with pytest.raises(TopologyValidationError):
            load_topology(fp)
