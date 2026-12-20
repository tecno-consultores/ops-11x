# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Milestone 3 (v0.3.0) unit & contract tests covering REQ-047 through REQ-058."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from engine._obs_ports import is_exposed_port_entry, is_wildcard_host, parse_memory_mib
from engine._obs_rules import (
    audit_crowdsec_acquis,
    audit_observability_compose,
    is_crowdsec_acquis_file,
    is_obs_compose_path,
)
from engine._pii_guard import (
    audit_greenmask_config,
    audit_staging_sql,
    is_greenmask_file,
    is_staging_sql_file,
)
from engine._topology_schema import TopologyValidationError, validate_topology_dict
from engine._yaml_lite import parse_structured_text
from engine.audit_hardening import audit_workspace
from engine.audit_hardening import main as audit_main
from engine.inspect_topology import inspect_workspace_topology


def _find_repo_root() -> Path:
    for parent in Path(__file__).resolve().parents:
        if (parent / "schemas" / "client-topology.schema.json").is_file():
            return parent
    return Path(__file__).resolve().parents[2]


REPO_ROOT = _find_repo_root()
DIGEST_1 = "sha256:" + "a" * 64


def _base_m3_topology() -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "client": "acme-m3",
        "environment": "staging",
        "provider": "proxmox",
        "deploy_trigger": {"mode": "semaphore_api", "require_manual_gate": True},
        "artifact_delivery": {
            "profile": "zot",
            "registry_host": "registry.internal",
            "require_qa11x_verdict": True,
        },
        "proxy": {
            "engine": "traefik",
            "tls_mode": "corporate_ca",
            "oshp_headers": True,
        },
        "backup": {
            "engine": "restic",
            "target": "sftp://backup.internal/acme",
            "verify_restore_cron": "0 4 * * 0",
            "logical_dump": "pg_dump",
        },
        "observability": {
            "enabled": True,
            "metrics": "victoriametrics",
            "logs": "victorialogs",
            "errors": "glitchtip",
            "ips": "crowdsec",
            "hosts": "beszel",
            "ram_budget_mb": 928,
        },
        "anonymization": {
            "engine": "greenmask",
            "sops_seed_encrypted": True,
            "subset_enabled": True,
            "target_environment": "staging",
        },
        "nodes": [
            {
                "name": "app-01",
                "address": "10.20.0.10",
                "roles": ["target_host"],
                "spec": {"cpu": 2, "ram_mb": 2048, "disk_gb": 40},
            },
            {
                "name": "obs-01",
                "address": "10.20.0.20",
                "roles": ["observability"],
                "spec": {"cpu": 2, "ram_mb": 1024, "disk_gb": 20},
            },
        ],
    }


def test_req047_additive_observability_and_anonymization_schema(
    tmp_path: Path,
) -> None:
    """REQ-047: Additive observability/anonymization blocks & observability role validate cleanly."""
    topo = _base_m3_topology()
    validate_topology_dict(topo)

    # Backward compatibility: v0.1.0/v0.2.0 topology without M3 blocks remains valid
    legacy = copy.deepcopy(topo)
    legacy.pop("observability")
    legacy.pop("anonymization")
    validate_topology_dict(legacy)

    topo_path = tmp_path / "client-topology.json"
    topo_path.write_text(json.dumps(topo), encoding="utf-8")
    summary = inspect_workspace_topology(tmp_path)
    assert summary["observability"]["ram_budget_mb"] == 928
    assert summary["anonymization"]["engine"] == "greenmask"
    assert summary["anonymization"]["target_environment"] == "staging"

    schema = json.loads(
        (REPO_ROOT / "schemas/client-topology.schema.json").read_text(encoding="utf-8")
    )
    assert "observability" in schema["properties"]
    assert "anonymization" in schema["properties"]
    assert (
        "observability"
        in schema["properties"]["nodes"]["items"]["properties"]["roles"]["items"][
            "enum"
        ]
    )


@pytest.mark.parametrize(
    ("mutator", "expected_msg"),
    [
        (lambda t: t.__setitem__("observability", "bad"), "observability must be"),
        (
            lambda t: t["observability"].__setitem__("extra", 1),
            "Unknown fields in observability",
        ),
        (
            lambda t: t["observability"].__setitem__("enabled", "yes"),
            "observability.enabled must be a boolean",
        ),
        (
            lambda t: t["observability"].__setitem__("metrics", "prometheus"),
            "observability.metrics has invalid engine",
        ),
        (
            lambda t: t["observability"].__setitem__("ram_budget_mb", 1025),
            "observability.ram_budget_mb must be an integer in 256..1024",
        ),
        (
            lambda t: t["observability"].__setitem__("ram_budget_mb", 128),
            "observability.ram_budget_mb must be an integer in 256..1024",
        ),
        (
            lambda t: t["observability"].__setitem__("ram_budget_mb", True),
            "observability.ram_budget_mb must be an integer in 256..1024",
        ),
        (lambda t: t.__setitem__("anonymization", "bad"), "anonymization must be"),
        (
            lambda t: t["anonymization"].__setitem__("extra", 1),
            "Unknown fields in anonymization",
        ),
        (
            lambda t: t["anonymization"].__setitem__("engine", "pg_anon"),
            "anonymization.engine must equal 'greenmask'",
        ),
        (
            lambda t: t["anonymization"].__setitem__("sops_seed_encrypted", False),
            "anonymization.sops_seed_encrypted must be boolean true",
        ),
        (
            lambda t: t["anonymization"].__setitem__("subset_enabled", "yes"),
            "anonymization.subset_enabled must be a boolean",
        ),
        (
            lambda t: t["anonymization"].__setitem__(
                "target_environment", "production"
            ),
            "anonymization.target_environment must be staging",
        ),
        (lambda t: t.__setitem__("observability", None), "observability must be"),
        (lambda t: t.__setitem__("anonymization", None), "anonymization must be"),
        (
            lambda t: t["observability"].__setitem__("metrics", ["victoriametrics"]),
            "observability.metrics has invalid engine",
        ),
        (
            lambda t: t["anonymization"].__setitem__("target_environment", ["staging"]),
            "anonymization.target_environment must be staging",
        ),
    ],
)
def test_req047_rejects_invalid_observability_or_anonymization(
    mutator: Any, expected_msg: str
) -> None:
    """REQ-047: Fail-closed validation rejects production target, RAM > 1024 MiB, or unknown keys."""
    topo = _base_m3_topology()
    mutator(topo)
    with pytest.raises(TopologyValidationError, match=expected_msg):
        validate_topology_dict(topo)


def test_req048_req049_greenmask_role_and_manual_script() -> None:
    """REQ-048, REQ-049: Greenmask Ansible role ships 0-extension YAML & fail-closed RO runner."""
    role = REPO_ROOT / "blueprints/ansible-semaphore/roles/pg_anonymize"
    defaults = (role / "defaults/main.yml").read_text(encoding="utf-8")
    tasks = (role / "tasks/main.yml").read_text(encoding="utf-8")
    cfg = (role / "templates/greenmask.yaml.j2").read_text(encoding="utf-8")
    script = (role / "templates/greenmask-prod-to-staging.sh.j2").read_text(
        encoding="utf-8"
    )
    site = (REPO_ROOT / "blueprints/ansible-semaphore/site.yml").read_text(
        encoding="utf-8"
    )

    assert "greenmask_target_env" in defaults
    assert "no_log: true" in tasks
    assert "greenmask_pii_verifier_bin is regex" in tasks
    assert "/usr/local/lib/ops-11x" in tasks
    assert "${GREENMASK_SOPS_HASH_SEED}" in cfg
    assert "${DUMP_PG_DUMP_OPTIONS_DBNAME}" in cfg
    assert "RandomEmail" in cfg
    assert "NoiseEmail" not in cfg
    assert "subset_conds" in cfg
    assert "pg_anon" not in cfg
    assert 'PGOPTIONS="-c default_transaction_read_only=on"' in script
    assert "trap cleanup EXIT" in script
    assert "umask 077" in script
    assert "load_strict_env_file" in script
    assert "source " not in script
    assert "require_tls_sslmode" in script
    assert "unset PGHOST PGHOSTADDR" in script
    assert "reject_ambiguous_dsn" in script
    assert "hosts_share_resolved_ip" in script
    assert 'case "${TARGET_ENV}" in' in script
    assert "restore latest --file" in script
    assert "--exit-on-error" in script
    assert "role: pg_anonymize" in site


def test_req050_req051_req052_observability_lite_and_day2_roles() -> None:
    """REQ-050, REQ-051, REQ-052: observability-lite stack (928 MiB, 0 sock) + CrowdSec/Beszel roles."""
    obs_dir = REPO_ROOT / "blueprints/observability-lite"
    sarif = audit_workspace(obs_dir)
    assert sarif["runs"][0]["results"] == []

    compose_text = (obs_dir / "docker-compose.obs.yml").read_text(encoding="utf-8")
    parsed = parse_structured_text(compose_text)
    services = parsed["services"]
    assert set(services) == {
        "victoriametrics",
        "victorialogs",
        "glitchtip",
        "crowdsec",
        "beszel-hub",
    }
    total_mib = sum(parse_memory_mib(s["mem_limit"]) or 0.0 for s in services.values())
    assert total_mib == 928.0
    assert total_mib <= 1024.0
    assert "/var/run/docker.sock" not in compose_text
    assert "redis" not in compose_text.lower()
    assert 'CACHE_URL: "locmem://"' in compose_text
    assert "internal: true" in compose_text
    assert "4f1d2e3a" not in compose_text
    for expected_img in (
        "victoriametrics/victoria-metrics:v1.114.0@sha256:227ad53fd57a4b4430624898a1be0cac39431e1235fa0dc92f567cce38969344",
        "victoriametrics/victoria-logs:v1.19.0-victorialogs@sha256:f8953691b4607c69fc54a1e3b3da2416fc1abba9b0bd18ac3a08da4d7a908dd4",
        "glitchtip/glitchtip:v4.2.5@sha256:088939298aa5ccbe5de8b2a31fe92449884308912672ceacfc340c212f347bc1",
        "crowdsecurity/crowdsec:v1.6.8@sha256:a018d49f36bffe6fa3b9c404303714004ff2722b160ba9889ae6470be0e2a1f1",
        "henrygd/beszel:0.10.2@sha256:ea909d20f1526ae2ae27f616a9dcfbb3378f68e65873213dc74f5bbe38f4e863",
    ):
        assert expected_img in compose_text

    acquis = (obs_dir / "crowdsec-acquis.yaml").read_text(encoding="utf-8")
    assert "source: docker" not in acquis
    readme = (obs_dir / "README.md").read_text(encoding="utf-8")
    assert "SENTRY_DSN" in readme
    assert "/metrics" in readme
    assert (obs_dir / "prometheus-scrape.yml.template").is_file()

    cs_role = REPO_ROOT / "blueprints/ansible-semaphore/roles/crowdsec_traefik"
    cs_compose = (cs_role / "templates/crowdsec-traefik-compose.yml.j2").read_text(
        encoding="utf-8"
    )
    assert "/var/run/docker.sock" not in cs_compose
    assert "/var/log/traefik/access.log:ro" in cs_compose
    assert "/var/log/auth.log:ro" in cs_compose
    assert "no_log: true" in (cs_role / "tasks/main.yml").read_text(encoding="utf-8")

    bz_role = REPO_ROOT / "blueprints/ansible-semaphore/roles/beszel_agent"
    bz_tasks = (bz_role / "tasks/main.yml").read_text(encoding="utf-8")
    bz_compose = (bz_role / "templates/beszel-agent-compose.yml.j2").read_text(
        encoding="utf-8"
    )
    assert "beszel_agent_bind_ip | trim | length > 0" in bz_tasks
    assert "beszel_agent_bind_ip | trim not in" in bz_tasks
    assert "hub.pub" in bz_compose
    assert "/var/run/docker.sock" not in bz_compose

    site = (REPO_ROOT / "blueprints/ansible-semaphore/site.yml").read_text(
        encoding="utf-8"
    )
    assert "role: crowdsec_traefik" in site
    assert "role: beszel_agent" in site


def test_req053_req054_ops_pii_001_greenmask_secret_guard(tmp_path: Path) -> None:
    """REQ-053, REQ-054: OPS-PII-001 blocks cleartext seeds/salts, raw DSN passwords, and bad YAML."""
    assert is_greenmask_file(Path("greenmask.yaml"))
    assert is_greenmask_file(Path("greenmask.yml"))
    assert not is_greenmask_file(Path("greenmask.yaml.j2"))

    clean_cfg = (
        "dump:\n"
        "  pg_dump_options:\n"
        '    dbname: "${PROD_READONLY_DSN}"\n'
        "  transformation:\n"
        "    - params:\n"
        '        salt: "${GREENMASK_SOPS_HASH_SEED}"\n'
        '        seed: "ENC[AES256_GCM,data:encryptedpayload]"\n'
        "        enabled: true\n"
        "        secret: false\n"
    )
    assert audit_greenmask_config("greenmask.yaml", clean_cfg) == []

    plain_db_cfg = 'dump:\n  pg_dump_options:\n    dbname: "app_staging"\n'
    assert audit_greenmask_config("greenmask.yaml", plain_db_cfg) == []

    bad_cfg = (
        "dump:\n"
        "  pg_dump_options:\n"
        '    dbname: "postgresql://ro_user:RawProdPass99@prod.internal:5432/app"\n'
        '    dsn: "host=prod.internal user=ro password=KvSecretValue99"\n'
        "  transformation:\n"
        "    - params:\n"
        '        salt: "hardcoded-cleartext-seed"\n'
        '        seed: ""\n'
        "        hmac_key: 987654321\n"
    )
    hits = audit_greenmask_config("greenmask.yaml", bad_cfg)
    assert len(hits) == 5
    assert all(h.rule_id == "OPS-PII-001" for h in hits)
    joined = " ".join(h.message for h in hits)
    assert "RawProdPass99" not in joined
    assert "KvSecretValue99" not in joined
    assert "hardcoded-cleartext-seed" not in joined
    assert "987654321" not in joined

    # Fail-closed on unparseable Greenmask YAML (tabs / YAML anchor forbidden)
    parse_hits = audit_greenmask_config("greenmask.yaml", "dump:\n\t- broken")
    assert len(parse_hits) == 1
    assert parse_hits[0].rule_id == "OPS-PII-001"

    # Key-line lookup fallback when key absent in lines
    json_cfg = '{"salt": "raw-json-seed"}'
    json_hits = audit_greenmask_config("greenmask.yaml", json_cfg)
    assert len(json_hits) == 1
    assert json_hits[0].start_line == 1

    # End-to-end workspace CLI returns exit != 0 and redacts raw values
    (tmp_path / "greenmask.yaml").write_text(bad_cfg, encoding="utf-8")
    out_path = tmp_path / "sarif.json"
    rc = audit_main(["--workspace", str(tmp_path), "--output", str(out_path)])
    assert rc == 1
    sarif_raw = out_path.read_text(encoding="utf-8")
    assert "OPS-PII-001" in sarif_raw
    assert "RawProdPass99" not in sarif_raw
    assert "hardcoded-cleartext-seed" not in sarif_raw


def test_req053_req054_ops_pii_002_staging_sql_guard(tmp_path: Path) -> None:
    """REQ-053, REQ-054: OPS-PII-002 catches real email, SSN, and Luhn cards with 0 raw PII echoed."""
    assert is_staging_sql_file(Path("staging-seed.sql"))
    assert not is_staging_sql_file(Path("staging-seed.txt"))

    clean_sql = (
        "-- Clean masked staging fixture\n"
        "INSERT INTO users VALUES ('a@masked.example', 'b@foo.invalid', 'c@bar.test', 'd@example.com');\n"
        "INSERT INTO events VALUES (1734364800000, '0000000000000000', '4532015112830365');\n"
        "INSERT INTO codes VALUES ('1234567890123456');\n"
    )
    assert audit_staging_sql("staging-seed.sql", clean_sql) == []

    # Real email, SSN, Visa Luhn (4532-0151-1283-0366), Mastercard 2-series Luhn (2221-0000-0000-0009)
    dirty_sql = (
        "INSERT INTO users VALUES ('real.person@acme-corp.io', '123-45-6789');\n"
        "INSERT INTO cards VALUES ('4532-0151-1283-0366');\n"
        "INSERT INTO cards VALUES ('2221 0000 0000 0009');\n"
    )
    hits = audit_staging_sql("staging-seed.sql", dirty_sql)
    assert len(hits) == 4
    assert all(h.rule_id == "OPS-PII-002" for h in hits)
    msg_blob = " ".join(h.message for h in hits)
    for secret in (
        "real.person@acme-corp.io",
        "123-45-6789",
        "4532-0151-1283-0366",
        "2221 0000 0000 0009",
    ):
        assert secret not in msg_blob

    (tmp_path / "staging-seed.sql").write_text(dirty_sql, encoding="utf-8")
    sarif = audit_workspace(tmp_path)
    sarif_str = json.dumps(sarif)
    assert "OPS-PII-002" in sarif_str
    assert "real.person@acme-corp.io" not in sarif_str
    assert "123-45-6789" not in sarif_str
    assert "4532-0151-1283-0366" not in sarif_str


def test_req055_parse_memory_mib_and_obs_rules(tmp_path: Path) -> None:
    """REQ-055: OPS-OBS-001 (CrowdSec), OPS-OBS-002 (RAM <= 1024 MiB), OPS-OBS-003 (0.0.0.0 ports)."""
    assert parse_memory_mib("128m") == 128.0
    assert parse_memory_mib("1g") == 1024.0
    assert parse_memory_mib("1024k") == 1.0
    assert parse_memory_mib("1048576b") == 1.0
    assert parse_memory_mib(1048576) == 1.0
    assert parse_memory_mib(0) is None
    assert parse_memory_mib(True) is None
    assert parse_memory_mib("0m") is None
    assert parse_memory_mib("bad") is None
    assert parse_memory_mib("12tb") is None
    assert parse_memory_mib(None) is None

    assert is_crowdsec_acquis_file(Path("crowdsec-acquis.yaml"))
    assert not is_crowdsec_acquis_file(Path("docker-compose.yml"))

    # CrowdSec acquis.yaml: clean multi-doc, docker source, malformed YAML
    clean_acquis = "filenames:\n  - /var/log/auth.log\n---\n"
    assert audit_crowdsec_acquis("acquis.yaml", clean_acquis) == []
    bad_acquis = "filenames:\n  - /var/log/auth.log\n---\nsource: docker\n"
    acquis_hits = audit_crowdsec_acquis("acquis.yaml", bad_acquis)
    assert len(acquis_hits) == 1
    assert acquis_hits[0].rule_id == "OPS-OBS-001"
    broken_acquis = audit_crowdsec_acquis("acquis.yaml", "source:\n\t- broken")
    assert len(broken_acquis) == 1
    assert broken_acquis[0].rule_id == "OPS-OBS-001"

    # CrowdSec docker.sock dict mount + missing mem_limit + deploy.resources.limits.memory + port variants
    bad_compose = (
        "services:\n"
        "  crowdsec:\n"
        f'    image: "crowdsecurity/crowdsec@{DIGEST_1}"\n'
        "    read_only: true\n"
        '    cap_drop: ["ALL"]\n'
        "    volumes:\n"
        "      - type: bind\n"
        "        source: /var/run/docker.sock\n"
        "        target: /var/run/docker.sock\n"
        "      - 123\n"
        "    ports:\n"
        '      - "8080:8080"\n'
        "  victoriametrics:\n"
        f'    image: "victoriametrics/victoria-metrics@{DIGEST_1}"\n'
        "    read_only: true\n"
        '    cap_drop: ["ALL"]\n'
        "    deploy:\n"
        "      resources:\n"
        "        limits:\n"
        '          memory: "1200m"\n'
        "    ports:\n"
        '      - "[::]:8428:8428"\n'
        "  beszel-hub:\n"
        f'    image: "henrygd/beszel@{DIGEST_1}"\n'
        "    read_only: true\n"
        '    cap_drop: ["ALL"]\n'
        "    mem_limit: 96m\n"
        "    ports:\n"
        "      - target: 8090\n"
        "        published: 8090\n"
        "  glitchtip:\n"
        f'    image: "glitchtip/glitchtip@{DIGEST_1}"\n'
        "    read_only: true\n"
        '    cap_drop: ["ALL"]\n'
        "    mem_limit: 96m\n"
        "    ports:\n"
        "      - 8000\n"
        "      - true\n"
        "      - 1.5\n"
        "  scalar_entry: invalid\n"
    )
    obs_hits = audit_observability_compose(
        Path("docker-compose.obs.yml"), "docker-compose.obs.yml", bad_compose
    )
    obs_rule_ids = {h.rule_id for h in obs_hits}
    assert obs_rule_ids == {"OPS-OBS-001", "OPS-OBS-002", "OPS-OBS-003"}

    # Safe port bindings + non-obs compose + malformed obs compose vs malformed non-obs compose
    safe_compose = (
        "services:\n"
        "  crowdsec:\n"
        f'    image: "crowdsecurity/crowdsec@{DIGEST_1}"\n'
        "    mem_limit: 192m\n"
        "    ports:\n"
        '      - "127.0.0.1:8080:8080"\n'
        '      - "[::1]:9428:9428"\n'
        "      - target: 8428\n"
        "        published: 8428\n"
        '        host_ip: "127.0.0.1"\n'
        "  app:\n"
        f'    image: "registry.internal/app@{DIGEST_1}"\n'
        "    mem_limit: 128m\n"
    )
    assert (
        audit_observability_compose(
            Path("docker-compose.yml"), "docker-compose.yml", safe_compose
        )
        == []
    )
    assert (
        audit_observability_compose(
            Path("docker-compose.app.yml"),
            "docker-compose.app.yml",
            "services:\n\t- bad",
        )
        == []
    )
    malformed_obs = audit_observability_compose(
        Path("docker-compose.obs.yml"),
        "docker-compose.obs.yml",
        "services:\n\t- bad",
    )
    assert len(malformed_obs) == 1
    assert malformed_obs[0].rule_id == "OPS-OBS-002"

    # End-to-end CLI returns exit != 0 on degraded observability manifest
    (tmp_path / "docker-compose.obs.yml").write_text(bad_compose, encoding="utf-8")
    rc = audit_main(
        ["--workspace", str(tmp_path), "--output", str(tmp_path / "o.sarif")]
    )
    assert rc == 1


def test_req057_req058_m3_lab_calm_skill_and_makefile() -> None:
    """REQ-057, REQ-058: M3 lab passes, CALM includes M3 nodes, SKILL & Makefile updated."""
    obs_lab = REPO_ROOT / "tests/lab/nominal-observability-greenmask"
    info = inspect_workspace_topology(obs_lab)
    assert info["observability"]["ram_budget_mb"] == 928
    assert info["anonymization"]["engine"] == "greenmask"
    assert audit_workspace(obs_lab)["runs"][0]["results"] == []

    calm = json.loads(
        (REPO_ROOT / "architecture/ops-11x.calm.json").read_text(encoding="utf-8")
    )
    node_ids = {n["unique-id"] for n in calm["nodes"]}
    assert "observability-lite-stack" in node_ids
    assert "greenmask-anonymizer" in node_ids
    assert "greenmask-anonymizer" in calm["controls"]["ops-deploy-gate-01"]["nodes"]

    skill = (REPO_ROOT / "skills/ops-11x-architect/SKILL.md").read_text(
        encoding="utf-8"
    )
    assert "Greenmask" in skill
    assert "observability-lite" in skill
    assert "OPS-PII-" in skill
    assert "OPS-OBS-" in skill

    makefile = (REPO_ROOT / "Makefile").read_text(encoding="utf-8")
    assert "docs/specs/features/*.spec.md" in makefile
    assert (
        REPO_ROOT / "docs/specs/features/v030-greenmask-and-observability-lite.spec.md"
    ).is_file()
    assert "greenmask-rendered.sh" in makefile


def test_req054_req055_adversarial_bypasses_and_distinct_lines(tmp_path: Path) -> None:
    """REQ-054, REQ-055: Adversarial regressions for H1-H5, M1, and L1 distinct line fingerprints."""
    # H1: Wildcard hosts, ranges, compose env defaults, non-canonical IPv6, network_mode: host
    assert is_wildcard_host("")
    assert is_wildcard_host("*")
    assert is_wildcard_host("::0")
    assert is_wildcard_host("[0:0:0:0:0:0:0:0]")
    assert is_wildcard_host("${OBS_BIND_IP:-0.0.0.0}")
    assert is_wildcard_host("${UNBOUND_HOST}")
    assert not is_wildcard_host("${OBS_BIND_IP:-127.0.0.1}")
    assert not is_wildcard_host("10.10.0.5")

    assert is_exposed_port_entry("8420-8430:8420-8430")
    assert is_exposed_port_entry("${OBS_BIND_IP:-0.0.0.0}:8428:8428")
    assert is_exposed_port_entry("[::0]:8428:8428")
    assert is_exposed_port_entry("[0:0:0:0:0:0:0:0]:9428:9428/tcp")
    assert is_exposed_port_entry({"published": "8420-8430", "host_ip": "::0"})
    assert not is_exposed_port_entry("${OBS_BIND_IP:-127.0.0.1}:8428:8428")
    assert not is_exposed_port_entry("bad-range:abc-def")
    assert not is_exposed_port_entry({"published": "9000", "host_ip": "127.0.0.1"})

    # H2 + M1 + L1: /run/docker.sock, /var/run dir mount, DOCKER_HOST, network_mode: host, deploy shadow
    obs_stack = (
        "services:\n"
        "  beszel-agent:\n"
        f'    image: "henrygd/beszel-agent@{DIGEST_1}"\n'
        "    network_mode: host\n"
        "    mem_limit: 128m\n"
        "    deploy:\n"
        "      resources:\n"
        "        limits:\n"
        "          memory: 2048m\n"
        "    volumes:\n"
        '      - "/run/docker.sock:/run/docker.sock:ro"\n'
        "  custom_metrics:\n"
        f'    image: "victoriametrics/victoria-metrics@{DIGEST_1}"\n'
        "    mem_limit: 128m\n"
        "    environment:\n"
        '      - "DOCKER_HOST=unix:///run/docker.sock"\n'
        "    volumes:\n"
        '      - "/var/run:/var/run:ro"\n'
        "  crowdsec_alt:\n"
        f'    image: "crowdsecurity/crowdsec@{DIGEST_1}"\n'
        "    mem_limit: 128m\n"
        "    environment:\n"
        '      DOCKER_HOST: "tcp://docker-socket-proxy:2375"\n'
        "    volumes:\n"
        '      - "/var/run//docker.sock:/var/run/docker.sock:ro"\n'
    )
    obs_hits = audit_observability_compose(
        Path("observability-lite/stack.yml"), "observability-lite/stack.yml", obs_stack
    )
    obs_rules = {h.rule_id for h in obs_hits}
    assert obs_rules == {"OPS-OBS-001", "OPS-OBS-002", "OPS-OBS-003"}
    obs001_lines = {h.start_line for h in obs_hits if h.rule_id == "OPS-OBS-001"}
    assert len(obs001_lines) == 3

    # M1: Invalid deploy memory fails closed; mixed app compose doesn't penalize unrelated postgres
    invalid_shadow = (
        "services:\n"
        "  metrics:\n"
        f'    image: "victoriametrics/victoria-metrics@{DIGEST_1}"\n'
        "    mem_limit: 128m\n"
        "    deploy:\n"
        "      resources:\n"
        "        limits:\n"
        '          memory: "invalid"\n'
    )
    shadow_hits = audit_observability_compose(
        Path("docker-compose.yml"), "docker-compose.yml", invalid_shadow
    )
    assert any(h.rule_id == "OPS-OBS-002" for h in shadow_hits)

    mixed_app = (
        "services:\n"
        "  postgres:\n"
        f'    image: "postgres@{DIGEST_1}"\n'
        "    mem_limit: 4096m\n"
        "  crowdsec:\n"
        f'    image: "crowdsecurity/crowdsec@{DIGEST_1}"\n'
        "    mem_limit: 192m\n"
    )
    assert (
        audit_observability_compose(
            Path("docker-compose.prod.yml"), "docker-compose.prod.yml", mixed_app
        )
        == []
    )

    # H2: acquis.d/*, list YAML, uppercase Source key, non-compose stack.yml workspace dispatch
    assert is_crowdsec_acquis_file(Path("acquis.d/docker.yaml"))
    assert not is_obs_compose_path(Path("observability-lite/crowdsec-acquis.yaml"))
    assert is_obs_compose_path(Path("observability-lite/stack.yml"))
    list_acquis = "- Source: 'docker '\n"
    assert (
        audit_crowdsec_acquis("acquis.d/docker.yaml", list_acquis)[0].rule_id
        == "OPS-OBS-001"
    )

    ws = tmp_path / "observability-lite"
    ws.mkdir()
    (ws / "stack.yml").write_text(obs_stack, encoding="utf-8")
    (ws / "acquis.d").mkdir()
    (ws / "acquis.d" / "docker.yaml").write_text(list_acquis, encoding="utf-8")
    ws_sarif = audit_workspace(tmp_path)
    ws_rules = {r["ruleId"] for r in ws_sarif["runs"][0]["results"]}
    assert {"OPS-OBS-001", "OPS-OBS-002", "OPS-OBS-003", "OPS-SOC-001"}.issubset(
        ws_rules
    )

    # H3 + L1: Quoted KV, URI query ?password=, multi-password, extended keys, list args, distinct lines
    adv_gm = (
        "storage:\n"
        "  s3:\n"
        '    secret_access_key: "RawS3SecretKey99"\n'
        "dump:\n"
        "  pg_dump_options:\n"
        "    dbname: \"host=prod.internal password='QuotedRawPass99'\"\n"
        '    dsn: "postgresql://ro@prod.internal:5432/app?password=QueryRawPass99&sslmode=require"\n'
        '    uri: "host=prod password=${SAFE_VAR} password=SecondRawPass99"\n'
        "  extra_args:\n"
        '    - "--dbname=postgresql://ro:ListArgRawPass99@prod.internal/app"\n'
        "  transformation:\n"
        "    - params:\n"
        '        salt: "first-raw-salt"\n'
        "    - params:\n"
        '        salt: "second-raw-salt"\n'
    )
    gm_hits = audit_greenmask_config("greenmask.yaml", adv_gm)
    assert len(gm_hits) == 7
    assert len({h.start_line for h in gm_hits}) == 7
    gm_blob = " ".join(h.message for h in gm_hits)
    for raw_secret in (
        "RawS3SecretKey99",
        "QuotedRawPass99",
        "QueryRawPass99",
        "SecondRawPass99",
        "ListArgRawPass99",
        "first-raw-salt",
        "second-raw-salt",
    ):
        assert raw_secret not in gm_blob

    # H5: Adjacent digits around PANs + Amex 4-6-5 + space-separated SSN
    adv_sql = (
        "INSERT INTO notes VALUES ('Row 1 4532-0151-1283-0366');\n"
        "INSERT INTO notes VALUES ('4532-0151-1283-0366 12/28');\n"
        "INSERT INTO notes VALUES ('4532 0151 1283 0366 123');\n"
        "INSERT INTO notes VALUES ('3782 822463 10005');\n"
        "INSERT INTO notes VALUES ('123 45 6789');\n"
    )
    sql_hits = audit_staging_sql("staging-seed.sql", adv_sql)
    assert len(sql_hits) == 5
    assert all(h.rule_id == "OPS-PII-002" for h in sql_hits)
