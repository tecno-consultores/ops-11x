# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Static & behavioral contract tests for schemas, Ansible roles, Compose prod, and GitLab CD (REQ-001, REQ-003, REQ-009..REQ-016)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from engine._deploy_crypto import compute_attestation_sha256
from engine.audit_hardening import audit_workspace

_BASE = Path(__file__).resolve().parents[2]
REPO_ROOT = _BASE.parent if _BASE.name == "mutants" else _BASE


def test_req_001_req_003_schemas_are_valid_json_with_expected_versions() -> None:
    """REQ-001 & REQ-003: Both versioned JSON schemas are valid JSON with strict versions."""
    topo_schema = json.loads(
        (REPO_ROOT / "schemas" / "client-topology.schema.json").read_text(
            encoding="utf-8"
        )
    )
    assert topo_schema["properties"]["schema_version"]["const"] == "1.0"
    assert topo_schema["additionalProperties"] is False
    assert set(topo_schema["properties"]["provider"]["enum"]) == {
        "ssh_existing",
        "proxmox",
        "aws",
        "azure",
    }

    verdict_schema = json.loads(
        (REPO_ROOT / "schemas" / "ops-deploy-verdict.schema.json").read_text(
            encoding="utf-8"
        )
    )
    assert verdict_schema["properties"]["schema_version"]["const"] == "1.0.0"
    assert verdict_schema["additionalProperties"] is False
    assert verdict_schema["properties"]["verdict"]["enum"] == ["GO", "NO_GO"]


def test_req_009_cis_hardening_role_enforces_ssh_firewall_sysctl() -> None:
    """REQ-009: cis_hardening role enforces CIS SSH, deny-by-default UFW, sysctl, unattended upgrades."""
    tasks = (
        REPO_ROOT
        / "blueprints"
        / "ansible-semaphore"
        / "roles"
        / "cis_hardening"
        / "tasks"
        / "main.yml"
    ).read_text(encoding="utf-8")
    for token in (
        "PermitRootLogin no",
        "PasswordAuthentication no",
        "X11Forwarding no",
        "MaxAuthTries 3",
        "policy: deny",
        "unattended-upgrades",
        "kernel.yama.ptrace_scope = 2",
    ):
        assert token in tasks


def test_req_010_docker_hardened_and_compose_prod_enforce_zero_exposure() -> None:
    """REQ-010 & H-04: docker_hardened and compose-prod enforce @sha256, read_only, cap_drop ALL, KeyDB ACL & internal: true."""
    compose_dir = REPO_ROOT / "blueprints" / "compose-prod"
    compose = (compose_dir / "docker-compose.prod.template.yml").read_text(
        encoding="utf-8"
    )
    assert "read_only: true" in compose
    assert "no-new-privileges:true" in compose
    assert "internal: true" in compose
    assert "@sha256:" in compose
    assert ":latest" not in compose
    assert "0.0.0.0:5432" not in compose
    assert "0.0.0.0:6379" not in compose
    for keydb_token in (
        "--aclfile",
        "/etc/keydb/users.acl",
        "--protected-mode",
        "OPS11X_KEYDB_ACL_FILE:?required",
        "mem_limit: 512m",
        "pids_limit: 128",
        "ops11x_data_internal",
    ):
        assert keydb_token in compose

    acl_tpl = (compose_dir / "keydb-users.acl.template").read_text(encoding="utf-8")
    assert "user default off" in acl_tpl
    assert "user app_worker on #" in acl_tpl
    assert "user healthcheck on #" in acl_tpl
    assert "${KEYDB_" not in acl_tpl
    assert audit_workspace(compose_dir)["runs"][0]["results"] == []

    daemon_tpl = (
        REPO_ROOT
        / "blueprints"
        / "ansible-semaphore"
        / "roles"
        / "docker_hardened"
        / "templates"
        / "daemon.json.j2"
    ).read_text(encoding="utf-8")
    assert '"icc": false' in daemon_tpl
    assert "tcp://" not in daemon_tpl


def test_req_011_traefik_and_nginx_roles_enforce_oshp_tls_and_socket_isolation() -> (
    None
):
    """REQ-011: Traefik uses RO socket-proxy or file provider (zero direct socket) + OSHP; Nginx mirrors TLS/OSHP."""
    traefik_compose = (
        REPO_ROOT
        / "blueprints"
        / "ansible-semaphore"
        / "roles"
        / "traefik_proxy"
        / "templates"
        / "traefik-compose.yml.j2"
    ).read_text(encoding="utf-8")
    assert 'POST: "0"' in traefik_compose
    assert 'CONTAINERS: "1"' in traefik_compose
    assert '"127.0.0.1:8082:8082"' in traefik_compose
    assert '"--entrypoints.metrics.address=:8082"' in traefik_compose
    assert "certificatesresolvers.le.acme" in traefik_compose
    assert "--providers.file.directory=/etc/ops-11x/routes.d" in traefik_compose

    oshp = (
        REPO_ROOT
        / "blueprints"
        / "ansible-semaphore"
        / "roles"
        / "traefik_proxy"
        / "templates"
        / "oshp-middlewares.yml.j2"
    ).read_text(encoding="utf-8")
    nginx_conf = (
        REPO_ROOT
        / "blueprints"
        / "ansible-semaphore"
        / "roles"
        / "nginx_proxy"
        / "templates"
        / "nginx-site.conf.j2"
    ).read_text(encoding="utf-8")
    for header in (
        "Strict-Transport-Security",
        "X-Content-Type-Options",
        "X-Frame-Options",
        "Referrer-Policy",
        "Permissions-Policy",
        "Content-Security-Policy",
    ):
        assert header in oshp
        assert header in nginx_conf
    assert "server_tokens off;" in nginx_conf


def test_req_012_req_013_restic_backup_and_gitlab_registry_roles() -> None:
    """REQ-012 & REQ-013: Restic encrypted pre-deploy dump + retention; GitLab Registry TLS + weekly GC."""
    restic = (
        REPO_ROOT
        / "blueprints"
        / "ansible-semaphore"
        / "roles"
        / "restic_backup"
        / "templates"
        / "restic-pre-deploy.sh.j2"
    ).read_text(encoding="utf-8")
    for token in (
        "pg_dump",
        "mysqldump",
        "restic backup",
        "--keep-daily",
        "--keep-weekly",
        "--keep-monthly",
    ):
        assert token in restic

    reg_tasks = (
        REPO_ROOT
        / "blueprints"
        / "ansible-semaphore"
        / "roles"
        / "gitlab_registry"
        / "tasks"
        / "main.yml"
    ).read_text(encoding="utf-8")
    reg_cron = (
        REPO_ROOT
        / "blueprints"
        / "ansible-semaphore"
        / "roles"
        / "gitlab_registry"
        / "templates"
        / "registry-gc.cron.j2"
    ).read_text(encoding="utf-8")
    assert "registry_external_url" in reg_tasks
    assert "registry_cleanup_keep_n" in reg_tasks
    assert "registry-garbage-collect" in reg_cron


def test_req_014_req_015_gitlab_cd_profiles_and_manual_gates() -> None:
    """REQ-014 & REQ-015: Profile A/C templates enforce 3-layer separation, zstd, protected when: manual."""
    cd_dir = REPO_ROOT / "blueprints" / "gitlab-cd-components"
    profile_a = (cd_dir / "profile-a-gitlab-registry.yml").read_text(encoding="utf-8")
    profile_c = (cd_dir / "profile-c-zero-registry-zstd.yml").read_text(
        encoding="utf-8"
    )
    sem_deploy = (cd_dir / "deploy-semaphore-manual.yml").read_text(encoding="utf-8")
    ssh_deploy = (cd_dir / "deploy-ssh-forced-command.yml").read_text(encoding="utf-8")
    consumer = (cd_dir / "app-repo-consumer.gitlab-ci.yml").read_text(encoding="utf-8")

    assert "buildctl-daemonless.sh" in profile_a
    assert "moby/buildkit@sha256:" in profile_a
    assert "zstd" in profile_c
    assert "moby/buildkit@sha256:" in profile_c
    assert "when: manual" in sem_deploy
    assert '$CI_COMMIT_REF_PROTECTED == "true"' in sem_deploy
    assert "when: manual" in ssh_deploy
    assert "ops-deploy@" in ssh_deploy
    assert "ops-11x-templates/gitlab-cd-components" in consumer


def _seal_gate_att(payload: dict[str, Any]) -> dict[str, Any]:
    return {**payload, "attestation_sha256": compute_attestation_sha256(payload)}


def _clean_gate_env() -> dict[str, str]:
    drop_keys = {
        "QA11X_ATTESTATION_HMAC_KEY",
        "QA11X_ATTESTATION_KEY",
        "FLEET_SIGNING_KEY",
        "OPS11X_TOPOLOGY_PATH",
        "OPS11X_APP_SLUG",
        "OPS11X_IMAGE_DIGEST",
        "OPS11X_ROLLBACK_DIGEST",
    }
    return {k: v for k, v in os.environ.items() if k not in drop_keys}


def test_req_016_gitlab_qa_gate_embedded_script_behavior(tmp_path: Path) -> None:
    """REQ-016 & C-01: GitLab QA gate passes standalone/canonical APTO PARA MERGE and fails closed on mutants."""
    gate_yml = (
        REPO_ROOT / "blueprints" / "gitlab-cd-components" / "ops-11x-qa-gate.yml"
    ).read_text(encoding="utf-8")
    assert "CERTIFIED_CLEAN" not in gate_yml
    marker = "python3 - <<'PY'\n"
    script_body = gate_yml.split(marker, 1)[1].split("      PY", 1)[0]
    dedented = "\n".join(
        line[6:] if line.startswith("      ") else line
        for line in script_body.splitlines()
    )
    clean_env = _clean_gate_env()

    env_standalone = {**clean_env, "REQUIRE_QA11X_VERDICT": "false"}
    full_shell = gate_yml.split("  script:\n    - |\n", 1)[1]
    full_shell_dedented = "\n".join(
        line[6:] if line.startswith("      ") else line
        for line in full_shell.splitlines()
    )
    res_standalone = subprocess.run(
        ["bash", "-c", full_shell_dedented], env=env_standalone, check=False
    )
    assert res_standalone.returncode == 0

    env_missing = {
        **clean_env,
        "REQUIRE_QA11X_VERDICT": "true",
        "QA11X_ATTESTATION_PATH": str(tmp_path / "missing.json"),
    }
    res_missing = subprocess.run(
        [sys.executable, "-c", dedented], env=env_missing, check=False
    )
    assert res_missing.returncode != 0

    base_ok: dict[str, Any] = {
        "schema_version": 1,
        "worktree_clean": True,
        "manifest_sha256": None,
        "verdict": "APTO PARA MERGE",
        "blocking_reasons": [],
        "breaker_health": {"blocked": False},
        "release_gate": {"decision": "GO"},
    }
    import hashlib
    import hmac
    from datetime import UTC, datetime

    from engine._deploy_crypto import compute_attestation_hmac

    test_hmac = "gitlab-gate-unit-hmac-0123456789abcdef"  # qa-secret-fixture-ok
    sealed = _seal_gate_att(base_ok)
    sealed["hmac_sha256"] = compute_attestation_hmac(sealed, test_hmac)
    att_file = tmp_path / "att.json"
    att_file.write_text(json.dumps(sealed), encoding="utf-8")
    env_ok = {
        **clean_env,
        "REQUIRE_QA11X_VERDICT": "true",
        "QA11X_ATTESTATION_HMAC_KEY": test_hmac,
        "QA11X_ATTESTATION_PATH": str(att_file),
        "QA11X_FLEET_LOCK_PATH": str(tmp_path / "absent.lock.json"),
    }
    res_ok = subprocess.run([sys.executable, "-c", dedented], env=env_ok, check=False)
    assert res_ok.returncode == 0

    # Delegation mode: passes canonical attestation + fleet.lock + DR receipt to engine.deploy_gate
    nominal_dir = REPO_ROOT / "tests" / "lab" / "nominal"
    nom_att_data = json.loads(
        (
            nominal_dir / ".agents" / "artifacts" / "pr_verdict_attestation.json"
        ).read_text(encoding="utf-8")
    )
    nom_att_data["hmac_sha256"] = compute_attestation_hmac(nom_att_data, test_hmac)
    signed_nom_att = tmp_path / "nom_att.json"
    signed_nom_att.write_text(json.dumps(nom_att_data), encoding="utf-8")
    nom_fleet_bytes = (nominal_dir / "dist" / "fleet.lock.json").read_bytes()
    signed_nom_fleet = tmp_path / "fleet.lock.json"
    signed_nom_fleet.write_bytes(nom_fleet_bytes)
    fleet_sig = hmac.new(
        test_hmac.encode("utf-8"), nom_fleet_bytes, hashlib.sha256
    ).hexdigest()
    (tmp_path / "fleet.lock.json.hmac").write_text(
        f"{fleet_sig}  fleet.lock.json\n",
        encoding="utf-8",
    )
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
    env_delegate = {
        **clean_env,
        "PYTHONPATH": str(REPO_ROOT),
        "REQUIRE_QA11X_VERDICT": "true",
        "QA11X_ATTESTATION_HMAC_KEY": test_hmac,
        "FLEET_SIGNING_KEY": test_hmac,
        "OPS11X_DR_RECEIPT_PATH": str(dr_receipt),
        "OPS11X_TOPOLOGY_PATH": str(nominal_dir / "client-topology.yaml"),
        "OPS11X_APP_SLUG": "nominal-app",
        "OPS11X_IMAGE_DIGEST": "sha256:" + "a" * 64,
        "OPS11X_ROLLBACK_DIGEST": "sha256:" + "c" * 64,
        "QA11X_ATTESTATION_PATH": str(signed_nom_att),
        "QA11X_FLEET_LOCK_PATH": str(signed_nom_fleet),
    }
    res_del = subprocess.run(
        [sys.executable, "-c", dedented], env=env_delegate, check=False
    )
    assert res_del.returncode == 0

    bad_raw_payloads = (
        json.dumps(_seal_gate_att({**base_ok, "schema_version": True})),
        json.dumps(_seal_gate_att({**base_ok, "verdict": "CERTIFIED_CLEAN"})),
        json.dumps(_seal_gate_att({**base_ok, "worktree_clean": False})),
        json.dumps({**base_ok, "attestation_sha256": "0" * 64}),
        json.dumps(_seal_gate_att({**base_ok, "breaker_health": {"blocked": True}})),
        json.dumps(_seal_gate_att({**base_ok, "release_gate": {"decision": "NO_GO"}})),
        json.dumps(_seal_gate_att({**base_ok, "manifest_sha256": "invalid-hex"})),
        '{"schema_version": 1, "verdict": "BLOQUEADO", "verdict": "APTO PARA MERGE"}',
    )
    for raw_bad in bad_raw_payloads:
        bad_file = tmp_path / "bad_att.json"
        bad_file.write_text(raw_bad, encoding="utf-8")
        env_bad = {
            **clean_env,
            "REQUIRE_QA11X_VERDICT": "true",
            "QA11X_ATTESTATION_PATH": str(bad_file),
            "QA11X_FLEET_LOCK_PATH": str(tmp_path / "absent.lock.json"),
        }
        res_bad = subprocess.run(
            [sys.executable, "-c", dedented], env=env_bad, check=False
        )
        assert res_bad.returncode != 0
