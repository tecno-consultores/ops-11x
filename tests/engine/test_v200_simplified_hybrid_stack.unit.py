# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Unit & contract tests for ops-11x v2.0.0 simplified hybrid stack (REQ-095..REQ-104)."""

from __future__ import annotations

import hashlib
import http.client
import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

import engine
from engine._verify_checks import (
    check_backup_evidence,
    check_containers,
    check_http_observation,
    check_listening_ports,
    is_valid_digest,
)
from engine.bootstrap_ops import BootstrapError, BootstrapOptions, bootstrap_workspace
from engine.cli import main as cli_main
from engine.inspect_topology import inspect_workspace_topology, load_topology
from engine.runbook_gen import generate_release_runbook
from engine.verify_deploy import (
    VerifyDeployError,
    VerifyDeployOptions,
    _execute_pinned_get,
    _probe_live_health,
    verify_deployment,
)
from engine.verify_deploy import main as verify_main

_BASE = Path(__file__).resolve().parents[2]
REPO_ROOT = _BASE.parent if _BASE.name == "mutants" else _BASE
_DIGEST_A = "sha256:" + "a" * 64
_DIGEST_B = "sha256:" + "b" * 64
_SHA40_RE = re.compile(r"uses:\s+[A-Za-z0-9._-]+/[A-Za-z0-9._/-]+@[a-f0-9]{40}\b")


class _FakeResp:
    status = 200

    def read(self, _n: int = 0) -> bytes:
        return b"ok"

    def getheaders(self) -> list[tuple[str, str]]:
        return [
            ("Strict-Transport-Security", "max-age=63072000"),
            ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", "DENY"),
        ]


class _FakeSock:
    def version(self) -> str:
        return "TLSv1.3"

    def getpeercert(self, binary_form: bool = False) -> dict[str, Any]:
        _ = binary_form
        return {"notAfter": "Dec 31 23:59:59 2030 GMT"}


class _FakeConn:
    def __init__(self, *_a: Any, **_kw: Any) -> None:
        self.sock: Any = _FakeSock()

    def request(self, *_a: Any, **_kw: Any) -> None:
        return None

    def getresponse(self) -> _FakeResp:
        return _FakeResp()

    def close(self) -> None:
        return None


class _FailConn(_FakeConn):
    def request(self, *_a: Any, **_kw: Any) -> None:
        raise http.client.HTTPException("boom")


_SPY_CAPTURED: dict[str, Any] = {}


class _SpyResp:
    status = 200

    def read(self, n: int = 0) -> bytes:
        _SPY_CAPTURED["read_n"] = n
        return b"ok"

    def getheaders(self) -> list[tuple[str, str]]:
        return [
            ("Strict-Transport-Security", "max-age=63072000"),
            ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", "DENY"),
        ]


class _SpyConn:
    def __init__(self, ip: str, host: str, port: int, timeout: float) -> None:
        _SPY_CAPTURED["conn_args"] = (ip, host, port, timeout)
        self.sock: Any = _FakeSock()

    def request(self, method: str, path: str, headers: dict[str, str]) -> None:
        _SPY_CAPTURED["req"] = (method, path, headers)

    def getresponse(self) -> _SpyResp:
        return _SpyResp()

    def close(self) -> None:
        _SPY_CAPTURED["closed"] = True


def _write_v2_topology(path: Path, provider: str = "aws") -> Path:
    spec_blk = (
        "    spec:\n      cpu: 4\n      ram_mb: 8192\n      disk_gb: 80\n      vlan: 30\n"
        if provider != "ssh_existing"
        else ""
    )
    path.write_text(
        'schema_version: "2.0"\n'
        'client: "acme-v2"\n'
        'environment: "production"\n'
        f'provider: "{provider}"\n'
        "artifact_delivery:\n"
        '  profile: "ghcr"\n'
        "  require_qa11x_verdict: false\n"
        "proxy:\n"
        '  engine: "traefik"\n'
        '  tls_mode: "letsencrypt"\n'
        "  oshp_headers: true\n"
        "backup:\n"
        '  engine: "restic"\n'
        '  target: "sftp://backup.internal/backups/acme-v2"\n'
        '  verify_restore_cron: "0 4 * * 0"\n'
        "  sops_encrypted: true\n"
        "nodes:\n"
        '  - name: "app-prod-01"\n'
        '    address: "10.20.30.10"\n'
        '    ssh_user: "ops-deploy"\n'
        "    ssh_port: 22\n"
        "    stateful: true\n"
        '    roles: ["target_host", "traefik", "postgres17"]\n'
        f"{spec_blk}",
        encoding="utf-8",
    )
    return path


def _nominal_observed() -> dict[str, Any]:
    return {
        "containers": [
            {
                "name": "acme-app",
                "status": "running",
                "health": "healthy",
                "restart_count": 0,
                "image_digest": _DIGEST_A,
            }
        ],
        "rollback_digest": _DIGEST_B,
        "http": {
            "status_code": 200,
            "tls_version": "TLSv1.3",
            "cert_days_remaining": 45,
            "headers": {
                "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
            },
        },
        "listening_ports": [
            {"host": "127.0.0.1", "port": 5432},
            {"host": "0.0.0.0", "port": 443},  # noqa: S104
            "127.0.0.1:6379",
        ],
        "backup_evidence": {
            "pbs_backup_coverage": {
                "covered": True,
                "status": "COVERED",
                "storage": "pbs-main",
            }
        },
    }


def test_req_095_req_096_cloud_only_opentofu_and_no_ansible_semaphore() -> None:
    """REQ-095 & REQ-096: Proxmox OpenTofu & Ansible/Semaphore removed; AWS/Azure DEB822 cloud-init & slim base-ops-11x."""
    assert not (REPO_ROOT / "blueprints/opentofu/modules/proxmox").exists()
    assert not (REPO_ROOT / "blueprints/opentofu/tests/proxmox.tftest.hcl").exists()
    assert not (REPO_ROOT / "blueprints/ansible-semaphore").exists()
    assert not (
        REPO_ROOT / "blueprints/gitlab-cd-components/deploy-semaphore-manual.yml"
    ).exists()

    for cloud in ("aws", "azure"):
        tpl = (
            REPO_ROOT
            / "blueprints/opentofu/modules"
            / cloud
            / "cloud-init-deb822-myapt.yaml.tftpl"
        ).read_text(encoding="utf-8")
        assert "/etc/apt/sources.list.d/sinfallas-stuff.sources" in tpl
        assert "/etc/apt/keyrings/sinfallas-stuff.asc" in tpl
        assert "myapt midocker ops-11x-target-host" in tpl
        assert "software-properties-common" not in tpl
        assert "add-apt-repository" not in tpl
        assert "gnupg" not in tpl

    df = (REPO_ROOT / "docker/base-ops-11x/Dockerfile").read_text(encoding="utf-8")
    uv_lock = (REPO_ROOT / "docker/base-ops-11x/uv.lock").read_text(encoding="utf-8")
    fleet = json.loads(
        (REPO_ROOT / "docker/base-ops-11x/fleet-manifest-entry.json").read_text(
            encoding="utf-8"
        )
    )
    assert "ansible-core" not in df
    assert "ansible-lint" not in df
    assert "ansible-galaxy" not in df
    assert "ansible-core" not in uv_lock
    assert "ansible-lint" not in uv_lock
    assert fleet["tag"] == "2.1.1"
    probes = "\n".join(fleet["runtime_probes"])
    assert "ansible-playbook" not in probes
    assert "ansible-lint" not in probes
    assert "ops-11x version --json" in probes
    assert (
        REPO_ROOT / "docs/adr/0002-simplified-hybrid-stack-no-ansible-cloud-tofu.md"
    ).is_file()
    assert (
        REPO_ROOT / "docs/adr/0002-simplified-hybrid-stack-no-ansible-cloud-tofu.es.md"
    ).is_file()


def test_req_097_req_098_req_104_hardened_deb_payloads_manifests() -> None:
    """REQ-097, REQ-098, REQ-104, REQ-111, REQ-113: Symmetric 2.1.1-1 .deb payloads keep strictly 2 packages & Conflicts."""
    t_dir = REPO_ROOT / "packaging/deb-payloads/ops-11x-target-host"
    r_dir = REPO_ROOT / "packaging/deb-payloads/ops-11x-runner-host"
    t_man = json.loads((t_dir / "MANIFEST.json").read_text(encoding="utf-8"))
    r_man = json.loads((r_dir / "MANIFEST.json").read_text(encoding="utf-8"))

    assert t_man["version"] == "2.1.1-1"
    assert "gitlab-runner" in t_man["conflicts"]
    assert "gitlab-runner" in t_man["breaks"]
    for item in t_man["files"]:
        assert (t_dir / item["source"]).is_file(), (
            f"Missing target file {item['source']}"
        )

    cis_ssh = (t_dir / "files/10-ops-11x-cis.conf").read_text(encoding="utf-8")
    assert "PasswordAuthentication no" in cis_ssh
    assert "MaxAuthTries 3" in cis_ssh
    assert "PermitRootLogin no" not in cis_ssh

    cis_sysctl = (t_dir / "files/99-ops-11x-cis.conf").read_text(encoding="utf-8")
    assert "kernel.yama.ptrace_scope = 2" in cis_sysctl

    fb_compose = (t_dir / "files/single-host-runner.compose.yml.template").read_text(
        encoding="utf-8"
    )
    assert "host-gateway" in fb_compose
    assert "/var/run/docker.sock" not in fb_compose
    assert "myoung34/github-runner" in fb_compose

    assert r_man["version"] == "2.1.1-1"
    assert "ops-11x-target-host" in r_man["conflicts"]
    for item in r_man["files"]:
        assert (r_dir / item["source"]).is_file(), (
            f"Missing runner file {item['source']}"
        )
    gl_cfg = (r_dir / "files/config.toml.template").read_text(encoding="utf-8")
    assert "CI_SERVER_TOKEN" in gl_cfg
    assert 'executor = "docker"' in gl_cfg
    assert "disable_entrypoint_overwrite = true" in gl_cfg
    gh_compose = (r_dir / "files/github-runner.compose.yml.template").read_text(
        encoding="utf-8"
    )
    assert "self-hosted,linux,x64" in gh_compose
    assert "/var/run/docker.sock" not in gh_compose
    assert "myoung34/github-runner" in gh_compose


def test_req_099_github_cd_workflows_parity_and_sha_pinning() -> None:
    """REQ-099 & REQ-115: GitHub Actions CD blueprints provide GHCR/Zot/zstd + QA gate + consumer + SSH forced-command."""
    gh_dir = REPO_ROOT / "blueprints/github-cd-workflows"
    expected_files = (
        "profile-a-ghcr.yml",
        "profile-b-zot.yml",
        "profile-c-zero-registry-zstd.yml",
        "deploy-ssh-forced-command.yml",
        "ops-11x-qa-gate.yml",
        "app-repo-consumer.github-actions.yml",
        "README.md",
        "README.es.md",
    )
    for name in expected_files:
        assert (gh_dir / name).is_file()

    for yml_name in expected_files[:6]:
        body = (gh_dir / yml_name).read_text(encoding="utf-8")
        assert "permissions:" in body
        for line in body.splitlines():
            if "uses:" in line:
                assert _SHA40_RE.search(line), f"Unpinned action in {yml_name}: {line}"

    deploy_wf = (gh_dir / "deploy-ssh-forced-command.yml").read_text(encoding="utf-8")
    assert "environment: production" in deploy_wf
    assert "runs-on: ubuntu-24.04" in deploy_wf
    assert "self-hosted" in deploy_wf
    assert "ops-deploy@" in deploy_wf
    assert "deploy-zstd" in deploy_wf


def test_req_100_bootstrap_dual_forge_standalone_proxmox_and_runbook(
    tmp_path: Path,
) -> None:
    """REQ-100: Bootstrap supports --forge/--ci-mode, Proxmox omits OpenTofu, runbook defaults ssh_forced_command."""
    pve_dir = tmp_path / "pve-gh"
    res = bootstrap_workspace(
        pve_dir,
        BootstrapOptions(
            client="acme-lan",
            provider="proxmox",
            profile="ghcr",
            forge="github_actions",
            ci_mode="standalone",
            dry_run=False,
        ),
    )
    assert res["schema_version"] == "2.0.0"
    assert res["provisioner"] == "mcp-proxmox-rest"
    paths = [item["path"] for item in res["files"]]
    assert ".github/workflows/ops-11x-deploy.yml" in paths
    assert "opentofu/backend-gitlab.tf" not in paths

    wf_text = (pve_dir / ".github/workflows/ops-11x-deploy.yml").read_text(
        encoding="utf-8"
    )
    assert "[self-hosted, acme-lan-lan]" in wf_text
    assert "environment: production" in wf_text

    topo_info = inspect_workspace_topology(pve_dir)
    assert topo_info["schema_version"] == "2.0"
    assert topo_info["provisioner"] == "mcp-proxmox-rest"

    aws_dir = tmp_path / "aws-gl"
    aws_res = bootstrap_workspace(
        aws_dir,
        BootstrapOptions(
            client="acme-cloud",
            provider="aws",
            profile="gitlab_registry",
            forge="gitlab_ci",
            ci_mode="standalone",
            dry_run=False,
        ),
    )
    assert aws_res["provisioner"] == "opentofu"
    assert (aws_dir / "opentofu/backend-gitlab.tf").is_file()
    gl_standalone = (aws_dir / ".gitlab-ci.yml").read_text(encoding="utf-8")
    assert "include:" not in gl_standalone
    assert "ops-deploy@" in gl_standalone

    inc_dir = tmp_path / "aws-inc"
    bootstrap_workspace(
        inc_dir,
        BootstrapOptions(
            client="acme-inc",
            provider="azure",
            profile="zot",
            forge="gitlab_ci",
            ci_mode="include",
            dry_run=False,
        ),
    )
    gl_inc = (inc_dir / ".gitlab-ci.yml").read_text(encoding="utf-8")
    assert "deploy-ssh-forced-command.yml" in gl_inc
    assert "deploy-semaphore-manual.yml" not in gl_inc

    with pytest.raises(BootstrapError, match="Unsupported forge"):
        bootstrap_workspace(
            tmp_path / "bad1", BootstrapOptions(client="acme", forge="svn")
        )
    with pytest.raises(BootstrapError, match="Unsupported ci_mode"):
        bootstrap_workspace(
            tmp_path / "bad2", BootstrapOptions(client="acme", ci_mode="magic")
        )

    topo_path = _write_v2_topology(tmp_path / "v2.yaml", provider="aws")
    loaded = load_topology(topo_path)
    assert loaded["schema_version"] == "2.0"
    rb = generate_release_runbook(
        topo_path,
        {
            "verdict": "GO",
            "target_app": "acme-api",
            "image_digest": _DIGEST_A,
            "rollback_digest": _DIGEST_B,
        },
    )
    assert rb["metadata"]["trigger_mode"] == "ssh_forced_command"
    assert "ops-11x verify-deploy" in rb["metadata"]["post_deploy_verify_cmd"]
    assert "sinfallas-stuff.asc" in rb["markdown"]
    assert "add-apt-repository" not in rb["markdown"]


def test_req_101_verify_checks_containers_and_http() -> None:
    """REQ-101: Pure container and HTTP/TLS/OSHP checks enforce exact boundaries."""
    assert is_valid_digest(_DIGEST_A) is True
    assert is_valid_digest("sha256:" + "A" * 64) is False
    assert is_valid_digest("sha256:short") is False
    assert is_valid_digest(123) is False

    obs = _nominal_observed()
    ok, errs = check_containers(obs, _DIGEST_A)
    assert ok is True
    assert errs == []
    ok, errs = check_containers({}, _DIGEST_A)
    assert ok is False
    assert "no observed containers" in errs[0]
    ok, errs = check_containers(
        {"containers": ["bad"], "rollback_digest": _DIGEST_B}, _DIGEST_A
    )
    assert ok is False
    assert "JSON object" in errs[0]

    bad_c = {
        "containers": [
            {
                "name": "web",
                "status": "exited",
                "health": "unhealthy",
                "restart_count": 2,
                "image_digest": _DIGEST_B,
            }
        ],
        "rollback_digest": "bad",
    }
    ok, errs = check_containers(bad_c, _DIGEST_A)
    assert ok is False
    assert len(errs) == 5

    bool_c = {
        "containers": [
            {
                "name": "web",
                "status": "running",
                "health": "healthy",
                "restart_count": False,
                "image_digest": _DIGEST_A,
            }
        ],
        "rollback_digest": _DIGEST_B,
    }
    ok, errs = check_containers(bool_c, _DIGEST_A)
    assert ok is False
    assert "restart_count != 0" in errs[0]

    ok, errs = check_http_observation(obs["http"])
    assert ok is True
    assert errs == []
    csp_http = {
        "status_code": 200,
        "tls_version": "TLSv1.2",
        "cert_days_remaining": 14,
        "headers": {
            "strict-transport-security": "max-age=31536000",
            "x-content-type-options": "nosniff",
            "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
        },
    }
    ok, errs = check_http_observation(csp_http)
    assert ok is True
    assert errs == []

    bad_http = {
        "status_code": 503,
        "tls_version": "TLSv1.1",
        "cert_days_remaining": 13,
        "headers": {"x-content-type-options": "wrong"},
    }
    ok, errs = check_http_observation(bad_http)
    assert ok is False
    assert len(errs) == 6
    ok, errs = check_http_observation(
        {
            "status_code": 200,
            "tls_version": "TLSv1.3",
            "cert_days_remaining": True,
            "headers": "bad",
        }
    )
    assert ok is False
    assert any("certificate" in e for e in errs)


def test_req_101_verify_checks_ports_and_backups() -> None:
    """REQ-101: Pure listening-port zero-exposure and PBS/Restic backup evidence checks."""
    obs = _nominal_observed()
    ok, errs = check_listening_ports(obs)
    assert ok is True
    assert errs == []
    ok, errs = check_listening_ports({"listening_ports": "not-a-list"})
    assert ok is False
    ok, errs = check_listening_ports(
        {
            "listening_ports": [
                "0.0.0.0:5432",
                "[::]:6379",
                {"host": "::", "port": 2375},
                {"host": "", "port": 2376},
                "malformed",
                "0.0.0.0:notaport",
                {"host": "127.0.0.1", "port": True},
            ]
        }
    )
    assert ok is False
    assert len(errs) == 7

    fresh_now = datetime.now(UTC).isoformat()
    hex64 = "9aa9aff39303b33268917378585f1706cfec079a02aaabc6bf29c8df2cd5059d"
    assert check_backup_evidence(obs["backup_evidence"]) == (True, [])
    assert check_backup_evidence({"engine": "pbs", "status": "VERIFIED"}) == (True, [])
    assert check_backup_evidence({"engine": "restic", "status": "VERIFIED"})[0] is False
    assert check_backup_evidence(
        {
            "engine": "restic",
            "status": "VERIFIED",
            "backup_sha256": hex64,
            "verified_at_utc": fresh_now,
        }
    ) == (True, [])
    assert (
        check_backup_evidence({"status": "PASSED", "backup_sha256": "abc"})[0] is False
    )
    assert check_backup_evidence(
        {
            "status": "PASSED",
            "backup_sha256": "9aa9aff39303b33268917378585f1706cfec079a02aaabc6bf29c8df2cd5059d",
        }
    ) == (True, [])
    assert check_backup_evidence(None)[0] is False
    assert (
        check_backup_evidence(
            {"engine": "pbs", "covered": False, "status": "UNCOVERED"}
        )[0]
        is False
    )
    assert check_backup_evidence({"engine": "restic", "status": "FAILED"})[0] is False


def test_req_101_verify_deploy_cli_offline_and_errors(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """REQ-101: `ops-11x verify-deploy` offline PASS/FAIL, <= 2 KB JSON, markdown_out, and fail-closed errors."""
    topo = _write_v2_topology(tmp_path / "client-topology.yaml", provider="aws")
    obs_path = tmp_path / "observed.json"
    obs_path.write_text(json.dumps(_nominal_observed()), encoding="utf-8")
    md_out = tmp_path / "closure.md"

    code = cli_main(
        [
            "verify-deploy",
            "--topology",
            str(topo),
            "--app",
            "acme-api",
            "--expected-digest",
            _DIGEST_A,
            "--observed-file",
            str(obs_path),
            "--markdown-out",
            str(md_out),
            "--json",
        ]
    )
    assert code == 0
    raw = capsys.readouterr().out
    assert len(raw.encode("utf-8")) <= 2048
    env = json.loads(raw)
    assert env["status"] == "PASS"
    assert env["result"]["verdict"] == "PASS"
    assert env["result"]["live_mutations_executed"] == 0
    assert md_out.is_file()
    assert "acme-api" in md_out.read_text(encoding="utf-8")

    assert (
        verify_main(
            [
                "--topology",
                str(topo),
                "--app",
                "acme-api",
                "--expected-digest",
                _DIGEST_B,
                "--observed-file",
                str(obs_path),
            ]
        )
        == 1
    )
    assert "OPS-VERIFY-DIGEST" in capsys.readouterr().out
    assert (
        verify_main(
            [
                "--topology",
                str(topo),
                "--app",
                "INVALID_APP",
                "--expected-digest",
                _DIGEST_A,
            ]
        )
        == 2
    )
    capsys.readouterr()

    with pytest.raises(VerifyDeployError, match="expected_digest"):
        verify_deployment(
            VerifyDeployOptions(topology_path=topo, app="acme-api", expected_digest="x")
        )
    sym = tmp_path / "sym.json"
    sym.symlink_to(obs_path)
    with pytest.raises(VerifyDeployError, match="SEC-PATH-01"):
        verify_deployment(
            VerifyDeployOptions(
                topology_path=topo,
                app="acme-api",
                expected_digest=_DIGEST_A,
                observed_file=sym,
            )
        )
    with pytest.raises(VerifyDeployError, match="SEC-PATH-01"):
        verify_deployment(
            VerifyDeployOptions(
                topology_path=topo,
                app="acme-api",
                expected_digest=_DIGEST_A,
                observed_file=obs_path,
                markdown_out=sym,
            )
        )
    bad_json = tmp_path / "arr.json"
    bad_json.write_text("[]", encoding="utf-8")
    with pytest.raises(VerifyDeployError, match="JSON object"):
        verify_deployment(
            VerifyDeployOptions(
                topology_path=topo,
                app="acme-api",
                expected_digest=_DIGEST_A,
                observed_file=bad_json,
            )
        )
    with pytest.raises(VerifyDeployError, match="Invalid observed_file"):
        verify_deployment(
            VerifyDeployOptions(
                topology_path=topo,
                app="acme-api",
                expected_digest=_DIGEST_A,
                observed_file=tmp_path / "missing.json",
            )
        )


def test_req_101_verify_deploy_ssrf_and_live_https_probe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """REQ-101: Separate backup file, SKIPPED HTTP, offline gate, SSRF block, and pinned live HTTPS probe."""
    topo = _write_v2_topology(tmp_path / "client-topology.yaml", provider="aws")
    obs_no_http = _nominal_observed()
    obs_no_http.pop("http")
    backup_doc = obs_no_http.pop("backup_evidence")
    obs2 = tmp_path / "obs2.json"
    obs2.write_text(json.dumps(obs_no_http), encoding="utf-8")
    bk_path = tmp_path / "backup.json"
    bk_path.write_text(json.dumps(backup_doc), encoding="utf-8")

    res_skip = verify_deployment(
        VerifyDeployOptions(
            topology_path=topo,
            app="acme-api",
            expected_digest=_DIGEST_A,
            observed_file=obs2,
            backup_evidence_file=bk_path,
        )
    )
    assert res_skip["verdict"] == "PASS"
    assert res_skip["checks"]["http_tls_oshp"] == "SKIPPED"

    res_offline_fail = verify_deployment(
        VerifyDeployOptions(
            topology_path=topo,
            app="acme-api",
            expected_digest=_DIGEST_A,
            health_url="https://api.example.com/health",
            observed_file=obs2,
            backup_evidence_file=bk_path,
            allow_live_ro=False,
        )
    )
    assert res_offline_fail["verdict"] == "FAIL"
    assert any("OPS-VERIFY-LIVE-OFFLINE" in b for b in res_offline_fail["blockers"])

    with pytest.raises(VerifyDeployError, match="SSRF_BLOCKED"):
        verify_deployment(
            VerifyDeployOptions(
                topology_path=topo,
                app="acme-api",
                expected_digest=_DIGEST_A,
                health_url="https://169.254.169.254/latest/meta-data",
                observed_file=obs2,
                backup_evidence_file=bk_path,
                allow_live_ro=True,
            )
        )

    fake_res = _execute_pinned_get(_FakeConn(), "/health", "https://example.com/health")  # type: ignore[arg-type]
    assert fake_res["status_code"] == 200
    assert fake_res["tls_version"] == "TLSv1.3"

    plain_conn = _FakeConn()
    plain_conn.sock = object()
    plain_res = _execute_pinned_get(plain_conn, "/health", "https://example.com/health")  # type: ignore[arg-type]
    assert plain_res["tls_version"] == "unknown"

    monkeypatch.setattr(
        "engine.verify_deploy._resolve_pinned_ip", lambda *_a, **_kw: "93.184.216.34"
    )
    monkeypatch.setattr("engine.verify_deploy._PinnedHTTPSConnection", _FakeConn)
    live_pass = verify_deployment(
        VerifyDeployOptions(
            topology_path=topo,
            app="acme-api",
            expected_digest=_DIGEST_A,
            health_url="https://example.com/health",
            observed_file=obs2,
            backup_evidence_file=bk_path,
            allow_live_ro=True,
        )
    )
    assert live_pass["verdict"] == "PASS"
    assert live_pass["checks"]["http_tls_oshp"] == "PASS"

    monkeypatch.setattr("engine.verify_deploy._PinnedHTTPSConnection", _FailConn)
    with pytest.raises(VerifyDeployError, match="HTTPS health probe failed"):
        _probe_live_health("https://example.com/health", 2.0, load_topology(topo))


def test_req_101_verify_checks_mutation_hardening() -> None:
    """REQ-101: Exact message, boundary, and port/host/backup matrix assertions for MSI >= 80%."""
    # Exact container error messages & missing name fallback
    ok, errs = check_containers(
        {
            "containers": [
                {
                    "status": "stopped",
                    "health": "starting",
                    "restart_count": 1,
                    "image_digest": _DIGEST_B,
                }
            ],
            "rollback_digest": "invalid",
        },
        _DIGEST_A,
    )
    assert ok is False
    assert errs == [
        "OPS-VERIFY-CONTAINER: unknown status != running",
        "OPS-VERIFY-CONTAINER: unknown health != healthy",
        "OPS-VERIFY-CONTAINER: unknown restart_count != 0",
        "OPS-VERIFY-DIGEST: unknown digest mismatch",
        "OPS-VERIFY-ROLLBACK: missing valid N-1 rollback_digest",
    ]
    assert check_containers({"containers": []}, _DIGEST_A) == (
        False,
        ["OPS-VERIFY-CONTAINER: no observed containers reported"],
    )

    # Exact HTTP/TLS/OSHP messages + whitespace stripping + case-insensitive nosniff
    ok_h, errs_h = check_http_observation(
        {
            "status_code": 200,
            "tls_version": "TLSv1.3",
            "cert_days_remaining": 14,
            "headers": {
                "Strict-Transport-Security": "  max-age=63072000  ",
                "X-Content-Type-Options": " NoSniff ",
                "Content-Security-Policy": "FRAME-ANCESTORS 'none'",
            },
        }
    )
    assert ok_h is True
    assert errs_h == []
    ok_hb, errs_hb = check_http_observation(
        {
            "status_code": 500,
            "tls_version": "TLSv1.0",
            "cert_days_remaining": 13,
            "headers": {},
        }
    )
    assert ok_hb is False
    assert errs_hb == [
        "OPS-VERIFY-HTTP: status_code=500 not in (200, 204)",
        "OPS-VERIFY-TLS: TLS version below TLSv1.2",
        "OPS-VERIFY-TLS: certificate < 14 days remaining or missing",
        "OPS-VERIFY-OSHP: missing Strict-Transport-Security",
        "OPS-VERIFY-OSHP: missing X-Content-Type-Options: nosniff",
        "OPS-VERIFY-OSHP: missing X-Frame-Options or CSP frame-ancestors",
    ]

    # Full sensitive port & wildcard matrix
    for port in (5432, 3306, 6379, 27017, 9200, 2375, 2376):
        ok_p, errs_p = check_listening_ports(
            {"listening_ports": [{"host": "*", "port": port}]}
        )
        assert ok_p is False
        assert errs_p == [f"OPS-VERIFY-PORT: sensitive port {port} bound publicly on *"]
    for host in ("", "0.0.0.0", "::", "*", "[::]"):  # noqa: S104
        ok_w, errs_w = check_listening_ports(
            {"listening_ports": [{"host": host, "port": 5432}]}
        )
        assert ok_w is False
        assert errs_w == [
            f"OPS-VERIFY-PORT: sensitive port 5432 bound publicly on {host or '*'}"
        ]
    assert check_listening_ports({"listening_ports": "bad"}) == (
        False,
        ["OPS-VERIFY-PORT: listening_ports must be a list"],
    )
    assert check_listening_ports({"listening_ports": ["  127.0.0.1:5432  "]}) == (
        True,
        [],
    )

    # All backup evidence statuses & negative whitespace sha256
    fresh_ts = datetime.now(UTC).isoformat()
    hex64 = "9aa9aff39303b33268917378585f1706cfec079a02aaabc6bf29c8df2cd5059d"
    for status in ("verified", "COVERED", "pass", "PASSED"):
        assert check_backup_evidence({"engine": "pbs", "status": status}) == (True, [])
        assert check_backup_evidence(
            {
                "engine": "restic",
                "status": status,
                "backup_sha256": hex64,
                "verified_at_utc": fresh_ts,
            }
        ) == (True, [])
    assert check_backup_evidence(None) == (
        False,
        ["OPS-VERIFY-BACKUP: missing PBS or Restic backup evidence"],
    )
    assert check_backup_evidence({"status": "PASSED", "backup_sha256": "   "}) == (
        False,
        ["OPS-VERIFY-BACKUP: backup policy evidence not verified/covered"],
    )


def test_req_101_verify_deploy_envelope_mutation_hardening(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-101: Exact verify_deployment dict, markdown truncation, live probe headers/timeout & CLI envelopes."""
    topo = _write_v2_topology(tmp_path / "m.yaml", provider="aws")
    obs_path = tmp_path / "obs.json"
    obs_path.write_text(json.dumps(_nominal_observed()), encoding="utf-8")
    md_out = tmp_path / "sub" / "closure.md"
    res = verify_deployment(
        VerifyDeployOptions(
            topology_path=topo,
            app="acme-api",
            expected_digest=_DIGEST_A,
            observed_file=obs_path,
            markdown_out=md_out,
        )
    )
    assert res["schema_version"] == "1.0.0"
    assert res["client"] == "acme-v2"
    assert res["app"] == "acme-api"
    assert res["expected_digest"] == _DIGEST_A
    assert res["checks"] == {
        "containers": "PASS",
        "http_tls_oshp": "PASS",
        "ports": "PASS",
        "backup": "PASS",
    }
    assert res["blockers"] == []
    assert res["live_mutations_executed"] == 0
    assert res["markdown_out"] == str(md_out)
    assert (
        res["markdown_summary"]
        == f"### Ops-11X Post-Deploy Verification — `acme-api` (`PASS`)\n"
        f"- **Digest:** `{_DIGEST_A[:19]}...` | **Containers:** `PASS` | "
        f"**HTTP/TLS/OSHP:** `PASS` | **Ports:** `PASS` | **Backup:** `PASS`\n"
    )

    # Fail with >5 blockers checks truncation to first 5 in markdown_summary
    empty_obs = tmp_path / "empty.json"
    empty_obs.write_text(
        json.dumps(
            {
                "containers": [
                    {
                        "name": "c",
                        "status": "dead",
                        "health": "bad",
                        "restart_count": 3,
                        "image_digest": _DIGEST_B,
                    }
                ],
                "rollback_digest": "bad",
                "listening_ports": ["0.0.0.0:5432"],
            }
        ),
        encoding="utf-8",
    )
    fail_res = verify_deployment(
        VerifyDeployOptions(
            topology_path=topo,
            app="acme-api",
            expected_digest=_DIGEST_A,
            observed_file=empty_obs,
        )
    )
    assert fail_res["verdict"] == "FAIL"
    assert len(fail_res["blockers"]) == 7
    assert "- **Blockers (7):** " in fail_res["markdown_summary"]
    assert fail_res["markdown_summary"].count("; ") == 4

    # Live probe exact request headers, read size, timeout clamping, and close()
    _SPY_CAPTURED.clear()
    monkeypatch.setattr(
        "engine.verify_deploy._resolve_pinned_ip", lambda *_a, **_kw: "93.184.216.34"
    )
    monkeypatch.setattr("engine.verify_deploy._PinnedHTTPSConnection", _SpyConn)
    probe_out = _probe_live_health(
        "https://example.com/healthz", 99.0, load_topology(topo)
    )
    assert probe_out["target"] == "https://example.com/healthz"
    assert _SPY_CAPTURED["conn_args"] == ("93.184.216.34", "example.com", 443, 5.0)
    assert _SPY_CAPTURED["req"] == (
        "GET",
        "/healthz",
        {"User-Agent": "ops-11x-verify-deploy/2.1.1"},
    )
    assert _SPY_CAPTURED["read_n"] == 4096
    assert _SPY_CAPTURED["closed"] is True
    _probe_live_health("https://example.com/h", 0.01, load_topology(topo))
    assert _SPY_CAPTURED["conn_args"][3] == 0.5

    # Exact verify_main CLI JSON + human error envelopes
    assert (
        verify_main(
            [
                "--topology",
                str(topo),
                "--app",
                "acme-api",
                "--expected-digest",
                _DIGEST_A,
                "--observed-file",
                str(obs_path),
                "--markdown-out",
                str(tmp_path / "cli.md"),
                "--timeout",
                "3.0",
            ]
        )
        == 0
    )
    cli_pass_out = json.loads(capsys.readouterr().out)
    assert cli_pass_out["verdict"] == "PASS"
    assert (
        verify_main(
            [
                "--topology",
                str(topo),
                "--app",
                "acme-api",
                "--expected-digest",
                _DIGEST_A,
                "--observed-file",
                str(obs_path),
                "--human",
            ]
        )
        == 0
    )
    assert "OPS-VERIFY-000" in capsys.readouterr().out
    assert (
        verify_main(
            [
                "--topology",
                str(topo),
                "--app",
                "BAD",
                "--expected-digest",
                _DIGEST_A,
            ]
        )
        == 2
    )
    err_json = json.loads(capsys.readouterr().err)
    assert err_json["status"] == "ERROR"
    assert err_json["diagnostic_code"] == "OPS-VERIFY-001"
    assert "app must be a lowercase slug" in err_json["error"]
    assert "Check topology" in err_json["remediation"]


def test_req_102_req_103_v200_freeze_historical_snapshots_and_mcp_ceiling() -> None:
    """REQ-102, REQ-103 & REQ-120: v2.1.0 contract freeze matches live artifacts; v1.0.0, v1.1.0 & v2.0.0 remain intact."""
    assert engine.__version__ == "2.1.1"
    for hist in ("contracts/v1.0.0-freeze.json", "contracts/v1.1.0-freeze.json"):
        doc = json.loads((REPO_ROOT / hist).read_text(encoding="utf-8"))
        assert doc["mcp_tools_ceiling"] == 8
    hist_v2 = json.loads(
        (REPO_ROOT / "contracts/v2.0.0-freeze.json").read_text(encoding="utf-8")
    )
    assert hist_v2["release"] == "v2.0.0"
    assert hist_v2["mcp_tools_ceiling"] == 9

    freeze = json.loads(
        (REPO_ROOT / "contracts/v2.1.0-freeze.json").read_text(encoding="utf-8")
    )
    assert freeze["release"] == "v2.1.0"
    assert freeze["previous_freeze"] == "contracts/v2.0.0-freeze.json"
    assert freeze["mcp_tools_ceiling"] == 9
    assert len(freeze["mcp_tools"]) == 9
    assert "verify_live_deployment" in freeze["mcp_tools"]
    assert "schemas/ops-verify-deploy.schema.json" in freeze["artifacts_sha256"]
    expected_cat = hashlib.sha256(
        json.dumps(sorted(freeze["mcp_tools"]), separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    assert freeze["mcp_tools_catalog_sha256"] == expected_cat
    for rel_path, expected_sha in freeze["artifacts_sha256"].items():
        actual = hashlib.sha256((REPO_ROOT / rel_path).read_bytes()).hexdigest()
        assert actual == expected_sha, f"v2.1.0 freeze drift: {rel_path}"
