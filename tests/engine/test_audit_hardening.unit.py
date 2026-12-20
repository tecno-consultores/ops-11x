# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Unit tests for engine.audit_hardening & SEC-06/R6 SARIF 2.1.0 compliance (REQ-018)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from engine._external_scanners import load_external_findings, sanitize_sarif_uri
from engine._sarif_rules import FORBIDDEN_SEC06_KEYS, normalize_severity
from engine.audit_hardening import (
    _resolve_contained_output,
    _sanitize_uri,
    audit_workspace,
    main,
)
from engine.cli import main as ops_cli_main


def _assert_no_sec06_keys(obj: object) -> None:
    if isinstance(obj, dict):
        for key, val in obj.items():
            assert key not in FORBIDDEN_SEC06_KEYS
            _assert_no_sec06_keys(val)
    elif isinstance(obj, list):
        for item in obj:
            _assert_no_sec06_keys(item)


def test_req_018_clean_hardened_workspace_emits_zero_findings(tmp_path: Path) -> None:
    """REQ-018: Hardened workspace produces valid SARIF 2.1.0 with 0 results."""
    compose = tmp_path / "docker-compose.prod.yml"
    compose.write_text(
        """
services:
  app:
    image: "registry.internal/app@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    read_only: true
    cap_drop: ["ALL"]
""",
        encoding="utf-8",
    )
    sarif = audit_workspace(tmp_path)
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"] == []
    _assert_no_sec06_keys(sarif)


def test_req_018_degraded_workspace_flags_all_violations_and_enforces_sec06(
    tmp_path: Path,
) -> None:
    """REQ-018: Detects secrets, :latest, 0.0.0.0:5432, privileged, docker.sock, shell executor, missing hardening."""
    (tmp_path / ".env").write_text(
        "API_KEY=fake-secret-value-9999999999\n",  # qa-secret-fixture-ok
        encoding="utf-8",
    )
    (tmp_path / "docker-compose.yml").write_text(
        """
services:
  bad:
    image: "postgres:latest"
    privileged: true
    ports:
      - "0.0.0.0:5432:5432"
    volumes:
      - "/var/run/docker.sock:/var/run/docker.sock"
""",
        encoding="utf-8",
    )
    (tmp_path / ".gitlab-ci.yml").write_text(
        "runner:\n  executor: shell\n", encoding="utf-8"
    )
    sarif = audit_workspace(tmp_path)
    results = sarif["runs"][0]["results"]
    rule_ids = {r["ruleId"] for r in results}
    assert {
        "OPS-SEC-001",
        "OPS-IMG-001",
        "OPS-EXP-001",
        "OPS-CNT-001",
        "OPS-CNT-002",
        "OPS-SOC-001",
        "OPS-CI-001",
    }.issubset(rule_ids)

    serialized = json.dumps(sarif)
    assert "fake-secret-value-9999999999" not in serialized
    _assert_no_sec06_keys(sarif)
    for res in results:
        fp = res["partialFingerprints"]["primaryLocationLineHash"]
        assert len(fp) == 64


def test_req_018_external_sarif_r6_suppressions_and_sec06_stripping(
    tmp_path: Path,
) -> None:
    """REQ-018: Ignores status=rejected suppressions (R6), maps INFO->LOW, strips SEC-06 keys."""
    ext = tmp_path / "ext-trivy.json"
    ext.write_text(
        json.dumps(
            {
                "version": "2.1.0",
                "runs": [
                    {
                        "results": [
                            {
                                "ruleId": "AVD-DS-0001",
                                "level": "note",
                                "message": {
                                    "text": "Found token=fake-leaked-token-123456789"  # qa-secret-fixture-ok
                                },
                                "snippet": {"text": "SECRET_LINE"},
                                "locations": [
                                    {
                                        "physicalLocation": {
                                            "artifactLocation": {
                                                "uri": "infra/main.yml"
                                            },
                                            "region": {
                                                "startLine": 12,
                                                "snippet": {"text": "RAW"},
                                            },
                                            "contextRegion": {"startLine": 10},
                                        }
                                    }
                                ],
                                "suppressions": [
                                    {"kind": "external", "status": "rejected"}
                                ],
                                "properties": {"severity": "INFO"},
                            },
                            {
                                "ruleId": "AVD-SUPPRESSED",
                                "level": "warning",
                                "message": {"text": "Accepted suppression"},
                                "suppressions": [
                                    {"kind": "external", "status": "accepted"}
                                ],
                            },
                        ]
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    ws = tmp_path / "scan"
    ws.mkdir()
    sarif = audit_workspace(ws, [ext])
    results = sarif["runs"][0]["results"]
    assert len(results) == 1
    assert results[0]["ruleId"] == "AVD-DS-0001"
    assert results[0]["properties"]["severity"] == "LOW"
    assert results[0]["level"] == "note"
    assert "fake-leaked-token-123456789" not in results[0]["message"]["text"]
    assert "[REDACTED_SEC06]" in results[0]["message"]["text"]
    _assert_no_sec06_keys(sarif)


def test_req_018_cli_output_and_path_traversal_guard(tmp_path: Path) -> None:
    """REQ-018 & H-06: CLI writes contained SARIF output, rejects escapes/symlinks, returns 1 on blocking."""
    assert normalize_severity("INFO") == "LOW"
    assert normalize_severity("UNKNOWN") == "MEDIUM"
    with pytest.raises(ValueError, match="traversal"):
        _sanitize_uri("../../etc/passwd")

    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    out_sarif = clean_dir / "report.sarif"
    assert main(["--workspace", str(clean_dir), "--output", str(out_sarif)]) == 0
    assert json.loads(out_sarif.read_text(encoding="utf-8"))["version"] == "2.1.0"
    assert main(["--workspace", str(clean_dir), "--output", "nested/sub.sarif"]) == 0
    assert (clean_dir / "nested" / "sub.sarif").is_file()

    bad_dir = tmp_path / "bad"
    bad_dir.mkdir()
    (bad_dir / ".env").write_text(
        "SECRET=placeholder-bad-secret-value\n",  # qa-secret-fixture-ok
        encoding="utf-8",
    )
    assert main(["--workspace", str(bad_dir)]) == 1


def test_req_018_handles_skip_dirs_malformed_compose_and_external_edge_cases(
    tmp_path: Path,
) -> None:
    """REQ-018: Skips .git, tolerates broken compose YAML, handles external SARIF lacking locations."""
    git_dir = tmp_path / ".git"
    git_dir.mkdir()
    (git_dir / ".env").write_text("IGNORED=1\n", encoding="utf-8")
    (tmp_path / "docker-compose.broken.yml").write_text(
        "services:\n\tbad: true\n", encoding="utf-8"
    )
    ext = tmp_path / "ext-noloc.json"
    ext.write_text(
        json.dumps(
            {
                "version": "2.1.0",
                "runs": [
                    "not-a-dict",
                    {"results": [{"ruleId": "EXT-99", "level": "error"}]},
                ],
            }
        ),
        encoding="utf-8",
    )
    sarif = audit_workspace(tmp_path, [ext])
    results = sarif["runs"][0]["results"]
    assert "EXT-99" in [r["ruleId"] for r in results]
    assert all(
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] != ".git/.env"
        for r in results
    )


def test_req_018_ingests_native_trivy_conftest_ansible_lint_and_flags_ro_socket(
    tmp_path: Path,
) -> None:
    """REQ-018: Ingests native Trivy/Conftest/ansible-lint JSON and flags :ro docker.sock outside socket-proxy."""
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        """
services:
  docker-socket-proxy:
    image: "tecnativa/docker-socket-proxy@sha256:1111111111111111111111111111111111111111111111111111111111111111"
    read_only: true
    cap_drop: ["ALL"]
    volumes:
      - "/var/run/docker.sock:/var/run/docker.sock:ro"
  traefik:
    image: "traefik@sha256:2222222222222222222222222222222222222222222222222222222222222222"
    read_only: true
    cap_drop: ["ALL"]
    volumes:
      - "/var/run/docker.sock:/var/run/docker.sock:ro"
""",
        encoding="utf-8",
    )
    trivy_json = tmp_path / "trivy-config.json"
    trivy_json.write_text(
        json.dumps(
            {
                "Results": [
                    {
                        "Target": "Dockerfile",
                        "Misconfigurations": [
                            {
                                "ID": "DS002",
                                "Severity": "HIGH",
                                "Status": "FAIL",
                                "Message": "Root user detected",
                                "CauseMetadata": {"StartLine": 4},
                            }
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    conftest_json = tmp_path / "conftest.json"
    conftest_json.write_text(
        json.dumps(
            [
                {
                    "filename": "compose.yml",
                    "failures": [{"msg": "Missing internal network"}],
                    "warnings": [{"msg": "Prefer non-root UID"}],
                }
            ]
        ),
        encoding="utf-8",
    )
    ansible_json = tmp_path / "ansible-lint.json"
    ansible_json.write_text(
        json.dumps(
            [
                {
                    "check_name": "no-changed-when",
                    "severity": "major",
                    "description": "Command lacks changed_when",
                    "location": {"path": "site.yml", "lines": {"begin": 9}},
                }
            ]
        ),
        encoding="utf-8",
    )

    sarif = audit_workspace(tmp_path, [trivy_json, conftest_json, ansible_json])
    results = sarif["runs"][0]["results"]
    rule_ids = [r["ruleId"] for r in results]
    assert rule_ids.count("OPS-SOC-001") == 1
    assert {"DS002", "OPA-CONFTEST", "no-changed-when"}.issubset(set(rule_ids))
    _assert_no_sec06_keys(sarif)


def test_req_018_sarif_rules_direct_security_invariants() -> None:
    """REQ-018: Direct assertions killing env-file, SOPS-skip, unpinned-image, and SEC-06 mutants."""
    from engine._sarif_rules import (
        _is_disallowed_docker_sock,
        _is_env_secret_file,
        _is_unpinned_image,
        primary_location_line_hash,
        redact_sec06_text,
        scan_file_lines,
    )

    assert _is_env_secret_file(".env") is True
    assert _is_env_secret_file("deploy/.env.prod") is True
    assert _is_env_secret_file("deploy/.env.example") is False
    assert _is_env_secret_file("deploy/app.env") is False
    assert _is_env_secret_file("deploy/compose.yml") is False

    assert _is_unpinned_image("nginx:latest") is True
    assert _is_unpinned_image("nginx:1.27") is True
    assert _is_unpinned_image("${APP_IMAGE}@${APP_DIGEST}") is False
    assert (
        _is_unpinned_image(
            "nginx@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        )
        is False
    )

    assert _is_disallowed_docker_sock("unix:///var/run/docker.sock", False) is True
    assert (
        _is_disallowed_docker_sock("/var/run/docker.sock:/var/run/docker.sock:ro", True)
        is False
    )
    assert (
        _is_disallowed_docker_sock(
            "/var/run/docker.sock:/var/run/docker.sock:ro", False
        )
        is True
    )
    assert (
        _is_disallowed_docker_sock("/var/run/docker.sock:/var/run/docker.sock", True)
        is True
    )

    env_hits = scan_file_lines(
        "nested/.env.production",
        "\n# comment token=fake-ignored-12345678\nENC[AES256_GCM,data:abc]\n",  # qa-secret-fixture-ok
    )
    assert len(env_hits) == 1
    assert env_hits[0].rule_id == "OPS-SEC-001"
    assert env_hits[0].severity == "CRITICAL"
    assert env_hits[0].uri == "nested/.env.production"
    assert env_hits[0].start_line == 1
    assert "OPS-ZERO-CLEARTEXT-SECRETS-01" in env_hits[0].message

    assert (
        redact_sec06_text("api_key=fake-redacted-secret-123456")  # qa-secret-fixture-ok
        == "[REDACTED_SEC06]"
    )
    assert len(primary_location_line_hash("OPS-SEC-001", "a.yml", 3)) == 64
    assert primary_location_line_hash(
        "OPS-SEC-001", "a.yml", 3
    ) != primary_location_line_hash("OPS-SEC-001", "a.yml", 4)


def test_h06_sec06_expanded_secret_redaction_and_non_secret_preservation() -> None:
    """H-06: Redacts AWS, GitHub, GitLab, Slack, OpenAI/Anthropic, PEM, JWT, Bearer & DB URIs without FPs."""
    from engine._sarif_rules import redact_sec06_text

    secrets = (
        "AKIAIOSFODNN7EXAMPLE",  # qa-secret-fixture-ok
        "ASIAIOSFODNN7EXAMPLE",  # qa-secret-fixture-ok
        "ghp_1234567890abcdef1234567890abcdef1234",  # qa-secret-fixture-ok
        "github_pat_11ABCDEF0123456789_xyz123",  # qa-secret-fixture-ok
        "glpat-abcdefghijklmnopqrst",  # qa-secret-fixture-ok
        "xoxb-123456789012-abcdefghijkl",  # qa-secret-fixture-ok
        "xoxp-123456789012-mnopqrstuvwx",  # qa-secret-fixture-ok
        "sk-1234567890abcdef123456",  # qa-secret-fixture-ok
        "sk-ant-api03-1234567890abcdef",  # qa-secret-fixture-ok
        "-----BEGIN RSA PRIVATE KEY-----",  # qa-secret-fixture-ok
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMTIzIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV",
        "Bearer super-secret-bearer-token-99",
        "postgres://admin:SuperPass99@db.internal:5432/app",
        "postgresql://ro_user:AnotherPass88@pg.internal/db",
        "mysql://app:MySqlPass77@mysql.internal:3306/app",
        "rediss://default:RedisPass66@cache.internal:6379/0",
        "mongodb+srv://app:MongoPass55@cluster.internal/db",
        "amqps://mq:RabbitPass44@broker.internal/",
    )
    for secret in secrets:
        redacted = redact_sec06_text(f"leaked {secret} end")
        assert "[REDACTED_SEC06]" in redacted, f"Failed to redact: {secret}"
        assert secret not in redacted

    for safe_text in (
        "Authorization: Bearer ${SEMAPHORE_API_TOKEN}",
        "Authorization: f\"Bearer {os.environ['SEMAPHORE_API_TOKEN']}\"",
        "postgres://${DB_USER}:${DB_PASS}@pg.internal:5432/app",
        "greenmask-prod-to-staging.sh",
        "clean diagnostic message",
    ):
        assert redact_sec06_text(safe_text) == safe_text


def test_h06_sarif_uri_strict_json_and_output_sec_path_01(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """H-06: Rejects absolute/traversal/NUL SARIF URIs, duplicate JSON keys, and escaping/symlink --output."""
    assert sanitize_sarif_uri("./infra\\sub/main.yml") == "infra/sub/main.yml"
    assert sanitize_sarif_uri(".") == "unknown"
    for bad_uri in (
        "/etc/passwd",
        "\\etc\\passwd",
        "file:///etc/passwd",
        "C:/Windows/win.ini",
        "../secret.yml",
        "a/\x00/b.yml",
    ):
        with pytest.raises(ValueError, match="SEC-PATH-01"):
            sanitize_sarif_uri(bad_uri)

    # Duplicate keys & symlink external SARIF fail closed
    dup_ext = tmp_path / "dup.sarif.json"
    dup_ext.write_text('{"runs": [], "runs": []}', encoding="utf-8")
    with pytest.raises(ValueError, match="Duplicate JSON key"):
        load_external_findings([dup_ext])

    abs_ext = tmp_path / "abs.sarif.json"
    abs_ext.write_text(
        json.dumps(
            {
                "version": "2.1.0",
                "runs": [
                    {
                        "results": [
                            {
                                "ruleId": "EXT-ABS",
                                "level": "error",
                                "locations": [
                                    {
                                        "physicalLocation": {
                                            "artifactLocation": {"uri": "/etc/passwd"},
                                            "region": {"startLine": 1},
                                        }
                                    }
                                ],
                            }
                        ]
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="absolute path"):
        load_external_findings([abs_ext])

    real_ext = tmp_path / "real.sarif.json"
    real_ext.write_text('{"version": "2.1.0", "runs": []}', encoding="utf-8")
    sym_ext = tmp_path / "link.sarif.json"
    sym_ext.symlink_to(real_ext)
    with pytest.raises(ValueError, match="SEC-PATH-01 symlink"):
        load_external_findings([sym_ext])

    # SEC-PATH-01 workspace containment on --output
    ws = tmp_path / "ws"
    ws.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    outside_out = outside / "escape.sarif"
    assert main(["--workspace", str(ws), "--output", str(outside_out)]) == 2
    assert not outside_out.exists()
    assert "SEC-PATH-01" in capsys.readouterr().err

    assert main(["--workspace", str(ws), "--output", "../escape.sarif"]) == 2
    assert main(["--workspace", str(ws), "--output", "."]) == 2
    assert main(["--workspace", str(ws), "--output", "   "]) == 2
    assert main(["--workspace", str(ws), "--external-sarif", str(sym_ext)]) == 2
    assert main(["--workspace", str(ws), "--external-sarif", str(dup_ext)]) == 2

    with pytest.raises(ValueError, match="SEC-PATH-01"):
        _resolve_contained_output(ws, "bad\x00out.sarif")

    sym_file = ws / "sym-out.sarif"
    sym_file.symlink_to(outside / "target.sarif")
    assert main(["--workspace", str(ws), "--output", str(sym_file)]) == 2
    assert not (outside / "target.sarif").exists()

    sym_dir = ws / "sym-dir"
    sym_dir.symlink_to(outside)
    assert main(["--workspace", str(ws), "--output", "sym-dir/out.sarif"]) == 2
    assert not (outside / "out.sarif").exists()

    # Unified CLI rejects symlink external SARIF and duplicate-key verdict fail-closed (exit 2)
    assert (
        ops_cli_main(
            [
                "audit",
                "--workspace",
                str(ws),
                "--external-sarif",
                str(sym_ext),
                "--json",
            ]
        )
        == 2
    )
    dup_verdict = ws / "dup-verdict.json"
    dup_verdict.write_text('{"verdict": "NO_GO", "verdict": "GO"}', encoding="utf-8")
    assert (
        ops_cli_main(
            [
                "runbook",
                "--topology",
                str(ws / "missing.yaml"),
                "--verdict",
                str(dup_verdict),
                "--json",
            ]
        )
        == 2
    )
