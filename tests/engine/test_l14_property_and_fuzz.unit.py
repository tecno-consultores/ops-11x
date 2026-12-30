# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""AUD5-008: Pure-stdlib L14 seeded PBT/fuzz, L13 timezone/offset SLA, and MG-05 schema evolution tests."""

from __future__ import annotations

import json
import string
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from engine._deploy_dr import validate_dr_receipt
from engine._drift_ssrf import DriftAuditError, check_literal_ip, validate_safe_ro_url
from engine._pii_guard import audit_staging_sql
from engine._sarif_rules import (
    FORBIDDEN_SEC06_KEYS,
    redact_sec06_text,
    strip_sec06_keys,
)
from engine._topology_schema import TopologyValidationError, validate_topology_dict
from engine._verify_checks import check_backup_evidence
from engine._yaml_lite import YamlParseError, parse_structured_text
from engine.dr_restore import DrVerifyOptions, verify_dr_restore
from engine.inspect_topology import load_topology

REAL_HEX_A = "9aa9aff39303b33268917378585f1706cfec079a02aaabc6bf29c8df2cd5059d"
REAL_HEX_B = "806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c"


class _DetRng:
    """Deterministic pure-stdlib 64-bit LCG PRNG for reproducible fuzz/PBT tests (zero S311)."""

    def __init__(self, seed: int) -> None:
        self._state = seed & ((1 << 64) - 1)

    def next_u64(self) -> int:
        self._state = (self._state * 6364136223846793005 + 1442695040888963407) & (
            (1 << 64) - 1
        )
        return self._state

    def randint(self, lo: int, hi: int) -> int:
        return lo + (self.next_u64() % (hi - lo + 1))

    def pick_str(self, seq: Sequence[str]) -> str:
        return seq[self.next_u64() % len(seq)]

    def pick_any(self, seq: Sequence[Any]) -> Any:
        return seq[self.next_u64() % len(seq)]

    def pick_strs(self, seq: Sequence[str], k: int) -> list[str]:
        return [self.pick_str(seq) for _ in range(k)]


def _rand_ident(rng: _DetRng, prefix: str = "k") -> str:
    body = "".join(rng.pick_strs(string.ascii_lowercase + string.digits, k=6))
    return f"{prefix}_{body}"


def _rand_scalar(rng: _DetRng) -> Any:
    return rng.pick_any(
        [
            None,
            True,
            False,
            rng.randint(-999, 999),
            round(rng.randint(-900, 900) / 100.0, 2),
            _rand_ident(rng, "v"),
        ]
    )


def _rand_json_dict(rng: _DetRng, depth: int) -> dict[str, Any]:
    return {
        _rand_ident(rng, f"k{i}"): _rand_json_value(rng, depth + 1)
        for i in range(rng.randint(0, 3))
    }


def _rand_json_value(rng: _DetRng, depth: int = 0) -> Any:
    if depth >= 3:
        return _rand_scalar(rng)
    kind = rng.pick_str(["scalar", "list", "dict"])
    if kind == "list":
        return [_rand_json_value(rng, depth + 1) for _ in range(rng.randint(0, 3))]
    if kind == "dict":
        return _rand_json_dict(rng, depth)
    return _rand_scalar(rng)


def test_l14_yaml_lite_seeded_json_roundtrip() -> None:
    """L14: Deterministic seeded nested JSON documents roundtrip identically through parse_structured_text."""
    rng = _DetRng(20261230)
    for _ in range(80):
        obj = _rand_json_dict(rng, 1)
        assert parse_structured_text(json.dumps(obj)) == obj


def _render_yaml_line(key: str, val: Any) -> str:
    if isinstance(val, str):
        return f'{key}: "{val}"'
    return f"{key}: {json.dumps(val)}"


def test_l14_yaml_lite_seeded_block_mapping_roundtrip() -> None:
    """L14: Deterministic seeded YAML block mappings roundtrip identically through parse_structured_text."""
    rng = _DetRng(202612301)
    for _ in range(50):
        expected = {
            _rand_ident(rng, f"y{i}"): rng.pick_any(
                [True, False, rng.randint(0, 500), _rand_ident(rng, "val")]
            )
            for i in range(rng.randint(1, 5))
        }
        body = "\n".join(_render_yaml_line(k, v) for k, v in expected.items()) + "\n"
        assert parse_structured_text(body) == expected


def test_l14_yaml_lite_seeded_fuzz_never_crashes() -> None:
    """L14: Adversarial syntax fuzz raises only YamlParseError or succeeds cleanly (zero crashes)."""
    rng = _DetRng(202612302)
    alphabet = list(":-[]{},\"'#\t&*!\n a1\x00")
    for _ in range(150):
        sample = "".join(rng.pick_strs(alphabet, k=rng.randint(1, 48)))
        try:
            parse_structured_text(sample)
        except YamlParseError:
            pass


def _has_forbidden_sec06_key(node: Any) -> bool:
    if isinstance(node, dict):
        return any(
            k in FORBIDDEN_SEC06_KEYS or _has_forbidden_sec06_key(v)
            for k, v in node.items()
        )
    if isinstance(node, list):
        return any(_has_forbidden_sec06_key(item) for item in node)
    return False


def _build_nested_sec06_payload(rng: _DetRng, depth: int = 0) -> Any:
    if depth >= 3:
        return _rand_ident(rng, "leaf")
    out: dict[str, Any] = {
        _rand_ident(rng, "ok"): _build_nested_sec06_payload(rng, depth + 1)
    }
    bad_key = rng.pick_str(sorted(FORBIDDEN_SEC06_KEYS))
    out[bad_key] = {"nested": _rand_ident(rng, "secret")}
    return out


def test_l14_sec06_redaction_and_key_stripping_idempotency() -> None:
    """L14: SEC-06 text redaction and dict key stripping are idempotent and leave zero leaks."""
    rng = _DetRng(20261231)
    for _ in range(80):
        suffix = "".join(rng.pick_strs(string.ascii_uppercase + string.digits, k=16))
        lower_suf = "".join(rng.pick_strs(string.ascii_letters + string.digits, k=18))
        tokens = (
            f"AKIA{suffix}",
            f"ghp_{lower_suf}",
            f"glpat-{lower_suf}",
            f"sk-{lower_suf}",
            f"Bearer {lower_suf}",
            f"postgresql://user:{lower_suf}@db.internal/app",
        )
        chosen = rng.pick_str(tokens)
        raw = f"log prefix {chosen} suffix {_rand_ident(rng)}"
        once = redact_sec06_text(raw)
        assert once == redact_sec06_text(once)
        assert chosen not in once

    for _ in range(60):
        payload = _build_nested_sec06_payload(rng)
        cleaned = strip_sec06_keys(payload)
        assert cleaned == strip_sec06_keys(cleaned)
        assert not _has_forbidden_sec06_key(cleaned)


def test_l14_drift_ssrf_seeded_ip_and_allowlist_properties(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """L14: Seeded forbidden/private/IPv6-embedded IPs fail closed; public & declared nodes pass."""
    monkeypatch.delenv("OPS11X_DRIFT_ALLOW_CIDRS", raising=False)
    monkeypatch.delenv("OPS11X_DRIFT_ALLOW_PORTS", raising=False)
    rng = _DetRng(20261232)
    for _ in range(40):
        a, b, c = rng.randint(1, 254), rng.randint(1, 254), rng.randint(1, 254)
        forbidden = rng.pick_str(
            [
                f"127.{a}.{b}.{c}",
                f"169.254.{b}.{c}",
                f"10.{a}.{b}.{c}",
                f"172.{rng.randint(16, 31)}.{b}.{c}",
                f"192.168.{b}.{c}",
                f"100.{rng.randint(64, 127)}.{b}.{c}",
                f"::ffff:127.{a}.{b}.{c}",
                f"64:ff9b::169.254.{b}.{c}",
                f"fd{a:02x}::{b:02x}",
            ]
        )
        with pytest.raises(DriftAuditError, match="SSRF_BLOCKED"):
            check_literal_ip(forbidden)

    for _ in range(25):
        pub_ip = f"93.184.216.{rng.randint(1, 254)}"
        host, port, path = validate_safe_ro_url(f"https://{pub_ip}/health")
        assert (host, port, path) == (pub_ip, 443, "/health")

    allowed_ip = f"10.{rng.randint(1, 250)}.{rng.randint(1, 250)}.10"
    topo = {"nodes": [{"name": "app-01", "address": allowed_ip}]}
    assert (
        validate_safe_ro_url(f"https://{allowed_ip}/health", topology=topo)[0]
        == allowed_ip
    )
    with pytest.raises(DriftAuditError, match="SSRF_BLOCKED"):
        validate_safe_ro_url("https://10.254.254.99/health", topology=topo)


def _luhn_step(digit: int, double: bool) -> int:
    if not double:
        return digit
    doubled = digit * 2
    return doubled - 9 if doubled > 9 else doubled


def _make_luhn_card(rng: _DetRng) -> str:
    prefix = rng.pick_str(["4", "51", "55", "34", "6011"])
    body = prefix + "".join(str(rng.randint(0, 9)) for _ in range(15 - len(prefix)))
    total = sum(
        _luhn_step(int(ch), idx % 2 == 0) for idx, ch in enumerate(reversed(body))
    )
    check = (10 - (total % 10)) % 10
    return f"{body}{check}"


def _format_card(card: str, sep: str) -> str:
    if not sep:
        return card
    return sep.join(card[i : i + 4] for i in range(0, len(card), 4))


def test_l14_pii_guard_luhn_card_property() -> None:
    """L14: Valid Luhn cards flag OPS-PII-002 without leaking PAN; mutated check digits pass."""
    rng = _DetRng(20261233)
    tpl = "INSERT INTO p VALUES ('__VAL__');\n"
    for _ in range(40):
        card = _make_luhn_card(rng)
        sep = rng.pick_str(["", "-", " "])
        formatted = _format_card(card, sep)
        hits = audit_staging_sql("seed.sql", tpl.replace("__VAL__", formatted))
        assert any(h.rule_id == "OPS-PII-002" for h in hits)
        assert formatted not in " ".join(h.message for h in hits)

        bad_digit = str((int(card[-1]) + 1) % 10)
        bad_card = _format_card(card[:-1] + bad_digit, sep)
        assert audit_staging_sql("seed.sql", tpl.replace("__VAL__", bad_card)) == []


def test_l14_pii_guard_email_and_sql_fuzz_property() -> None:
    """L14: Real emails always flag OPS-PII-002 (SEC-06); RFC-2606 domains pass; SQL fuzz never crashes."""
    rng = _DetRng(20261234)
    for idx in range(30):
        real_email = f"user{idx}@corp{idx}.com"
        e_hits = audit_staging_sql("u.sql", f"VALUES ('{real_email}');\n")
        assert len(e_hits) == 1
        assert real_email not in e_hits[0].message
        safe_dom = rng.pick_str(["example.com", "sub.test", "demo.invalid"])
        assert audit_staging_sql("u.sql", f"VALUES ('u{idx}@{safe_dom}');\n") == []

    alphabet = list("0123456789-@ .,'aZ\n;")
    for _ in range(60):
        fuzz_sql = "".join(rng.pick_strs(alphabet, k=rng.randint(5, 64)))
        assert isinstance(audit_staging_sql("fuzz.sql", fuzz_sql), list)


@pytest.mark.parametrize("offset_hours", [2, -5])
def test_l13_timezone_offset_sla_boundaries(tmp_path: Path, offset_hours: int) -> None:
    """L13: +02:00 and -05:00 timezone-aware timestamps enforce exact DR/backup SLA boundaries."""
    tz = timezone(timedelta(hours=offset_hours))
    now_utc = datetime.now(UTC)

    fresh_rec = tmp_path / f"fresh_{offset_hours}.json"
    fresh_rec.write_text(
        json.dumps(
            {
                "status": "PASSED",
                "backup_sha256": REAL_HEX_A,
                "verified_at_utc": (now_utc - timedelta(hours=23, minutes=55))
                .astimezone(tz)
                .isoformat(),
            }
        ),
        encoding="utf-8",
    )
    assert validate_dr_receipt(fresh_rec) is None

    stale_rec = tmp_path / f"stale_{offset_hours}.json"
    stale_rec.write_text(
        json.dumps(
            {
                "status": "PASSED",
                "backup_sha256": REAL_HEX_A,
                "verified_at_utc": (now_utc - timedelta(hours=24, minutes=5))
                .astimezone(tz)
                .isoformat(),
            }
        ),
        encoding="utf-8",
    )
    assert validate_dr_receipt(stale_rec) is not None

    future_rec = tmp_path / f"future_{offset_hours}.json"
    future_rec.write_text(
        json.dumps(
            {
                "status": "PASSED",
                "backup_sha256": REAL_HEX_A,
                "verified_at_utc": (now_utc + timedelta(minutes=10))
                .astimezone(tz)
                .isoformat(),
            }
        ),
        encoding="utf-8",
    )
    assert validate_dr_receipt(future_rec) is not None

    fresh_ts = (now_utc - timedelta(hours=167, minutes=55)).astimezone(tz).isoformat()
    stale_ts = (now_utc - timedelta(hours=168, minutes=5)).astimezone(tz).isoformat()
    future_ts = (now_utc + timedelta(minutes=10)).astimezone(tz).isoformat()
    assert (
        check_backup_evidence(
            {
                "status": "PASSED",
                "backup_sha256": REAL_HEX_A,
                "verified_at_utc": fresh_ts,
            }
        )[0]
        is True
    )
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
                "verified_at_utc": future_ts,
            }
        )[0]
        is False
    )


def test_l13_dr_restore_exact_utc_sla_boundary(tmp_path: Path) -> None:
    """L13: verify_dr_restore enforces exact 168h and -300s future clock-skew boundaries."""
    topo = tmp_path / "topo.json"
    topo.write_text(
        json.dumps(
            {
                "schema_version": "2.0",
                "client": "acme-l13",
                "environment": "production",
                "provider": "ssh_existing",
                "artifact_delivery": {
                    "profile": "ghcr",
                    "require_qa11x_verdict": False,
                },
                "proxy": {
                    "engine": "traefik",
                    "tls_mode": "internal",
                    "oshp_headers": True,
                },
                "backup": {
                    "engine": "restic",
                    "target": "sftp://backup.internal/acme",
                    "verify_restore_cron": "0 4 * * 0",
                    "logical_dump": "pg_dump",
                    "sops_encrypted": True,
                },
                "nodes": [
                    {
                        "name": "db-01",
                        "address": "10.30.0.10",
                        "stateful": True,
                        "roles": ["postgres17"],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    anchor = datetime(2026, 12, 30, 12, 0, 0, tzinfo=UTC)
    base_rep = {
        "schema_version": "1.0.0",
        "engine": "postgres17",
        "dump_sha256": REAL_HEX_A,
        "source_dataset_sha256": REAL_HEX_B,
        "restored_dataset_sha256": REAL_HEX_B,
        "checksum_match": True,
        "row_count_source": 5,
        "row_count_restored": 5,
        "restore_duration_seconds": 3.0,
        "container_destroyed": True,
    }
    for delta, expected in (
        (timedelta(hours=-168), "VERIFIED"),
        (timedelta(hours=-168, seconds=-1), "UNVERIFIED"),
        (timedelta(seconds=300), "VERIFIED"),
        (timedelta(seconds=301), "UNVERIFIED"),
    ):
        rep_p = tmp_path / f"rep_{int(delta.total_seconds())}.json"
        rep_p.write_text(
            json.dumps(
                {
                    **base_rep,
                    "verified_at_utc": (anchor + delta).strftime("%Y-%m-%dT%H:%M:%SZ"),
                }
            ),
            encoding="utf-8",
        )
        res = verify_dr_restore(
            topo, DrVerifyOptions(report_path=rep_p, max_age_hours=168, now_utc=anchor)
        )
        assert res["verdict"] == expected


def test_mg05_schema_version_1_0_to_2_0_evolution_roundtrip(tmp_path: Path) -> None:
    """MG-05: Topology schema_version 1.0 <-> 2.0 upgrade/downgrade roundtrip & legacy rejection."""
    v1_legacy: dict[str, Any] = {
        "schema_version": "1.0",
        "client": "acme-mg05",
        "environment": "production",
        "provider": "ssh_existing",
        "deploy_trigger": {
            "mode": "semaphore_api",
            "protected_branch": "main",
            "require_manual_gate": True,
        },
        "artifact_delivery": {
            "profile": "gitlab_registry",
            "require_qa11x_verdict": False,
        },
        "proxy": {"engine": "traefik", "tls_mode": "internal", "oshp_headers": True},
        "backup": {
            "engine": "restic",
            "target": "sftp://backup.internal/acme",
            "verify_restore_cron": "0 4 * * 0",
            "logical_dump": "pg_dump",
            "sops_encrypted": True,
        },
        "nodes": [
            {"name": "ctl-01", "address": "10.10.0.5", "roles": ["semaphore"]},
            {
                "name": "app-01",
                "address": "10.10.0.10",
                "stateful": True,
                "roles": ["target_host", "postgres17"],
            },
        ],
    }
    assert validate_topology_dict(v1_legacy)["schema_version"] == "1.0"

    with pytest.raises(TopologyValidationError, match="ssh_forced_command"):
        validate_topology_dict({**v1_legacy, "schema_version": "2.0"})

    v2_migrated: dict[str, Any] = {
        **v1_legacy,
        "schema_version": "2.0",
        "deploy_trigger": {
            "mode": "ssh_forced_command",
            "protected_branch": "main",
            "require_manual_gate": True,
        },
        "nodes": [v1_legacy["nodes"][1]],
    }
    v2_path = tmp_path / "topo-v2.json"
    v2_path.write_text(json.dumps(v2_migrated), encoding="utf-8")
    loaded_v2 = load_topology(v2_path)
    assert loaded_v2["schema_version"] == "2.0"

    v1_back = {**loaded_v2, "schema_version": "1.0"}
    v1_path = tmp_path / "topo-v1-back.json"
    v1_path.write_text(json.dumps(v1_back), encoding="utf-8")
    loaded_v1 = load_topology(v1_path)
    assert loaded_v1["schema_version"] == "1.0"
    for field in (
        "client",
        "environment",
        "provider",
        "artifact_delivery",
        "proxy",
        "backup",
        "nodes",
    ):
        assert loaded_v1[field] == loaded_v2[field]
