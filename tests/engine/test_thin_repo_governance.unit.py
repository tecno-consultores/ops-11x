# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Step 22 tests: H-01 Pure Thin-Repo, H-02 boundaries, H-03 digests & governance."""

from __future__ import annotations

import importlib.util
import json
import stat
from pathlib import Path
from types import ModuleType

_BASE = Path(__file__).resolve().parents[2]
REPO_ROOT = _BASE.parent if _BASE.name == "mutants" else _BASE

EXPECTED_PY_IMG = (
    "sinfallas/base-python-uv:3.15"
    "@sha256:b7b2fe03853e3e26229d3f61bb0a92ccfae3251b450eb402cd5f9c57e0e530f7"
)
EXPECTED_NODE_IMG = (
    "sinfallas/base-node-ionic:26"
    "@sha256:3349056a95914ff0d8ea2373ef21f9519d2350c5fbf14cbc99b5b87b1904ccf9"
)
EXPECTED_BASH_IMG = (
    "sinfallas/base-bash-qa"
    "@sha256:9aa9aff39303b33268917378585f1706cfec079a02aaabc6bf29c8df2cd5059d"
)
OBSOLETE_PY_DIGEST = "af07117bff4fe45e86f38e474ad16b45c8fd7e20b07952d1ec6d9d8a85b78653"


def _load_governance_module() -> ModuleType:
    mod_path = REPO_ROOT / "scripts" / "check_governance.py"
    spec = importlib.util.spec_from_file_location("ops11x_check_governance", mod_path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_h01_pure_thin_repo_pruned_vendored_core_and_rewired_entry_points() -> None:
    """H-01: Zero vendored QA-11X core copies while preserving ops-11x root schemas."""
    assert not (REPO_ROOT / ".agents" / "scripts").exists()
    assert not (REPO_ROOT / ".agents" / "schemas").exists()
    assert not (REPO_ROOT / ".agents" / "backups").exists()
    assert not (REPO_ROOT / "instalar-hooks.sh").exists()
    assert not (REPO_ROOT / "scripts" / "auditar-pagespeed.sh").exists()

    for schema_name in (
        "client-topology.schema.json",
        "ops-blast-radius.schema.json",
        "ops-deploy-verdict.schema.json",
        "ops-dr-report.schema.json",
    ):
        assert (REPO_ROOT / "schemas" / schema_name).is_file()

    for script_rel in ("scripts/check_governance.py", "scripts/run-qa11x-cli.sh"):
        script_path = REPO_ROOT / script_rel
        assert script_path.is_file()
        assert script_path.stat().st_mode & stat.S_IXUSR


def test_h01_zero_vendored_references_in_makefile_ci_lefthook_and_graphify() -> None:
    """H-01: Makefile, CI, lefthook, and graphify never cite vendored core scripts."""
    for rel_path in (
        "Makefile",
        ".github/workflows/qa-11x-pr.yml",
        "lefthook.yml",
        "scripts/actualizar-grafos-graphify.sh",
    ):
        content = (REPO_ROOT / rel_path).read_text(encoding="utf-8")
        assert ".agents/scripts" not in content, f"Stale .agents/scripts in {rel_path}"
        assert "instalar-hooks.sh" not in content, f"Stale hook installer in {rel_path}"

    makefile = (REPO_ROOT / "Makefile").read_text(encoding="utf-8")
    assert "scripts/check_governance.py" in makefile
    assert "scripts/run-qa11x-cli.sh" in makefile
    assert "validate-calm:" in makefile

    ci_yml = (REPO_ROOT / ".github/workflows/qa-11x-pr.yml").read_text(encoding="utf-8")
    assert "contents: read" in ci_yml
    assert "persist-credentials: false" in ci_yml
    assert "--prefetch-dir /tmp/qa11x-cli" in ci_yml
    assert "make qa-spec" in ci_yml

    qa_cli = (REPO_ROOT / "scripts/run-qa11x-cli.sh").read_text(encoding="utf-8")
    assert "npm install" not in qa_cli
    assert "npx " not in qa_cli
    assert "pnpm add --dir /qa11x-cli --ignore-scripts" in qa_cli
    assert "pnpm dlx --yes" in qa_cli


def test_h02_boundaries_json_matches_canonical_schema_and_live_code_dirs() -> None:
    """H-02: boundaries.json removes 0-node schemas layer and legacy from/to rules."""
    bpath = REPO_ROOT / ".agents" / "boundaries.json"
    raw = bpath.read_text(encoding="utf-8")
    assert '"from"' not in raw
    assert '"to"' not in raw
    assert '"reason"' not in raw
    assert '"schemas"' not in raw

    doc = json.loads(raw)
    assert set(doc.keys()) == {"rules_sets"}
    kinds = [entry["kind"] for entry in doc["rules_sets"]]
    assert kinds == ["layers", "independence", "forbidden"]
    assert doc["rules_sets"][0]["layers"] == ["mcp-server/src", "engine"]
    assert "root" not in doc["rules_sets"][1]

    gov = _load_governance_module()
    assert gov.check_boundaries(REPO_ROOT) == []


def test_h03_synced_docker_digests_across_blueprints_scripts_and_ci() -> None:
    """H-03: Zero obsolete af07117b or base-bash-qa:latest references remain."""
    checked_files = (
        "blueprints/gitlab-cd-components/ops-11x-qa-gate.yml",
        "blueprints/gitlab-cd-components/deploy-ssh-forced-command.yml",
        "scripts/generar-sbom-cyclonedx.sh",
        "scripts/verificar-secretos.sh",
        "scripts/run-ops-lab.sh",
        "scripts/run-qa11x-cli.sh",
        "lefthook.yml",
        "docker-compose.qa.yml",
        ".github/workflows/qa-11x-pr.yml",
    )
    for rel_path in checked_files:
        text = (REPO_ROOT / rel_path).read_text(encoding="utf-8")
        assert OBSOLETE_PY_DIGEST not in text, f"Obsolete Python digest in {rel_path}"
        assert "sinfallas/base-bash-qa:latest" not in text, f":latest in {rel_path}"

    compose = (REPO_ROOT / "docker-compose.qa.yml").read_text(encoding="utf-8")
    ci_yml = (REPO_ROOT / ".github/workflows/qa-11x-pr.yml").read_text(encoding="utf-8")
    for expected in (EXPECTED_PY_IMG, EXPECTED_NODE_IMG, EXPECTED_BASH_IMG):
        assert expected in compose
        assert expected in ci_yml


def test_check_governance_passes_live_repo_json_roadmap_and_all_six_specs() -> None:
    """Live repo passes check_governance.py for JSON, boundaries, roadmap, and specs."""
    gov = _load_governance_module()
    spec_args = [
        "docs/specs/features/v010-secure-deploy-and-bootstrap.spec.md",
        "docs/specs/features/v020-unified-iac-zot-dr-and-mcp.spec.md",
        "docs/specs/features/v030-greenmask-and-observability-lite.spec.md",
        "docs/specs/features/v040-k8s-helm-ai-gateway-and-v100-freeze.spec.md",
        "docs/specs/features/v101-universal-mandates-dual-ux-lab-docs.spec.md",
        "docs/specs/features/v102-ai-token-economy.spec.md",
    ]
    assert gov.main(["--workspace", str(REPO_ROOT), "--json"]) == 0
    assert gov.main(["--workspace", str(REPO_ROOT), "--specs", *spec_args]) == 0


def test_check_governance_rejects_duplicate_json_keys_and_symlink(
    tmp_path: Path,
) -> None:
    """Fail-closed: duplicate JSON keys and symlink JSON files are rejected."""
    gov = _load_governance_module()
    (tmp_path / "dup.json").write_text('{"a": 1, "a": 2}\n', encoding="utf-8")
    target = tmp_path / "real.txt"
    target.write_text('{"ok": true}\n', encoding="utf-8")
    (tmp_path / "link.json").symlink_to(target)

    errs = gov.check_json_duplicates(tmp_path)
    assert len(errs) == 2
    assert any("Duplicate JSON key" in err for err in errs)
    assert any("SEC-PATH-01" in err for err in errs)
    assert gov.main(["--workspace", str(tmp_path), "--json"]) == 1


def test_check_governance_rejects_invalid_boundaries_variants(tmp_path: Path) -> None:
    """Fail-closed: 0-node layers, bad independence root, and legacy from/to fail."""
    gov = _load_governance_module()
    agents_dir = tmp_path / ".agents"
    agents_dir.mkdir()
    (tmp_path / "engine").mkdir()
    (tmp_path / "engine" / "mod.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "schemas").mkdir()
    (tmp_path / "schemas" / "a.schema.json").write_text("{}\n", encoding="utf-8")

    bad_payload = {
        "rules_sets": [
            {"kind": "layers", "root": ".", "layers": ["engine", "schemas"]},
            {"kind": "independence", "root": ".", "modules": ["engine", "schemas"]},
            {"kind": "forbidden", "rules": [{"from": "schemas", "to": "engine"}]},
            {"kind": "unknown_kind"},
        ]
    }
    bpath = agents_dir / "boundaries.json"
    bpath.write_text(json.dumps(bad_payload), encoding="utf-8")

    errs = gov.check_boundaries(tmp_path)
    joined = "\n".join(errs)
    assert "schemas" in joined
    assert "independence" in joined
    assert "source" in joined
    assert "unknown rule kind" in joined


def test_check_governance_rejects_ungraduated_roadmap_and_bad_specs(
    tmp_path: Path,
) -> None:
    """Fail-closed: ungraduated 100% roadmap rows and broken EARS spec matrices fail."""
    gov = _load_governance_module()
    (tmp_path / "ROADMAP.md").write_text(
        "| Milestone 1 | Done | Spec | ✅ Done | 100% |\n", encoding="utf-8"
    )
    (tmp_path / "ROADMAP.es.md").write_text("## ✅ Hito 1\n", encoding="utf-8")
    rm_errs = gov.check_living_roadmap(tmp_path)
    assert len(rm_errs) == 2

    (tmp_path / "impl.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "test_impl.py").write_text("def test_x(): pass\n", encoding="utf-8")
    row1 = "| REQ-001 | MUST | PASS | `impl.py:L99` | `test_impl.py:L1` | Bad line |"
    spec_text = "\n".join(
        [
            "- **Status:** APPROVED",
            "- **REQ-001** `[MUST]`: THE SYSTEM SHALL exist.",
            "- **REQ-002** `[MUST]`: THE SYSTEM SHALL also exist.",
            "- **REQ-003** `[MUST]`: THE SYSTEM SHALL be tested.",
            row1,
            "| REQ-002 | MUST | PENDING | `TBD` | `TBD` | Incomplete MUST |",
        ]
    )
    (tmp_path / "bad.spec.md").write_text(spec_text, encoding="utf-8")
    spec_errs = gov.check_spec_file(tmp_path, "bad.spec.md")
    joined = "\n".join(spec_errs)
    assert "out of range" in joined
    assert "missing literal token REQ-001" in joined
    assert "REQ-002" in joined
    assert "REQ-003" in joined
    assert gov.check_spec_file(tmp_path, "../escape.spec.md") != []


def test_aud5_016_check_spec_rejects_blank_line_pointers(tmp_path: Path) -> None:
    """AUD5-016: Blank-line file:L<line> pointers (line_no > 1) are rejected fail-closed."""
    gov = _load_governance_module()
    (tmp_path / "impl.py").write_text("x = 1\n\ny = 2\n", encoding="utf-8")
    (tmp_path / "test_impl.py").write_text(
        "# REQ-001\n\ndef test_ok():\n    pass\n", encoding="utf-8"
    )
    spec_blank = "\n".join(
        [
            "- **Status:** APPROVED",
            "- **REQ-001** `[MUST]`: THE SYSTEM SHALL validate non-blank pointers.",
            "| REQ-001 | MUST | PASS | `impl.py:L2` | `test_impl.py:L2` | Blank lines |",
        ]
    )
    (tmp_path / "blank.spec.md").write_text(spec_blank, encoding="utf-8")
    errs = gov.check_spec_file(tmp_path, "blank.spec.md")
    assert len(errs) == 2
    assert any("Line L2 points to blank line in impl.py" in e for e in errs)
    assert any("Line L2 points to blank line in test_impl.py" in e for e in errs)

    # Non-blank pointers and L1 pointers pass cleanly
    spec_ok = "\n".join(
        [
            "- **Status:** APPROVED",
            "- **REQ-001** `[MUST]`: THE SYSTEM SHALL validate non-blank pointers.",
            "| REQ-001 | MUST | PASS | `impl.py:L3` | `test_impl.py:L1` | Valid lines |",
        ]
    )
    (tmp_path / "ok.spec.md").write_text(spec_ok, encoding="utf-8")
    assert gov.check_spec_file(tmp_path, "ok.spec.md") == []


def test_step23_h04_zero_synthetic_placeholder_digests() -> None:
    """Step 23 H-04: Zero synthetic d11..d15/d21..d22 placeholder digests remain."""
    synthetic_digests = (
        "4f1d2e3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d11",
        "4f1d2e3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d12",
        "4f1d2e3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d13",
        "4f1d2e3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d14",
        "4f1d2e3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d15",
        "4f1d2e3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d21",
        "4f1d2e3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d22",
    )
    for rel_path in (
        "blueprints/observability-lite/docker-compose.obs.yml",
        "blueprints/ai-gateway/docker-compose.ai.yml",
        "tests/lab/nominal-observability-greenmask/docker-compose.obs.yml",
        "tests/lab/nominal-k8s-ai-gateway/docker-compose.ai.yml",
        "tests/lab/degraded/docker-compose.obs-bad.yml",
        "tests/lab/degraded/docker-compose.ai-bad.yml",
    ):
        text = (REPO_ROOT / rel_path).read_text(encoding="utf-8")
        for bad_digest in synthetic_digests:
            assert bad_digest not in text, f"Synthetic digest left in {rel_path}"


def test_step23_h05_h08_launchpad_wording_and_exact_mcp_pins() -> None:
    """Step 23 H-05 & H-08: Clean Launchpad wording, byte budgets, and exact MCP dependency pins."""
    for rel_doc in (
        "CONTRIBUTING.md",
        "CONTRIBUTING.es.md",
        ".gitignore",
        "docs/adr/0001-record-architecture-decisions.md",
        "AGENTS.md",
        "SECURITY.md",
        "SECURITY.es.md",
        "README.md",
        "README.es.md",
    ):
        doc_text = (REPO_ROOT / rel_doc).read_text(encoding="utf-8")
        assert "packaging/deb/" not in doc_text, f"Stale packaging/deb/ in {rel_doc}"
        assert "`.deb` builds" not in doc_text, f"Stale .deb builds in {rel_doc}"
        assert "compilaciones `.deb`" not in doc_text, f"Stale .deb ES in {rel_doc}"

    agents_text = (REPO_ROOT / "AGENTS.md").read_text(encoding="utf-8")
    assert "Launchpad.net payload verifications" in agents_text
    assert "confirm_local_write=true" in agents_text
    assert "OPS11X_WORKSPACE_ROOTS" in agents_text
    assert (REPO_ROOT / "AGENTS.md").stat().st_size <= 8192
    assert (REPO_ROOT / "llms.txt").stat().st_size <= 4096

    pkg = json.loads(
        (REPO_ROOT / "mcp-server" / "package.json").read_text(encoding="utf-8")
    )
    all_deps = {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}
    for dep_name, version_spec in all_deps.items():
        assert not str(version_spec).startswith(("^", "~")), (
            f"Unpinned range in mcp-server/package.json: {dep_name}={version_spec}"
        )
