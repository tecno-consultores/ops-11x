# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-033, REQ-035: Local workspace ops-11x blueprint hydrator (dry_run default, 0 prod overwrites)."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from engine._cli_ux import (
    EXIT_CODES_HELP,
    CliOutcome,
    add_dual_ux_flags,
    build_envelope,
    emit_dual_output,
)

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}$")
_PROVIDERS = frozenset({"ssh_existing", "proxmox", "aws", "azure"})
_PROFILES = frozenset({"gitlab_registry", "zot", "zero_registry_zstd"})


class BootstrapError(ValueError):
    """Raised fail-closed when bootstrap parameters or target paths violate security guards."""


@dataclass(frozen=True)
class BootstrapOptions:
    """Bounded parameter object for workspace bootstrap hydration."""

    client: str
    provider: str = "ssh_existing"
    profile: str = "gitlab_registry"
    dry_run: bool = True
    write_examples_on_conflict: bool = False


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _validate_inputs(client: str, provider: str, profile: str) -> None:
    if not _SLUG_RE.fullmatch(client):
        raise BootstrapError("client must be a lowercase slug (2..63 chars)")
    if provider not in _PROVIDERS:
        raise BootstrapError(f"Unsupported provider: {provider!r}")
    if profile not in _PROFILES:
        raise BootstrapError(f"Unsupported profile: {profile!r}")


def _render_topology(client: str, provider: str, profile: str) -> str:
    registry_line = (
        f'  registry_host: "registry.{client}.internal"\n' if profile == "zot" else ""
    )
    spec_block = (
        "    spec:\n      cpu: 4\n      ram_mb: 8192\n      disk_gb: 80\n      vlan: 30\n"
        if provider != "ssh_existing"
        else ""
    )
    return (
        'schema_version: "1.0"\n'
        f'client: "{client}"\n'
        'environment: "production"\n'
        f'provider: "{provider}"\n'
        'topology_mode: "separated"\n'
        "deploy_trigger:\n"
        '  mode: "semaphore_api"\n'
        '  protected_branch: "main"\n'
        "  require_manual_gate: true\n"
        "artifact_delivery:\n"
        f'  profile: "{profile}"\n'
        f"{registry_line}"
        "  require_qa11x_verdict: false\n"
        "proxy:\n"
        '  engine: "traefik"\n'
        '  tls_mode: "internal"\n'
        '  traefik_provider_mode: "file_provider"\n'
        "  oshp_headers: true\n"
        "backup:\n"
        '  engine: "restic"\n'
        f'  target: "sftp://backup.internal/backups/{client}"\n'
        '  verify_restore_cron: "0 4 * * 0"\n'
        '  logical_dump: "pg_dump"\n'
        "  sops_encrypted: true\n"
        "nodes:\n"
        '  - name: "app-prod-01"\n'
        '    address: "10.30.0.10"\n'
        '    ssh_user: "ops-deploy"\n'
        "    ssh_port: 22\n"
        "    stateful: true\n"
        '    roles: ["target_host", "traefik", "postgres17"]\n'
        f"{spec_block}"
    )


def _render_gitlab_ci(client: str, profile: str) -> str:
    comp_map = {
        "gitlab_registry": "profile-a-gitlab-registry.yml",
        "zot": "profile-b-zot-registry.yml",
        "zero_registry_zstd": "profile-c-zero-registry-zstd.yml",
    }
    comp = comp_map[profile]
    return (
        "include:\n"
        '  - project: "ops-11x-templates/cd-components"\n'
        '    ref: "v1.0.0"\n'
        "    file:\n"
        f'      - "{comp}"\n'
        '      - "deploy-semaphore-manual.yml"\n'
        "variables:\n"
        f'  OPS11X_APP_SLUG: "{client}"\n'
        '  REQUIRE_QA11X_VERDICT: "false"\n'
    )


def _render_backend_tf() -> str:
    return (
        "terraform {\n"
        '  required_version = ">= 1.8.0"\n'
        '  backend "http" {\n'
        '    lock_method    = "POST"\n'
        '    unlock_method  = "DELETE"\n'
        "    retry_wait_min = 5\n"
        "  }\n"
        "}\n"
    )


def _render_compose_prod(client: str) -> str:
    return (
        "services:\n"
        f"  {client}-app:\n"
        '    image: "${OPS11X_APP_IMAGE:-registry.internal/app@sha256:0000000000000000000000000000000000000000000000000000000000000000}"\n'
        '    user: "10001:10001"\n'
        "    read_only: true\n"
        "    cap_drop:\n"
        "      - ALL\n"
        "    security_opt:\n"
        "      - no-new-privileges:true\n"
        "    networks:\n"
        "      - app_internal\n"
        "networks:\n"
        "  app_internal:\n"
        "    internal: true\n"
    )


def _is_unsafe_rel(rel: str) -> bool:
    rel_path = Path(rel)
    return ".." in rel_path.parts or rel_path.is_absolute()


def _safe_target_file(root: Path, rel: str) -> Path:
    if _is_unsafe_rel(rel):
        raise BootstrapError(f"Path traversal forbidden: {rel}")
    candidate = root / rel
    if candidate.is_symlink():
        raise BootstrapError(f"Symlink target forbidden: {rel}")
    resolved = candidate.resolve()
    if resolved != root and root not in resolved.parents:
        raise BootstrapError(f"Target escapes confined workspace root: {rel}")
    return candidate


def _assert_valid_target_dir(target_dir: Path) -> Path:
    if target_dir.is_symlink():
        raise BootstrapError(f"Invalid target directory: {target_dir}")
    if target_dir.exists() and not target_dir.is_dir():
        raise BootstrapError(f"Invalid target directory: {target_dir}")
    return target_dir.resolve()


def _write_single_entry(
    root: Path, rel: str, content: str, opts: BootstrapOptions
) -> dict[str, Any]:
    target = _safe_target_file(root, rel)
    digest = _sha256_text(content)
    exists = target.exists()
    if opts.dry_run:
        status = "would_skip_existing" if exists else "would_create"
        return {"path": rel, "status": status, "sha256": digest}
    if exists:
        if opts.write_examples_on_conflict:
            sidecar = _safe_target_file(root, f"{rel}.ops-11x.example")
            sidecar.parent.mkdir(parents=True, exist_ok=True)
            sidecar.write_text(content, encoding="utf-8")
        return {"path": rel, "status": "skipped_existing", "sha256": digest}
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return {"path": rel, "status": "created", "sha256": digest}


def bootstrap_workspace(target_dir: Path, opts: BootstrapOptions) -> dict[str, Any]:
    """Hydrate starter ops-11x configs safely without overwriting production files (REQ-035)."""
    _validate_inputs(opts.client, opts.provider, opts.profile)
    root = _assert_valid_target_dir(target_dir)
    if not opts.dry_run:
        root.mkdir(parents=True, exist_ok=True)
    templates = (
        (
            "client-topology.yaml",
            _render_topology(opts.client, opts.provider, opts.profile),
        ),
        ("docker-compose.prod.yml", _render_compose_prod(opts.client)),
        (".gitlab-ci.yml", _render_gitlab_ci(opts.client, opts.profile)),
        ("opentofu/backend-gitlab.tf", _render_backend_tf()),
    )
    actions = [_write_single_entry(root, rel, body, opts) for rel, body in templates]
    return {
        "schema_version": "1.0.0",
        "dry_run": opts.dry_run,
        "client": opts.client,
        "provider": opts.provider,
        "profile": opts.profile,
        "files": actions,
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Hydrate ops-11x starter blueprints",
        epilog=EXIT_CODES_HELP,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--target", required=True, help="Target workspace directory")
    parser.add_argument("--client", required=True, help="Lowercase client slug")
    parser.add_argument("--provider", default="ssh_existing")
    parser.add_argument("--profile", default="gitlab_registry")
    parser.add_argument("--apply", action="store_true", help="Write missing files")
    parser.add_argument("--write-examples", action="store_true")
    add_dual_ux_flags(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for local workspace blueprint hydration."""
    args = _build_parser().parse_args(argv)
    opts = BootstrapOptions(
        client=args.client,
        provider=args.provider,
        profile=args.profile,
        dry_run=not args.apply,
        write_examples_on_conflict=args.write_examples,
    )
    try:
        out = bootstrap_workspace(Path(args.target), opts)
    except BootstrapError as exc:
        err = {
            "status": "ERROR",
            "diagnostic_code": "OPS-BOOT-001",
            "error": str(exc),
            "remediation": "Use a valid lowercase client slug, provider, profile, and local directory.",
        }
        print(json.dumps(err, indent=2))
        return 2
    env = build_envelope(
        "engine.bootstrap_ops",
        CliOutcome(
            "PASS",
            0,
            "OPS-BOOT-000",
            "" if args.apply else "Pass --apply to create missing starter files.",
        ),
        out,
    )
    emit_dual_output(human_mode=args.human, envelope=env, raw_payload=out)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
