# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-020: Deterministic operator release & N-1 rollback runbook generator (zero live mutation)."""

from __future__ import annotations

import argparse
import json
import shlex
import sys
from pathlib import Path
from typing import Any

from engine._cli_ux import EXIT_CODES_HELP, add_dual_ux_flags
from engine.inspect_topology import TopologyValidationError, load_topology


class RunbookBlockedError(ValueError):
    """Raised fail-closed when attempting to generate a release runbook for a NO_GO verdict."""


def _find_target_host(topology: dict[str, Any]) -> str:
    for node in topology.get("nodes", []):
        if "target_host" in node.get("roles", []):
            return str(node.get("address") or node["name"])
    first = topology["nodes"][0]
    return str(first.get("address") or first["name"])


def _deploy_trigger_mode(topology: dict[str, Any]) -> str:
    trigger = topology.get("deploy_trigger")
    if isinstance(trigger, dict) and isinstance(trigger.get("mode"), str):
        return str(trigger["mode"])
    return "ssh_forced_command"


def _build_deploy_command(mode: str, host: str, app: str, digest: str) -> str:
    if mode == "ssh_forced_command":
        safe_target = shlex.quote(f"ops-deploy@{host}")
        return f'ssh -o IdentitiesOnly=yes {safe_target} "deploy {app} {digest}"'
    return (
        f"# Trigger GitLab protected branch 'when: manual' job -> Semaphore API\n"
        f"# Payload: app={app}, image_digest={digest} (SSH/SOPS keys remain in Semaphore Vault)"
    )


def _build_rollback_command(
    mode: str, host: str, app: str, rollback_digest: str | None
) -> str:
    if rollback_digest is None:
        return f"# Stateless service '{app}': re-run previous verified tag digest if rollback is needed."
    if mode == "ssh_forced_command":
        safe_target = shlex.quote(f"ops-deploy@{host}")
        return f'ssh -o IdentitiesOnly=yes {safe_target} "rollback {app} {rollback_digest}"'
    return (
        f"# Trigger Semaphore rollback template (< 15s container switchover)\n"
        f"# Payload: app={app}, rollback_digest={rollback_digest}"
    )


def _render_markdown(metadata: dict[str, Any]) -> str:
    lines = [
        f"# Operator Release Runbook — `{metadata['target_app']}` ({metadata['environment']})",
        "",
        "> **OPS-DEPLOY-GATE-01:** Generated offline for explicit human operator execution. Zero live commands were executed.",
        "",
        "## 1. Pre-Deploy Encrypted Backup Verification (`OPS-BACKUP-BEFORE-MUTATE-01`)",
        f"- Verify latest encrypted Restic snapshot at `{metadata['backup_target']}`:",
        "```bash",
        metadata["pre_deploy_backup_cmd"],
        "```",
        "",
        "## 2. Human-Approved Immutable Deployment",
        f"- **Target Host:** `{metadata['target_host']}`",
        f"- **Trigger Mode:** `{metadata['trigger_mode']}`",
        f"- **Pinned Digest:** `{metadata['image_digest']}`",
        "```bash",
        metadata["deploy_command"],
        "```",
        "",
        "## 3. Post-Deploy TLS, OSHP & Closed-Loop Verification",
        "```bash",
        metadata["post_deploy_verify_cmd"],
        "```",
        "",
        "## 4. Deterministic `N-1` Rollback (`< 15s` Target)",
        f"- **Retained `N-1` Digest:** `{metadata['rollback_digest']}`",
        "```bash",
        metadata["rollback_command"],
        "```",
        "",
        "## 5. Host Day-0 Bootstrap Reference (Native DEB822 `myapt`, Zero `software-properties-common`)",
        "```bash",
        metadata["deb822_bootstrap_cmd"],
        "```",
    ]
    return "\n".join(lines) + "\n"


def generate_release_runbook(
    topology_path: Path, verdict: dict[str, Any]
) -> dict[str, Any]:
    """Generate deterministic operator deploy + rollback runbook if verdict is GO."""
    if verdict.get("verdict") != "GO":
        reasons = verdict.get("blockers") or ["Verdict is not GO"]
        raise RunbookBlockedError(
            f"Release runbook blocked (NO_GO): {'; '.join(map(str, reasons))}"
        )
    topology = load_topology(topology_path)
    app = str(verdict["target_app"])
    digest = str(verdict["image_digest"])
    rollback_raw = verdict.get("rollback_digest")
    rollback = str(rollback_raw) if isinstance(rollback_raw, str) else None
    host = _find_target_host(topology)
    mode = _deploy_trigger_mode(topology)
    backup_target = str(topology["backup"]["target"])

    metadata: dict[str, Any] = {
        "schema_version": "1.0.0",
        "target_app": app,
        "environment": str(topology["environment"]),
        "provider": str(topology["provider"]),
        "target_host": host,
        "trigger_mode": mode,
        "proxy_engine": str(topology["proxy"]["engine"]),
        "image_digest": digest,
        "rollback_digest": rollback,
        "backup_target": backup_target,
        "pre_deploy_backup_cmd": f"restic -r {shlex.quote(backup_target)} snapshots --tag ops-11x --latest 3",
        "deploy_command": _build_deploy_command(mode, host, app, digest),
        "post_deploy_verify_cmd": (
            f"ops-11x verify-deploy --topology {shlex.quote(str(topology_path))} "
            f"--app {shlex.quote(app)} --expected-digest {shlex.quote(digest)} "
            f"--health-url https://{app}.{topology['client']}.internal/health --json"
        ),
        "deb822_bootstrap_cmd": (
            "install -d -m 0755 /etc/apt/keyrings && "
            'curl -fsSL "https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x6CBDF4AC1D98F36A67068B77AF4A89A7FBBEBFF2" '
            "-o /etc/apt/keyrings/sinfallas-stuff.asc && "
            "apt-get update && apt-get install -y --no-install-recommends myapt midocker ops-11x-target-host"
        ),
        "rollback_command": _build_rollback_command(mode, host, app, rollback),
        "live_mutations_executed": 0,
    }
    return {"metadata": metadata, "markdown": _render_markdown(metadata)}


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Generate deterministic ops-11x release runbook.",
        epilog=EXIT_CODES_HELP,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--topology", required=True)
    parser.add_argument(
        "--verdict", required=True, help="Path to ops_deploy_verdict.json"
    )
    parser.add_argument("--format", choices=("json", "markdown"), default="json")
    add_dual_ux_flags(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for deterministic operator runbook generation."""
    args = _build_parser().parse_args(argv)
    try:
        verdict = json.loads(Path(args.verdict).resolve().read_text(encoding="utf-8"))
        bundle = generate_release_runbook(Path(args.topology).resolve(), verdict)
    except (
        TopologyValidationError,
        RunbookBlockedError,
        json.JSONDecodeError,
        OSError,
    ) as exc:
        print(
            json.dumps(
                {
                    "status": "BLOCKED",
                    "diagnostic_code": "OPS-RUNBOOK-001",
                    "error": str(exc),
                    "remediation": "Supply a GO verdict from `ops-11x gate` and valid topology.",
                }
            ),
            file=sys.stderr,
        )
        return 1
    if args.format == "markdown" or args.human:
        print(bundle["markdown"], end="")
    else:
        print(json.dumps(bundle, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
