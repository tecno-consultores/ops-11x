# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-020: Deterministic operator release & N-1 rollback runbook generator (zero live mutation)."""

from __future__ import annotations

import argparse
import json
import re
import shlex
import sys
from pathlib import Path
from typing import Any

from engine._cli_ux import EXIT_CODES_HELP, add_dual_ux_flags
from engine._deploy_crypto import DIGEST_RE
from engine._deploy_sidecars import read_strict_json_file
from engine.inspect_topology import (
    TopologyValidationError,
    is_topology_stateful,
    load_topology,
)

_APP_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
_SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9_.:@\[\]-]{1,253}$")
_DEB822_BOOTSTRAP_CMD = (
    "install -d -m 0755 /etc/apt/keyrings && "
    'curl -fsSL "https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x6CBDF4AC1D98F36A67068B77AF4A89A7FBBEBFF2" '
    "-o /etc/apt/keyrings/sinfallas-stuff.asc && "
    "printf 'Types: deb\\nURIs: https://ppa.launchpadcontent.net/sinfallas/stuff/ubuntu\\n"
    "Suites: noble\\nComponents: main\\nSigned-By: /etc/apt/keyrings/sinfallas-stuff.asc\\n' "
    "> /etc/apt/sources.list.d/sinfallas-stuff.sources && "
    "apt-get update && apt-get install -y --no-install-recommends myapt midocker ops-11x-target-host"
)


class RunbookBlockedError(ValueError):
    """Raised fail-closed when attempting to generate a release runbook for a NO_GO verdict."""


def _find_target_endpoint(topology: dict[str, Any]) -> tuple[str, int]:
    nodes = topology.get("nodes", [])
    chosen = next(
        (n for n in nodes if "target_host" in n.get("roles", [])),
        nodes[0],
    )
    host = str(chosen.get("address") or chosen["name"])
    port = int(chosen.get("ssh_port", 22))
    return host, port


def _deploy_trigger_mode(topology: dict[str, Any]) -> str:
    trigger = topology.get("deploy_trigger")
    if isinstance(trigger, dict) and isinstance(trigger.get("mode"), str):
        return str(trigger["mode"])
    return "ssh_forced_command"


def _ssh_forced_cmd(
    endpoint: tuple[str, int], action: str, app: str, digest: str
) -> str:
    host, port = endpoint
    safe_target = shlex.quote(f"ops-deploy@{host}")
    remote = shlex.quote(f"{action} {app} {digest}")
    return (
        f"ssh -p {port} -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes "
        f"-o BatchMode=yes -o ConnectTimeout=15 {safe_target} {remote}"
    )


def _build_deploy_command(
    mode: str, endpoint: tuple[str, int], app: str, digest: str
) -> str:
    if mode == "ssh_forced_command":
        return _ssh_forced_cmd(endpoint, "deploy", app, digest)
    return (
        f"# Legacy v1.0 manual trigger -> Semaphore API\n"
        f"# Payload: app={app}, image_digest={digest}"
    )


def _build_rollback_command(
    mode: str, endpoint: tuple[str, int], app: str, rollback_digest: str | None
) -> str:
    if rollback_digest is None:
        return f"# Stateless service '{app}': re-run previous verified tag digest if rollback is needed."
    if mode == "ssh_forced_command":
        return _ssh_forced_cmd(endpoint, "rollback", app, rollback_digest)
    return (
        f"# Legacy v1.0 rollback trigger (< 15s container switchover)\n"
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


def _unwrap_gate_envelope(verdict: Any) -> Any:
    if (
        isinstance(verdict, dict)
        and verdict.get("command") == "ops-11x gate"
        and isinstance(verdict.get("result"), dict)
    ):
        return verdict["result"]
    return verdict


def _extract_blockers(verdict: Any) -> list[Any]:
    raw = verdict.get("blockers") if isinstance(verdict, dict) else None
    return raw if isinstance(raw, list) and raw else ["Verdict is not GO"]


def _assert_verdict_go(verdict: Any) -> dict[str, Any]:
    unwrapped = _unwrap_gate_envelope(verdict)
    if isinstance(unwrapped, dict) and unwrapped.get("verdict") == "GO":
        return unwrapped
    reasons = _extract_blockers(unwrapped)
    raise RunbookBlockedError(
        f"Release runbook blocked (NO_GO): {'; '.join(str(r) for r in reasons)}"
    )


def _validate_rollback_digest(rb_raw: Any) -> str | None:
    if rb_raw is None:
        return None
    if not isinstance(rb_raw, str) or not DIGEST_RE.fullmatch(rb_raw):
        raise RunbookBlockedError("Verdict rollback_digest must match sha256:<64-hex>")
    return rb_raw


def _validate_verdict_inputs(
    verdict: Any,
) -> tuple[dict[str, Any], str, str, str | None]:
    go_verdict = _assert_verdict_go(verdict)
    app = str(go_verdict.get("target_app") or "")
    digest = str(go_verdict.get("image_digest") or "")
    if not _APP_SLUG_RE.fullmatch(app) or not DIGEST_RE.fullmatch(digest):
        raise RunbookBlockedError("Verdict target_app or image_digest is invalid")
    return (
        go_verdict,
        app,
        digest,
        _validate_rollback_digest(go_verdict.get("rollback_digest")),
    )


def _check_verdict_scope(go_verdict: dict[str, Any], topology: dict[str, Any]) -> None:
    if (
        "environment" in go_verdict
        and go_verdict["environment"] != topology["environment"]
    ):
        raise RunbookBlockedError(
            f"Verdict environment {go_verdict['environment']!r} mismatches topology {topology['environment']!r}"
        )
    if "provider" in go_verdict and go_verdict["provider"] != topology["provider"]:
        raise RunbookBlockedError(
            f"Verdict provider {go_verdict['provider']!r} mismatches topology {topology['provider']!r}"
        )


def _check_verdict_stateful(
    go_verdict: dict[str, Any], topology: dict[str, Any], rollback: str | None
) -> None:
    if not is_topology_stateful(topology):
        return
    if go_verdict.get("stateful") is False:
        raise RunbookBlockedError(
            "Stateless verdict cannot be replayed against stateful topology"
        )
    if rollback is None:
        raise RunbookBlockedError(
            "Stateful topology requires retained N-1 rollback_digest in verdict"
        )


def _build_post_verify_cmd(
    topology_path: Path, topology: dict[str, Any], app: str, digest: str
) -> str:
    backup_flag = (
        " --backup-evidence /var/lib/ops-11x/backups/last-backup-receipt.json"
        if is_topology_stateful(topology)
        else ""
    )
    return (
        f"ops-11x verify-deploy --topology {shlex.quote(str(topology_path))} "
        f"--app {shlex.quote(app)} --expected-digest {shlex.quote(digest)} "
        f"--observed-file /var/lib/ops-11x/observed-state.json "
        f"--allow-live-ro --health-url https://{app}.{topology['client']}.internal/health"
        f"{backup_flag} --json"
    )


def generate_release_runbook(
    topology_path: Path, verdict: dict[str, Any]
) -> dict[str, Any]:
    """Generate deterministic operator deploy + rollback runbook if verdict is GO."""
    go_verdict, app, digest, rollback = _validate_verdict_inputs(verdict)
    topology = load_topology(topology_path)
    _check_verdict_scope(go_verdict, topology)
    _check_verdict_stateful(go_verdict, topology, rollback)
    endpoint = _find_target_endpoint(topology)
    host = endpoint[0]
    if host.startswith("-") or not _SAFE_HOST_RE.fullmatch(host):
        raise RunbookBlockedError(f"Unsafe target host for SSH runbook: {host!r}")
    mode = _deploy_trigger_mode(topology)
    backup_target = str(topology["backup"]["target"])

    metadata: dict[str, Any] = {
        "schema_version": "1.0.0",
        "target_app": app,
        "environment": str(topology["environment"]),
        "provider": str(topology["provider"]),
        "target_host": host,
        "ssh_port": endpoint[1],
        "trigger_mode": mode,
        "proxy_engine": str(topology["proxy"]["engine"]),
        "image_digest": digest,
        "rollback_digest": rollback,
        "backup_target": backup_target,
        "pre_deploy_backup_cmd": f"restic -r {shlex.quote(backup_target)} snapshots --tag ops-11x --latest 3",
        "deploy_command": _build_deploy_command(mode, endpoint, app, digest),
        "post_deploy_verify_cmd": _build_post_verify_cmd(
            topology_path, topology, app, digest
        ),
        "deb822_bootstrap_cmd": _DEB822_BOOTSTRAP_CMD,
        "rollback_command": _build_rollback_command(mode, endpoint, app, rollback),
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
        _, verdict = read_strict_json_file(Path(args.verdict))
        bundle = generate_release_runbook(Path(args.topology), verdict)
    except (
        TopologyValidationError,
        RunbookBlockedError,
        json.JSONDecodeError,
        ValueError,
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
