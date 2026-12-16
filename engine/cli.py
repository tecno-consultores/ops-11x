# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""QA-CLI-DUAL-UX-01: Unified `ops-11x` CLI (Human-friendly default + deterministic `--json` for AI agents)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import engine
from engine._cli_ux import (
    EXIT_CLI_ERROR,
    EXIT_CODES_HELP,
    EXIT_FAIL,
    EXIT_NOT_APPLICABLE,
    EXIT_PASS,
    CliOutcome,
    DualUxArgumentParser,
    build_envelope,
    outcome_for,
    render_human_envelope,
)
from engine._topology_schema import TopologyValidationError
from engine.analyze_plan import PlanAnalysisError, analyze_plan
from engine.audit_drift import DriftAuditError, DriftOptions, audit_drift
from engine.audit_hardening import audit_workspace
from engine.bootstrap_ops import BootstrapError, BootstrapOptions, bootstrap_workspace
from engine.deploy_gate import DeployGateRequest, evaluate_deploy_gate
from engine.dr_restore import DrVerifyOptions, verify_dr_restore
from engine.inspect_topology import inspect_workspace_topology
from engine.runbook_gen import RunbookBlockedError, generate_release_runbook

_CLI_EXAMPLES = (
    "Examples:\n"
    "  ops-11x inspect --workspace tests/lab/nominal\n"
    "  ops-11x audit --workspace tests/lab/nominal --json\n"
    "  ops-11x gate --topology client-topology.yaml --target-app hub \\\n"
    "    --image-digest sha256:<64-hex> --rollback-digest sha256:<64-hex> --json\n"
    "  ops-11x blast-radius --plan tfplan.json --json\n"
    "  ops-11x dr-verify --topology client-topology.yaml --report dr_restore_report.json\n"
    "  ops-11x version --json\n\n" + EXIT_CODES_HELP
)


def _add_global_json_flag(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Emit deterministic JSON envelope for AI agents (non-interactive).",
    )


def _register_core_subcommands(sub: Any) -> None:
    p_ins = sub.add_parser(
        "inspect", help="Inspect client-topology and QA-11X contracts (RO)."
    )
    p_ins.add_argument(
        "--workspace", required=True, help="Target infrastructure workspace path."
    )
    p_ins.add_argument(
        "--topology", default=None, help="Optional explicit topology file path."
    )
    _add_global_json_flag(p_ins)

    p_aud = sub.add_parser(
        "audit", help="Run offline hardening audit -> SARIF 2.1.0 (SEC-06)."
    )
    p_aud.add_argument(
        "--workspace", required=True, help="Workspace directory to audit."
    )
    p_aud.add_argument(
        "--external-sarif",
        action="append",
        default=[],
        help="Optional external SARIF.",
    )
    _add_global_json_flag(p_aud)

    p_gate = sub.add_parser(
        "gate", help="Evaluate offline deployment gate -> GO/NO_GO verdict."
    )
    p_gate.add_argument("--topology", required=True)
    p_gate.add_argument("--target-app", required=True)
    p_gate.add_argument("--image-digest", required=True)
    p_gate.add_argument("--rollback-digest", default=None)
    p_gate.add_argument("--attestation", default=None)
    p_gate.add_argument("--fleet-lock", default=None)
    p_gate.add_argument("--backup-unverified", action="store_true")
    _add_global_json_flag(p_gate)

    p_rb = sub.add_parser(
        "runbook", help="Generate deterministic operator deploy/rollback runbook."
    )
    p_rb.add_argument("--topology", required=True)
    p_rb.add_argument("--verdict", required=True)
    _add_global_json_flag(p_rb)


def _register_ops_subcommands(sub: Any) -> None:
    p_boot = sub.add_parser(
        "bootstrap", help="Hydrate starter ops-11x blueprints (dry-run default)."
    )
    p_boot.add_argument("--target", required=True)
    p_boot.add_argument("--client", required=True)
    p_boot.add_argument("--provider", default="ssh_existing")
    p_boot.add_argument("--profile", default="gitlab_registry")
    p_boot.add_argument("--apply", action="store_true")
    p_boot.add_argument("--write-examples", action="store_true")
    _add_global_json_flag(p_boot)

    p_br = sub.add_parser(
        "blast-radius", help="Classify OpenTofu/Ansible/Compose/Squawk plan risk."
    )
    p_br.add_argument("--plan", required=True)
    p_br.add_argument("--backup-override-verified", action="store_true")
    _add_global_json_flag(p_br)

    p_dr = sub.add_parser(
        "dr-verify", help="Verify DR backup restore report against SLA offline."
    )
    p_dr.add_argument("--topology", required=True)
    p_dr.add_argument("--report", default=None)
    p_dr.add_argument("--max-age-hours", type=int, default=168)
    p_dr.add_argument("--max-rto-seconds", type=float, default=300.0)
    p_dr.add_argument("--allow-stateless-na", action="store_true")
    _add_global_json_flag(p_dr)

    p_drift = sub.add_parser(
        "drift", help="Audit declared topology vs observed state -> SARIF 2.1.0."
    )
    p_drift.add_argument("--topology", required=True)
    p_drift.add_argument("--observed-state", default=None)
    p_drift.add_argument("--target-url", default=None)
    p_drift.add_argument("--allow-live-ro", action="store_true")
    p_drift.add_argument("--timeout", type=float, default=5.0)
    _add_global_json_flag(p_drift)

    p_ver = sub.add_parser(
        "version", help="Print ops-11x version and constitutional laws."
    )
    _add_global_json_flag(p_ver)


def _build_parser() -> DualUxArgumentParser:
    parser = DualUxArgumentParser(
        prog="ops-11x",
        description="ops-11x sovereign infrastructure & secure delivery CLI (read-only/plan/gate).",
        epilog=_CLI_EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--json",
        action="store_true",
        default=False,
        help="Emit deterministic JSON envelope for AI agents (non-interactive).",
    )
    sub = parser.add_subparsers(dest="subcommand")
    _register_core_subcommands(sub)
    _register_ops_subcommands(sub)
    return parser


def _run_inspect(args: argparse.Namespace) -> dict[str, Any]:
    topo = Path(args.topology).resolve() if args.topology else None
    data = inspect_workspace_topology(Path(args.workspace).resolve(), topo)
    return build_envelope(
        "ops-11x inspect", CliOutcome("PASS", EXIT_PASS, "OPS-TOPO-000"), data
    )


def _first_blocking_rule(sarif: dict[str, Any]) -> str:
    for res in sarif["runs"][0]["results"]:
        if res.get("level") in ("error", "warning"):
            return str(res.get("ruleId") or "OPS-SEC-001")
    return ""


def _run_audit(args: argparse.Namespace) -> dict[str, Any]:
    exts = [Path(p).resolve() for p in args.external_sarif]
    sarif = audit_workspace(Path(args.workspace).resolve(), exts)
    fail_rule = _first_blocking_rule(sarif)
    outcome = outcome_for(
        not fail_rule,
        "OPS-AUDIT-000",
        (
            EXIT_FAIL,
            fail_rule,
            "Remediate all error/warning SARIF findings and re-run `ops-11x audit`.",
        ),
    )
    return build_envelope("ops-11x audit", outcome, sarif)


def _opt_resolved(raw: str | None) -> Path | None:
    return Path(raw).resolve() if raw else None


def _run_gate(args: argparse.Namespace) -> dict[str, Any]:
    req = DeployGateRequest(
        topology_path=Path(args.topology).resolve(),
        target_app=args.target_app,
        image_digest=args.image_digest,
        rollback_digest=args.rollback_digest,
        attestation_path=_opt_resolved(args.attestation),
        fleet_lock_path=_opt_resolved(args.fleet_lock),
        backup_verified=not args.backup_unverified,
    )
    verdict = evaluate_deploy_gate(req)
    outcome = outcome_for(
        verdict["verdict"] == "GO",
        "OPS-GATE-000",
        (
            EXIT_FAIL,
            "OPS-DEPLOY-GATE-01",
            "Resolve every blocker listed in `result.blockers` before deployment.",
        ),
    )
    return build_envelope("ops-11x gate", outcome, verdict)


def _run_runbook(args: argparse.Namespace) -> dict[str, Any]:
    verdict = json.loads(Path(args.verdict).resolve().read_text(encoding="utf-8"))
    bundle = generate_release_runbook(Path(args.topology).resolve(), verdict)
    return build_envelope(
        "ops-11x runbook", CliOutcome("PASS", EXIT_PASS, "OPS-RUNBOOK-000"), bundle
    )


def _run_bootstrap(args: argparse.Namespace) -> dict[str, Any]:
    opts = BootstrapOptions(
        client=args.client,
        provider=args.provider,
        profile=args.profile,
        dry_run=not args.apply,
        write_examples_on_conflict=args.write_examples,
    )
    out = bootstrap_workspace(Path(args.target), opts)
    rem = "" if args.apply else "Re-run with `--apply` to create missing starter files."
    return build_envelope(
        "ops-11x bootstrap", CliOutcome("PASS", EXIT_PASS, "OPS-BOOT-000", rem), out
    )


def _run_blast_radius(args: argparse.Namespace) -> dict[str, Any]:
    out = analyze_plan(
        Path(args.plan), backup_override_verified=args.backup_override_verified
    )
    blocked = bool(out["blocked"])
    rem = (
        "Verify encrypted Restic backup + logical dump and re-run with `--backup-override-verified`."
        if blocked
        else ""
    )
    outcome = CliOutcome(
        "FAIL" if blocked else "PASS",
        EXIT_FAIL if blocked else EXIT_PASS,
        "OPS-BLAST-001" if blocked else "OPS-BLAST-000",
        rem,
    )
    return build_envelope("ops-11x blast-radius", outcome, out)


def _check_stateless_na(
    args: argparse.Namespace, topo_path: Path
) -> dict[str, Any] | None:
    if not (args.allow_stateless_na and args.report is None):
        return None
    info = inspect_workspace_topology(topo_path.parent, topo_path)
    if info["stateful"]:
        return None
    outcome = CliOutcome(
        "NOT_APPLICABLE",
        EXIT_NOT_APPLICABLE,
        "OPS-DR-NA-001",
        "Topology is stateless; stateful PG17 DR drill is optional.",
    )
    return build_envelope(
        "ops-11x dr-verify", outcome, {"client": info["client"], "stateful": False}
    )


def _run_dr_verify(args: argparse.Namespace) -> dict[str, Any]:
    topo_path = Path(args.topology)
    na_env = _check_stateless_na(args, topo_path)
    if na_env is not None:
        return na_env
    opts = DrVerifyOptions(
        report_path=Path(args.report) if args.report else None,
        max_age_hours=args.max_age_hours,
        max_rto_seconds=args.max_rto_seconds,
    )
    out = verify_dr_restore(topo_path, opts)
    outcome = outcome_for(
        out["verdict"] == "VERIFIED",
        "OPS-DR-000",
        (
            EXIT_FAIL,
            "OPS-DR-001",
            f"Run `{out['operator_drill_command']}` and re-verify.",
        ),
    )
    return build_envelope("ops-11x dr-verify", outcome, out)


def _run_drift(args: argparse.Namespace) -> dict[str, Any]:
    opts = DriftOptions(
        observed_state_path=Path(args.observed_state) if args.observed_state else None,
        target_url=args.target_url,
        allow_live_ro=args.allow_live_ro,
        timeout_seconds=args.timeout,
    )
    sarif = audit_drift(Path(args.topology), opts)
    outcome = outcome_for(
        not sarif["runs"][0]["results"],
        "OPS-DRIFT-000",
        (
            EXIT_FAIL,
            "OPS-DRIFT-001",
            "Reconcile drift via Semaphore/Ansible or TLS proxy config.",
        ),
    )
    return build_envelope("ops-11x drift", outcome, sarif)


def _run_version(_args: argparse.Namespace) -> dict[str, Any]:
    return build_envelope(
        "ops-11x version",
        CliOutcome("PASS", EXIT_PASS, "OPS-VER-000"),
        {
            "name": "ops-11x",
            "version": engine.__version__,
            "mcp_tools_ceiling": 8,
            "constitutional_laws": [
                "OPS-RULE-ZERO",
                "OPS-DEPLOY-GATE-01",
                "OPS-BACKUP-BEFORE-MUTATE-01",
                "OPS-ZERO-CLEARTEXT-SECRETS-01",
                "OPS-ZERO-EXPOSURE-01",
            ],
        },
    )


_DISPATCH: dict[str, Any] = {
    "inspect": _run_inspect,
    "audit": _run_audit,
    "gate": _run_gate,
    "runbook": _run_runbook,
    "bootstrap": _run_bootstrap,
    "blast-radius": _run_blast_radius,
    "dr-verify": _run_dr_verify,
    "drift": _run_drift,
    "version": _run_version,
}


def _error_envelope(subcmd: str, exc: Exception) -> dict[str, Any]:
    return build_envelope(
        f"ops-11x {subcmd}",
        CliOutcome(
            "ERROR",
            EXIT_CLI_ERROR,
            "OPS-CLI-001",
            f"Check file paths/syntax and run `ops-11x {subcmd} --help`.",
        ),
        {"error": str(exc)},
    )


def _emit_envelope(envelope: dict[str, Any], as_json: bool) -> int:
    stream = sys.stderr if envelope["status"] == "ERROR" else sys.stdout
    if as_json:
        print(json.dumps(envelope, indent=2, sort_keys=True), file=stream)
    else:
        print(render_human_envelope(envelope), end="", file=stream)
    return int(envelope["exit_code"])


def main(argv: list[str] | None = None) -> int:
    """Unified Human + AI-Agent entrypoint for ops-11x (non-interactive, 0 raw tracebacks)."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    if not args.subcommand:
        parser.print_help()
        return EXIT_PASS
    handler = _DISPATCH[args.subcommand]
    try:
        envelope = handler(args)
    except (
        TopologyValidationError,
        RunbookBlockedError,
        BootstrapError,
        PlanAnalysisError,
        DriftAuditError,
        json.JSONDecodeError,
        OSError,
        ValueError,
    ) as exc:
        envelope = _error_envelope(args.subcommand, exc)
    return _emit_envelope(envelope, bool(getattr(args, "json", False)))


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
