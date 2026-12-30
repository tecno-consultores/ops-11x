# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""QA-CLI-DUAL-UX-01 & OPS-AI-TOKEN-ECON-01: Unified `ops-11x` CLI (summary-first, minified --json)."""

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
from engine._deploy_sidecars import read_strict_json_file
from engine._fs_safe import write_regular_nofollow_text
from engine._token_econ import (
    DEFAULT_FINDINGS_LIMIT,
    SummaryPage,
    dumps_compact,
    ensure_no_color,
    summarize_sarif,
    write_sarif_cache,
)
from engine._topology_schema import TopologyValidationError
from engine.analyze_plan import PlanAnalysisError, analyze_plan
from engine.audit_drift import DriftAuditError, DriftOptions, audit_drift
from engine.audit_hardening import _resolve_contained_output, audit_workspace
from engine.bootstrap_ops import BootstrapError, BootstrapOptions, bootstrap_workspace
from engine.deploy_gate import (
    DeployGateRequest,
    evaluate_deploy_gate,
    read_secret_key_file,
)
from engine.dr_restore import DrVerifyOptions, verify_dr_restore
from engine.inspect_topology import inspect_workspace_topology
from engine.runbook_gen import RunbookBlockedError, generate_release_runbook
from engine.verify_deploy import (
    VerifyDeployError,
    VerifyDeployOptions,
    verify_deployment,
)

_CLI_EXAMPLES = (
    "Examples:\n"
    "  ops-11x inspect --workspace tests/lab/nominal\n"
    "  ops-11x audit --workspace tests/lab/nominal --json\n"
    "  ops-11x audit --workspace tests/lab/degraded --limit 15 --offset 0 --json\n"
    "  ops-11x gate --topology client-topology.yaml --target-app hub \\\n"
    "    --image-digest sha256:<64-hex> --rollback-digest sha256:<64-hex> --json\n"
    "  ops-11x version --json\n\n" + EXIT_CODES_HELP
)


def _add_global_json_flag(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Emit compact minified JSON envelope for AI agents.",
    )


def _add_summary_pagination_flags(parser: argparse.ArgumentParser) -> None:
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--summary",
        action="store_true",
        default=True,
        help="Emit compact summary-first payload (default, OPS-AI-TOKEN-ECON-01).",
    )
    mode.add_argument(
        "--full",
        action="store_true",
        default=False,
        help="Emit full SARIF/detail payload instead of summary.",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=DEFAULT_FINDINGS_LIMIT,
        help=f"Max findings returned in summary mode (default {DEFAULT_FINDINGS_LIMIT}, max 50).",
    )
    parser.add_argument(
        "--offset",
        type=int,
        default=0,
        help="Findings pagination offset in summary mode (default 0).",
    )


def _register_core_subcommands(sub: Any) -> None:
    p_ins = sub.add_parser(
        "inspect", help="Inspect client-topology and contracts (RO)."
    )
    p_ins.add_argument("--workspace", required=True)
    p_ins.add_argument("--topology", default=None)
    _add_global_json_flag(p_ins)

    p_aud = sub.add_parser(
        "audit", help="Offline hardening audit (summary-first SARIF)."
    )
    p_aud.add_argument("--workspace", required=True)
    p_aud.add_argument("--external-sarif", action="append", default=[])
    p_aud.add_argument(
        "--output",
        default=None,
        help="Optional workspace-confined output SARIF file path.",
    )
    _add_summary_pagination_flags(p_aud)
    _add_global_json_flag(p_aud)

    p_gate = sub.add_parser(
        "gate", help="Evaluate offline deployment gate -> GO/NO_GO."
    )
    p_gate.add_argument("--topology", required=True)
    p_gate.add_argument("--target-app", required=True)
    p_gate.add_argument("--image-digest", required=True)
    p_gate.add_argument("--rollback-digest", default=None)
    p_gate.add_argument("--attestation", default=None)
    p_gate.add_argument("--fleet-lock", default=None)
    p_gate.add_argument("--hmac-key-file", default=None)
    p_gate.add_argument("--fleet-hmac-key-file", default=None)
    p_gate.add_argument("--backup-verified", action="store_true")
    p_gate.add_argument("--dr-receipt", default=None)
    _add_global_json_flag(p_gate)

    p_rb = sub.add_parser("runbook", help="Generate operator deploy/rollback runbook.")
    p_rb.add_argument("--topology", required=True)
    p_rb.add_argument("--verdict", required=True)
    _add_global_json_flag(p_rb)


def _register_ops_subcommands(sub: Any) -> None:
    p_boot = sub.add_parser(
        "bootstrap", help="Hydrate starter ops-11x blueprints (dry-run)."
    )
    p_boot.add_argument("--target", required=True)
    p_boot.add_argument("--client", required=True)
    p_boot.add_argument("--provider", default="ssh_existing")
    p_boot.add_argument("--profile", default="gitlab_registry")
    p_boot.add_argument(
        "--forge", choices=("gitlab_ci", "github_actions"), default="gitlab_ci"
    )
    p_boot.add_argument(
        "--ci-mode", choices=("standalone", "include"), default="standalone"
    )
    p_boot.add_argument("--apply", action="store_true")
    p_boot.add_argument("--write-examples", action="store_true")
    _add_global_json_flag(p_boot)

    p_vd = sub.add_parser(
        "verify-deploy", help="Verify live/observed post-deploy health & backups (RO)."
    )
    p_vd.add_argument("--topology", required=True)
    p_vd.add_argument("--app", required=True)
    p_vd.add_argument("--expected-digest", required=True)
    p_vd.add_argument("--health-url", default=None)
    p_vd.add_argument("--observed-file", default=None)
    p_vd.add_argument("--backup-evidence", default=None)
    p_vd.add_argument("--markdown-out", default=None)
    p_vd.add_argument("--allow-live-ro", action="store_true")
    p_vd.add_argument("--timeout", type=float, default=5.0)
    _add_global_json_flag(p_vd)

    p_br = sub.add_parser("blast-radius", help="Classify OpenTofu/Compose/Squawk plan.")
    p_br.add_argument("--plan", required=True)
    p_br.add_argument("--backup-override-verified", action="store_true")
    _add_global_json_flag(p_br)

    p_dr = sub.add_parser("dr-verify", help="Verify DR backup restore report offline.")
    p_dr.add_argument("--topology", required=True)
    p_dr.add_argument("--report", default=None)
    p_dr.add_argument("--max-age-hours", type=int, default=168)
    p_dr.add_argument("--max-rto-seconds", type=float, default=300.0)
    p_dr.add_argument("--allow-stateless-na", action="store_true")
    _add_global_json_flag(p_dr)

    p_drift = sub.add_parser("drift", help="Audit declared topology vs observed state.")
    p_drift.add_argument("--topology", required=True)
    p_drift.add_argument("--observed-state", default=None)
    p_drift.add_argument("--target-url", default=None)
    p_drift.add_argument("--allow-live-ro", action="store_true")
    p_drift.add_argument("--timeout", type=float, default=5.0)
    _add_summary_pagination_flags(p_drift)
    _add_global_json_flag(p_drift)

    p_ver = sub.add_parser(
        "version", help="Print ops-11x version and constitutional laws."
    )
    _add_global_json_flag(p_ver)


def _build_parser() -> DualUxArgumentParser:
    parser = DualUxArgumentParser(
        prog="ops-11x",
        description="ops-11x sovereign infrastructure & secure delivery CLI (RO/plan/gate).",
        epilog=_CLI_EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--json",
        action="store_true",
        default=False,
        help="Emit compact minified JSON envelope for AI agents.",
    )
    sub = parser.add_subparsers(dest="subcommand")
    _register_core_subcommands(sub)
    _register_ops_subcommands(sub)
    return parser


def _run_inspect(args: argparse.Namespace) -> dict[str, Any]:
    topo = Path(args.topology) if args.topology else None
    data = inspect_workspace_topology(Path(args.workspace).resolve(), topo)
    return build_envelope(
        "ops-11x inspect", CliOutcome("PASS", EXIT_PASS, "OPS-TOPO-000"), data
    )


def _first_blocking_rule(sarif: dict[str, Any]) -> str:
    for res in sarif["runs"][0]["results"]:
        if res.get("level") in ("error", "warning"):
            return str(res.get("ruleId") or "OPS-SEC-001")
    return ""


def _sarif_result_payload(
    sarif: dict[str, Any], args: argparse.Namespace, cache_target: tuple[Path, str]
) -> dict[str, Any]:
    if getattr(args, "full", False):
        return sarif
    workspace, filename = cache_target
    report_path = write_sarif_cache(workspace, filename, sarif)
    page = SummaryPage(
        limit=int(getattr(args, "limit", DEFAULT_FINDINGS_LIMIT)),
        offset=int(getattr(args, "offset", 0)),
        report_path=report_path,
    )
    return summarize_sarif(sarif, page)


def _audit_result_payload(
    sarif: dict[str, Any],
    args: argparse.Namespace,
    workspace: Path,
    out_path: Path | None,
) -> dict[str, Any]:
    if out_path is not None:
        rendered = json.dumps(sarif, indent=2, sort_keys=True) + "\n"
        write_regular_nofollow_text(out_path, rendered, mode=0o600)
    if getattr(args, "full", False):
        return sarif
    report_path = (
        str(out_path)
        if out_path is not None
        else write_sarif_cache(workspace, "ops-11x-hardening.sarif", sarif)
    )
    page = SummaryPage(
        limit=int(getattr(args, "limit", DEFAULT_FINDINGS_LIMIT)),
        offset=int(getattr(args, "offset", 0)),
        report_path=report_path,
    )
    return summarize_sarif(sarif, page)


def _run_audit(args: argparse.Namespace) -> dict[str, Any]:
    workspace = Path(args.workspace).resolve()
    raw_out = getattr(args, "output", None)
    out_path = _resolve_contained_output(workspace, raw_out) if raw_out else None
    exts = [Path(p) for p in args.external_sarif]
    sarif = audit_workspace(workspace, exts, confine_external=True)
    fail_rule = _first_blocking_rule(sarif)
    outcome = outcome_for(
        not fail_rule,
        "OPS-AUDIT-000",
        (
            EXIT_FAIL,
            fail_rule,
            "Remediate findings in report_path and re-run `ops-11x audit`.",
        ),
    )
    payload = _audit_result_payload(sarif, args, workspace, out_path)
    return build_envelope("ops-11x audit", outcome, payload)


def _opt_path(raw: str | None) -> Path | None:
    return Path(raw) if raw else None


def _run_gate(args: argparse.Namespace) -> dict[str, Any]:
    req = DeployGateRequest(
        topology_path=Path(args.topology),
        target_app=args.target_app,
        image_digest=args.image_digest,
        rollback_digest=args.rollback_digest,
        attestation_path=_opt_path(args.attestation),
        fleet_lock_path=_opt_path(args.fleet_lock),
        backup_verified=bool(args.backup_verified),
        dr_receipt_path=_opt_path(args.dr_receipt),
        hmac_key=read_secret_key_file(args.hmac_key_file),
        fleet_hmac_key=read_secret_key_file(args.fleet_hmac_key_file),
    )
    verdict = evaluate_deploy_gate(req)
    outcome = outcome_for(
        verdict["verdict"] == "GO",
        "OPS-GATE-000",
        (EXIT_FAIL, "OPS-DEPLOY-GATE-01", "Resolve every blocker before deployment."),
    )
    return build_envelope("ops-11x gate", outcome, verdict)


def _run_runbook(args: argparse.Namespace) -> dict[str, Any]:
    _, verdict = read_strict_json_file(Path(args.verdict))
    bundle = generate_release_runbook(Path(args.topology), verdict)
    return build_envelope(
        "ops-11x runbook", CliOutcome("PASS", EXIT_PASS, "OPS-RUNBOOK-000"), bundle
    )


def _run_bootstrap(args: argparse.Namespace) -> dict[str, Any]:
    opts = BootstrapOptions(
        client=args.client,
        provider=args.provider,
        profile=args.profile,
        forge=args.forge,
        ci_mode=args.ci_mode,
        dry_run=not args.apply,
        write_examples_on_conflict=args.write_examples,
    )
    out = bootstrap_workspace(Path(args.target), opts)
    rem = "" if args.apply else "Re-run with `--apply` to create missing starter files."
    return build_envelope(
        "ops-11x bootstrap", CliOutcome("PASS", EXIT_PASS, "OPS-BOOT-000", rem), out
    )


def _run_verify_deploy(args: argparse.Namespace) -> dict[str, Any]:
    opts = VerifyDeployOptions(
        topology_path=Path(args.topology),
        app=args.app,
        expected_digest=args.expected_digest,
        health_url=args.health_url,
        observed_file=Path(args.observed_file) if args.observed_file else None,
        backup_evidence_file=(
            Path(args.backup_evidence) if args.backup_evidence else None
        ),
        markdown_out=Path(args.markdown_out) if args.markdown_out else None,
        allow_live_ro=bool(args.allow_live_ro),
        timeout_seconds=float(args.timeout),
    )
    out = verify_deployment(opts)
    outcome = outcome_for(
        out["verdict"] == "PASS",
        "OPS-VERIFY-000",
        (
            EXIT_FAIL,
            "OPS-VERIFY-FAIL",
            "Resolve post-deploy blockers before closing ticket.",
        ),
    )
    return build_envelope("ops-11x verify-deploy", outcome, out)


def _run_blast_radius(args: argparse.Namespace) -> dict[str, Any]:
    out = analyze_plan(
        Path(args.plan), backup_override_verified=args.backup_override_verified
    )
    blocked = bool(out["blocked"])
    rem = (
        "Verify encrypted Restic backup + logical dump and pass `--backup-override-verified`."
        if blocked
        else ""
    )
    outcome = outcome_for(
        not blocked, "OPS-BLAST-000", (EXIT_FAIL, "OPS-BLAST-001", rem)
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
    topo_path = Path(args.topology)
    opts = DriftOptions(
        observed_state_path=Path(args.observed_state) if args.observed_state else None,
        target_url=args.target_url,
        allow_live_ro=args.allow_live_ro,
        timeout_seconds=args.timeout,
    )
    sarif = audit_drift(topo_path, opts)
    outcome = outcome_for(
        not sarif["runs"][0]["results"],
        "OPS-DRIFT-000",
        (
            EXIT_FAIL,
            "OPS-DRIFT-001",
            "Reconcile drift via target-host .deb config or proxy routes.",
        ),
    )
    payload = _sarif_result_payload(
        sarif, args, (topo_path.resolve().parent, "ops-11x-drift.sarif")
    )
    return build_envelope("ops-11x drift", outcome, payload)


def _run_version(_args: argparse.Namespace) -> dict[str, Any]:
    return build_envelope(
        "ops-11x version",
        CliOutcome("PASS", EXIT_PASS, "OPS-VER-000"),
        {
            "name": "ops-11x",
            "version": engine.__version__,
            "mcp_tools_ceiling": 9,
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
    "verify-deploy": _run_verify_deploy,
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
    ensure_no_color(json_mode=as_json)
    stream = sys.stderr if envelope["status"] == "ERROR" else sys.stdout
    if as_json:
        print(dumps_compact(envelope), file=stream)
    else:
        print(render_human_envelope(envelope), end="", file=stream)
    return int(envelope["exit_code"])


def main(argv: list[str] | None = None) -> int:
    """Unified Human + AI-Agent entrypoint for ops-11x (summary-first, 0 ANSI, 0 tracebacks)."""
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
        VerifyDeployError,
        json.JSONDecodeError,
        OSError,
        ValueError,
    ) as exc:
        envelope = _error_envelope(args.subcommand, exc)
    return _emit_envelope(envelope, bool(getattr(args, "json", False)))


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
