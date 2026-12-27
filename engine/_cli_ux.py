# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""QA-CLI-DUAL-UX-01 & OPS-AI-TOKEN-ECON-01: Shared Dual UX + Token Economy helpers (pure stdlib)."""

from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass
from typing import Any

from engine._token_econ import dumps_compact, ensure_no_color, strip_ansi

EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_CLI_ERROR = 2
EXIT_NOT_APPLICABLE = 20

EXIT_CODES_HELP = (
    "Exit codes (QA-CLI-DUAL-UX-01 / OPS-AI-TOKEN-ECON-01):\n"
    "  0   PASS (verified / clean / accepted)\n"
    "  1   FAIL (policy blocker, NO_GO, or hardening findings)\n"
    "  2   CLI / usage / malformed input error (OPS-CLI-001)\n"
    "  20  NOT_APPLICABLE (optional target/profile not applicable)\n"
)


@dataclass(frozen=True)
class CliOutcome:
    """Bounded 4-field outcome descriptor for deterministic Dual UX envelopes."""

    status: str
    exit_code: int
    diagnostic_code: str
    remediation: str = ""


def outcome_for(
    passed: bool, pass_code: str, fail_spec: tuple[int, str, str]
) -> CliOutcome:
    """Build PASS or FAIL CliOutcome without inline branching."""
    if passed:
        return CliOutcome("PASS", EXIT_PASS, pass_code)
    exit_code, diag_code, remediation = fail_spec
    return CliOutcome("FAIL", exit_code, diag_code, remediation)


class DualUxArgumentParser(argparse.ArgumentParser):
    """ArgumentParser emitting compact JSON errors when --json is requested (0 ANSI)."""

    _last_argv: list[str] | None = None

    def parse_args(self, args: Any = None, namespace: Any = None) -> Any:
        self._last_argv = list(args) if args is not None else None
        return super().parse_args(args, namespace)

    def error(self, message: str) -> Any:
        remediation = (
            f"Run `{self.prog} --help` to inspect required flags and examples."
        )
        active_argv = self._last_argv if self._last_argv is not None else sys.argv
        if "--json" in active_argv:
            ensure_no_color(json_mode=True)
            payload = build_envelope(
                self.prog,
                CliOutcome("ERROR", EXIT_CLI_ERROR, "OPS-CLI-001", remediation),
                {"error": message},
            )
            print(dumps_compact(payload), file=sys.stderr)
            raise SystemExit(EXIT_CLI_ERROR)
        ensure_no_color(json_mode=False)
        print(
            strip_ansi(
                f"[ERROR] {self.prog} (OPS-CLI-001): {message}\nRemediation: {remediation}"
            ),
            file=sys.stderr,
        )
        raise SystemExit(EXIT_CLI_ERROR)


def build_envelope(command: str, outcome: CliOutcome, result: Any) -> dict[str, Any]:
    """Build compact machine-readable JSON envelope for AI agents (omits empty remediation)."""
    env: dict[str, Any] = {
        "schema_version": "1.0.0",
        "command": command,
        "status": outcome.status,
        "exit_code": outcome.exit_code,
        "diagnostic_code": outcome.diagnostic_code,
        "result": result,
    }
    if outcome.remediation:
        env["remediation"] = outcome.remediation
    return env


def _truncation_note(result: dict[str, Any]) -> list[str]:
    if not result.get("truncated"):
        return []
    rem = result.get("remaining", 0)
    rpath = result.get("report_path", ".agents/.cache/sarif/")
    return [f"  ... (+{rem} more; full report: {rpath})"]


def _format_finding_lines(result: dict[str, Any]) -> list[str]:
    findings = result.get("findings")
    if not isinstance(findings, list):
        return []
    lines = [
        f"  - {f['location']} [{f['rule_id']}] {f['remediation']}"
        for f in findings
        if isinstance(f, dict)
    ]
    return [*lines, *_truncation_note(result)] if lines else []


def render_human_envelope(envelope: dict[str, Any]) -> str:
    """Render Pass-Quiet (1-2 lines) or Fail-Verbose (top findings + remediation, 0 ANSI)."""
    lines = [
        f"[{envelope['status']}] {envelope['command']} ({envelope['diagnostic_code']})"
    ]
    res = envelope.get("result")
    summary = _summarize_result(res)
    if summary:
        lines.append(f"Summary: {summary}")
    if isinstance(res, dict):
        lines.extend(_format_finding_lines(res))
    remediation = str(envelope.get("remediation") or "").strip()
    if remediation:
        lines.append(f"Remediation: {remediation}")
    return strip_ansi("\n".join(lines) + "\n")


def _summarize_sarif(result: dict[str, Any]) -> str:
    runs = result.get("runs")
    if isinstance(runs, list) and runs and isinstance(runs[0], dict):
        count = len(runs[0].get("results") or [])
        return f"SARIF 2.1.0 audit produced {count} finding(s)"
    return ""


def _summarize_named_field(result: dict[str, Any]) -> str:
    for key in ("verdict", "risk_level", "client", "error", "version"):
        if key in result:
            return f"{key}={result[key]}"
    return f"{len(result)} field(s) returned"


def _summarize_dict(result: dict[str, Any]) -> str:
    if "runs" in result:
        return _summarize_sarif(result)
    if "total" in result and "blocking" in result:
        return f"findings={result['total']} blocking={result['blocking']}"
    return _summarize_named_field(result)


def _summarize_result(result: Any) -> str:
    if isinstance(result, dict):
        return _summarize_dict(result)
    return str(result) if result is not None else ""


def add_dual_ux_flags(parser: argparse.ArgumentParser) -> None:
    """Attach idempotent --json and human-readable --human flags to a validator CLI."""
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--json",
        action="store_true",
        help="Emit compact minified JSON for AI agents (default for module CLIs).",
    )
    group.add_argument(
        "--human",
        action="store_true",
        help="Emit concise human summary (Pass-Quiet / Fail-Verbose, 0 ANSI).",
    )


def emit_dual_output(
    *,
    human_mode: bool,
    envelope: dict[str, Any],
    raw_payload: Any,
    stream: Any = None,
) -> None:
    """Write either human summary or compact minified JSON to target stream."""
    ensure_no_color(json_mode=not human_mode)
    target = stream if stream is not None else sys.stdout
    if human_mode:
        print(render_human_envelope(envelope), end="", file=target)
    else:
        print(dumps_compact(raw_payload), file=target)
