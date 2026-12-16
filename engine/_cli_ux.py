# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""QA-CLI-DUAL-UX-01: Shared Human + AI-Agent Dual UX helpers for ops-11x CLIs (pure stdlib)."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from typing import Any

EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_CLI_ERROR = 2
EXIT_NOT_APPLICABLE = 20

EXIT_CODES_HELP = (
    "Exit codes (QA-CLI-DUAL-UX-01):\n"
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
    """ArgumentParser emitting deterministic JSON errors when --json is requested."""

    def error(self, message: str) -> Any:
        remediation = (
            f"Run `{self.prog} --help` to inspect required flags and examples."
        )
        if "--json" in sys.argv:
            payload = build_envelope(
                self.prog,
                CliOutcome("ERROR", EXIT_CLI_ERROR, "OPS-CLI-001", remediation),
                {"error": message},
            )
            print(json.dumps(payload, indent=2, sort_keys=True), file=sys.stderr)
            raise SystemExit(EXIT_CLI_ERROR)
        print(
            f"[ERROR] {self.prog} (OPS-CLI-001): {message}\nRemediation: {remediation}",
            file=sys.stderr,
        )
        raise SystemExit(EXIT_CLI_ERROR)


def build_envelope(command: str, outcome: CliOutcome, result: Any) -> dict[str, Any]:
    """Build deterministic machine-readable JSON envelope for AI agents."""
    return {
        "schema_version": "1.0.0",
        "command": command,
        "status": outcome.status,
        "exit_code": outcome.exit_code,
        "diagnostic_code": outcome.diagnostic_code,
        "remediation": outcome.remediation,
        "result": result,
    }


def render_human_envelope(envelope: dict[str, Any]) -> str:
    """Render concise human-readable summary with stable diagnostic code and remediation."""
    lines = [
        f"[{envelope['status']}] {envelope['command']} ({envelope['diagnostic_code']})"
    ]
    summary = _summarize_result(envelope.get("result"))
    if summary:
        lines.append(f"Summary: {summary}")
    remediation = str(envelope.get("remediation") or "").strip()
    if remediation:
        lines.append(f"Remediation: {remediation}")
    return "\n".join(lines) + "\n"


def _summarize_sarif(result: dict[str, Any]) -> str:
    runs = result.get("runs")
    if isinstance(runs, list) and runs and isinstance(runs[0], dict):
        count = len(runs[0].get("results") or [])
        return f"SARIF 2.1.0 audit produced {count} finding(s)"
    return ""


def _summarize_dict(result: dict[str, Any]) -> str:
    if "runs" in result:
        return _summarize_sarif(result)
    for key in ("verdict", "risk_level", "client", "error", "version"):
        if key in result:
            return f"{key}={result[key]}"
    return f"{len(result)} field(s) returned"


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
        help="Emit deterministic JSON output for AI agents (default for module CLIs).",
    )
    group.add_argument(
        "--human",
        action="store_true",
        help="Emit concise human-readable summary with diagnostic code and remediation.",
    )


def emit_dual_output(
    *,
    human_mode: bool,
    envelope: dict[str, Any],
    raw_payload: Any,
    stream: Any = None,
) -> None:
    """Write either human summary or deterministic JSON payload to target stream."""
    target = stream if stream is not None else sys.stdout
    if human_mode:
        print(render_human_envelope(envelope), end="", file=target)
    else:
        print(json.dumps(raw_payload, indent=2, sort_keys=True), file=target)
