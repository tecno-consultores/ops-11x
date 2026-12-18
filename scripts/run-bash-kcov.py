#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Rootless kcov + BATS runner enforcing >= 95% Bash line coverage (Rule Zero)."""

from __future__ import annotations

import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys

_MIN_BASH_COV_PCT = 95.0
_DOCTYPE_RE = re.compile(r"<!DOCTYPE\s+[^[\]<>]+>\s*", re.IGNORECASE)
_LINE_RATE_RE = re.compile(r'<coverage\b[^>]*\bline-rate="([0-9.]+)"')
_KCOV_ENV = (
    'if [[ "${KCOV_BASH_XTRACEFD:-}" =~ ^[0-9]+$ ]] '
    '&& [ -p "/proc/${BASHPID}/fd/${KCOV_BASH_XTRACEFD}" ]; then\n'
    "  PS4='kcov@${BASH_SOURCE}@${LINENO}@'\n"
    '  BASH_XTRACEFD="${KCOV_BASH_XTRACEFD}"\n'
    "  set -x\n"
    "fi\n"
)
_RUN_BATS = (
    "#!/usr/bin/env bash\n"
    "export -n BASH_XTRACEFD 2>/dev/null || unset BASH_XTRACEFD\n"
    "export BASH_ENV=/tmp/kcov-env.sh\n"
    'exec bats "$@"\n'
)


def _prepare_kcov_wrappers() -> pathlib.Path:
    shutil.rmtree("/tmp/kcov-bash", ignore_errors=True)
    pathlib.Path("/tmp/kcov-env.sh").write_text(_KCOV_ENV, encoding="utf-8")
    runner = pathlib.Path("/tmp/run-bats.sh")
    runner.write_text(_RUN_BATS, encoding="utf-8")
    runner.chmod(runner.stat().st_mode | stat.S_IXUSR)
    return runner


def _sanitize_and_write_cobertura(out_path: pathlib.Path) -> float:
    xmls = sorted(pathlib.Path("/tmp/kcov-bash").rglob("cobertura.xml"))
    merged = [x for x in xmls if x.parent.name == "kcov-merged"]
    src = merged[0] if merged else (xmls[0] if xmls else None)
    if src is None:
        raise RuntimeError("No cobertura.xml produced by kcov")
    raw = src.read_text(encoding="utf-8")
    if "<!ENTITY" in raw.upper():
        raise RuntimeError("Anti-XXE gate rejected DTD ENTITY in cobertura.xml")
    clean = _DOCTYPE_RE.sub("", raw)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(clean, encoding="utf-8")
    os.chmod(out_path, 0o600)
    match = _LINE_RATE_RE.search(clean)
    if not match:
        raise RuntimeError("Missing line-rate attribute in cobertura.xml")
    return round(float(match.group(1)) * 100.0, 2)


def main() -> int:
    """Run BATS under rootless kcov and enforce >= 95.0% Bash line coverage."""
    runner = _prepare_kcov_wrappers()
    proc = subprocess.run(
        [
            "kcov",
            "--bash-dont-parse-binary-dir",
            "--include-path=/app/packaging/deb-payloads,/app/scripts/run-dr-restore-drill.sh,/app/scripts/run-image-lab.sh,/app/scripts/run-qa11x-cli.sh",
            "/tmp/kcov-bash",
            str(runner),
            "tests/bats/",
        ],
        check=False,
    )
    if proc.returncode != 0:
        return proc.returncode
    pct = _sanitize_and_write_cobertura(
        pathlib.Path("/app/.agents/.cache/coverage/bash.xml")
    )
    print(f"Bash kcov line coverage: {pct}% (minimum: {_MIN_BASH_COV_PCT}%)")
    return 0 if pct >= _MIN_BASH_COV_PCT else 1


if __name__ == "__main__":
    raise SystemExit(main())
