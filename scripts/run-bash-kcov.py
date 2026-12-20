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
import subprocess  # nosec B404
import tempfile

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


def _prepare_kcov_wrappers(work_dir: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
    env_script = work_dir / "kcov-env.sh"
    env_script.write_text(_KCOV_ENV, encoding="utf-8")
    runner = work_dir / "run-bats.sh"
    runner.write_text(
        "#!/usr/bin/env bash\n"
        "export -n BASH_XTRACEFD 2>/dev/null || unset BASH_XTRACEFD\n"
        f'export BASH_ENV="{env_script}"\n'
        'exec bats "$@"\n',
        encoding="utf-8",
    )
    runner.chmod(runner.stat().st_mode | stat.S_IXUSR)
    return runner, work_dir / "kcov-out"


def _pick_cobertura_src(kcov_dir: pathlib.Path) -> pathlib.Path:
    xmls = sorted(kcov_dir.rglob("cobertura.xml"))
    merged = [x for x in xmls if x.parent.name == "kcov-merged"]
    candidates = merged if merged else xmls
    if not candidates:
        raise RuntimeError("No cobertura.xml produced by kcov")
    return candidates[0]


def _extract_line_rate_pct(clean_xml: str) -> float:
    match = _LINE_RATE_RE.search(clean_xml)
    if not match:
        raise RuntimeError("Missing line-rate attribute in cobertura.xml")
    return round(float(match.group(1)) * 100.0, 2)


def _sanitize_and_write_cobertura(
    kcov_dir: pathlib.Path, out_path: pathlib.Path
) -> float:
    raw = _pick_cobertura_src(kcov_dir).read_text(encoding="utf-8")
    if "<!ENTITY" in raw.upper():
        raise RuntimeError("Anti-XXE gate rejected DTD ENTITY in cobertura.xml")
    clean = _DOCTYPE_RE.sub("", raw)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(clean, encoding="utf-8")
    os.chmod(out_path, 0o600)
    return _extract_line_rate_pct(clean)


def main() -> int:
    """Run BATS under rootless kcov and enforce >= 95.0% Bash line coverage."""
    kcov_bin = shutil.which("kcov")
    if not kcov_bin:
        raise RuntimeError("kcov binary not found on PATH")
    work_dir = pathlib.Path(tempfile.mkdtemp(prefix="ops11x-kcov-"))
    try:
        runner, kcov_dir = _prepare_kcov_wrappers(work_dir)
        proc = subprocess.run(  # noqa: S603  # nosec B603
            [
                kcov_bin,
                "--bash-dont-parse-binary-dir",
                "--include-path=/app/packaging/deb-payloads,/app/scripts/run-dr-restore-drill.sh,/app/scripts/run-image-lab.sh,/app/scripts/run-qa11x-cli.sh",
                str(kcov_dir),
                str(runner),
                "tests/bats/",
            ],
            check=False,
        )
        if proc.returncode != 0:
            return proc.returncode
        pct = _sanitize_and_write_cobertura(
            kcov_dir, pathlib.Path("/app/.agents/.cache/coverage/bash.xml")
        )
        print(f"Bash kcov line coverage: {pct}% (minimum: {_MIN_BASH_COV_PCT}%)")
        return 0 if pct >= _MIN_BASH_COV_PCT else 1
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
