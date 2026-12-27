# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Compuerta determinista de pruebas de mutación QA 11X para servicios Python."""

from __future__ import annotations

import argparse
import importlib
import os
import re
import subprocess  # nosec B404
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path

MIN_MSI_PCT = 80.0
MAX_RESULTS_TIMEOUT_SECONDS = 30
EXIT_OK = 0
EXIT_GATE_FAIL = 1
_NON_SOURCE_DJANGO_DIRS = frozenset({"tests", "test", ".venv", "venv", "docs"})


@dataclass(frozen=True)
class MutationSummary:
    """Resumen cuantitativo de mutantes generados y evaluados."""

    killed: int
    survived: int
    timeout: int
    suspicious: int
    skipped: int
    not_checked: int

    @property
    def evaluable(self) -> int:
        return (
            self.killed
            + self.survived
            + self.suspicious
            + self.timeout
            + self.not_checked
        )


def verify_tests_importable(package_name: str = "tests") -> None:
    """Garantiza que el paquete de pruebas es importable antes de certificar MSI."""
    importlib.import_module(package_name)


def _read_timeout_int(env_name: str, default_val: int) -> int:
    raw = os.environ.get(env_name, "").strip()
    if not raw:
        return default_val
    return int(raw)


def _extract_mutmut_targets(mutmut_cfg: dict[str, object]) -> list[object]:
    for key in ("paths_to_mutate", "source_paths"):
        if key in mutmut_cfg:
            raw = mutmut_cfg[key]
            if isinstance(raw, str):
                return [raw]
            return list(raw) if isinstance(raw, list) else []
    raise ValueError(
        "[QA-MUT-01] Falta [tool.mutmut].source_paths o "
        "paths_to_mutate en pyproject.toml"
    )


def _is_relative_safe_target(target: Path) -> bool:
    return not target.is_absolute() and bool(target.parts) and ".." not in target.parts


def _is_valid_mutation_target(raw_target: object, project_root: Path) -> bool:
    target = Path(str(raw_target).strip())
    if not _is_relative_safe_target(target):
        return False
    first = target.parts[0]
    if first in ("src", "engine"):
        return True
    return (
        project_root / "manage.py"
    ).is_file() and first not in _NON_SOURCE_DJANGO_DIRS


def _verify_pyproject_targets(pyproject_path: Path) -> None:
    if not pyproject_path.is_file():
        raise FileNotFoundError(
            f"[QA-MUT-01] Falta {pyproject_path} requerido para compuerta de mutación."
        )
    data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    mutmut_cfg = data.get("tool", {}).get("mutmut", {})
    targets = _extract_mutmut_targets(mutmut_cfg)
    project_root = pyproject_path.parent
    if not any(_is_valid_mutation_target(t, project_root) for t in targets):
        raise ValueError(
            f"[QA-MUT-01] paths_to_mutate/source_paths debe apuntar a 'engine/' o 'src/': "
            f"{targets!r}"
        )


def verify_execution_contracts(pyproject_path: Path) -> int:
    """Valida objetivos en `pyproject.toml` y retorna timeout efectivo (<= 30s)."""
    _verify_pyproject_targets(pyproject_path)
    results_timeout_s = _read_timeout_int(
        "MUTMUT_BASELINE_TIMEOUT_SEC", MAX_RESULTS_TIMEOUT_SECONDS
    )
    if results_timeout_s > MAX_RESULTS_TIMEOUT_SECONDS or results_timeout_s <= 0:
        raise ValueError(
            f"[QA-MUT-02] Timeout de resultados fuera de rango: {results_timeout_s}s"
        )
    return results_timeout_s


MUTANT_STATUS_KEYS = (
    "killed",
    "survived",
    "timeout",
    "suspicious",
    "skipped",
    "not checked",
    "not_checked",
    "caught by type check",
    "no tests",
)
_STATUS_ALIAS_MAP = {
    "not checked": "not_checked",
    "not_checked": "not_checked",
    "caught by type check": "killed",
    "no tests": "survived",
}
_SUMMARY_LABELS = (
    "killed",
    "survived",
    "timeout",
    "suspicious",
    "skipped",
    "not checked",
    "not_checked",
    "caught by type check",
    "no tests",
)


def _extract_anchored_summary_count(raw_text: str, label: str) -> int:
    pattern = rf"^\s*{re.escape(label)}\s*:\s*(\d+)\s*$"
    return sum(
        int(match.group(1))
        for match in re.finditer(pattern, raw_text, re.IGNORECASE | re.MULTILINE)
    )


def _tally_line_status(counts: dict[str, int], stripped: str) -> bool:
    lower = stripped.lower()
    for key in MUTANT_STATUS_KEYS:
        if lower.endswith((f": {key}", f" {key}")):
            norm_key = _STATUS_ALIAS_MAP.get(key, key)
            counts[norm_key] += 1
            return True
    return False


def _parse_summary_fallback(raw_text: str, counts: dict[str, int]) -> None:
    for label in _SUMMARY_LABELS:
        found = _extract_anchored_summary_count(raw_text, label)
        if found > 0:
            norm_key = _STATUS_ALIAS_MAP.get(label, label)
            counts[norm_key] += found


def parse_mutmut_results(raw_text: str) -> MutationSummary:
    """Parsea la salida de `mutmut results` priorizando formato v3 línea a línea."""
    counts = {
        "killed": 0,
        "survived": 0,
        "timeout": 0,
        "suspicious": 0,
        "skipped": 0,
        "not_checked": 0,
    }
    summary_counts = dict(counts)
    _parse_summary_fallback(raw_text, summary_counts)
    for line in raw_text.splitlines():
        stripped = line.strip()
        if re.match(r"^[A-Za-z_ ]+:\s*\d+$", stripped):
            continue
        _tally_line_status(counts, stripped)
    eff = {k: max(counts[k], summary_counts[k]) for k in counts}
    return MutationSummary(
        killed=eff["killed"],
        survived=eff["survived"],
        timeout=eff["timeout"],
        suspicious=eff["suspicious"],
        skipped=eff["skipped"],
        not_checked=eff["not_checked"],
    )


def evaluate_mutation_score(
    summary: MutationSummary, min_msi: float = MIN_MSI_PCT
) -> tuple[bool, float, str]:
    """Calcula MSI incluyendo timeout/not_checked y falla cerrado ante 0 mutantes."""
    if summary.evaluable <= 0:
        return (
            False,
            0.0,
            "❌ [QA-MUT-GATE] 0 mutantes evaluables (killed+survived+suspicious+timeout+not_checked=0).",
        )
    msi = (summary.killed / summary.evaluable) * 100.0
    passed = msi >= min_msi and summary.timeout == 0 and summary.not_checked == 0
    icon = "✅" if passed else "❌"
    msg = (
        f"{icon} [QA-MUT-GATE] MSI={msi:.2f}% (mínimo={min_msi:.1f}% | "
        f"killed={summary.killed}, survived={summary.survived}, "
        f"suspicious={summary.suspicious}, timeout={summary.timeout}, "
        f"not_checked={summary.not_checked})."
    )
    return passed, msi, msg


def _run_mutmut_results(
    cmd: list[str], timeout_s: int
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603  # nosec B603
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout_s,
        check=False,
    )


def _is_unsupported_all_option(proc: subprocess.CompletedProcess[str]) -> bool:
    return (
        proc.returncode != 0
        and "no such option" in f"{proc.stdout}\n{proc.stderr}".lower()
    )


def _load_mutmut_output(
    report_file: Path | None, timeout_s: int = MAX_RESULTS_TIMEOUT_SECONDS
) -> str:
    if report_file is not None:
        return report_file.read_text(encoding="utf-8")
    proc = _run_mutmut_results(["mutmut", "results", "--all", "true"], timeout_s)
    if _is_unsupported_all_option(proc):
        proc = _run_mutmut_results(["mutmut", "results"], timeout_s)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        raise RuntimeError(
            f"[QA-MUT-04] 'mutmut results' falló con código {proc.returncode}: {detail}"
        )
    return f"{proc.stdout}\n{proc.stderr}"


def main(argv: list[str] | None = None) -> int:
    """Punto de entrada CLI de compuerta de mutación."""
    parser = argparse.ArgumentParser(description="QA 11X Mutation Gate")
    parser.add_argument("--pyproject", default="pyproject.toml")
    parser.add_argument("--report-file", default=None)
    parser.add_argument("--min-msi", type=float, default=MIN_MSI_PCT)
    parser.add_argument("--tests-pkg", default="tests")
    args = parser.parse_args(argv)

    verify_tests_importable(args.tests_pkg)
    timeout_s = verify_execution_contracts(Path(args.pyproject))
    report_path = Path(args.report_file) if args.report_file else None
    raw_output = _load_mutmut_output(report_path, timeout_s=timeout_s)
    summary = parse_mutmut_results(raw_output)
    passed, _msi, message = evaluate_mutation_score(summary, args.min_msi)
    stream = sys.stdout if passed else sys.stderr
    print(message, file=stream)
    return EXIT_OK if passed else EXIT_GATE_FAIL


if __name__ == "__main__":
    raise SystemExit(main())
