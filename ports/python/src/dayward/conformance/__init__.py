"""The conformance runner: load every vector set, run every case, report by name.

This exists so nothing in this package can be believed on the strength of its
prose.  ``Spec/vectors/*.json`` is the authority; a set this port cannot yet run
is reported as **skipped**, loudly, never silently omitted, because a set nobody
ran is indistinguishable from a set that fails.

    python -m dayward.conformance --vectors ../../Spec/vectors

This module's legacy ``Report.ok`` records assertion failures and unmatched
explicit requests; it does not certify completeness. The CLI applies the
stricter policy in ``release_gate``: full coverage by default, or an explicit
core profile that excludes one_scan and reports its unrun cases. Release
callers must use that policy instead of treating ``Report.ok`` as conformance.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

__all__ = [
    "CaseStatus",
    "CaseResult",
    "SetResult",
    "Report",
    "ConformanceFailure",
    "CaseSkipped",
    "default_vectors_dir",
    "run_vectors",
    "format_report",
]


class ConformanceFailure(AssertionError):
    """A case did not behave as its vector says it must."""


class CaseSkipped(Exception):
    """A single case cannot be executed by this port (and says why)."""


class CaseStatus(str, Enum):
    PASSED = "passed"
    FAILED = "failed"
    SKIPPED = "skipped"


@dataclass(frozen=True, slots=True)
class CaseResult:
    set_name: str
    name: str
    status: CaseStatus
    detail: str = ""


@dataclass(frozen=True, slots=True)
class SetResult:
    name: str
    path: Path
    cases: tuple[CaseResult, ...] = ()
    skip_reason: str | None = None

    @property
    def passed(self) -> int:
        return sum(1 for case in self.cases if case.status is CaseStatus.PASSED)

    @property
    def failed(self) -> int:
        return sum(1 for case in self.cases if case.status is CaseStatus.FAILED)

    @property
    def skipped(self) -> int:
        return sum(1 for case in self.cases if case.status is CaseStatus.SKIPPED)


@dataclass(frozen=True, slots=True)
class Report:
    sets: tuple[SetResult, ...] = ()
    #: Names passed via ``run_vectors(..., only=...)`` that produced ZERO
    #: executed cases — no vector file publishes that name, or this port has
    #: no handler for it. Non-empty here means an explicit, narrowed request
    #: matched nothing, which is the same failure shape as a filter typo that
    #: matches nothing and exits 0: an absence of results must not read as a
    #: pass. See ``run_vectors``.
    unmatched_requests: tuple[str, ...] = ()

    @property
    def passed(self) -> int:
        return sum(result.passed for result in self.sets)

    @property
    def failed(self) -> int:
        return sum(result.failed for result in self.sets)

    @property
    def skipped(self) -> int:
        return sum(result.skipped for result in self.sets)

    @property
    def ok(self) -> bool:
        return self.failed == 0 and not self.unmatched_requests


#: A handler runs one case and returns normally on success, raises
#: :class:`ConformanceFailure` on a mismatch, or :class:`CaseSkipped` when this
#: port cannot execute that particular case.
CaseHandler = Callable[[Mapping[str, Any]], None]


def default_vectors_dir() -> Path | None:
    """Find ``Spec/vectors`` by walking up from this file, then from the cwd."""
    candidates: list[Path] = []
    for start in (Path(__file__).resolve(), Path.cwd().resolve() / "_"):
        for parent in start.parents:
            candidates.append(parent / "Spec" / "vectors")
    for candidate in candidates:
        if candidate.is_dir():
            return candidate
    return None


def _load(path: Path) -> Mapping[str, Any]:
    with path.open("rb") as handle:
        document = json.load(handle)
    if not isinstance(document, dict):
        raise ValueError(f"{path.name}: a vector file must be a JSON object")
    return document


def run_vectors(
    vectors_dir: Path,
    *,
    only: Sequence[str] | None = None,
) -> Report:
    """Run every ``*.json`` in ``vectors_dir``.  Sets without a handler are skipped.

    When ``only`` narrows the run to specific set names, a requested name that
    ends up with zero executed cases — because no vector file in
    ``vectors_dir`` publishes that ``vector_set`` name, or because this port
    has no handler for it — makes :attr:`Report.ok` ``False``.  Before this,
    ``run_vectors(vectors_dir, only=["one_scan"])`` against a port with no
    ``one_scan`` handler produced a report with zero failures and zero
    executed cases, which read as a *pass*: the CLI (``python -m
    dayward.conformance --only one_scan``) printed ``SET SKIPPED`` and
    exited 0. An explicit request that matches nothing must not do that — it
    is the same failure shape as a filter typo that matches nothing and still
    exits 0.

    This is scoped to ``only``, deliberately: an unfiltered run (``only`` is
    ``None`` or empty) still reports a missing handler as a plain, visible
    skip without failing the whole report, for legacy in-process callers
    while this port is half-finished (see ``tests/test_conformance.py``'s
    ``test_every_set_has_a_handler``, which is what actually enforces "every
    set has a handler" — as a hard failure — inside this port's own test
    suite, independent of the CLI's `only` semantics fixed here).
    """
    from ._handlers import HANDLERS

    results: list[SetResult] = []
    exercised: set[str] = set()
    for path in sorted(vectors_dir.glob("*.json")):
        document = _load(path)
        name = str(document.get("vector_set") or path.stem)
        if only and name not in only:
            continue
        handler = HANDLERS.get(name)
        if handler is None:
            results.append(
                SetResult(
                    name=name,
                    path=path,
                    skip_reason="no handler for this set in this port",
                )
            )
            continue
        raw_cases = document.get("cases")
        if not isinstance(raw_cases, list):
            results.append(
                SetResult(name=name, path=path, skip_reason="the set carries no `cases` array")
            )
            continue
        exercised.add(name)
        cases: list[CaseResult] = []
        for index, raw in enumerate(raw_cases):
            case_name = str(raw.get("name", f"<unnamed #{index}>"))
            try:
                handler(raw)
            except CaseSkipped as skip:
                cases.append(CaseResult(name, case_name, CaseStatus.SKIPPED, str(skip)))
            except ConformanceFailure as failure:
                cases.append(CaseResult(name, case_name, CaseStatus.FAILED, str(failure)))
            except ModuleNotFoundError as missing:
                # A module this port has not written yet.  Skipped, never
                # silently dropped — an unwritten module must be visible in the
                # summary as work outstanding, not as a passing case.
                cases.append(
                    CaseResult(
                        name,
                        case_name,
                        CaseStatus.SKIPPED,
                        f"not implemented in this port yet ({missing.name})",
                    )
                )
            except Exception as unexpected:  # noqa: BLE001 - a crash is a failure
                cases.append(
                    CaseResult(
                        name,
                        case_name,
                        CaseStatus.FAILED,
                        f"{type(unexpected).__name__}: {unexpected}",
                    )
                )
            else:
                cases.append(CaseResult(name, case_name, CaseStatus.PASSED))
        results.append(SetResult(name=name, path=path, cases=tuple(cases)))

    unmatched = tuple(sorted(set(only) - exercised)) if only else ()
    return Report(tuple(results), unmatched_requests=unmatched)


_MARK = {
    CaseStatus.PASSED: "PASS",
    CaseStatus.FAILED: "FAIL",
    CaseStatus.SKIPPED: "SKIP",
}


def format_report(report: Report, *, verbose: bool = True) -> str:
    lines: list[str] = []
    for result in report.sets:
        if result.skip_reason is not None:
            lines.append(f"== {result.name}: SET SKIPPED — {result.skip_reason}")
            lines.append("")
            continue
        lines.append(f"== {result.name} ({len(result.cases)} cases)")
        for case in result.cases:
            if not verbose and case.status is CaseStatus.PASSED:
                continue
            suffix = f"  — {case.detail}" if case.detail else ""
            lines.append(f"   {_MARK[case.status]} {case.name}{suffix}")
        lines.append("")

    width = max([len("vector set")] + [len(result.name) for result in report.sets] + [5])
    lines.append("SUMMARY")
    lines.append(f"{'vector set'.ljust(width)}  passed  failed  skipped")
    lines.append(f"{'-' * width}  ------  ------  -------")
    for result in report.sets:
        if result.skip_reason is not None:
            lines.append(f"{result.name.ljust(width)}       -       -        - (set skipped)")
            continue
        lines.append(
            f"{result.name.ljust(width)}  {result.passed:6d}  {result.failed:6d}  {result.skipped:7d}"
        )
    lines.append(f"{'-' * width}  ------  ------  -------")
    lines.append(f"{'TOTAL'.ljust(width)}  {report.passed:6d}  {report.failed:6d}  {report.skipped:7d}")
    skipped_sets = [result.name for result in report.sets if result.skip_reason is not None]
    if skipped_sets:
        lines.append("")
        lines.append(f"SETS SKIPPED ENTIRELY: {', '.join(skipped_sets)}")
    if report.unmatched_requests:
        lines.append("")
        lines.append(
            "REQUESTED BUT NOT EXERCISED (0 cases ran — this is a FAILURE, not a skip): "
            + ", ".join(report.unmatched_requests)
        )
    return "\n".join(lines)
