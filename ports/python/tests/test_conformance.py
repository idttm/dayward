"""Every specification vector, one pytest case each, named after the vector.

A set with no handler fails this file loudly rather than being skipped — inside
the port's own test suite, "we never ran that set" is a defect.  The CLI runner
(`python -m dayward.conformance`) is the one that reports a missing set as a
skip, because it also has to be usable while a port is half-finished.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from dayward.conformance import CaseStatus, default_vectors_dir, run_vectors
from dayward.conformance._handlers import HANDLERS

_VECTORS = default_vectors_dir()


def _all_cases() -> list[tuple[str, str]]:
    if _VECTORS is None:
        return []
    found: list[tuple[str, str]] = []
    for path in sorted(_VECTORS.glob("*.json")):
        document = json.loads(path.read_text(encoding="utf-8"))
        set_name = document.get("vector_set", path.stem)
        for case in document.get("cases", []):
            found.append((set_name, case["name"]))
    return found


CASES = _all_cases()


def test_every_set_has_a_handler(vectors_dir: Path) -> None:
    names = {
        json.loads(path.read_text(encoding="utf-8")).get("vector_set", path.stem)
        for path in vectors_dir.glob("*.json")
    }
    assert names - set(HANDLERS) == set(), "a vector set has no handler in this port"


@pytest.mark.parametrize(("set_name", "case_name"), CASES, ids=[f"{s}::{c}" for s, c in CASES])
def test_vector(vectors_dir: Path, set_name: str, case_name: str) -> None:
    report = run_vectors(vectors_dir, only=[set_name])
    (result,) = report.sets
    (case,) = [item for item in result.cases if item.name == case_name]
    assert case.status is CaseStatus.PASSED, case.detail


def test_no_case_is_silently_skipped(vectors_dir: Path) -> None:
    report = run_vectors(vectors_dir)
    skipped = [
        f"{result.name}::{case.name}"
        for result in report.sets
        for case in result.cases
        if case.status is CaseStatus.SKIPPED
    ]
    assert not skipped, f"skipped cases: {skipped}"
    assert report.failed == 0


# --------------------------------------------------------------------------- MEDIUM: a wholly-skipped
# --------------------------------------------------------------------------- `--only` request must fail
#
# The CLI (`python -m dayward.conformance --only SET`) is deliberately more lenient than this
# file's own `test_every_set_has_a_handler`/`test_vector` above — see this file's module docstring
# — but it must not be so lenient that asking it to verify one specific set, and getting back zero
# executed cases, reads as a pass. That is the exact shape of a filter typo that matches nothing and
# still exits 0. These tests pin the fix directly against `run_vectors`/`Report.ok`, and against the
# CLI's own exit code.


def test_only_matching_no_vector_file_fails(tmp_path: Path) -> None:
    """`--only` naming a set that no vector file publishes at all — e.g. a typo — must fail.

    Before the fix, an empty `vectors_dir` (or any directory where nothing matches `only`)
    produced a `Report` with zero sets, zero failures, and `ok is True`: an unmatched filter read
    as a pass, the textbook "grep matched nothing and exited 0" shape.
    """
    report = run_vectors(tmp_path, only=["a_set_name_that_does_not_exist_anywhere"])
    assert report.sets == ()
    assert report.failed == 0  # nothing literally failed — that is exactly the trap
    assert report.unmatched_requests == ("a_set_name_that_does_not_exist_anywhere",)
    assert report.ok is False


def test_only_set_with_no_handler_fails(tmp_path: Path) -> None:
    """`--only` naming a set this port has never registered a handler for must fail.

    A vector file exists and names the set, but `HANDLERS` has no entry for it, so `run_vectors`
    produces a skip-shaped `SetResult` with zero cases. That must not count as `Report.ok`.
    """
    vector_file = tmp_path / "totally_unimplemented.json"
    vector_file.write_text(
        json.dumps({"vector_set": "totally_unimplemented", "cases": [{"name": "irrelevant"}]}),
        encoding="utf-8",
    )
    report = run_vectors(tmp_path, only=["totally_unimplemented"])
    assert report.failed == 0
    assert report.unmatched_requests == ("totally_unimplemented",)
    assert report.ok is False


def test_only_one_scan_fails_rather_than_reporting_a_bare_skip(vectors_dir: Path, monkeypatch) -> None:
    """The same rule against the real vectors, with the `one_scan` handler removed.

    `--only one_scan` must report failure, not `SET SKIPPED` with zero cases and `ok is True`.
    """
    monkeypatch.delitem(HANDLERS, "one_scan")
    report = run_vectors(vectors_dir, only=["one_scan"])
    assert report.ok is False
    assert "one_scan" in report.unmatched_requests


def test_cli_only_one_scan_exits_nonzero(vectors_dir: Path, monkeypatch) -> None:
    """End-to-end: `python -m dayward.conformance --only one_scan` must exit non-zero.

    Printing `SET SKIPPED`, reporting zero tests and exiting 0 would be a false pass.
    """
    from dayward.conformance.__main__ import main

    monkeypatch.delitem(HANDLERS, "one_scan")
    exit_code = main(["--vectors", str(vectors_dir), "--only", "one_scan", "--quiet"])
    assert exit_code == 1


def test_only_a_supported_set_is_unaffected(vectors_dir: Path) -> None:
    """Sanity check alongside the fix: a normal, fully-handled `--only` request still passes."""
    report = run_vectors(vectors_dir, only=["pair_id"])
    assert report.unmatched_requests == ()
    assert report.ok is True


def test_unfiltered_run_does_not_report_unmatched_requests(vectors_dir: Path) -> None:
    """The fix is scoped to an explicit `only` request, by design (see the module docstring and
    `run_vectors`'s docstring): an unfiltered run still reports a missing handler as a plain skip
    without setting `unmatched_requests`. `test_every_set_has_a_handler` above is what actually enforces completeness, as
    a hard failure, inside this port's own test suite — independent of this CLI-level fix.
    """
    report = run_vectors(vectors_dir)
    assert report.unmatched_requests == ()
