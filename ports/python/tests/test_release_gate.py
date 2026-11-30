"""The release gate must reject missing evidence, not just failing assertions."""

import json
from dataclasses import replace
from pathlib import Path

import pytest

from dayward.conformance import CaseResult, CaseStatus, Report, SetResult, run_vectors
from dayward.conformance.__main__ import main
from dayward.conformance.release_gate import REQUIRED_SETS, assess, load_inventory


def test_missing_one_scan_is_core_only(vectors_dir: Path, monkeypatch) -> None:
    from dayward.conformance._handlers import HANDLERS

    monkeypatch.delitem(HANDLERS, "one_scan")
    inventory, digest = load_inventory(vectors_dir)
    assert len(digest) == 64
    report = run_vectors(vectors_dir)
    full = assess(report, inventory)
    core = assess(report, inventory, profile="core")
    assert not full["ok"] and not full["full_conformance"]
    assert core["ok"] and not core["full_conformance"]
    assert core["totals"]["unrun"] == len(inventory["one_scan"])
    assert core["totals"]["passed"] == sum(map(len, inventory.values())) - len(
        inventory["one_scan"]
    )
    assert core["application_readiness"] == "not_assessed"


@pytest.mark.parametrize(
    "mode", ["missing_set", "missing_case", "duplicate", "skipped", "failed", "wrong_set"]
)
def test_core_rejects_incomplete_or_invalid_results(vectors_dir: Path, mode: str) -> None:
    inventory, _ = load_inventory(vectors_dir)
    report = run_vectors(vectors_dir)
    sets = list(report.sets)
    i = next(i for i, s in enumerate(sets) if s.name == "pair_id")
    current = sets[i]
    cases = list(current.cases)
    if mode == "missing_set":
        sets.pop(i)
    else:
        if mode == "missing_case":
            cases.pop()
        elif mode == "duplicate":
            cases[-1] = cases[0]
        elif mode == "wrong_set":
            cases[0] = replace(cases[0], set_name="jws")
        else:
            cases[0] = replace(cases[0], status=CaseStatus(mode))
        sets[i] = replace(current, cases=tuple(cases))
    assert not assess(Report(tuple(sets)), inventory, profile="core")["ok"]


def test_new_unhandled_set_blocks_core(vectors_dir: Path) -> None:
    inventory, _ = load_inventory(vectors_dir)
    inventory["future_feature"] = ["required"]
    report = run_vectors(vectors_dir)
    report = replace(report, sets=report.sets + (SetResult("future_feature", Path("future.json")),))
    assert not assess(report, inventory, profile="core")["ok"]


def test_full_pass_requires_every_case_and_no_filter(vectors_dir: Path) -> None:
    inventory, _ = load_inventory(vectors_dir)
    # Synthetic coverage fixture tests the policy only, not protocol support.
    report = Report(
        tuple(
            SetResult(
                name, Path(name), tuple(CaseResult(name, case, CaseStatus.PASSED) for case in cases)
            )
            for name, cases in inventory.items()
        )
    )
    assert assess(report, inventory)["full_conformance"]
    core = assess(report, inventory, profile="core")
    assert core["ok"] and not core["full_conformance"]
    assert core["totals"]["unrun"] == 0  # Do not hide work if one_scan gains a handler.
    focused = Report(tuple(s for s in report.sets if s.name == "pair_id"))
    receipt = assess(focused, inventory, only=["pair_id"])
    assert receipt["ok"] and not receipt["full_conformance"]


def test_inventory_rejects_empty_missing_and_duplicate_cases(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        load_inventory(tmp_path)
    for name in REQUIRED_SETS:
        (tmp_path / f"{name}.json").write_text(
            json.dumps({"vector_set": name, "cases": [{"name": "a"}]})
        )
    _, before = load_inventory(tmp_path)
    path = tmp_path / "pair_id.json"
    path.write_text(json.dumps({"vector_set": "pair_id", "cases": [{"name": "b"}]}))
    assert load_inventory(tmp_path)[1] != before
    path.write_text(json.dumps({"vector_set": "pair_id", "cases": [{"name": "a"}, {"name": "a"}]}))
    with pytest.raises(ValueError):
        load_inventory(tmp_path)
    path.write_text(json.dumps({"vector_set": "pair_id", "cases": []}))
    with pytest.raises(ValueError):
        load_inventory(tmp_path)


@pytest.mark.parametrize("mode", ["empty", "missing_set", "empty_cases", "duplicate_cases"])
def test_direct_assessment_cannot_certify_invalid_inventory(vectors_dir: Path, mode: str) -> None:
    inventory, _ = load_inventory(vectors_dir)
    if mode == "empty":
        inventory.clear()
    elif mode == "missing_set":
        del inventory["one_scan"]
    elif mode == "empty_cases":
        inventory["pair_id"] = []
    else:
        inventory["pair_id"] = ["duplicate", "duplicate"]
    with pytest.raises(ValueError):
        assess(Report(), inventory)


def test_cli_missing_handler_fails_and_core_receipt_is_explicit(
    vectors_dir: Path, capsys, monkeypatch
) -> None:
    from dayward.conformance._handlers import HANDLERS

    monkeypatch.delitem(HANDLERS, "one_scan")
    args = ["--vectors", str(vectors_dir), "--json"]
    assert main(args) == 1
    assert not json.loads(capsys.readouterr().out)["full_conformance"]
    assert main(args + ["--profile", "core"]) == 0
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["profile"] == "core" and receipt["totals"]["unrun"] > 0
    assert main(args + ["--profile", "core", "--only", "one_scan"]) == 1
    assert main(args + ["--only", "typo"]) == 1


def test_committed_vectors_match_the_pinned_manifest(vectors_dir: Path) -> None:
    from dayward.conformance.release_gate import check_manifest, manifest_path

    inventory, digest = load_inventory(vectors_dir)
    assert check_manifest(inventory, digest, manifest_path(vectors_dir)) == []


def test_deleting_some_cases_of_one_set_fails_the_gate(
    vectors_dir: Path, tmp_path: Path, capsys, monkeypatch
) -> None:
    import shutil

    from dayward.conformance.release_gate import manifest_path

    pinned = manifest_path(vectors_dir)
    copy = tmp_path / "vectors"
    shutil.copytree(vectors_dir, copy)
    path = copy / "one_scan.json"
    document = json.loads(path.read_text())
    document["cases"] = document["cases"][:6]  # still non-empty, still unique, every case passes
    path.write_text(json.dumps(document))
    monkeypatch.setenv("DAYWARD_VECTOR_MANIFEST", str(pinned))
    assert main(["--vectors", str(copy), "--json"]) == 1
    receipt = json.loads(capsys.readouterr().out)
    assert not receipt["full_conformance"]
    assert any(error.startswith("one_scan: 6 cases") for error in receipt["errors"])
    assert "vectors_sha256 differs from the pinned manifest" in receipt["errors"]


def test_missing_manifest_fails_the_gate(vectors_dir: Path, tmp_path: Path, capsys, monkeypatch) -> None:
    monkeypatch.setenv("DAYWARD_VECTOR_MANIFEST", str(tmp_path / "absent.json"))
    assert main(["--vectors", str(vectors_dir), "--json"]) == 1
    assert not json.loads(capsys.readouterr().out)["full_conformance"]
