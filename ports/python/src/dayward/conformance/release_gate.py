"""Coverage policy for releases. Core conformance is not full protocol readiness."""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from . import CaseStatus, Report

# Required set names. The per-set case counts and the digest of every vector
# file are pinned separately in Spec/vector_manifest.json (check_manifest), so a
# deleted or added case fails the gate until it is re-pinned on purpose with
# `python3 tools/interop/pin_vectors.py`.
REQUIRED_SETS = frozenset(
    {
        "did_key",
        "envelope",
        "jws",
        "key_confirmation",
        "links",
        "mailbox_address",
        "one_scan",
        "one_scan_receipt",
        "pair_id",
        "pair_secret",
        "pq_carrier",
        "pq_keys",
        "relay_http",
        "timestamps",
        "wire_encoding",
    }
)


def manifest_path(directory: Path) -> Path:
    """$DAYWARD_VECTOR_MANIFEST, else ``vector_manifest.json`` next to the vectors."""
    override = os.environ.get("DAYWARD_VECTOR_MANIFEST")
    return Path(override) if override else directory.resolve().parent / "vector_manifest.json"


def check_manifest(inventory: dict[str, list[str]], digest: str, path: Path) -> list[str]:
    """Compare the loaded inventory with the pinned manifest; return the mismatches."""
    try:
        manifest = json.loads(path.read_bytes())
        pinned_sets = manifest["sets"]
        pinned_digest = manifest["vectors_sha256"]
    except (OSError, ValueError, KeyError, TypeError):
        return [f"vector manifest missing or unreadable: {path.name}"]
    errors = []
    if not isinstance(pinned_sets, dict) or set(pinned_sets) != set(inventory):
        errors.append("vector sets differ from the pinned manifest")
    else:
        for name in sorted(inventory):
            if pinned_sets[name] != len(inventory[name]):
                errors.append(
                    f"{name}: {len(inventory[name])} cases, manifest pins {pinned_sets[name]}"
                )
    if pinned_digest != digest:
        errors.append("vectors_sha256 differs from the pinned manifest")
    return errors


def load_inventory(directory: Path) -> tuple[dict[str, list[str]], str]:
    inventory: dict[str, list[str]] = {}
    digest = hashlib.sha256()
    for path in sorted(directory.glob("*.json")):
        raw = path.read_bytes()
        document = json.loads(raw)
        name = document["vector_set"]
        cases = document["cases"]
        if not isinstance(name, str) or not name or name in inventory:
            raise ValueError(f"invalid or duplicate vector set in {path.name}")
        if not isinstance(cases, list) or not cases:
            raise ValueError(f"empty or invalid cases in {path.name}")
        names = [case["name"] for case in cases]
        if any(not isinstance(n, str) or not n for n in names) or len(set(names)) != len(names):
            raise ValueError(f"invalid or duplicate case name in {path.name}")
        inventory[name] = names
        # Length framing prevents ambiguous filename/content concatenations.
        for part in (path.name.encode("utf-8"), raw):
            digest.update(len(part).to_bytes(8, "big"))
            digest.update(part)
    missing = REQUIRED_SETS - inventory.keys()
    if missing:
        raise ValueError(f"missing required vector sets: {', '.join(sorted(missing))}")
    return inventory, digest.hexdigest()


def assess(
    report: Report,
    inventory: dict[str, list[str]],
    *,
    profile: str = "full",
    only: Sequence[str] | None = None,
) -> dict[str, Any]:
    if profile not in {"full", "core"}:
        raise ValueError(f"unknown profile: {profile}")
    # assess is also a public in-process entry point. Do not let callers bypass
    # load_inventory and certify an empty or reduced corpus as a full release.
    if REQUIRED_SETS - inventory.keys():
        raise ValueError("inventory is missing required vector sets")
    for name, names in inventory.items():
        if (
            not isinstance(name, str)
            or not name
            or not names
            or any(not isinstance(n, str) or not n for n in names)
            or len(set(names)) != len(names)
        ):
            raise ValueError("inventory has invalid or duplicate case names")
    requested = set(only) if only else set(inventory)
    # An explicit request for one_scan must never become a successful exclusion.
    excluded = {"one_scan"} if profile == "core" and not only else set()
    required = requested - excluded
    errors: list[str] = []
    if not required or requested - inventory.keys():
        errors.append("requested coverage is empty or names an unknown set")
    by_name = {result.name: result for result in report.sets}
    if len(by_name) != len(report.sets) or set(by_name) != requested:
        errors.append("runner results do not match the requested set inventory")
    rows = []
    for name in sorted(requested & inventory.keys()):
        expected = set(inventory[name])
        result = by_name.get(name)
        if name in excluded:
            # Do not conceal failures if a newly implemented excluded set was run.
            if result and result.failed:
                errors.append(f"{name}: failed cases in excluded coverage")
            cases = result.cases if result else ()
            names = [case.name for case in cases]
            if (
                len(names) != len(set(names))
                or not set(names) <= expected
                or any(case.set_name != name for case in cases)
            ):
                errors.append(f"{name}: inconsistent excluded case coverage")
            passed = sum(case.status is CaseStatus.PASSED for case in cases)
            failed = sum(case.status is CaseStatus.FAILED for case in cases)
            rows.append(
                {
                    "set": name,
                    "total": len(expected),
                    "passed": passed,
                    "failed": failed,
                    "unrun": max(0, len(expected) - passed - failed),
                    "excluded": True,
                }
            )
            continue
        cases = result.cases if result else ()
        names = [case.name for case in cases]
        if (
            result is None
            or result.skip_reason is not None
            or len(names) != len(set(names))
            or set(names) != expected
            or any(case.set_name != name for case in cases)
        ):
            errors.append(f"{name}: incomplete or inconsistent case coverage")
        passed = sum(case.status is CaseStatus.PASSED for case in cases)
        failed = sum(case.status is CaseStatus.FAILED for case in cases)
        if (
            passed != len(expected)
            or failed
            or any(case.status is not CaseStatus.PASSED for case in cases)
        ):
            errors.append(f"{name}: every required case must pass")
        rows.append(
            {
                "set": name,
                "total": len(expected),
                "passed": passed,
                "failed": failed,
                "unrun": max(0, len(expected) - passed - failed),
                "excluded": False,
            }
        )
    if report.unmatched_requests:
        errors.append("runner could not execute an explicitly requested set")
    ok = not errors
    return {
        "schema": "dayward-conformance-gate/v1",
        "language": "python",
        "profile": profile,
        "scope": "focused" if only else "profile",
        "ok": ok,
        "full_conformance": ok and not only and profile == "full",
        "application_readiness": "not_assessed",
        "sets": rows,
        "totals": {
            key: sum(row[key] for row in rows) for key in ("total", "passed", "failed", "unrun")
        },
        "errors": errors,
    }
