"""``python -m dayward.conformance`` — run the spec vectors and print the truth."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import default_vectors_dir, format_report, run_vectors
from .release_gate import assess, check_manifest, load_inventory, manifest_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="dayward-conformance",
        description="Run the Dayward specification vectors against this port.",
    )
    parser.add_argument(
        "--vectors",
        type=Path,
        default=None,
        help="path to Spec/vectors (default: found by walking up from this package)",
    )
    parser.add_argument(
        "--only",
        action="append",
        default=None,
        metavar="SET",
        help="run only this vector set (repeatable)",
    )
    parser.add_argument(
        "--profile",
        choices=("full", "core"),
        default="full",
        help="full requires every vector; core explicitly excludes one_scan",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit a machine-readable coverage receipt",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="print only failures and skips, plus the summary",
    )
    args = parser.parse_args(argv)

    vectors = args.vectors or default_vectors_dir()
    if vectors is None or not vectors.is_dir():
        parser.error("could not find Spec/vectors; pass --vectors /path/to/Spec/vectors")
    try:
        inventory, vector_digest = load_inventory(vectors)
    except (ValueError, KeyError, TypeError, OSError) as error:
        parser.error(f"invalid vector inventory: {error}")
    report = run_vectors(vectors, only=args.only)
    receipt = assess(report, inventory, profile=args.profile, only=args.only)
    receipt["vectors_sha256"] = vector_digest
    pin_errors = check_manifest(inventory, vector_digest, manifest_path(vectors))
    if pin_errors:
        receipt["errors"].extend(pin_errors)
        receipt["ok"] = False
        receipt["full_conformance"] = False
    if args.json:
        print(json.dumps(receipt, indent=2))
        return 0 if receipt["ok"] else 1
    print(f"vectors: {vectors}")
    print()
    print(format_report(report, verbose=not args.quiet))
    print(f"\nprofile: {args.profile}; coverage: {receipt['totals']}")
    print(f"full conformance: {receipt['full_conformance']}; application readiness: not assessed")
    for coverage_error in receipt["errors"]:
        print(f"COVERAGE FAILURE: {coverage_error}")
    return 0 if receipt["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
