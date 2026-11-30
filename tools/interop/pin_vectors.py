#!/usr/bin/env python3
"""Pin, on purpose, what every conformance gate checks the vectors against.

    python3 tools/interop/pin_vectors.py           # rewrite Spec/vector_manifest.json
    python3 tools/interop/pin_vectors.py --check   # exit 1 if it is stale

The manifest records each set's case count and one SHA-256 over every
``Spec/vectors/*.json`` file (sorted by file name; for each file the 8-byte
big-endian length and bytes of its name, then the same for its contents).
All six gates (Swift ``vectorManifestIsPinned``, Python ``release_gate``, Go
``release_gate_test.go``, TypeScript ``harness.ts``, Kotlin ``Harness.kt``, Rust
``src/conformance.rs``) recompute both and fail on any difference, so deleting or
adding a case is a deliberate act that shows up as a manifest change in review.
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VECTORS = ROOT / 'Spec' / 'vectors'
MANIFEST = ROOT / 'Spec' / 'vector_manifest.json'


def compute(directory: Path = VECTORS) -> dict:
    digest = hashlib.sha256()
    sets = {}
    for path in sorted(directory.glob('*.json'), key=lambda p: p.name.encode('utf-8')):
        raw = path.read_bytes()
        for part in (path.name.encode('utf-8'), raw):
            digest.update(len(part).to_bytes(8, 'big'))
            digest.update(part)
        document = json.loads(raw)
        name = document['vector_set']
        if name in sets:
            raise SystemExit(f'duplicate vector set {name} in {path.name}')
        sets[name] = len(document['cases'])
    return {
        'schema': 'dayward-vector-manifest/v1',
        'regenerate': 'python3 tools/interop/pin_vectors.py',
        'sets': dict(sorted(sets.items())),
        'vectors_sha256': digest.hexdigest(),
    }


def render(manifest: dict) -> str:
    return json.dumps(manifest, indent=2) + '\n'


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--check', action='store_true', help='fail if the committed manifest is stale')
    args = parser.parse_args()
    fresh = render(compute())
    if args.check:
        current = MANIFEST.read_text() if MANIFEST.exists() else ''
        if current != fresh:
            print('Spec/vector_manifest.json is stale; run python3 tools/interop/pin_vectors.py', file=sys.stderr)
            return 1
        print('Spec/vector_manifest.json matches Spec/vectors')
        return 0
    MANIFEST.write_text(fresh)
    print(f'pinned {sum(compute()["sets"].values())} cases in {len(compute()["sets"])} sets')
    return 0


if __name__ == '__main__':
    sys.exit(main())
