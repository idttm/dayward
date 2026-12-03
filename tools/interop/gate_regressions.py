#!/usr/bin/env python3
"""Verify that real CLI release gates fail on missing or inconsistent evidence."""
import argparse
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]


def receipts_in(stdout):
    """`DAYWARD_RECEIPT {...}` lines (Go, TypeScript, Kotlin, Rust), or the whole --json document (Python)."""
    found = [json.loads(line.removeprefix('DAYWARD_RECEIPT '))
             for line in stdout.splitlines() if line.startswith('DAYWARD_RECEIPT ')]
    if not found:
        try:
            document = json.loads(stdout)
        except ValueError:
            return []
        if isinstance(document, dict) and 'full_conformance' in document:
            found = [document]
    return found


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--commands', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    args = p.parse_args()
    commands = json.loads(args.commands.read_text())
    if set(commands) != {'python', 'typescript', 'go', 'kotlin', 'rust'}:
        raise SystemExit('All five port gates are required')
    results = []
    # The ports implement wire 0.1 until their 0.7 port lands, so CI points them at the frozen
    # corpus with DAYWARD_VECTORS / DAYWARD_VECTOR_MANIFEST (Spec/v0.6/). Default: the current corpus.
    source = Path(os.environ.get('DAYWARD_VECTORS', ROOT / 'Spec' / 'vectors'))
    pinned = Path(os.environ.get('DAYWARD_VECTOR_MANIFEST', ROOT / 'Spec' / 'vector_manifest.json'))
    modes = ['control', 'missing_set', 'empty_set', 'partial_set', 'duplicate_case', 'duplicate_set',
             'unknown_set', 'missing_manifest']
    for mode in modes:
        with tempfile.TemporaryDirectory(prefix='dayward-gate-') as tmp:
            vectors = Path(tmp) / 'vectors'
            shutil.copytree(source, vectors)
            path = vectors / 'one_scan.json'
            document = json.loads(path.read_text())
            # Every gate compares with the COMMITTED pins, wherever the vectors are.
            manifest = pinned
            if mode == 'missing_set':
                path.unlink()
            elif mode == 'empty_set':
                document['cases'] = []
                path.write_text(json.dumps(document))
            elif mode == 'partial_set':
                # Non-empty, unique, every remaining case still passes: only the
                # pinned per-set count and digest can catch this.
                document['cases'] = document['cases'][:6]
                path.write_text(json.dumps(document))
            elif mode == 'duplicate_case':
                document['cases'].append(document['cases'][0])
                path.write_text(json.dumps(document))
            elif mode == 'duplicate_set':
                (vectors / 'duplicate.json').write_text(json.dumps(document))
            elif mode == 'unknown_set':
                (vectors / 'future.json').write_text(json.dumps({'vector_set': 'future', 'cases': [{'name': 'required'}]}))
            elif mode == 'missing_manifest':
                manifest = Path(tmp) / 'absent_manifest.json'
            for name, config in commands.items():
                argv = [a.replace('{vectors}', str(vectors)) for a in config['argv']]
                env = dict(os.environ, DAYWARD_VECTORS=str(vectors), DAYWARD_REQUIRE_FULL='1',
                           DAYWARD_VECTOR_MANIFEST=str(manifest))
                result = subprocess.run(argv, cwd=ROOT / config.get('cwd', '.'), env=env,
                                        text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
                receipts = receipts_in(result.stdout)
                if mode == 'control':
                    # Without this the scenarios below would pass against a gate that always fails.
                    assert result.returncode == 0, (name, mode, result.stdout[-4000:])
                    assert receipts and all(r['full_conformance'] for r in receipts), (name, mode)
                    print(name, mode, 'accepted', json.dumps(receipts[-1].get('totals')), flush=True)
                    # Evidence in the CI log that the new sets and the pins really ran in this port.
                    for line in result.stdout.splitlines():
                        text = line.strip()
                        if 'vector manifest' in text or re.match(r'(timestamps|one_scan_receipt|mailbox_address)\s+\d', text):
                            print('   ', name, text, flush=True)
                    for row in receipts[-1].get('sets', []):
                        if row.get('set') in ('timestamps', 'one_scan_receipt', 'mailbox_address'):
                            print('   ', name, json.dumps(row), flush=True)
                else:
                    assert result.returncode != 0, (name, mode, result.stdout[-4000:])
                    assert not any(r['full_conformance'] for r in receipts), (name, mode)
                    print(name, mode, 'rejected', flush=True)
                results.append(dict(language=name, scenario=mode, exit=result.returncode, result='pass'))
    args.output.write_text(json.dumps({'ok': True, 'cases': results}, indent=2) + '\n')


if __name__ == '__main__':
    main()
