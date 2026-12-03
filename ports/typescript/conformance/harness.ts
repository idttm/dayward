/**
 * The conformance harness.
 *
 * This exists before any of the protocol code it scores, on purpose. A port that writes a
 * thousand lines and then goes looking for a runner has produced a thousand lines of
 * assertion-free prose; a port that starts here has something telling it the truth from the
 * first commit.
 *
 * The contract, from `Spec/VECTOR_FORMAT.md`:
 *   - every set in `Spec/vectors/` is loaded, and every case in it is run;
 *   - results are reported PER CASE, BY NAME;
 *   - a set with no handler is reported SKIPPED, loudly, case by case — silence about a set
 *     is not a pass;
 *   - the final summary is per set: passed / failed / skipped.
 */

import { createHash } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join, resolve } from 'node:path';

export const VECTORS_DIR = fileURLToPath(new URL('../../../Spec/vectors/', import.meta.url));

export interface VectorCase {
  readonly name: string;
  readonly expected?: 'accept' | 'reject';
  readonly reason?: string;
  readonly reason_advisory?: boolean;
  readonly [key: string]: unknown;
}

export interface VectorSet {
  readonly vector_set: string;
  readonly spec_version: string;
  readonly description: string;
  readonly cases: readonly VectorCase[];
  readonly [key: string]: unknown;
}

/** What a handler returns for one case. `skip` is a first-class, visible outcome. */
export type Outcome =
  | { readonly kind: 'pass'; readonly note?: string }
  | { readonly kind: 'fail'; readonly note: string }
  | { readonly kind: 'skip'; readonly note: string };

export const pass = (note?: string): Outcome => (note === undefined ? { kind: 'pass' } : { kind: 'pass', note });
export const fail = (note: string): Outcome => ({ kind: 'fail', note });
export const skip = (note: string): Outcome => ({ kind: 'skip', note });

/** A handler runs one case of one set. Throwing is a failure, never a crash. */
export type CaseHandler = (c: VectorCase, set: VectorSet) => Outcome;

export const REQUIRED_SETS = ['did_key','pair_id','jws','wire_encoding','envelope','key_confirmation','links','relay_http','one_scan','one_scan_receipt','timestamps','mailbox_address','pair_secret','pq_carrier','pq_keys'];
export let vectorsSha256 = '';
/** Differences from Spec/vector_manifest.json found by the last `loadSets`; empty when pinned. */
export let manifestErrors: string[] = [];

/** $DAYWARD_VECTOR_MANIFEST, else `vector_manifest.json` next to the vectors directory. */
export function manifestPath(directory: string): string {
  return process.env.DAYWARD_VECTOR_MANIFEST ?? join(dirname(resolve(directory)), 'vector_manifest.json');
}

/** Compares per-set case counts and the digest with the pinned manifest. */
export function checkManifest(sets: readonly VectorSet[], digest: string, path: string): string[] {
  let manifest: { sets?: Record<string, number>; vectors_sha256?: string };
  try {
    manifest = JSON.parse(readFileSync(path, 'utf8'));
  } catch {
    return ['vector manifest missing or unreadable'];
  }
  const errors: string[] = [];
  const pinned = manifest.sets ?? {};
  const names = sets.map(s => s.vector_set).sort();
  if (JSON.stringify(Object.keys(pinned).sort()) !== JSON.stringify(names)) {
    errors.push('vector sets differ from the pinned manifest');
  } else {
    for (const set of sets) {
      if (pinned[set.vector_set] !== set.cases.length) {
        errors.push(`${set.vector_set}: ${set.cases.length} cases, manifest pins ${pinned[set.vector_set]}`);
      }
    }
  }
  if (manifest.vectors_sha256 !== digest) errors.push('vectors_sha256 differs from the pinned manifest');
  return errors;
}
export function loadSets(directory = process.env.DAYWARD_VECTORS ?? VECTORS_DIR): VectorSet[] {
  const files = readdirSync(directory)
    .filter((f) => f.endsWith('.json'))
    .sort();
  const digest = createHash('sha256');
  const sets = files.map(f => {
    const raw = readFileSync(join(directory, f));
    for (const part of [Buffer.from(f, 'utf8'), raw]) {
      const size = Buffer.alloc(8); size.writeBigUInt64BE(BigInt(part.length));
      digest.update(size).update(part);
    }
    return JSON.parse(raw.toString('utf8')) as VectorSet;
  });
  validateInventory(sets);
  vectorsSha256 = digest.digest('hex');
  manifestErrors = checkManifest(sets, vectorsSha256, manifestPath(directory));
  return sets;
}

export function validateInventory(sets: readonly VectorSet[]): void {
  const names = sets.map(s => s.vector_set);
  if (new Set(names).size !== names.length || names.some(n => typeof n !== 'string' || !n) || REQUIRED_SETS.some(n => !names.includes(n))) throw new Error('incomplete or duplicate vector inventory');
  for (const set of sets) {
    if (!Array.isArray(set.cases) || !set.cases.length) throw new Error('empty vector set');
    const cases = set.cases.map(c => c.name);
    if (cases.some(n => typeof n !== 'string' || !n) || new Set(cases).size !== cases.length) throw new Error('invalid or duplicate case name');
  }
}

// ---------------------------------------------------------------------------
// Scoring an accept/reject case
// ---------------------------------------------------------------------------

/** The shape every protocol failure in this library takes: a stable machine code. */
interface CodedError {
  readonly code: string;
  readonly message: string;
}

function coded(e: unknown): CodedError {
  if (typeof e === 'object' && e !== null && typeof (e as { code?: unknown }).code === 'string') {
    return { code: (e as { code: string }).code, message: String((e as Error).message ?? '') };
  }
  return { code: '<untyped>', message: e instanceof Error ? `${e.name}: ${e.message}` : String(e) };
}

/**
 * Runs `body` and scores it against the case's `expected` / `reason`.
 *
 * `reason_advisory` (VECTOR_FORMAT.md rule 4) means two independently-correct ports may name
 * a different reason for the same rejection — the accept/reject verdict stays normative, the
 * string does not. Those cases pass on the verdict and report what we actually said, so the
 * divergence is visible rather than hidden.
 */
export function score(c: VectorCase, body: () => void): Outcome {
  const expected = c.expected ?? 'accept';
  let thrown: unknown;
  let threw = false;
  try {
    body();
  } catch (e) {
    threw = true;
    thrown = e;
  }

  if (expected === 'accept') {
    if (!threw) return pass();
    const e = coded(thrown);
    return fail(`expected accept, rejected with ${e.code} (${e.message})`);
  }

  if (!threw) return fail(`expected reject (${c.reason ?? 'unspecified'}), but it was ACCEPTED`);

  const e = coded(thrown);
  if (e.code === '<untyped>') {
    return fail(`rejected, but not with a typed protocol error: ${e.message}`);
  }
  if (c.reason === undefined) return pass(`rejected with ${e.code}`);
  if (c.reason_advisory === true) {
    return e.code === c.reason
      ? pass()
      : pass(`advisory reason differs: vector says ${c.reason}, we say ${e.code}`);
  }
  if (e.code !== c.reason) return fail(`rejected with ${e.code}, vector requires ${c.reason}`);
  return pass();
}

/** Asserts inside a handler. Use for the byte-equality half of an accept case. */
export function expect(condition: boolean, note: string): void {
  if (!condition) throw new ConformanceMismatch(note);
}

export function expectEqual(actual: unknown, wanted: unknown, what: string): void {
  if (actual !== wanted) {
    throw new ConformanceMismatch(`${what}\n      expected: ${String(wanted)}\n      actual:   ${String(actual)}`);
  }
}

export class ConformanceMismatch extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ConformanceMismatch';
  }
}

// ---------------------------------------------------------------------------
// Reporting
// ---------------------------------------------------------------------------

export interface SetResult {
  readonly set: string;
  readonly passed: number;
  readonly failed: number;
  readonly skipped: number;
}

const GREEN = '[32m';
const RED = '[31m';
const YELLOW = '[33m';
const DIM = '[2m';
const RESET = '[0m';
const colour = process.stdout.isTTY === true;
const c = (code: string, s: string): string => (colour ? `${code}${s}${RESET}` : s);

export function runSet(set: VectorSet, handler: CaseHandler | undefined): SetResult {
  const total = set.cases.length;
  console.log(`\n${c(DIM, '──')} ${set.vector_set} ${c(DIM, `(${total} cases)`)}`);

  if (handler === undefined) {
    console.log(c(YELLOW, `   SKIPPED SET — no handler registered; all ${total} cases unrun`));
    for (const kase of set.cases) console.log(`   ${c(YELLOW, 'skip')} ${kase.name}`);
    return { set: set.vector_set, passed: 0, failed: 0, skipped: total };
  }

  let passed = 0;
  let failed = 0;
  let skipped = 0;

  for (const kase of set.cases) {
    let outcome: Outcome;
    try {
      outcome = handler(kase, set);
    } catch (e) {
      outcome = fail(`handler threw: ${e instanceof Error ? `${e.name}: ${e.message}` : String(e)}`);
    }
    switch (outcome.kind) {
      case 'pass':
        passed += 1;
        console.log(`   ${c(GREEN, 'pass')} ${kase.name}${outcome.note ? c(DIM, `  — ${outcome.note}`) : ''}`);
        break;
      case 'fail':
        failed += 1;
        console.log(`   ${c(RED, 'FAIL')} ${kase.name}\n        ${outcome.note}`);
        break;
      case 'skip':
        skipped += 1;
        console.log(`   ${c(YELLOW, 'skip')} ${kase.name}${c(DIM, `  — ${outcome.note}`)}`);
        break;
    }
  }

  return { set: set.vector_set, passed, failed, skipped };
}

export function printSummary(results: readonly SetResult[]): number {
  const width = Math.max(...results.map((r) => r.set.length));
  console.log(`\n${c(DIM, '════ summary ════')}`);
  let p = 0;
  let f = 0;
  let s = 0;
  for (const r of results) {
    p += r.passed;
    f += r.failed;
    s += r.skipped;
    const bits = [
      c(r.passed > 0 ? GREEN : DIM, `${String(r.passed).padStart(3)} passed`),
      c(r.failed > 0 ? RED : DIM, `${String(r.failed).padStart(3)} failed`),
      c(r.skipped > 0 ? YELLOW : DIM, `${String(r.skipped).padStart(3)} skipped`),
    ];
    console.log(`  ${r.set.padEnd(width)}   ${bits.join('   ')}`);
  }
  console.log(`  ${'TOTAL'.padEnd(width)}   ${[
    c(GREEN, `${String(p).padStart(3)} passed`),
    c(f > 0 ? RED : DIM, `${String(f).padStart(3)} failed`),
    c(s > 0 ? YELLOW : DIM, `${String(s).padStart(3)} skipped`),
  ].join('   ')}`);
  return f === 0 && s === 0 ? 0 : 1;
}
