import { createHash } from 'node:crypto';

import { fail } from './errors.ts';
import { Ed25519PublicKey } from './keys.ts';
import type { Did } from './keys.ts';
import { toHexLower, utf8 } from './internal/bytes.ts';

/**
 * A `pairId`: 64 lowercase hex characters, the SHA-256 of the two sorted DIDs joined by `|`.
 *
 * It is also a BEARER CAPABILITY (PROTOCOL.md §4.3) — holding the string is the entire
 * authorisation to read and write that pair's relay mailbox. Everything in this file that
 * looks like paranoia is that.
 */
export type PairId = string & { readonly __brand: 'PairId' };

/**
 * The frozen derivation (§4.1). Does NOT validate its inputs, deliberately.
 *
 *     sorted = sort([didA, didB])          # lexicographic by UTF-8 bytes
 *     pairId = HEX(SHA256(UTF8(sorted[0] ‖ "|" ‖ sorted[1])))
 *
 * The `|` join is ambiguous over arbitrary strings — derive("a|b","c") collides with
 * derive("a","b|c") — and it is NOT ambiguous over real `did:key` strings, because the
 * base58btc alphabet contains no `|` at all. Validating the inputs is what closes it, which
 * is what `derivePairIdChecked` is for and why callers should use that one.
 *
 * The hash itself MUST NOT change, ever, including for inputs no honest caller can produce:
 * it is an HKDF input, a dedupe key and a value persisted on every device.
 */
export function derivePairId(didA: string, didB: string): PairId {
  const sorted = [didA, didB].sort(compareByUtf8);
  const joined = `${sorted[0] as string}|${sorted[1] as string}`;
  return toHexLower(createHash('sha256').update(utf8(joined)).digest()) as PairId;
}

/**
 * The derivation you should be calling (§4.2): both inputs must decode as well-formed
 * `did:key` strings — every check of §3.3, including the small-order blacklist — before the
 * hash runs.
 */
export function derivePairIdChecked(didA: string, didB: string): PairId {
  for (const did of [didA, didB]) {
    if (!Ed25519PublicKey.isValidDid(did)) fail('invalid_did', 'pairId inputs must be well-formed did:key strings');
  }
  return derivePairId(didA, didB);
}

/** Sorts by UTF-8 byte value rather than by UTF-16 code unit; they diverge above U+FFFF. */
function compareByUtf8(a: string, b: string): number {
  if (a === b) return 0;
  const ab = utf8(a);
  const bb = utf8(b);
  const n = Math.min(ab.length, bb.length);
  for (let i = 0; i < n; i += 1) {
    const d = (ab[i] as number) - (bb[i] as number);
    if (d !== 0) return d;
  }
  return ab.length - bb.length;
}

/** True for the shape the relay's own regex pins: exactly 64 lowercase hex characters. */
export function isPairId(value: string): value is PairId {
  return /^[a-f0-9]{64}$/.test(value);
}

/**
 * The ONLY form of a `pairId` that may appear in a log line, an error, a crash report or an
 * analytics event (§4.3). Truncated to 8 characters, which is not enough to address a mailbox.
 */
export function redactPairId(pairId: string): string {
  return pairId.length <= 8 ? pairId : `${pairId.slice(0, 8)}…`;
}

export type { Did };
