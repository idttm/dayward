import { createHash } from 'node:crypto';

import { derivePairIdChecked } from '../../src/pair-id.ts';
import { expectEqual, score, type CaseHandler } from '../harness.ts';

/**
 * `pair_id.json` — the derivation, and the validating sibling that closes the `|` ambiguity.
 *
 * Accept cases are checked twice: against the vector's `pair_id_hex`, and against a SHA-256
 * of the vector's own `preimage_utf8`. The second check pins the SORT — a port that hashes
 * in call order gets the right answer for `accept_alice_then_bob` and the wrong one for
 * `accept_bob_then_alice`, and both cases carry the same preimage.
 */
export const pairId: CaseHandler = (c) =>
  score(c, () => {
    const id = derivePairIdChecked(c.did_a as string, c.did_b as string);
    if (c.expected === 'reject') return;
    expectEqual(id, c.pair_id_hex, 'pairId');
    const fromPreimage = createHash('sha256').update(c.preimage_utf8 as string, 'utf8').digest('hex');
    expectEqual(id, fromPreimage, 'pairId equals SHA-256 of the stated preimage');
  });
