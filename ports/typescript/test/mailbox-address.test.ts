import { notStrictEqual, strictEqual, throws } from 'node:assert/strict';
import { hkdfSync } from 'node:crypto';
import { describe, it } from 'node:test';

import {
  PairSecret,
  derivePairMessageKey,
  deriveMailboxAddress,
  mailboxAddressFromPairSecretBytes,
  preflightPairId,
} from '../src/index.ts';

// Wire 0.2 (TRANSPORT.md §13.11): the long-term mailbox address derives from the PairSecret.
const SECRET = PairSecret.fromBytes(Uint8Array.from({ length: 32 }, (_, i) => (i === 0 ? 0x80 : i)));
const PAIR_ID = '0123456789abcdef'.repeat(4);
const code = (wanted: string) => (e: unknown) => (e as { code?: string }).code === wanted;

/** The rule, written out independently of the library: HKDF(PairSecret, "dayward-v2", label|pairId). */
function expected(secret: Uint8Array, pairId: string): string {
  return Buffer.from(hkdfSync('sha256', secret, 'dayward-v2', `dayward/mailbox-address/v2|${pairId}`, 32)).toString('hex');
}

describe('mailbox address', () => {
  it('is HKDF-SHA256(PairSecret, "dayward-v2", "dayward/mailbox-address/v2|" + pairId)', () => {
    const secret = Uint8Array.from({ length: 32 }, (_, i) => i ^ 0x5a);
    strictEqual(mailboxAddressFromPairSecretBytes(secret, PAIR_ID), expected(secret, PAIR_ID));
    strictEqual(deriveMailboxAddress(PairSecret.fromBytes(secret), PAIR_ID), expected(secret, PAIR_ID));
  });

  it('is relay-shaped, and never the pairId or the envelope key', () => {
    const x = deriveMailboxAddress(SECRET, PAIR_ID);
    preflightPairId(x);
    notStrictEqual(x, PAIR_ID);
    notStrictEqual(x, Buffer.from(derivePairMessageKey(SECRET, PAIR_ID)).toString('hex'));
  });

  it('changes with the secret and with the pairId', () => {
    const x = deriveMailboxAddress(SECRET, PAIR_ID);
    notStrictEqual(deriveMailboxAddress(PairSecret.fromBytes(new Uint8Array(32).fill(0x11)), PAIR_ID), x);
    notStrictEqual(deriveMailboxAddress(SECRET, 'fedcba9876543210'.repeat(4)), x);
  });

  it('refuses a malformed pairId', () => {
    for (const bad of ['', PAIR_ID.toUpperCase(), PAIR_ID.slice(0, -1), PAIR_ID + '0', PAIR_ID + '\n',
      PAIR_ID.slice(0, -1) + 'g', PAIR_ID.slice(0, -1) + '١', 'dayward/mailbox-address/v2|' + PAIR_ID]) {
      throws(() => deriveMailboxAddress(SECRET, bad), code('invalid_pair_id'));
      throws(() => mailboxAddressFromPairSecretBytes(new Uint8Array(32), bad), code('invalid_pair_id'));
    }
  });

  it('refuses an all-zero or wrong-length secret', () => {
    throws(() => mailboxAddressFromPairSecretBytes(new Uint8Array(32), PAIR_ID), code('degenerate_pair_secret'));
    throws(() => mailboxAddressFromPairSecretBytes(new Uint8Array(0), PAIR_ID), code('invalid_pair_secret_length'));
    throws(() => mailboxAddressFromPairSecretBytes(new Uint8Array(33), PAIR_ID), code('invalid_pair_secret_length'));
  });
});
