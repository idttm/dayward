import { notStrictEqual, strictEqual, throws } from 'node:assert/strict';
import { describe, it } from 'node:test';

import {
  X25519PrivateKey,
  X25519PublicKey,
  deriveMailboxAddress,
  deriveMessageKey,
  mailboxAddressFromSharedSecret,
  preflightPairId,
} from '../src/index.ts';

// RFC 7748 section 6.1 test keys; the known answer is pinned here independently of the vectors.
const hex = (s: string): Uint8Array => Uint8Array.from(Buffer.from(s, 'hex'));
const RFC_ALICE = X25519PrivateKey.fromBytes(hex('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a'));
const RFC_BOB = X25519PrivateKey.fromBytes(hex('5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb'));
const RFC_SHARED = hex('4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742');
const PAIR_ID = '0123456789abcdef'.repeat(4);
const EXPECTED = 'f9210a2fb18315868350c6f8ee555e30e8253908b368ed472b36a12a49dda7f7';
const code = (wanted: string) => (e: unknown) => (e as { code?: string }).code === wanted;

describe('mailbox address', () => {
  it('gives the RFC 7748 known answer from both sides and from the raw secret', () => {
    strictEqual(deriveMailboxAddress(RFC_ALICE, RFC_BOB.publicKey, PAIR_ID), EXPECTED);
    strictEqual(deriveMailboxAddress(RFC_BOB, RFC_ALICE.publicKey, PAIR_ID), EXPECTED);
    strictEqual(mailboxAddressFromSharedSecret(RFC_SHARED, PAIR_ID), EXPECTED);
  });

  it('is symmetric for fresh keys, relay-shaped, and never the pairId or the envelope key', () => {
    for (let i = 0; i < 16; i += 1) {
      const a = X25519PrivateKey.generate();
      const b = X25519PrivateKey.generate();
      const x = deriveMailboxAddress(a, b.publicKey, PAIR_ID);
      strictEqual(x, deriveMailboxAddress(b, a.publicKey, PAIR_ID));
      notStrictEqual(x, PAIR_ID);
      preflightPairId(x);
      notStrictEqual(x, Buffer.from(deriveMessageKey(a, b.publicKey, PAIR_ID)).toString('hex'));
    }
  });

  it('changes with either key and with the pairId', () => {
    const other = X25519PrivateKey.generate();
    notStrictEqual(deriveMailboxAddress(RFC_ALICE, other.publicKey, PAIR_ID), EXPECTED);
    notStrictEqual(deriveMailboxAddress(other, RFC_BOB.publicKey, PAIR_ID), EXPECTED);
    notStrictEqual(mailboxAddressFromSharedSecret(RFC_SHARED, 'fedcba9876543210'.repeat(4)), EXPECTED);
  });

  it('refuses a malformed pairId before key agreement', () => {
    const lowOrder = X25519PublicKey.fromBytes(new Uint8Array(32));
    for (const bad of ['', PAIR_ID.toUpperCase(), PAIR_ID.slice(0, -1), PAIR_ID + '0', PAIR_ID + '\n',
      PAIR_ID.slice(0, -1) + 'g', PAIR_ID.slice(0, -1) + '١', 'dayward/mailbox-address/v1|' + PAIR_ID]) {
      throws(() => deriveMailboxAddress(RFC_ALICE, lowOrder, bad), code('invalid_pair_id'));
      throws(() => mailboxAddressFromSharedSecret(new Uint8Array(32), bad), code('invalid_pair_id'));
    }
  });

  it('refuses an all-zero or empty secret and a low-order peer key', () => {
    throws(() => mailboxAddressFromSharedSecret(new Uint8Array(32), PAIR_ID), code('degenerate_agreement_key'));
    throws(() => mailboxAddressFromSharedSecret(new Uint8Array(0), PAIR_ID), code('degenerate_agreement_key'));
    const one = new Uint8Array(32);
    one[0] = 1;
    for (const point of [new Uint8Array(32), one]) {
      throws(() => deriveMailboxAddress(RFC_ALICE, X25519PublicKey.fromBytes(point), PAIR_ID), code('degenerate_agreement_key'));
    }
  });
});
