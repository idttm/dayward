import { deepStrictEqual, notStrictEqual, ok, strictEqual, throws } from 'node:assert/strict';
import { createPublicKey, verify as nodeVerify } from 'node:crypto';
import { describe, it } from 'node:test';

import {
  Ed25519PublicKey,
  X25519PrivateKey,
  X25519PublicKey,
  assertNonZeroSharedSecret,
  computeTag,
  confirmationKey,
  deriveMessageKey,
  roleKeyedInputs,
  PairSecret,
  verifyTag,
  type Did,
  type PartyIdentity,
} from '../src/index.ts';

/**
 * The traps that DO NOT show up in the vector suite, or that show up there only by luck.
 *
 * Every test in this file exists because passing all 135 vectors is compatible with getting
 * the thing under test wrong.
 */

// ---------------------------------------------------------------------------
// Trap 1 — Ed25519 masks bit 255 before comparing to p. X25519 does not.
// ---------------------------------------------------------------------------

describe('the two canonicality rules are exactly inverted', () => {
  // A real Ed25519 public key whose bit 255 is set (`did_key.json`'s accept_high_sign_bit_set).
  const ED_HIGH_BIT = Buffer.from('_VC447FE6iRPv3c39VC8jdDCZQu8Gq2oM8oX_42_Mps', 'base64url');

  it('accepts an Ed25519 key with bit 255 set — it is the low bit of x, not part of y', () => {
    strictEqual((ED_HIGH_BIT[31] as number) & 0x80, 0x80, 'fixture must actually have the bit set');
    const key = Ed25519PublicKey.fromBytes(ED_HIGH_BIT);
    deepStrictEqual(Buffer.from(key.bytes), ED_HIGH_BIT);
  });

  it('the unmasked comparison a naive port would write rejects that same key', () => {
    // This is the bug, written out. Roughly half of all honest keys have bit 255 set, so a
    // port doing this is down ~51% of the time and it presents as "their link is broken
    // sometimes". The assertion below is what makes the masking step in `keys.ts` a tested
    // decision rather than a comment.
    const p = Buffer.alloc(32, 0xff);
    p[0] = 0xed;
    p[31] = 0x7f;
    ok(geLittleEndian(ED_HIGH_BIT, p), 'unmasked, this legitimate key compares >= p');

    const masked = Buffer.from(ED_HIGH_BIT);
    masked[31] = (masked[31] as number) & 0x7f;
    ok(!geLittleEndian(masked, p), 'masked, it is a perfectly ordinary field element');
  });

  it('rejects an X25519 key with bit 255 set — here there is no sign bit to mask away', () => {
    const honest = Buffer.from('6PmgKosYhC_nlggXZLJm_jmm9fhwCNb6uhIkoLHoN1Y', 'base64url');
    X25519PublicKey.fromBytes(honest); // fine

    const highBit = Buffer.from(honest);
    highBit[31] = (highBit[31] as number) | 0x80;
    throws(
      () => X25519PublicKey.fromBytes(highBit),
      (e: { code?: string }) => e.code === 'non_canonical_agreement_key',
      'X25519 masks bit 255 internally, so this different byte string yields an IDENTICAL shared secret — accepting it would make a confirmation tag prove possession of an equivalence class rather than of the exact advertised bytes',
    );
  });
});

function geLittleEndian(a: Uint8Array, p: Uint8Array): boolean {
  for (let i = 31; i >= 0; i -= 1) {
    if ((a[i] as number) > (p[i] as number)) return true;
    if ((a[i] as number) < (p[i] as number)) return false;
  }
  return true;
}

// ---------------------------------------------------------------------------
// Trap 2 — role-keyed transcript slots
// ---------------------------------------------------------------------------

describe('key-confirmation transcript slots are keyed by ROLE, never by sender', () => {
  const alicePriv = X25519PrivateKey.fromBytes(Buffer.from('ogAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAKI', 'base64url'));
  const bobPriv = X25519PrivateKey.fromBytes(Buffer.from('sgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAALI', 'base64url'));

  const alice: PartyIdentity = {
    did: 'did:key:z6MkvFXy4X9Xbt6fgoxETm6siJbhYjDNkraGyReiqiFuv4G7' as Did,
    agreementPublicKey: alicePriv.publicKey,
  };
  const bob: PartyIdentity = {
    did: 'did:key:z6MktX5zTGistx2v3jN3U9Uvfe6nvSTNjF8tGYzBhpA8oHBN' as Did,
    agreementPublicKey: bobPriv.publicKey,
  };
  const mallory: PartyIdentity = {
    did: 'did:key:z6Mkj7EbzZQqoCnU8vHRDdsuEBPcPudd21mJAyjw2Ej7KrfS' as Did,
    agreementPublicKey: bobPriv.publicKey,
  };

  const sessionId = '6f1d5b2c-0a34-4f7e-9c11-8b2d3e4f5a60';
  const bindingHash = 'ab'.repeat(32);

  const bobProducesLeg2 = roleKeyedInputs({
    leg: 'accept',
    sessionId,
    bindingHash,
    myRole: 'responder',
    me: bob,
    peer: alice,
    key: bobPriv,
  });

  const aliceVerifiesLeg2 = roleKeyedInputs({
    leg: 'accept',
    sessionId,
    bindingHash,
    myRole: 'initiator',
    me: alice,
    peer: bob,
    key: alicePriv,
  });

  it('both sides compute the identical tag for leg 2 — this is the honest two-party path', () => {
    deepStrictEqual(Buffer.from(computeTag(bobProducesLeg2)), Buffer.from(computeTag(aliceVerifiesLeg2)));
  });

  it('the honest path is exactly what a SENDER-keyed port also passes, which is why it proves nothing on its own', () => {
    // On leg 2, Bob is both the responder AND the sender, so "put the sender in slot 6" and
    // "put the responder in slot 6" pick the same party. A port with the bug sails through
    // here. The next test is the one that catches it.
    ok(true);
  });

  it('THE REGRESSION TEST: a tag built with the peer in the device\'s OWN role slot must not verify', () => {
    // Direction 2 of the attack turns on exactly one field — slot 6, `responder_did`. If Alice
    // fills it from the accept she is holding rather than from her persisted record of Bob,
    // then a relaying Mallory who substitutes her own DID makes the two transcripts agree and
    // Alice accepts a binding that places Bob's key beside Mallory's identity.
    const honestTag = computeTag(bobProducesLeg2);

    const aliceTrustingTheMessage = roleKeyedInputs({
      leg: 'accept',
      sessionId,
      bindingHash,
      myRole: 'initiator',
      me: alice,
      peer: mallory, // <- the DID echoed out of the message, not the one on record
      key: alicePriv,
    });

    throws(
      () => verifyTag(aliceTrustingTheMessage, honestTag),
      (e: { code?: string }) => e.code === 'tag_mismatch',
      'substituting slot 6 must break the tag',
    );

    // And the mirror: Alice putting HERSELF in the responder slot — the shape a sender-keyed
    // port produces when it is verifying a leg it did not send.
    const senderKeyedMistake = {
      ...aliceVerifiesLeg2,
      initiator: bob,
      responder: alice,
    };
    throws(
      () => verifyTag(senderKeyedMistake, honestTag),
      (e: { code?: string }) => e.code === 'tag_mismatch',
    );
  });

  it('the leg-2 tag does not verify as a leg-3 tag', () => {
    // Wire 0.2: leg 3 is keyed from the PairSecret, so the X25519 key cannot even be offered...
    const asAck = { ...aliceVerifiesLeg2, leg: 'ack' as const };
    throws(() => verifyTag(asAck, computeTag(bobProducesLeg2)), (e: { code?: string }) => e.code === 'leg_requires_pair_secret');
    // ...and under any PairSecret the leg-2 tag is still not a leg-3 tag.
    const underSecret = roleKeyedInputs({ leg: 'ack', sessionId, bindingHash, myRole: 'responder', me: bob, peer: alice,
      key: PairSecret.fromBytes(new Uint8Array(32).fill(3)) });
    throws(() => verifyTag(underSecret, computeTag(bobProducesLeg2)), (e: { code?: string }) => e.code === 'tag_mismatch');
  });

  it('K_conf is never the message key, even for the same pair of agreement keys', () => {
    const pairId = '05db6f1bd5f48a8a624c3bb734788a6e19541d1df7f36b938c2986e8f8777e60';
    const kConf = Buffer.from(confirmationKey(bobPriv, alice.agreementPublicKey, sessionId)).toString('hex');
    const kMsg = Buffer.from(deriveMessageKey(bobPriv, alice.agreementPublicKey, pairId)).toString('hex');
    notStrictEqual(kConf, kMsg, 'the two salts must give two independent keys from one Z');
  });
});

// ---------------------------------------------------------------------------
// Trap 3 — the all-zero shared secret check your library's throw will hide
// ---------------------------------------------------------------------------

describe('the contributory-behaviour guard', () => {
  it('rejects an all-zero shared secret, tested DIRECTLY rather than through the ECDH', () => {
    // OpenSSL, behind node:crypto, already throws for every low-order input, so a test that
    // feeds a low-order point passes via that throw and never reaches this branch at all.
    // BoringSSL-based backends do not reject the contributory case, and then this check is
    // the only thing that saves you. So it is tested on a hand-built buffer.
    throws(
      () => assertNonZeroSharedSecret(new Uint8Array(32)),
      (e: { code?: string }) => e.code === 'degenerate_agreement_key',
    );
    assertNonZeroSharedSecret(Uint8Array.of(...new Array<number>(31).fill(0), 1));
  });

  it('and the ECDH path fails closed for the all-zero u-coordinate too', () => {
    const mine = X25519PrivateKey.generate();
    const zero = X25519PublicKey.fromBytes(new Uint8Array(32));
    throws(() => mine.sharedSecret(zero), (e: { code?: string }) => e.code === 'degenerate_agreement_key');
  });
});

// ---------------------------------------------------------------------------
// Trap 4 — why the small-order blacklist cannot be left to the crypto library
// ---------------------------------------------------------------------------

describe('small-order Ed25519 keys', () => {
  // The identity point, y = 1. Order 1: the dangerous one.
  const IDENTITY = Buffer.from('0100000000000000000000000000000000000000000000000000000000000000', 'hex');

  it('rejects the identity key independently of the backend forgery policy', (t) => {
    // [S]B == R + [h]A with S = 0 and R = A reduces to [h+1]A == O, which for an order-1 point
    // holds for EVERY message. So `A ‖ 0^32` is a 64-byte "signature" that verifies with no
    // private key involved anywhere. Some OpenSSL versions now reject it. Either
    // backend policy must leave the library's own blacklist in force.
    const spki = Buffer.concat([
      Buffer.from([0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00]),
      IDENTITY,
    ]);
    const key = createPublicKey({ key: spki, format: 'der', type: 'spki' });
    const forged = Buffer.concat([IDENTITY, Buffer.alloc(32)]);
    const backendAccepts = nodeVerify(null, Buffer.from('any message at all'), key, forged);
    t.diagnostic(`backend accepts the degenerate signature: ${backendAccepts}`);
    throws(() => Ed25519PublicKey.fromBytes(IDENTITY), (e: { code?: string }) => e.code === 'small_order_public_key');
  });

  it('so this library refuses the key outright', () => {
    throws(() => Ed25519PublicKey.fromBytes(IDENTITY), (e: { code?: string }) => e.code === 'small_order_public_key');
  });
});
