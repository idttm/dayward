import { deepStrictEqual, ok, strictEqual, throws } from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { describe, it } from 'node:test';

import {
  CompositeSigningKey,
  Instant,
  MlDsa65PrivateKey,
  PairIdentity,
  X25519PrivateKey,
  X25519PublicKey,
  XWingPrivateKey,
  buildConnectLink,
  checkedKemPublicKey,
  compactJwsHash,
  completeConnectAsResponder,
  derivePairIdChecked,
  makeConnectAccept,
  makeConnectAck,
  makeConnectRequest,
  parseConnectLink,
  signConnectAck,
  truncatedDisplayName,
  xwingCiphertextHasLowOrderX25519Part,
  xwingEncapsulate,
  xwingPublicKeyPassesModulusCheck,
} from '../src/index.ts';
import {
  checkDepositAgainstWrapper,
  checkOneScanBinding,
  checkOneScanFreshness,
  decodeFirstContact,
  decodeOneScan,
  decodeOneScanQR,
  depositBindingHash,
  encodeFirstContact,
  encodeOneScan,
  encodeOneScanQR,
  oneScanMessage,
  openFirstContact,
  sealFirstContact,
} from '../src/one-scan.ts';
import { computeTag, roleKeyedInputs, verifyTag } from '../src/key-confirmation.ts';

/**
 * The 2026-12-03 spec pass (PROTOCOL.md §8.11, TRANSPORT.md §13.10.3, §14.3–14.4): the
 * flow-level refusals no vector can pin, each at its live call site.
 */

const code = (c: string) => (e: { code?: string }) => e.code === c;
const b64 = (b: Uint8Array): string => Buffer.from(b).toString('base64');
const utf8Bytes = (s: string): number => Buffer.byteLength(s, 'utf8');

describe('display_name: 256 UTF-8 bytes, truncated by the sender at a grapheme boundary', () => {
  it('keeps whole emoji with skin tones, flags and ZWJ sequences', () => {
    const thumbs = '\u{1F44D}\u{1F3FD}'; // 8 bytes, one grapheme
    const name = 'a' + thumbs.repeat(64);
    const cut = truncatedDisplayName(name);
    strictEqual(cut, 'a' + thumbs.repeat(31), '1 + 31 × 8 = 249 bytes; one more would be 257');
    ok(name.startsWith(cut), 'a byte prefix of the original');

    const flag = '\u{1F1FA}\u{1F1E6}'; // 8 bytes
    const flags = truncatedDisplayName('bb' + flag.repeat(40));
    strictEqual(flags, 'bb' + flag.repeat(31));

    const family = '\u{1F468}‍\u{1F469}‍\u{1F467}'; // 18 bytes
    const families = truncatedDisplayName(family.repeat(20));
    strictEqual(families, family.repeat(14), '14 × 18 = 252');

    const marks = 'é'; // 3 bytes, a letter with its mark
    strictEqual(truncatedDisplayName('x' + marks.repeat(100)), 'x' + marks.repeat(85));
    strictEqual(truncatedDisplayName('n'.repeat(256)), 'n'.repeat(256), 'exactly 256 bytes is kept');
    strictEqual(truncatedDisplayName('n'.repeat(257)), 'n'.repeat(256));
  });

  it('the connect flow sends the truncated name; a receiver refuses a longer one', () => {
    const a = PairIdentity.generate();
    const b = PairIdentity.generate();
    const sessionId = randomUUID();
    const long = '\u{1F600}'.repeat(100); // 400 bytes
    const request = makeConnectRequest({ initiator: a, displayName: long, sentAt: Instant.now(), sessionId });
    strictEqual(request.value.displayName, '\u{1F600}'.repeat(64));
    const seen = parseConnectLink(buildConnectLink('request', request.compactJws, sessionId), 'request');
    strictEqual(utf8Bytes(seen.value.displayName), 256);
    const accepted = makeConnectAccept({ receivedRequest: seen, responder: b, displayName: long + 'tail', sentAt: Instant.now() });
    strictEqual(accepted.accept.value.displayName, '\u{1F600}'.repeat(64));
    const link = buildConnectLink('accept', accepted.accept.compactJws, sessionId);
    ok(utf8Bytes(link) <= 1536, `accept link is ${utf8Bytes(link)} bytes`);
  });

  it('the one-scan encoder truncates an invite and a deposit name; the decoder refuses 257 bytes', () => {
    const a = PairIdentity.generate();
    const invite = {
      initiator_display_name: 'é'.repeat(200), // 400 bytes
      initiator_did: a.did,
      initiator_agreement_public_key: a.agreement.publicKey.toBase64(),
      session_id: 'session',
      capability: 'ab'.repeat(16),
      expires_at: '2026-12-01T00:00:00Z',
      initiator_pq_signing_key_commitment: b64(a.pqSigningKeyCommitment),
    };
    const qr = decodeOneScanQR(encodeOneScanQR(invite));
    strictEqual(qr.invite.initiator_display_name, 'é'.repeat(128));
    const decoded = decodeOneScan('invite', encodeOneScan('invite', invite));
    strictEqual(utf8Bytes(decoded.initiator_display_name as string), 256);
    const over = JSON.stringify({ ...invite, initiator_display_name: 'é'.repeat(128) + 'x' });
    throws(() => decodeOneScan('invite', over), code('invalid_display_name'));
  });
});

describe('connect links: build and parse order (TRANSPORT.md §14.3–14.4)', () => {
  const sessionId = '6f1d5b2c-0a34-4f7e-9c11-8b2d3e4f5a60';
  const host = 'https://share.example.com';

  it('a builder refuses a link over 1536 bytes as link_too_long; a parser refuses it before decoding', () => {
    const jws = `${'a'.repeat(700)}.${'b'.repeat(700)}.${'c'.repeat(200)}`;
    throws(() => buildConnectLink('request', jws, sessionId), code('link_too_long'));
    throws(() => parseConnectLink(`${host}/connect/${sessionId}#j=${jws}`, 'request'), code('link_too_long'));
  });

  it('the raw-text checks of step 2 and the 0.6 fragment', () => {
    const jws = 'eyJh.eyJh.c2ln';
    throws(() => parseConnectLink(`${host}/connect/${sessionId}#p=eyJqd3MiOiJ4In0`, 'request'), code('legacy_protocol'));
    throws(() => parseConnectLink(`https://share.example.com:443/connect/${sessionId}#j=${jws}`, 'request'), code('invalid_link'));
    throws(() => parseConnectLink(`https://user@share.example.com/connect/${sessionId}#j=${jws}`, 'request'), code('invalid_link'));
    throws(() => parseConnectLink(`${host}/connect/${sessionId}?x=1#j=${jws}`, 'request'), code('invalid_link'));
    throws(() => parseConnectLink(`${host}/connect/../connect/${sessionId}#j=${jws}`, 'request'), code('invalid_link'));
    throws(() => parseConnectLink(`${host}/connect/${sessionId}%20#j=${jws}`, 'request'), code('invalid_link'));
    throws(() => parseConnectLink(`${host}/connect/${sessionId}#`, 'request'), code('missing_fragment'));
    throws(() => parseConnectLink(`${host}/connect/${sessionId}#j=`, 'request'), code('invalid_fragment_payload'));
    throws(() => parseConnectLink(`${host}/connect/${sessionId}#x=${jws}`, 'request'), code('invalid_fragment_payload'));
  });

  it('every JWS failure of a link leg is proof_of_possession_failed', () => {
    const a = PairIdentity.generate();
    const request = makeConnectRequest({ initiator: a, displayName: 'Alex', sentAt: Instant.now(), sessionId });
    const [h, p, s] = request.compactJws.split('.') as [string, string, string];
    const flipped = s.slice(0, 10) + (s[10] === 'A' ? 'B' : 'A') + s.slice(11);
    throws(() => parseConnectLink(`${host}/connect/${sessionId}#j=${h}.${p}.${flipped}`, 'request'), code('proof_of_possession_failed'));
    throws(() => parseConnectLink(`${host}/connect/${sessionId}#j=${h}.${p}.${s.slice(4)}`, 'request'), code('proof_of_possession_failed'));
  });

  it('a 0.6 JWS inside a #j= link is legacy_protocol, not collapsed (§14.3 step 11)', () => {
    const a = PairIdentity.generate();
    const request = makeConnectRequest({ initiator: a, displayName: 'Alex', sentAt: Instant.now(), sessionId });
    const [, p] = request.compactJws.split('.') as [string, string, string];
    const legacyHeader = Buffer.from('{"alg":"EdDSA","typ":"rdv-connect-req+jws"}').toString('base64url');
    const input = `${legacyHeader}.${p}`;
    const sig = Buffer.from(a.signing.ed25519.sign(Buffer.from(input, 'ascii'))).toString('base64url');
    throws(() => parseConnectLink(`${host}/connect/${sessionId}#j=${input}.${sig}`, 'request'), code('legacy_protocol'));
    // Another 0.7 leg's header under this prefix still collapses.
    const accept = Buffer.from('{"alg":"EdDSA","typ":"rdv-connect-acc-v2+jws"}').toString('base64url');
    throws(() => parseConnectLink(`${host}/connect/${sessionId}#j=${accept}.${p}.${sig}`, 'request'), code('proof_of_possession_failed'));
  });
});

describe('the connect flow: self-connect, self-ack and key confirmation inside the flow', () => {
  function legs() {
    const sessionId = randomUUID();
    const a = PairIdentity.generate();
    const b = PairIdentity.generate();
    const request = makeConnectRequest({ initiator: a, displayName: 'Alex', sentAt: Instant.now(), sessionId });
    const accepted = makeConnectAccept({ receivedRequest: request, responder: b, displayName: 'Bailey', sentAt: Instant.now() });
    return { sessionId, a, b, request, accepted };
  }

  it('self-connect: a device does not accept its own request, nor an accept signed by itself', () => {
    const { sessionId, a, request } = legs();
    throws(() => makeConnectAccept({ receivedRequest: request, responder: a, displayName: 'me', sentAt: Instant.now() }), code('peer_mismatch'));
    // An accept signed by A's own DID (other keys) answering a third party's request of the same session.
    const twin = new PairIdentity(new CompositeSigningKey(a.signing.ed25519, MlDsa65PrivateKey.generate()), X25519PrivateKey.generate(), XWingPrivateKey.generate());
    const c = PairIdentity.generate();
    const third = makeConnectRequest({ initiator: c, displayName: 'C', sentAt: Instant.now(), sessionId });
    const selfAccept = makeConnectAccept({ receivedRequest: third, responder: twin, displayName: 'A', sentAt: Instant.now() });
    throws(
      () => makeConnectAck({ sentRequest: request, receivedAccept: selfAccept.accept, acceptCarrierCandidates: [selfAccept.carrier.body], initiator: a }),
      code('peer_mismatch'),
    );
  });

  it('self-ack: B refuses an ack whose request came from B\'s own DID', () => {
    const { sessionId, b, accepted } = legs();
    const twin = new PairIdentity(new CompositeSigningKey(b.signing.ed25519, MlDsa65PrivateKey.generate()), X25519PrivateKey.generate(), XWingPrivateKey.generate());
    const selfRequest = makeConnectRequest({ initiator: twin, displayName: 'B', sentAt: Instant.now(), sessionId });
    const ackValue = {
      sessionId,
      signingDid: b.did,
      acceptHash: compactJwsHash(accepted.accept.compactJws),
      keyConfirmation: new Uint8Array(32).fill(1),
      pqCarrierCapability: new Uint8Array(16).fill(2),
      pqCarrierHash: new Uint8Array(32).fill(3),
    };
    const ack = { value: ackValue, compactJws: signConnectAck(ackValue, b.signing.ed25519).jws };
    throws(
      () => completeConnectAsResponder({ receivedRequest: selfRequest, sentAccept: accepted.accept, receivedAck: ack, ackCarrierCandidates: [], responder: b }),
      code('peer_mismatch'),
    );
  });

  it('a wrong tag on leg 2 or leg 3 is tag_mismatch inside the flow', () => {
    const { a, b, request, accepted } = legs();
    const badAccept = { ...accepted.accept, value: { ...accepted.accept.value, keyConfirmation: new Uint8Array(32) } };
    throws(
      () => makeConnectAck({ sentRequest: request, receivedAccept: badAccept, acceptCarrierCandidates: [accepted.carrier.body], initiator: a }),
      code('tag_mismatch'),
    );
    const acked = makeConnectAck({ sentRequest: request, receivedAccept: accepted.accept, acceptCarrierCandidates: [accepted.carrier.body], initiator: a });
    const badAck = { ...acked.ack, value: { ...acked.ack.value, keyConfirmation: new Uint8Array(32) } };
    throws(
      () => completeConnectAsResponder({ receivedRequest: request, sentAccept: accepted.accept, receivedAck: badAck, ackCarrierCandidates: [acked.carrier.body], responder: b }),
      code('tag_mismatch'),
    );
  });
});

describe('one-scan: the wrapper cross-checks and the opener order (TRANSPORT.md §13.10.3)', () => {
  function oneScan() {
    const a = PairIdentity.generate(); // shower
    const b = PairIdentity.generate(); // scanner
    const sessionId = 'session-1';
    const pairId = derivePairIdChecked(a.did, b.did);
    const qrText = encodeOneScanQR({ initiator_display_name: 'Alice', initiator_did: a.did,
      initiator_agreement_public_key: a.agreement.publicKey.toBase64(), session_id: sessionId,
      capability: 'cd'.repeat(16), expires_at: '2026-12-01T00:00:00Z',
      initiator_pq_signing_key_commitment: b64(a.pqSigningKeyCommitment) });
    const scanned = decodeOneScanQR(qrText);
    const qrHash = createHash('sha256').update(scanned.rawBytes).digest('hex');
    const deposit = oneScanMessage('deposit', { session_id: sessionId, responder_display_name: 'Bob', responder_did: b.did,
      responder_agreement_public_key: b.agreement.publicKey.toBase64(), qr_payload_hash: qrHash, key_confirmation: b64(new Uint8Array(32)),
      responder_kem_public_key: b64(b.kem.publicKey), responder_pq_signing_public_key: b64(b.pqSigningPublicKey) });
    const depositWrapper = sealFirstContact({ plaintext: encodeOneScan('deposit', deposit), mySigningKey: b.signing,
      senderDid: b.did, recipientDid: a.did, pairId, myAgreementPrivateKey: b.agreement, peerAgreementPublicKey: a.agreement.publicKey });
    const depositHash = depositBindingHash(depositWrapper);
    const confirm = oneScanMessage('confirm', { session_id: sessionId, deposit_hash: depositHash,
      key_confirmation: b64(new Uint8Array(32)), kem_ciphertext: b64(new Uint8Array(1120)) });
    const confirmWrapper = sealFirstContact({ plaintext: encodeOneScan('confirm', confirm), mySigningKey: a.signing,
      senderDid: a.did, recipientDid: b.did, pairId, myAgreementPrivateKey: a.agreement, peerAgreementPublicKey: b.agreement.publicKey });
    return { a, b, sessionId, pairId, qrHash, deposit, depositWrapper, depositHash, confirmWrapper, invite: scanned.invite };
  }

  it('the scanner refuses a wrapper agreement key other than the QR\'s, before verifying', () => {
    const { a, b, pairId, confirmWrapper } = oneScan();
    const forged = decodeFirstContact(encodeFirstContact({ ...confirmWrapper, senderAgreementPublicKey: X25519PrivateKey.generate().publicKey }));
    const params = { myAgreementPrivateKey: b.agreement, pairId, expectedRecipientDid: b.did };
    throws(() => openFirstContact(forged, { ...params, senderPq: { commitment: a.pqSigningKeyCommitment }, senderAgreementPublicKey: a.agreement.publicKey }),
      code('sender_agreement_key_mismatch'));
    // A pinned sender: the same rule against the pinned key.
    throws(() => openFirstContact(forged, { ...params, senderPq: { pinned: a.pqSigningPublicKey }, senderAgreementPublicKey: a.agreement.publicKey }),
      code('sender_agreement_key_mismatch'));
    // A scanner that names no recorded key is refused, never left to the wrapper's copy.
    throws(() => openFirstContact(confirmWrapper, { ...params, senderPq: { commitment: a.pqSigningKeyCommitment } } as never),
      code('sender_agreement_key_mismatch'));
    // The honest wrapper opens.
    const opened = openFirstContact(confirmWrapper, { ...params, senderPq: { commitment: a.pqSigningKeyCommitment },
      senderAgreementPublicKey: X25519PublicKey.fromBytes(a.agreement.publicKey.bytes) });
    strictEqual(opened.senderDid, a.did);
    // Any later message under another ML-DSA key than the pinned one.
    throws(() => openFirstContact(confirmWrapper, { ...params, senderPq: { pinned: PairIdentity.generate().pqSigningPublicKey },
      senderAgreementPublicKey: a.agreement.publicKey }), code('pinned_pq_signing_key_mismatch'));
  });

  it('the shower checks the signed deposit against its wrapper: key, DID, ML-DSA key', () => {
    const { a, pairId, depositWrapper } = oneScan();
    const opened = openFirstContact(depositWrapper, { myAgreementPrivateKey: a.agreement, pairId, expectedRecipientDid: a.did, senderPq: { fromWrapper: true } });
    const deposit = decodeOneScan('deposit', opened.plaintext);
    checkDepositAgainstWrapper(deposit, opened);
    const other = PairIdentity.generate();
    throws(() => checkDepositAgainstWrapper({ ...deposit, responder_agreement_public_key: other.agreement.publicKey.toBase64() }, opened),
      code('sender_agreement_key_mismatch'));
    throws(() => checkDepositAgainstWrapper({ ...deposit, responder_did: other.did }, opened), code('responder_did_mismatch'));
    throws(() => checkDepositAgainstWrapper({ ...deposit, responder_pq_signing_public_key: b64(other.pqSigningPublicKey) }, opened),
      code('pinned_pq_signing_key_mismatch'));
  });

  it('session and hash gates run before the tag', () => {
    const { sessionId, qrHash, deposit, depositHash } = oneScan();
    checkOneScanBinding('deposit', deposit, { sessionId, bindingHash: qrHash });
    throws(() => checkOneScanBinding('deposit', deposit, { sessionId: 'other', bindingHash: qrHash }), code('session_mismatch'));
    throws(() => checkOneScanBinding('deposit', deposit, { sessionId, bindingHash: 'ab'.repeat(32) }), code('qr_payload_hash_mismatch'));
    for (const [kind, field] of [['confirm', 'deposit_hash'], ['decline', 'declined_deposit_hash'], ['receipt', 'accepted_deposit_hash']] as const) {
      const message = { session_id: sessionId, [field]: depositHash };
      checkOneScanBinding(kind, message, { sessionId, bindingHash: depositHash });
      throws(() => checkOneScanBinding(kind, message, { sessionId, bindingHash: 'cd'.repeat(32) }), code('deposit_hash_mismatch'));
      throws(() => checkOneScanBinding(kind, message, { sessionId: 'x', bindingHash: depositHash }), code('session_mismatch'));
    }
  });

  it('a receipt tag that does not verify is key_confirmation_mismatch; the other legs tag_mismatch', () => {
    const { a, b, sessionId, depositHash } = oneScan();
    const aParty = { did: a.did, agreementPublicKey: a.agreement.publicKey };
    const bParty = { did: b.did, agreementPublicKey: b.agreement.publicKey };
    const receipt = roleKeyedInputs({ leg: 'one_scan_receipt', sessionId, bindingHash: depositHash, myRole: 'responder', me: bParty, peer: aParty, key: b.agreement });
    throws(() => verifyTag(receipt, new Uint8Array(32)), code('key_confirmation_mismatch'));
    const decline = roleKeyedInputs({ leg: 'one_scan_decline', sessionId, bindingHash: depositHash, myRole: 'responder', me: bParty, peer: aParty, key: b.agreement });
    throws(() => verifyTag(decline, computeTag(receipt)), code('tag_mismatch'));
  });

  it('an invite past its deadline is expired', () => {
    const deadline = Instant.fromEpochSeconds(1000);
    checkOneScanFreshness(deadline, deadline);
    throws(() => checkOneScanFreshness(deadline, Instant.fromEpochSeconds(1001)), code('expired'));
  });
});

describe('X-Wing input checks, explicit whatever the library does (PROTOCOL.md §3.6, §8.9)', () => {
  const lowOrder = [
    '0000000000000000000000000000000000000000000000000000000000000000',
    '0100000000000000000000000000000000000000000000000000000000000000',
    'e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800',
    '5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157',
    'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
    'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
    'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  ];

  it('refuses each of the seven low-order X25519 parts, with and without the top bit', () => {
    const key = XWingPrivateKey.generate();
    const { ciphertext } = xwingEncapsulate(key.publicKey);
    strictEqual(xwingCiphertextHasLowOrderX25519Part(ciphertext), false);
    for (const hex of lowOrder) {
      for (const highBit of [false, true]) {
        const ct = Uint8Array.from(ciphertext);
        ct.set(Buffer.from(hex, 'hex'), 1088);
        if (highBit) ct[1119] = (ct[1119] as number) | 0x80;
        strictEqual(xwingCiphertextHasLowOrderX25519Part(ct), true, hex);
        throws(() => key.decapsulate(ct), code('decapsulation_failed'));
      }
    }
  });

  it('refuses a public key with a coefficient >= 3329 at decode and before encapsulating', () => {
    const pk = XWingPrivateKey.generate().publicKey;
    deepStrictEqual(checkedKemPublicKey(pk), pk);
    // Second coefficient of the triple at offset 3 set to 3329 = 0xD01: b4 high nibble 1, b5 = 0xD0.
    const bad = Uint8Array.from(pk);
    bad[4] = ((bad[4] as number) & 0x0f) | 0x10;
    bad[5] = 0xd0;
    strictEqual(xwingPublicKeyPassesModulusCheck(bad), false);
    throws(() => checkedKemPublicKey(bad), code('invalid_kem_public_key'));
    throws(() => xwingEncapsulate(bad), code('invalid_kem_public_key'));
    // Coefficient 3328 (q − 1) is legal.
    bad[5] = 0xd0;
    bad[4] = ((bad[4] as number) & 0x0f) | 0x00;
    strictEqual(xwingPublicKeyPassesModulusCheck(bad), true);
  });
});
