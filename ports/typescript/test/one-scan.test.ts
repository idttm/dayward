import { strictEqual, deepStrictEqual, throws } from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { it } from 'node:test';
import {
  Ed25519PrivateKey, X25519PrivateKey, X25519PublicKey, Instant, PairIdentity, derivePairIdChecked,
  encapsulatePairSecret, decapsulatePairSecret,
} from '../src/index.ts';
import {
  encodeOneScanQR, decodeOneScanQR, oneScanDeadline, checkOneScanFreshness, oneScanMessage, encodeOneScan, decodeOneScan,
  sealFirstContact, openFirstContact, decodeFirstContact, encodeFirstContact, checkDepositAgainstWrapper,
  depositBindingHash, oneScanPairSecretParties,
} from '../src/one-scan.ts';
import { computeTag, roleKeyedInputs, verifyTag } from '../src/key-confirmation.ts';

const b64 = (b: Uint8Array): string => Buffer.from(b).toString('base64');
const code = (c: string) => (e: { code?: string }) => e.code === c;
import { loadSets, validateInventory } from '../conformance/harness.ts';

it('retains scanned bytes and rejects duplicate fields and capability aliases', () => {
  const invite = { initiator_display_name:'Alice', initiator_did:Ed25519PrivateKey.generate().toDid(),
    initiator_agreement_public_key:X25519PrivateKey.generate().publicKey.toBase64(),
    session_id:'session', capability:'ab'.repeat(16), expires_at:'2026-12-01T00:00:00Z',
    initiator_pq_signing_key_commitment:b64(new Uint8Array(32).fill(9)) };
  const raw = Buffer.from(JSON.stringify(invite, null, 2));
  const qr = 'rdv1p:' + raw.toString('base64url');
  deepStrictEqual(Buffer.from(decodeOneScanQR(qr).rawBytes), raw);
  strictEqual(decodeOneScanQR(encodeOneScanQR(invite)).invite.session_id, 'session');
  const duplicate = '{"session_id":"evil",' + raw.toString().slice(1);
  throws(() => decodeOneScanQR('rdv1p:' + Buffer.from(duplicate).toString('base64url')));
  throws(() => oneScanMessage('invite', {...invite, capability:invite.capability.toUpperCase()}));
  throws(() => decodeOneScanQR('rdv1p:'+'A'.repeat(8192)));
  // Wire 0.2: a QR without the commitment is a 0.6 QR.
  const { initiator_pq_signing_key_commitment: _, ...legacy } = invite;
  throws(() => decodeOneScanQR('rdv1p:' + Buffer.from(JSON.stringify(legacy)).toString('base64url')), code('legacy_protocol'));
});

it('one scan end to end: the QR commits to the shower\'s ML-DSA key, both sides derive one PairSecret', () => {
  const a = PairIdentity.generate(); // shower, the initiator
  const b = PairIdentity.generate(); // scanner, the responder
  const sessionId = 'session-1';
  const pairId = derivePairIdChecked(a.did, b.did);
  const qr = encodeOneScanQR({ initiator_display_name: 'Alice', initiator_did: a.did,
    initiator_agreement_public_key: a.agreement.publicKey.toBase64(), session_id: sessionId,
    capability: 'cd'.repeat(16), expires_at: '2026-12-01T00:00:00Z',
    initiator_pq_signing_key_commitment: b64(a.pqSigningKeyCommitment) });

  // ─── B scans, deposits its KEM and ML-DSA keys, sealed to A under the bootstrap key ───
  const scanned = decodeOneScanQR(qr);
  const invite = scanned.invite;
  const qrHash = createHash('sha256').update(scanned.rawBytes).digest('hex');
  const aParty = { did: a.did, agreementPublicKey: a.agreement.publicKey };
  const bParty = { did: b.did, agreementPublicKey: b.agreement.publicKey };
  const depositTag = computeTag(roleKeyedInputs({ leg: 'one_scan_deposit', sessionId, bindingHash: qrHash,
    myRole: 'responder', me: bParty, peer: aParty, key: b.agreement }));
  const deposit = oneScanMessage('deposit', { session_id: sessionId, responder_display_name: 'Bob', responder_did: b.did,
    responder_agreement_public_key: b.agreement.publicKey.toBase64(), qr_payload_hash: qrHash, key_confirmation: b64(depositTag),
    responder_kem_public_key: b64(b.kem.publicKey), responder_pq_signing_public_key: b64(b.pqSigningPublicKey) });
  const depositWrapper = encodeFirstContact(sealFirstContact({ plaintext: encodeOneScan('deposit', deposit), mySigningKey: b.signing,
    senderDid: b.did, recipientDid: a.did, pairId, myAgreementPrivateKey: b.agreement, peerAgreementPublicKey: a.agreement.publicKey }));

  // ─── A opens the deposit, checks it, encapsulates to B's X-Wing key and sends the confirm ───
  const wrapper = decodeFirstContact(depositWrapper);
  const opened = openFirstContact(wrapper, { myAgreementPrivateKey: a.agreement, pairId, expectedRecipientDid: a.did, senderPq: { fromWrapper: true } });
  const depositSeenByA = decodeOneScan('deposit', opened.plaintext);
  checkDepositAgainstWrapper(depositSeenByA, opened);
  verifyTag(roleKeyedInputs({ leg: 'one_scan_deposit', sessionId, bindingHash: qrHash, myRole: 'initiator', me: aParty, peer: bParty, key: a.agreement }), depositTag);
  const { pairSecret: aSecret, kemCiphertext } = encapsulatePairSecret({ myAgreementPrivateKey: a.agreement,
    parties: oneScanPairSecretParties(invite, depositSeenByA, a.pqSigningPublicKey) });
  const depositHash = depositBindingHash(wrapper);
  const claimTag = computeTag(roleKeyedInputs({ leg: 'one_scan_claim', sessionId, bindingHash: depositHash, myRole: 'initiator', me: aParty, peer: bParty, key: aSecret }));
  const confirm = oneScanMessage('confirm', { session_id: sessionId, deposit_hash: depositHash, key_confirmation: b64(claimTag), kem_ciphertext: b64(kemCiphertext) });
  const confirmWrapper = sealFirstContact({ plaintext: encodeOneScan('confirm', confirm), mySigningKey: a.signing,
    senderDid: a.did, recipientDid: b.did, pairId, myAgreementPrivateKey: a.agreement, peerAgreementPublicKey: b.agreement.publicKey });

  // ─── B checks A's ML-DSA key against the QR commitment, decapsulates, verifies the claim ───
  const commitment = Buffer.from(invite.initiator_pq_signing_key_commitment as string, 'base64');
  const confirmSeenByB = openFirstContact(confirmWrapper, { myAgreementPrivateKey: b.agreement, pairId, expectedRecipientDid: b.did,
    senderPq: { commitment }, senderAgreementPublicKey: X25519PublicKey.fromBase64(invite.initiator_agreement_public_key as string), expectedSenderDid: a.did });
  const c = decodeOneScan('confirm', confirmSeenByB.plaintext);
  const bSecret = decapsulatePairSecret({ myAgreementPrivateKey: b.agreement, myKemPrivateKey: b.kem,
    parties: oneScanPairSecretParties(invite, deposit, confirmSeenByB.senderPqSigningPublicKey),
    kemCiphertext: Buffer.from(c.kem_ciphertext as string, 'base64') });
  deepStrictEqual(bSecret.bytes, aSecret.bytes);
  verifyTag(roleKeyedInputs({ leg: 'one_scan_claim', sessionId, bindingHash: depositHash, myRole: 'responder', me: bParty, peer: aParty, key: bSecret }),
    Buffer.from(c.key_confirmation as string, 'base64'));
  // The claim leg is PairSecret-keyed: the X25519 key alone cannot produce or check it.
  throws(() => computeTag(roleKeyedInputs({ leg: 'one_scan_claim', sessionId, bindingHash: depositHash, myRole: 'initiator', me: aParty, peer: bParty, key: a.agreement })),
    code('leg_requires_pair_secret'));

  // A confirm signed with any ML-DSA key but the committed one is refused before decapsulation.
  const other = PairIdentity.generate();
  throws(() => openFirstContact(confirmWrapper, { myAgreementPrivateKey: b.agreement, pairId, expectedRecipientDid: b.did,
    senderPq: { commitment: other.pqSigningKeyCommitment }, senderAgreementPublicKey: a.agreement.publicKey }), code('pq_signing_key_commitment_mismatch'));
});
it('clamps expiry and requires a positive finite policy lifetime', () => {
  const now = Instant.fromEpochSeconds(1000);
  checkOneScanFreshness(now, now);
  throws(() => checkOneScanFreshness(now, Instant.fromEpochSeconds(1001)));
  strictEqual(oneScanDeadline(Instant.fromEpochSeconds(2000), now, 300).epochSeconds, 1300);
  for (const lifetime of [0, -1, NaN, Infinity]) throws(() => oneScanDeadline(now, now, lifetime));
});
it('cannot certify an empty, missing, or duplicated vector inventory', () => {
  const sets = loadSets();
  throws(() => validateInventory([]));
  throws(() => validateInventory(sets.filter(s => s.vector_set !== 'one_scan')));
  throws(() => validateInventory([...sets, sets[0]!]));
  throws(() => validateInventory(sets.map(s => ({...s, cases:[]}))));
  throws(() => validateInventory(sets.map(s => ({...s, cases:[s.cases[0]!, s.cases[0]!]}))));
});

it('receipt tags are not consent and malformed binding hashes never reach HMAC', () => {
  const a = X25519PrivateKey.generate();
  const b = X25519PrivateKey.generate();
  const inputs = { leg: 'one_scan_receipt' as const, sessionId:'session', bindingHash:'ab'.repeat(32),
    initiator:{ did:Ed25519PrivateKey.generate().toDid(), agreementPublicKey:a.publicKey },
    responder:{ did:Ed25519PrivateKey.generate().toDid(), agreementPublicKey:b.publicKey },
    myAgreementPrivateKey:a, peerAgreementPublicKey:b.publicKey };
  const tag = computeTag(inputs);
  verifyTag({...inputs, myAgreementPrivateKey:b, peerAgreementPublicKey:a.publicKey}, tag);
  for (const leg of ['one_scan_claim', 'one_scan_decline', 'check_code'] as const)
    throws(() => verifyTag({...inputs, leg}, tag));
  throws(() => verifyTag({...inputs, bindingHash:'cd'.repeat(32)}, tag));
  throws(() => computeTag({...inputs, bindingHash:inputs.bindingHash+'\n'}));
});
