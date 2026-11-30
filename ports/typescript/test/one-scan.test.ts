import { strictEqual, deepStrictEqual, throws } from 'node:assert/strict';
import { it } from 'node:test';
import { Ed25519PrivateKey, X25519PrivateKey, Instant } from '../src/index.ts';
import { encodeOneScanQR, decodeOneScanQR, oneScanDeadline, checkOneScanFreshness, oneScanMessage } from '../src/one-scan.ts';
import { computeTag, verifyTag } from '../src/key-confirmation.ts';
import { loadSets, validateInventory } from '../conformance/harness.ts';

it('retains scanned bytes and rejects duplicate fields and capability aliases', () => {
  const invite = { initiator_display_name:'Alice', initiator_did:Ed25519PrivateKey.generate().toDid(),
    initiator_agreement_public_key:X25519PrivateKey.generate().publicKey.toBase64(),
    session_id:'session', capability:'ab'.repeat(16), expires_at:'2026-12-01T00:00:00Z' };
  const raw = Buffer.from(JSON.stringify(invite, null, 2));
  const qr = 'rdv1p:' + raw.toString('base64url');
  deepStrictEqual(Buffer.from(decodeOneScanQR(qr).rawBytes), raw);
  strictEqual(decodeOneScanQR(encodeOneScanQR(invite)).invite.session_id, 'session');
  const duplicate = '{"session_id":"evil",' + raw.toString().slice(1);
  throws(() => decodeOneScanQR('rdv1p:' + Buffer.from(duplicate).toString('base64url')));
  throws(() => oneScanMessage('invite', {...invite, capability:invite.capability.toUpperCase()}));
  throws(() => decodeOneScanQR('rdv1p:'+'A'.repeat(8192)));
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
