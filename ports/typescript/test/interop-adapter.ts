// Test-only JSON-lines adapter for tools/interop/matrix.py. Not part of the published build.
//
// Wire 0.2 request fields beyond the 0.6 ones (all base64 unless noted):
//   tag / verify      `pair_secret` — when present the leg is PairSecret-keyed (ack, one_scan_claim);
//                     otherwise `private` + `peer` as before.
//   seal / first_seal `mldsa_seed` (32 bytes) — the sender's ML-DSA-65 seed; `seal` also needs
//                     `pair_secret`. `first_seal` keeps `private` + `peer` (the bootstrap key).
//   open              `pair_secret`, `mldsa_public` (the sender's pinned ML-DSA-65 key, 1952 bytes);
//                     `private` and `peer` are no longer used.
//   first_open        `commitment` (optional, 32 bytes): the QR's initiator_pq_signing_key_commitment;
//                     without it the wrapper's own ML-DSA key is taken (the shower's side).
import { createHash } from 'node:crypto';
import { createInterface } from 'node:readline';
import * as os from '../src/one-scan.ts';
import { Ed25519PrivateKey, Ed25519PublicKey, X25519PrivateKey, X25519PublicKey, type Did } from '../src/keys.ts';
import { computeTag, verifyTag, type ConfirmationInputs, type ConnectLeg } from '../src/key-confirmation.ts';
import { openSigned, seal } from '../src/envelope.ts';
import { PairSecret } from '../src/pair-secret.ts';
import { CompositeSigningKey, CompositeVerifyingKey, MlDsa65PrivateKey } from '../src/pq.ts';
import { DaywardError } from '../src/errors.ts';

function run(r: Record<string, string>): Uint8Array {
  const str = (k: string): string => { const v = r[k]; if (v === undefined) throw new Error(`missing ${k}`); return v; };
  const b = (k: string): Uint8Array => Buffer.from(str(k), 'base64');
  if (r.op === 'canonical') return os.encodeOneScan(str('kind') as os.OneScanKind, os.decodeOneScan(str('kind') as os.OneScanKind, b('payload')));
  const inputs = (): ConfirmationInputs => ({ leg: str('leg') as ConnectLeg, sessionId: str('session'), bindingHash: str('hash'),
    initiator: { did: str('a_did') as Did, agreementPublicKey: X25519PublicKey.fromBytes(b('a_key')) },
    responder: { did: str('b_did') as Did, agreementPublicKey: X25519PublicKey.fromBytes(b('b_key')) },
    ...(r.pair_secret !== undefined
      ? { pairSecret: PairSecret.fromBytes(b('pair_secret')) }
      : { myAgreementPrivateKey: X25519PrivateKey.fromBytes(b('private')), peerAgreementPublicKey: X25519PublicKey.fromBytes(b('peer')) }) });
  if (r.op === 'tag') return computeTag(inputs());
  // The port's own constant-time verification; throws a DaywardError on any mismatch.
  if (r.op === 'verify') { verifyTag(inputs(), b('tag')); return new Uint8Array(0); }
  // The raw QR bytes as this port's QR decoder returns them, hashed.
  if (r.op === 'qr_hash') return Buffer.from(createHash('sha256').update(os.decodeOneScanQR(str('qr')).rawBytes).digest('hex'), 'utf8');
  if (r.op === 'mailbox') {
    const invite = os.decodeOneScan('invite', b('payload'));
    return Buffer.from(os.oneScanMailbox(Buffer.from(invite.capability as string, 'hex')), 'utf8');
  }
  if (r.op === 'deposit_hash') return Buffer.from(os.depositBindingHash(os.decodeFirstContact(b('payload'))), 'utf8');
  if (r.op === 'seal' || r.op === 'first_seal') {
    const ed = Ed25519PrivateKey.fromSeed(b('signing'));
    const common = { plaintext: b('payload'), mySigningKey: new CompositeSigningKey(ed, MlDsa65PrivateKey.fromSeed(b('mldsa_seed'))),
      senderDid: ed.toDid(), recipientDid: str('recipient') as Did, pairId: str('mailbox') };
    if (r.op === 'seal') return Buffer.from(JSON.stringify({ jws: seal({ ...common, pairSecret: PairSecret.fromBytes(b('pair_secret')) }) }));
    return os.encodeFirstContact(os.sealFirstContact({ ...common,
      myAgreementPrivateKey: X25519PrivateKey.fromBytes(b('private')), peerAgreementPublicKey: X25519PublicKey.fromBytes(b('peer')) }));
  }
  if (r.op === 'first_open') {
    const message = os.decodeFirstContact(b('payload'));
    const common = { myAgreementPrivateKey: X25519PrivateKey.fromBytes(b('private')), pairId: str('mailbox'), expectedRecipientDid: str('recipient') as Did };
    // The matrix sends no recorded agreement key yet: the wrapper's own stands in (unchanged behaviour).
    return (r.commitment !== undefined
      ? os.openFirstContact(message, { ...common, senderPq: { commitment: b('commitment') }, senderAgreementPublicKey: message.senderAgreementPublicKey })
      : os.openFirstContact(message, { ...common, senderPq: { fromWrapper: true } })).plaintext;
  }
  if (r.op === 'open') {
    return openSigned({ compactJws: (JSON.parse(Buffer.from(b('payload')).toString()) as { jws: string }).jws,
      peerSigningKey: CompositeVerifyingKey.from(Ed25519PublicKey.fromBytes(b('signing_public')), b('mldsa_public')),
      pairSecret: PairSecret.fromBytes(b('pair_secret')), pairId: str('mailbox'), expectedRecipientDid: str('recipient') as Did });
  }
  throw new Error('unknown operation');
}
for await (const line of createInterface({ input: process.stdin })) {
  try { process.stdout.write(JSON.stringify({ ok: true, data: Buffer.from(run(JSON.parse(line) as Record<string, string>)).toString('base64') }) + '\n'); }
  catch (e) { process.stdout.write(JSON.stringify(e instanceof DaywardError ? { ok: false, error: e.code } : { ok: false, adapter_error: String(e) }) + '\n'); }
}
