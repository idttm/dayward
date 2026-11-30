// Test-only JSON-lines adapter. Not part of the published build.
import { createHash } from 'node:crypto';
import { createInterface } from 'node:readline';
import * as os from '../src/one-scan.ts';
import { Ed25519PrivateKey, Ed25519PublicKey, X25519PrivateKey, X25519PublicKey, type Did } from '../src/keys.ts';
import { computeTag, verifyTag, type ConfirmationInputs, type ConnectLeg } from '../src/key-confirmation.ts';
import { openSigned, seal } from '../src/envelope.ts';
import { DaywardError } from '../src/errors.ts';

function run(r: Record<string, string>): Uint8Array {
  const str = (k: string): string => { const v = r[k]; if(v === undefined) throw new Error(`missing ${k}`); return v; };
  const b = (k: string): Uint8Array => Buffer.from(str(k), 'base64');
  if (r.op === 'canonical') return os.encodeOneScan(str('kind') as os.OneScanKind, os.decodeOneScan(str('kind') as os.OneScanKind, b('payload')));
  const inputs = (): ConfirmationInputs => ({ leg: str('leg') as ConnectLeg, sessionId: str('session'), bindingHash: str('hash'),
    initiator: { did: str('a_did') as Did, agreementPublicKey: X25519PublicKey.fromBytes(b('a_key')) },
    responder: { did: str('b_did') as Did, agreementPublicKey: X25519PublicKey.fromBytes(b('b_key')) },
    myAgreementPrivateKey: X25519PrivateKey.fromBytes(b('private')), peerAgreementPublicKey: X25519PublicKey.fromBytes(b('peer')) });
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
    const signing = Ed25519PrivateKey.fromSeed(b('signing'));
    const params = { plaintext: b('payload'), myAgreementPrivateKey: X25519PrivateKey.fromBytes(b('private')),
      mySigningPrivateKey: signing, peerAgreementPublicKey: X25519PublicKey.fromBytes(b('peer')),
      senderDid: signing.toDid(), recipientDid: str('recipient') as Did, pairId: str('mailbox') };
    return r.op === 'seal' ? Buffer.from(JSON.stringify({ jws: seal(params) })) : os.encodeFirstContact(os.sealFirstContact(params));
  }
  const params = { myAgreementPrivateKey: X25519PrivateKey.fromBytes(b('private')), pairId: str('mailbox'), expectedRecipientDid: str('recipient') as Did };
  if (r.op === 'first_open') return os.openFirstContact(os.decodeFirstContact(b('payload')), params).plaintext;
  if (r.op === 'open') return openSigned({ ...params, compactJws: (JSON.parse(Buffer.from(b('payload')).toString()) as {jws:string}).jws,
    peerSigningPublicKey: Ed25519PublicKey.fromBytes(b('signing_public')), peerAgreementPublicKey: X25519PublicKey.fromBytes(b('peer')) });
  throw new Error('unknown operation');
}
for await (const line of createInterface({ input: process.stdin })) {
  try { process.stdout.write(JSON.stringify({ok:true, data:Buffer.from(run(JSON.parse(line) as Record<string,string>)).toString('base64')})+'\n'); }
  catch(e) { process.stdout.write(JSON.stringify(e instanceof DaywardError ? {ok:false,error:e.code} : {ok:false,adapter_error:String(e)})+'\n'); }
}
