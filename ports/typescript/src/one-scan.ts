/** One-scan primitives. Applications own durable claim, receipt, consent and expiry state. */
import { createHash } from 'node:crypto';
import { fail } from './errors.ts';
import { validateSessionId } from './connect.ts';
import { Ed25519PublicKey, X25519PublicKey, type Did, type X25519PrivateKey } from './keys.ts';
import { decodeSealedEnvelope, openSigned, seal, type SealParams } from './envelope.ts';
import { peekPayloadUnverified } from './jws.ts';
import { computeTag, type ConfirmationInputs } from './key-confirmation.ts';
import { Instant } from './internal/time.ts';
import { asObject, canonicalBytes, parseJson, requireString, type JsonObject } from './internal/json.ts';
import { checkedText, checkedLowercaseSha256Hex } from './internal/validate.ts';
import { fromBase64Std, fromBase64Url, toBase64Std, toBase64Url } from './internal/bytes.ts';

export type OneScanKind = 'invite' | 'deposit' | 'confirm' | 'decline' | 'receipt';

/** Wire-shaped values are validated on every encode and decode; unknown members are omitted. */
export function oneScanMessage(kind: OneScanKind, input: unknown): JsonObject {
  const o = asObject(input);
  const out: JsonObject = { session_id: validateSessionId(requireString(o, 'session_id')) };
  const party = kind === 'invite' ? 'initiator' : kind === 'deposit' ? 'responder' : undefined;
  if (party) {
    out[`${party}_display_name`] = checkedText(requireString(o, `${party}_display_name`),
      { maxScalars: 256, requireNonEmpty: true, code: 'invalid_display_name' });
    const did = requireString(o, `${party}_did`);
    if (!Ed25519PublicKey.isValidDid(did)) fail('invalid_sender_did', 'invalid one-scan DID');
    out[`${party}_did`] = did;
    try {
      out[`${party}_agreement_public_key`] = X25519PublicKey.fromBase64(requireString(o, `${party}_agreement_public_key`)).toBase64();
    } catch { fail('invalid_agreement_key', 'invalid one-scan agreement key'); }
  }
  if (kind === 'invite') {
    const cap = requireString(o, 'capability');
    if (cap.length !== 32 || !/^[0-9a-f]+$/.test(cap)) fail('invalid_capability_hex_string', 'expected 16-byte lowercase hex capability');
    out.capability = cap;
    out.expires_at = Instant.parse(requireString(o, 'expires_at')).toISOString();
  } else {
    const hashField = { deposit: 'qr_payload_hash', confirm: 'deposit_hash',
      decline: 'declined_deposit_hash', receipt: 'accepted_deposit_hash' }[kind];
    if (!hashField) fail('malformed_payload', 'unknown one-scan message kind');
    const hash = requireString(o, hashField);
    // Explicit length also excludes JavaScript regex's trailing-newline exception.
    const code = kind === 'deposit' ? 'invalid_qr_payload_hash' : 'invalid_deposit_hash';
    if (hash.length !== 64) fail(code, 'expected SHA256 hex');
    out[hashField] = checkedLowercaseSha256Hex(hash, code);
    const tag = fromBase64Std(requireString(o, 'key_confirmation'), 'invalid_key_confirmation');
    if (tag.length !== 32) fail('invalid_key_confirmation', 'expected 32-byte tag');
    out.key_confirmation = toBase64Std(tag);
  }
  return out;
}

export function encodeOneScan(kind: OneScanKind, input: unknown): Uint8Array {
  return canonicalBytes(oneScanMessage(kind, input));
}
export function decodeOneScan(kind: OneScanKind, input: string | Uint8Array): JsonObject {
  return oneScanMessage(kind, parseJson(input));
}
export function oneScanMailbox(capability: Uint8Array): string {
  if (capability.length !== 16) fail('invalid_capability_hex_string', 'expected 16-byte capability');
  return createHash('sha256').update('rdv-mbox-v1').update(capability).digest('hex');
}
export function encodeOneScanQR(invite: unknown): string {
  const text = 'rdv1p:' + toBase64Url(encodeOneScan('invite', invite));
  if (text.length > 8192) fail('payload_too_large', 'QR exceeds limit');
  return text;
}
export function decodeOneScanQR(text: string): { invite: JsonObject; rawBytes: Uint8Array } {
  if (!text.startsWith('rdv1p:')) fail('invalid_scheme', 'expected rdv1p:');
  if (text.length > 8192) fail('payload_too_large', 'QR exceeds limit');
  const rawBytes = fromBase64Url(text.slice(6));
  return { invite: decodeOneScan('invite', rawBytes), rawBytes };
}
export function checkOneScanFreshness(expiresAt: Instant, now: Instant): void {
  if (now.epochSeconds > expiresAt.epochSeconds) fail('link_expired', 'invite expired');
}
export function oneScanDeadline(expiresAt: Instant, now: Instant, maxLifetimeSeconds: number): Instant {
  if (!Number.isFinite(maxLifetimeSeconds) || maxLifetimeSeconds <= 0) fail('invalid_timestamp', 'positive finite lifetime required');
  return Instant.fromEpochSeconds(Math.min(expiresAt.epochSeconds, now.epochSeconds + maxLifetimeSeconds));
}
export function renderOneScanCheckCode(material: Uint8Array): string {
  if (material.length !== 32) fail('invalid_key_confirmation', 'expected 32-byte material');
  let remainder = 0;
  for (const b of material) remainder = (remainder * 256 + b) % 1_000_000;
  return String(remainder).padStart(6, '0');
}
/** Display only after durable lock/receipt verification, never upon receiving a deposit alone. */
export function oneScanCheckCode(inputs: Omit<ConfirmationInputs, 'leg'>): string {
  return renderOneScanCheckCode(computeTag({ ...inputs, leg: 'check_code' }));
}
export interface OneScanFirstContact {
  readonly senderAgreementPublicKey: X25519PublicKey;
  readonly jws: string;
}
export function decodeFirstContact(input: string | Uint8Array): OneScanFirstContact {
  const o = asObject(parseJson(input));
  return { senderAgreementPublicKey: X25519PublicKey.fromBase64(requireString(o, 'sender_agreement_public_key')),
    jws: requireString(asObject(o.envelope), 'jws') };
}
export function encodeFirstContact(message: OneScanFirstContact): Uint8Array {
  return canonicalBytes({ sender_agreement_public_key: message.senderAgreementPublicKey.toBase64(), envelope: { jws: message.jws } });
}
export function sealFirstContact(params: SealParams): OneScanFirstContact {
  return { senderAgreementPublicKey: params.myAgreementPrivateKey.publicKey, jws: seal(params) };
}
export function depositBindingHash(message: OneScanFirstContact): string {
  return createHash('sha256').update(message.jws, 'utf8').digest('hex');
}
/**
 * Authenticates and decrypts. Success proves equal X25519 shared secrets, not equal key bytes: a
 * relay can replace `senderAgreementPublicKey` with a different key that gives the same secret.
 * Take the peer's agreement key from the signed payload inside (the deposit's
 * `responder_agreement_public_key`), never from this wrapper, and reject the message when the two
 * differ. Reject it too when the deposit's `responder_did` is not the returned DID: only that DID's
 * key signed it.
 */
export function openFirstContact(message: OneScanFirstContact, params: {
  myAgreementPrivateKey: X25519PrivateKey; pairId: string; expectedRecipientDid: Did;
}): { plaintext: Uint8Array; senderDid: Did } {
  if (!Ed25519PublicKey.isValidDid(params.expectedRecipientDid)) fail('invalid_recipient_did', 'expected local DID is required');
  // Unauthenticated routing lookup only. Do not expose the sender until verification succeeds.
  const claimed = decodeSealedEnvelope(peekPayloadUnverified(message.jws, 'envelope'));
  const plaintext = openSigned({ ...params, compactJws: message.jws,
    peerSigningPublicKey: Ed25519PublicKey.fromDid(claimed.senderDid),
    peerAgreementPublicKey: message.senderAgreementPublicKey });
  return { plaintext, senderDid: claimed.senderDid };
}
