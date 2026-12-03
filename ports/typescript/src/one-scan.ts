/** One-scan primitives. Applications own durable claim, receipt, consent and expiry state. */
import { createHash } from 'node:crypto';
import { fail } from './errors.ts';
import { validateSessionId } from './connect.ts';
import { Ed25519PublicKey, X25519PublicKey, type Did, type X25519PrivateKey } from './keys.ts';
import { decodeSealedEnvelope, openBootstrapSigned, sealBootstrap, type SealBootstrapParams } from './envelope.ts';
import { peekPayloadUnverified } from './jws.ts';
import { computeTag, type AgreementKeySource, type TranscriptIdentities } from './key-confirmation.ts';
import { Instant } from './internal/time.ts';
import { asObject, canonicalBytes, parseJson, requireString, type JsonObject } from './internal/json.ts';
import { checkedDisplayName, checkedLowercaseSha256Hex, truncatedDisplayName } from './internal/validate.ts';
import { bytesEqual, fromBase64Std, fromBase64Url, toBase64Std, toBase64Url } from './internal/bytes.ts';
import type { DaywardErrorCode } from './errors.ts';
import {
  CompositeVerifyingKey,
  MLDSA65_PUBLIC_KEY_BYTES,
  XWING_CIPHERTEXT_BYTES,
  XWING_PUBLIC_KEY_BYTES,
  checkedKemPublicKey,
  checkedPqSigningKey,
  requireCommittedPqSigningKey,
  type CompositeSigningKey,
} from './pq.ts';
import type { PairSecretParties } from './pair-secret.ts';

/** A required `B64(bytes)` member of an exact length, re-encoded canonically. */
function bytesField(o: JsonObject, key: string, length: number, code: DaywardErrorCode): string {
  const bytes = fromBase64Std(requireString(o, key), code);
  if (bytes.length !== length) fail(code, `${key} must be ${length} bytes, got ${bytes.length}`);
  return toBase64Std(bytes);
}

export type OneScanKind = 'invite' | 'deposit' | 'confirm' | 'decline' | 'receipt';

/** Wire-shaped values are validated on every encode and decode; unknown members are omitted. */
export function oneScanMessage(kind: OneScanKind, input: unknown): JsonObject {
  const o = asObject(input);
  const out: JsonObject = { session_id: validateSessionId(requireString(o, 'session_id')) };
  const party = kind === 'invite' ? 'initiator' : kind === 'deposit' ? 'responder' : undefined;
  if (party) {
    out[`${party}_display_name`] = checkedDisplayName(requireString(o, `${party}_display_name`));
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
    // Wire 0.2: the QR's only post-quantum material, a commitment to the shower's ML-DSA-65 key.
    out.initiator_pq_signing_key_commitment = bytesField(o, 'initiator_pq_signing_key_commitment', 32, 'invalid_pq_signing_key_commitment');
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
    if (kind === 'deposit') {
      out.responder_kem_public_key = bytesField(o, 'responder_kem_public_key', XWING_PUBLIC_KEY_BYTES, 'invalid_kem_public_key');
      checkedKemPublicKey(fromBase64Std(out.responder_kem_public_key as string));
      out.responder_pq_signing_public_key = bytesField(o, 'responder_pq_signing_public_key', MLDSA65_PUBLIC_KEY_BYTES, 'invalid_pq_signing_key');
    } else if (kind === 'confirm') {
      out.kem_ciphertext = bytesField(o, 'kem_ciphertext', XWING_CIPHERTEXT_BYTES, 'invalid_kem_ciphertext');
    }
  }
  return out;
}

/**
 * The SENDER's encoder: an invite's or deposit's display name is first truncated to whole
 * grapheme clusters within 256 UTF-8 bytes (PROTOCOL.md §8.2), then every field is validated.
 * A receiver decodes with `decodeOneScan`/`decodeOneScanQR`, which refuse a longer name.
 */
export function encodeOneScan(kind: OneScanKind, input: unknown): Uint8Array {
  return canonicalBytes(oneScanMessage(kind, withTruncatedDisplayName(kind, input)));
}

function withTruncatedDisplayName(kind: OneScanKind, input: unknown): unknown {
  const field = kind === 'invite' ? 'initiator_display_name' : kind === 'deposit' ? 'responder_display_name' : undefined;
  if (field === undefined || input === null || typeof input !== 'object' || Array.isArray(input)) return input;
  const name = (input as Record<string, unknown>)[field];
  return typeof name === 'string' ? { ...(input as Record<string, unknown>), [field]: truncatedDisplayName(name) } : input;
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
  const parsed = asObject(parseJson(rawBytes));
  // A Dayward 0.6 QR (every 0.6 field, no commitment) is refused as such (TRANSPORT.md §13.10.2).
  if (parsed.initiator_pq_signing_key_commitment === undefined) {
    fail('legacy_protocol', 'a Dayward 0.6 QR: the other device must update');
  }
  return { invite: oneScanMessage('invite', parsed), rawBytes };
}
export function checkOneScanFreshness(expiresAt: Instant, now: Instant): void {
  if (now.epochSeconds > expiresAt.epochSeconds) fail('expired', 'invite expired');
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
export function oneScanCheckCode(inputs: TranscriptIdentities & AgreementKeySource & { readonly sessionId: string; readonly bindingHash: string }): string {
  return renderOneScanCheckCode(computeTag({ ...inputs, leg: 'check_code' }));
}
export interface OneScanFirstContact {
  readonly senderAgreementPublicKey: X25519PublicKey;
  /** The sender's ML-DSA-65 key, in the clear. Unsigned, but the envelope verifies only under the right one. */
  readonly senderPqSigningPublicKey: Uint8Array;
  readonly jws: string;
}
export function decodeFirstContact(input: string | Uint8Array): OneScanFirstContact {
  const o = asObject(parseJson(input));
  return {
    senderAgreementPublicKey: X25519PublicKey.fromBase64(requireString(o, 'sender_agreement_public_key')),
    senderPqSigningPublicKey: fromBase64Std(bytesField(o, 'sender_pq_signing_public_key', MLDSA65_PUBLIC_KEY_BYTES, 'invalid_pq_signing_key')),
    jws: requireString(asObject(o.envelope), 'jws'),
  };
}
export function encodeFirstContact(message: OneScanFirstContact): Uint8Array {
  return canonicalBytes({
    envelope: { jws: message.jws },
    sender_agreement_public_key: message.senderAgreementPublicKey.toBase64(),
    sender_pq_signing_public_key: toBase64Std(checkedPqSigningKey(message.senderPqSigningPublicKey)),
  });
}
/** Seals a one-scan body under the X25519 BOOTSTRAP key, composite-signed, with `pair_id` = `mid`. */
export function sealFirstContact(params: SealBootstrapParams & { readonly mySigningKey: CompositeSigningKey }): OneScanFirstContact {
  return {
    senderAgreementPublicKey: params.myAgreementPrivateKey.publicKey,
    senderPqSigningPublicKey: params.mySigningKey.mldsa65.publicKey,
    jws: sealBootstrap(params),
  };
}
export function depositBindingHash(message: OneScanFirstContact): string {
  return createHash('sha256').update(message.jws, 'utf8').digest('hex');
}

/**
 * How the sender's ML-DSA-65 key is established (TRANSPORT.md §13.10.3):
 * - `fromWrapper`: the shower opening a DEPOSIT — taken from the wrapper, then checked against
 *   the signed deposit with `checkDepositAgainstWrapper`;
 * - `commitment`: the scanner opening the shower's FIRST message — SHA-256 of the wrapper's key
 *   must equal the QR's commitment, checked before anything is verified or pinned;
 * - `pinned`: every later message — the wrapper's key must equal the pinned one.
 */
export type FirstContactSenderPq =
  | { readonly fromWrapper: true }
  | { readonly commitment: Uint8Array }
  | { readonly pinned: Uint8Array };

export interface OpenedFirstContact {
  readonly plaintext: Uint8Array;
  readonly senderDid: Did;
  readonly senderAgreementPublicKey: X25519PublicKey;
  /** The key the envelope verified under. Pin it. */
  readonly senderPqSigningPublicKey: Uint8Array;
}

/**
 * Opens a one-scan body (§13.10.3): the sender DID is read unauthenticated only to choose a key,
 * the composite signature is verified, the sender binding, `pair_id` = `mid` and the recipient
 * check are enforced, then the bootstrap envelope is decrypted.
 *
 * `senderAgreementPublicKey` is the key from your own record (the QR for the scanner, the pinned
 * or locked deposit's key afterwards); the wrapper's copy must equal it
 * (`sender_agreement_key_mismatch`). Omit it only when opening a deposit, where the wrapper's is
 * used and MUST then be compared with the signed deposit (`checkDepositAgainstWrapper`).
 */
export function openFirstContact(message: OneScanFirstContact, params: {
  readonly myAgreementPrivateKey: X25519PrivateKey;
  readonly pairId: string;
  readonly expectedRecipientDid: Did;
  readonly expectedSenderDid?: Did;
} & (
  | { readonly senderPq: { readonly fromWrapper: true }; readonly senderAgreementPublicKey?: undefined }
  // The scanner (and every pinned sender) MUST name the key it holds: the QR's or the pinned one.
  | { readonly senderPq: { readonly commitment: Uint8Array } | { readonly pinned: Uint8Array }; readonly senderAgreementPublicKey: X25519PublicKey }
)): OpenedFirstContact {
  if (!Ed25519PublicKey.isValidDid(params.expectedRecipientDid)) fail('invalid_recipient_did', 'expected local DID is required');
  // (1) The wrapper's ML-DSA-65 key: against the QR's commitment, or the pinned key.
  const pq = checkedPqSigningKey(message.senderPqSigningPublicKey);
  if ('commitment' in params.senderPq) requireCommittedPqSigningKey(pq, params.senderPq.commitment);
  if ('pinned' in params.senderPq && !bytesEqual(pq, params.senderPq.pinned)) {
    fail('pinned_pq_signing_key_mismatch', 'the sender\'s ML-DSA-65 key differs from the pinned one');
  }
  // (2) The wrapper's agreement key is cross-checked, never trusted and never silently ignored:
  // it must equal the key from this device's own record (the QR's, the pinned one) BEFORE the
  // signature is verified, and the envelope is opened with the recorded key (§13.10.3).
  if (!('fromWrapper' in params.senderPq) && params.senderAgreementPublicKey === undefined) {
    fail('sender_agreement_key_mismatch', 'the scanner must name the agreement key it holds');
  }
  if (
    params.senderAgreementPublicKey !== undefined &&
    !bytesEqual(message.senderAgreementPublicKey.bytes, params.senderAgreementPublicKey.bytes)
  ) {
    fail('sender_agreement_key_mismatch', 'the wrapper\'s agreement key is not the recorded one');
  }
  const claimed = decodeSealedEnvelope(peekPayloadUnverified(message.jws, 'envelope'));
  if (params.expectedSenderDid !== undefined && claimed.senderDid !== params.expectedSenderDid) {
    fail('sender_binding_mismatch', 'the message is not from the expected peer');
  }
  const senderAgreementPublicKey = params.senderAgreementPublicKey ?? message.senderAgreementPublicKey;
  const plaintext = openBootstrapSigned({
    compactJws: message.jws,
    peerSigningKey: CompositeVerifyingKey.fromDid(claimed.senderDid, pq),
    myAgreementPrivateKey: params.myAgreementPrivateKey,
    peerAgreementPublicKey: senderAgreementPublicKey,
    pairId: params.pairId,
    expectedRecipientDid: params.expectedRecipientDid,
  });
  return { plaintext, senderDid: claimed.senderDid, senderAgreementPublicKey, senderPqSigningPublicKey: pq };
}

/**
 * The shower's checks of a decrypted deposit against its wrapper (§13.10.3 step 4): the signed
 * `responder_did`, `responder_agreement_public_key` and `responder_pq_signing_public_key` must
 * equal the envelope's sender and the wrapper's two keys. Successful decryption is NOT that check.
 */
export function checkDepositAgainstWrapper(deposit: JsonObject, opened: OpenedFirstContact): void {
  if (deposit.responder_agreement_public_key !== opened.senderAgreementPublicKey.toBase64()) {
    fail('sender_agreement_key_mismatch', 'the deposit\'s agreement key differs from the wrapper\'s');
  }
  if (deposit.responder_did !== opened.senderDid) fail('responder_did_mismatch', 'responder_did is not the envelope\'s signer');
  if (deposit.responder_pq_signing_public_key !== toBase64Std(opened.senderPqSigningPublicKey)) {
    fail('pinned_pq_signing_key_mismatch', 'the deposit\'s ML-DSA-65 key differs from the wrapper\'s');
  }
}

/**
 * The cheap gates of an opened one-scan message, run BEFORE its key-confirmation tag
 * (TRANSPORT.md §13.10.3, steps 5–6): `session_id` against the invite's (`session_mismatch`),
 * then the binding hash against the value this device holds — a deposit's `qr_payload_hash`
 * against the hash of the QR it showed (`qr_payload_hash_mismatch`); a receipt's, confirm's or
 * decline's deposit hash against the `deposit_binding_hash` it holds (`deposit_hash_mismatch`).
 * So a wrong deposit reports as a hash mismatch, never as a key-confirmation failure.
 * `message` is a decoded, validated value (`decodeOneScan`).
 */
export function checkOneScanBinding(kind: Exclude<OneScanKind, 'invite'>, message: JsonObject, expected: {
  readonly sessionId: string;
  /** The QR payload hash (deposit) or the `deposit_binding_hash` (receipt, confirm, decline). */
  readonly bindingHash: string;
}): void {
  if (message.session_id !== expected.sessionId) fail('session_mismatch', 'the message names another session');
  const field = { deposit: 'qr_payload_hash', confirm: 'deposit_hash', decline: 'declined_deposit_hash', receipt: 'accepted_deposit_hash' }[kind];
  if (message[field] !== expected.bindingHash) {
    fail(kind === 'deposit' ? 'qr_payload_hash_mismatch' : 'deposit_hash_mismatch', `${field} is not the one this device holds`);
  }
}

/**
 * The PairSecret parties of a one-scan pairing (§8.9): the shower is the initiator, the scanner
 * the responder. Both inputs are decoded, validated wire objects; the shower's ML-DSA-65 key is
 * its own (shower) or the one verified against the QR's commitment (scanner).
 */
export function oneScanPairSecretParties(invite: JsonObject, deposit: JsonObject, initiatorPqSigningPublicKey: Uint8Array): PairSecretParties {
  const inv = oneScanMessage('invite', invite);
  const dep = oneScanMessage('deposit', deposit);
  const initiatorPq = requireCommittedPqSigningKey(initiatorPqSigningPublicKey, fromBase64Std(inv.initiator_pq_signing_key_commitment as string));
  return {
    initiatorDid: inv.initiator_did as Did,
    initiatorAgreementPublicKey: X25519PublicKey.fromBase64(inv.initiator_agreement_public_key as string),
    initiatorPqSigningPublicKey: initiatorPq,
    responderDid: dep.responder_did as Did,
    responderAgreementPublicKey: X25519PublicKey.fromBase64(dep.responder_agreement_public_key as string),
    responderPqSigningPublicKey: fromBase64Std(dep.responder_pq_signing_public_key as string),
    responderKemPublicKey: fromBase64Std(dep.responder_kem_public_key as string),
  };
}
