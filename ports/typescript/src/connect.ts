import { createHash } from 'node:crypto';

import { fail, type DaywardErrorCode } from './errors.ts';
import { X25519PublicKey, Ed25519PublicKey, type Ed25519PrivateKey, type Did } from './keys.ts';
import { Instant } from './internal/time.ts';
import { checkedDisplayName, checkedLowercaseSha256Hex, checkedText } from './internal/validate.ts';
import { bytesEqual, fromBase64Std, toBase64Std, toHexLower, utf8 } from './internal/bytes.ts';
import { asObject, canonicalBytes, optionalString, parseJson, requireString, type JsonObject } from './internal/json.ts';
import { peekPayloadUnverified, signCompact, verifyCompact } from './jws.ts';
import {
  CompositeVerifyingKey,
  MLDSA65_PUBLIC_KEY_BYTES,
  XWING_CIPHERTEXT_BYTES,
  XWING_PUBLIC_KEY_BYTES,
  checkedKemPublicKey,
  requireCommittedPqSigningKey,
  type CompositeSigningKey,
} from './pq.ts';

/**
 * The three connect legs (PROTOCOL.md §8.2) and their two PQ carriers (§8.10), wire 0.2.
 *
 * The three LINK legs are Ed25519-signed (`EdDSA`, `-v2` headers) and small; the post-quantum
 * half of the handshake rides the carriers, composite-signed, posted to the relay before the link
 * that names them is shared, and pinned by the link's `pq_carrier_hash`. Every purpose has its
 * own pinned header and none is interchangeable with another.
 */

const MAX_TEXT_SCALARS = 256;
export const PQ_CARRIER_CAPABILITY_BYTES = 16;
export const PQ_CARRIER_HASH_BYTES = 32;

/** Leg 1. Carries only a COMMITMENT to the initiator's ML-DSA-65 key (§3.6). */
export interface ConnectRequest {
  readonly displayName: string;
  readonly signingDid: Did;
  readonly agreementPublicKey: X25519PublicKey;
  readonly sentAt: Instant;
  readonly sessionId: string;
  /** SHA-256 of the initiator's ML-DSA-65 public key, 32 bytes. */
  readonly initiatorPqSigningKeyCommitment: Uint8Array;
}

/** Leg 2. The first five fields of leg 1 (not the commitment), plus the binding values. */
export interface ConnectAccept {
  readonly displayName: string;
  readonly signingDid: Did;
  readonly agreementPublicKey: X25519PublicKey;
  readonly sentAt: Instant;
  readonly sessionId: string;
  /** SHA-256 of the exact leg-1 compact JWS string, as transmitted. 64 lowercase hex. */
  readonly requestHash: string;
  /** The X25519-keyed `rdv-kc-v1` tag. REQUIRED — never optional, or an attacker simply omits it. */
  readonly keyConfirmation: Uint8Array;
  /** 16 fresh random bytes naming the leg-2 carrier's mailbox. */
  readonly pqCarrierCapability: Uint8Array;
  /** SHA-256 of the exact leg-2 carrier bytes. */
  readonly pqCarrierHash: Uint8Array;
}

/**
 * Leg 3. Deliberately small and structurally distinct: an ack conveys no new identity. It
 * carries no `sent_at`, and therefore has no freshness check — structurally (§8.7).
 */
export interface ConnectAck {
  readonly sessionId: string;
  readonly signingDid: Did;
  /** SHA-256 of the exact leg-2 compact JWS string. */
  readonly acceptHash: string;
  /** The PairSecret-keyed (`dayward/kc/v2`) tag. */
  readonly keyConfirmation: Uint8Array;
  readonly pqCarrierCapability: Uint8Array;
  readonly pqCarrierHash: Uint8Array;
}

/** The leg-2 carrier (§8.10.1): the responder's ML-DSA-65 and X-Wing keys, composite-signed. */
export interface ConnectAcceptCarrier {
  readonly sessionId: string;
  readonly signingDid: Did;
  readonly requestHash: string;
  readonly pqCarrierCapability: Uint8Array;
  readonly pqSigningPublicKey: Uint8Array;
  readonly kemPublicKey: Uint8Array;
}

/** The leg-3 carrier (§8.10.1): the initiator's ML-DSA-65 key and the X-Wing ciphertext. */
export interface ConnectAckCarrier {
  readonly sessionId: string;
  readonly signingDid: Did;
  readonly acceptHash: string;
  readonly pqCarrierCapability: Uint8Array;
  readonly pqSigningPublicKey: Uint8Array;
  readonly kemCiphertext: Uint8Array;
}

// ---------------------------------------------------------------------------
// Field validation
// ---------------------------------------------------------------------------

export function validateSessionId(value: string): string {
  return checkedText(value, { maxScalars: MAX_TEXT_SCALARS, requireNonEmpty: true, code: 'invalid_session_id' });
}

/** Any failure is `invalid_display_name`; the cap is 256 UTF-8 BYTES (PROTOCOL.md §8.2, §8.11). */
export function validateDisplayName(value: string): string {
  return checkedDisplayName(value);
}

function requireDid(o: JsonObject, key: string, code: 'invalid_sender_did' | 'malformed_payload'): Did {
  const raw = requireString(o, key, code);
  if (!Ed25519PublicKey.isValidDid(raw)) fail(code, `member '${key}' is not a well-formed did:key`);
  return raw as Did;
}

function requireKeyConfirmation(o: JsonObject): Uint8Array {
  const raw = optionalString(o, 'key_confirmation');
  if (raw === undefined) fail('malformed_payload', 'key_confirmation is required');
  const bytes = fromBase64Std(raw, 'malformed_payload');
  if (bytes.length !== 32) fail('malformed_payload', 'key_confirmation must be 32 bytes');
  return bytes;
}

/** A required `B64(bytes)` member of an exact length; a wrong length reports `code`. */
function requireBytes(o: JsonObject, key: string, length: number, code: DaywardErrorCode): Uint8Array {
  const bytes = fromBase64Std(requireString(o, key), code);
  if (bytes.length !== length) fail(code, `member '${key}' must be ${length} bytes, got ${bytes.length}`);
  return bytes;
}

function checkedLength(bytes: Uint8Array, length: number, code: DaywardErrorCode): Uint8Array {
  if (bytes.length !== length) fail(code, `expected ${length} bytes, got ${bytes.length}`);
  return bytes;
}

// ---------------------------------------------------------------------------
// Wire encoding
// ---------------------------------------------------------------------------

function encodeIdentityFields(r: ConnectRequest | ConnectAccept): JsonObject {
  return {
    agreement_public_key: r.agreementPublicKey.toBase64(),
    display_name: validateDisplayName(r.displayName),
    sent_at: r.sentAt.toISOString(),
    session_id: validateSessionId(r.sessionId),
    signing_did: r.signingDid,
  };
}

function decodeIdentityFields(o: JsonObject) {
  return {
    displayName: validateDisplayName(requireString(o, 'display_name')),
    signingDid: requireDid(o, 'signing_did', 'malformed_payload'),
    agreementPublicKey: X25519PublicKey.fromBase64(requireString(o, 'agreement_public_key')),
    sentAt: Instant.parse(requireString(o, 'sent_at')),
    sessionId: validateSessionId(requireString(o, 'session_id')),
  };
}

export function encodeConnectRequest(r: ConnectRequest): JsonObject {
  return {
    ...encodeIdentityFields(r),
    initiator_pq_signing_key_commitment: toBase64Std(
      checkedLength(r.initiatorPqSigningKeyCommitment, 32, 'invalid_pq_signing_key_commitment'),
    ),
  };
}

export function decodeConnectRequest(o: JsonObject): ConnectRequest {
  return {
    ...decodeIdentityFields(o),
    initiatorPqSigningKeyCommitment: requireBytes(o, 'initiator_pq_signing_key_commitment', 32, 'invalid_pq_signing_key_commitment'),
  };
}

export function encodeConnectAccept(a: ConnectAccept): JsonObject {
  return {
    ...encodeIdentityFields(a),
    key_confirmation: toBase64Std(checkedLength(a.keyConfirmation, 32, 'malformed_payload')),
    pq_carrier_capability: toBase64Std(checkedLength(a.pqCarrierCapability, PQ_CARRIER_CAPABILITY_BYTES, 'invalid_pq_carrier_capability')),
    pq_carrier_hash: toBase64Std(checkedLength(a.pqCarrierHash, PQ_CARRIER_HASH_BYTES, 'invalid_pq_carrier_hash')),
    request_hash: checkedLowercaseSha256Hex(a.requestHash, 'invalid_request_hash'),
  };
}

export function decodeConnectAccept(o: JsonObject): ConnectAccept {
  return {
    ...decodeIdentityFields(o),
    requestHash: checkedLowercaseSha256Hex(requireString(o, 'request_hash'), 'invalid_request_hash'),
    keyConfirmation: requireKeyConfirmation(o),
    pqCarrierCapability: requireBytes(o, 'pq_carrier_capability', PQ_CARRIER_CAPABILITY_BYTES, 'invalid_pq_carrier_capability'),
    pqCarrierHash: requireBytes(o, 'pq_carrier_hash', PQ_CARRIER_HASH_BYTES, 'invalid_pq_carrier_hash'),
  };
}

export function encodeConnectAck(a: ConnectAck): JsonObject {
  return {
    accept_hash: checkedLowercaseSha256Hex(a.acceptHash, 'invalid_accept_hash'),
    key_confirmation: toBase64Std(checkedLength(a.keyConfirmation, 32, 'malformed_payload')),
    pq_carrier_capability: toBase64Std(checkedLength(a.pqCarrierCapability, PQ_CARRIER_CAPABILITY_BYTES, 'invalid_pq_carrier_capability')),
    pq_carrier_hash: toBase64Std(checkedLength(a.pqCarrierHash, PQ_CARRIER_HASH_BYTES, 'invalid_pq_carrier_hash')),
    session_id: validateSessionId(a.sessionId),
    signing_did: a.signingDid,
  };
}

export function decodeConnectAck(o: JsonObject): ConnectAck {
  return {
    sessionId: validateSessionId(requireString(o, 'session_id')),
    signingDid: requireDid(o, 'signing_did', 'malformed_payload'),
    acceptHash: checkedLowercaseSha256Hex(requireString(o, 'accept_hash'), 'invalid_accept_hash'),
    keyConfirmation: requireKeyConfirmation(o),
    pqCarrierCapability: requireBytes(o, 'pq_carrier_capability', PQ_CARRIER_CAPABILITY_BYTES, 'invalid_pq_carrier_capability'),
    pqCarrierHash: requireBytes(o, 'pq_carrier_hash', PQ_CARRIER_HASH_BYTES, 'invalid_pq_carrier_hash'),
  };
}

export function encodeConnectAcceptCarrier(c: ConnectAcceptCarrier): JsonObject {
  return {
    kem_public_key: toBase64Std(checkedKemPublicKey(c.kemPublicKey)),
    pq_carrier_capability: toBase64Std(checkedLength(c.pqCarrierCapability, PQ_CARRIER_CAPABILITY_BYTES, 'invalid_pq_carrier_capability')),
    pq_signing_public_key: toBase64Std(checkedLength(c.pqSigningPublicKey, MLDSA65_PUBLIC_KEY_BYTES, 'invalid_pq_signing_key')),
    request_hash: checkedLowercaseSha256Hex(c.requestHash, 'invalid_request_hash'),
    session_id: validateSessionId(c.sessionId),
    signing_did: c.signingDid,
  };
}

export function decodeConnectAcceptCarrier(o: JsonObject): ConnectAcceptCarrier {
  return {
    sessionId: validateSessionId(requireString(o, 'session_id')),
    signingDid: requireDid(o, 'signing_did', 'malformed_payload'),
    requestHash: checkedLowercaseSha256Hex(requireString(o, 'request_hash'), 'invalid_request_hash'),
    pqCarrierCapability: requireBytes(o, 'pq_carrier_capability', PQ_CARRIER_CAPABILITY_BYTES, 'invalid_pq_carrier_capability'),
    pqSigningPublicKey: requireBytes(o, 'pq_signing_public_key', MLDSA65_PUBLIC_KEY_BYTES, 'invalid_pq_signing_key'),
    kemPublicKey: checkedKemPublicKey(requireBytes(o, 'kem_public_key', XWING_PUBLIC_KEY_BYTES, 'invalid_kem_public_key')),
  };
}

export function encodeConnectAckCarrier(c: ConnectAckCarrier): JsonObject {
  return {
    accept_hash: checkedLowercaseSha256Hex(c.acceptHash, 'invalid_accept_hash'),
    kem_ciphertext: toBase64Std(checkedLength(c.kemCiphertext, XWING_CIPHERTEXT_BYTES, 'invalid_kem_ciphertext')),
    pq_carrier_capability: toBase64Std(checkedLength(c.pqCarrierCapability, PQ_CARRIER_CAPABILITY_BYTES, 'invalid_pq_carrier_capability')),
    pq_signing_public_key: toBase64Std(checkedLength(c.pqSigningPublicKey, MLDSA65_PUBLIC_KEY_BYTES, 'invalid_pq_signing_key')),
    session_id: validateSessionId(c.sessionId),
    signing_did: c.signingDid,
  };
}

export function decodeConnectAckCarrier(o: JsonObject): ConnectAckCarrier {
  return {
    sessionId: validateSessionId(requireString(o, 'session_id')),
    signingDid: requireDid(o, 'signing_did', 'malformed_payload'),
    acceptHash: checkedLowercaseSha256Hex(requireString(o, 'accept_hash'), 'invalid_accept_hash'),
    pqCarrierCapability: requireBytes(o, 'pq_carrier_capability', PQ_CARRIER_CAPABILITY_BYTES, 'invalid_pq_carrier_capability'),
    pqSigningPublicKey: requireBytes(o, 'pq_signing_public_key', MLDSA65_PUBLIC_KEY_BYTES, 'invalid_pq_signing_key'),
    kemCiphertext: requireBytes(o, 'kem_ciphertext', XWING_CIPHERTEXT_BYTES, 'invalid_kem_ciphertext'),
  };
}

// ---------------------------------------------------------------------------
// Signing and proof of possession
// ---------------------------------------------------------------------------

/** `{"jws":"…"}` — the JSON shape of a leg outside a link. The shape is NOT the type. */
export interface SignedLeg {
  readonly jws: string;
}

export function signedLegJson(leg: SignedLeg): string {
  return new TextDecoder().decode(canonicalBytes({ jws: leg.jws }));
}

export function decodeSignedLeg(input: Uint8Array | string): SignedLeg {
  return { jws: requireString(asObject(parseJson(input)), 'jws') };
}

/**
 * Signs leg 1 (classical EdDSA). The signer MUST refuse to sign a payload whose `signing_did`
 * is not its own key's DID (§8.3), so the check is here and not left to the caller.
 */
export function signConnectRequest(r: ConnectRequest, key: Ed25519PrivateKey): SignedLeg {
  requireSelfDid(r.signingDid, key.toDid());
  return { jws: signCompact('connect_request', canonicalBytes(encodeConnectRequest(r)), key) };
}

export function signConnectAccept(a: ConnectAccept, key: Ed25519PrivateKey): SignedLeg {
  requireSelfDid(a.signingDid, key.toDid());
  return { jws: signCompact('connect_accept', canonicalBytes(encodeConnectAccept(a)), key) };
}

export function signConnectAck(a: ConnectAck, key: Ed25519PrivateKey): SignedLeg {
  requireSelfDid(a.signingDid, key.toDid());
  return { jws: signCompact('connect_ack', canonicalBytes(encodeConnectAck(a)), key) };
}

/** Composite-signs the leg-2 carrier. Its ML-DSA-65 key must be the signer's own. */
export function signConnectAcceptCarrier(c: ConnectAcceptCarrier, key: CompositeSigningKey): string {
  requireSelfDid(c.signingDid, key.toDid());
  if (!bytesEqual(c.pqSigningPublicKey, key.mldsa65.publicKey)) fail('sender_binding_mismatch', 'pq_signing_public_key must be this key\'s own');
  return signCompact('connect_accept_carrier', canonicalBytes(encodeConnectAcceptCarrier(c)), key);
}

/** Composite-signs the leg-3 carrier. */
export function signConnectAckCarrier(c: ConnectAckCarrier, key: CompositeSigningKey): string {
  requireSelfDid(c.signingDid, key.toDid());
  if (!bytesEqual(c.pqSigningPublicKey, key.mldsa65.publicKey)) fail('sender_binding_mismatch', 'pq_signing_public_key must be this key\'s own');
  return signCompact('connect_ack_carrier', canonicalBytes(encodeConnectAckCarrier(c)), key);
}

function requireSelfDid(claimed: string, own: string): void {
  if (own !== claimed) fail('sender_binding_mismatch', 'signing_did must be this key\'s own did:key');
}

/**
 * Proof of possession (§8.3), for the three link legs.
 *
 * The verifying key is the `signing_did` INSIDE the payload, so the payload must be read before
 * a key can be chosen. What can be ordered is the header check, and it comes first — see
 * `verifyCompact`. The peeked value is returned only after the signature verifies.
 */
export function verifyConnectRequest(compact: string): ConnectRequest {
  return verifyLeg(compact, 'connect_request', decodeConnectRequest);
}

export function verifyConnectAccept(compact: string): ConnectAccept {
  return verifyLeg(compact, 'connect_accept', decodeConnectAccept);
}

export function verifyConnectAck(compact: string): ConnectAck {
  return verifyLeg(compact, 'connect_ack', decodeConnectAck);
}

function verifyLeg<T extends { readonly signingDid: Did }>(
  compact: string,
  purpose: 'connect_request' | 'connect_accept' | 'connect_ack',
  decode: (o: JsonObject) => T,
): T {
  const peeked = peekPayloadUnverified(compact, purpose);
  const value = decode(asObject(parseJson(peeked)));
  verifyCompact(compact, purpose, Ed25519PublicKey.fromDid(value.signingDid));
  return value;
}

// ---------------------------------------------------------------------------
// The PQ carriers: mailbox, selection, verification (§8.10, TRANSPORT.md §13.12)
// ---------------------------------------------------------------------------

/** A carrier body over this many bytes is skipped, unhashed (§8.10.3). */
export const MAX_CARRIER_BYTES = 16_384;
const CARRIER_MAILBOX_LABEL = 'rdv-pq-carrier-v1';

/** `lowercase-hex(SHA-256("rdv-pq-carrier-v1" ‖ capability))`. */
export function carrierMailbox(capability: Uint8Array): string {
  if (capability.length !== PQ_CARRIER_CAPABILITY_BYTES) fail('invalid_pq_carrier_capability', 'a carrier capability is 16 bytes');
  return createHash('sha256').update(utf8(CARRIER_MAILBOX_LABEL)).update(capability).digest('hex');
}

/** `SHA-256(carrier bytes)`, where the bytes are the UTF-8 of the carrier's compact JWS. */
export function carrierHash(carrier: string | Uint8Array): Uint8Array {
  const bytes = typeof carrier === 'string' ? utf8(carrier) : carrier;
  return new Uint8Array(createHash('sha256').update(bytes).digest());
}

/** The relay `messageId` of a carrier: the lowercase hex of its hash (idempotent retries). */
export function carrierMessageId(carrier: string | Uint8Array): string {
  return toHexLower(carrierHash(carrier));
}

/**
 * Selects the body whose SHA-256 is `expectedHash` (§8.10.3 step 2). Anyone holding the link
 * can append to the mailbox, so the first body is never assumed to be the carrier. Bodies over
 * 16384 bytes are skipped unhashed; nothing in a body is decoded before its hash matches.
 *
 * Empty: `carrier_missing`. None hashed: `carrier_too_large`. None matches: `carrier_hash_mismatch`.
 */
export function selectCarrier(candidates: readonly (string | Uint8Array)[], expectedHash: Uint8Array): number {
  if (expectedHash.length !== PQ_CARRIER_HASH_BYTES) fail('invalid_pq_carrier_hash', 'a carrier hash is 32 bytes');
  if (candidates.length === 0) fail('carrier_missing', 'the carrier mailbox is empty (never posted, or past retention)');
  let hashedAny = false;
  for (let i = 0; i < candidates.length; i += 1) {
    const c = candidates[i] as string | Uint8Array;
    const bytes = typeof c === 'string' ? utf8(c) : c;
    if (bytes.length > MAX_CARRIER_BYTES) continue;
    hashedAny = true;
    if (bytesEqual(carrierHash(bytes), expectedHash)) return i;
  }
  return hashedAny
    ? fail('carrier_hash_mismatch', 'no body in the carrier mailbox has the pinned hash')
    : fail('carrier_too_large', 'every body in the carrier mailbox is over the cap');
}

function carrierText(candidate: string | Uint8Array): string {
  if (typeof candidate === 'string') return candidate;
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(candidate);
  } catch {
    return fail('malformed_payload', 'a carrier is UTF-8');
  }
}

/**
 * Selects and verifies the leg-2 carrier against the VERIFIED accept it is named by
 * (§8.10.3): hash, header, decode, signer, binding, composite signature — in that order.
 */
export function verifyConnectAcceptCarrier(
  candidates: readonly (string | Uint8Array)[],
  accept: ConnectAccept,
): { readonly carrier: ConnectAcceptCarrier; readonly compactJws: string } {
  const compact = carrierText(candidates[selectCarrier(candidates, accept.pqCarrierHash)] as string | Uint8Array);
  const carrier = decodeConnectAcceptCarrier(asObject(parseJson(peekPayloadUnverified(compact, 'connect_accept_carrier'))));
  if (carrier.signingDid !== accept.signingDid) fail('carrier_signer_mismatch', 'the carrier is signed by another DID');
  if (
    carrier.sessionId !== accept.sessionId ||
    carrier.requestHash !== accept.requestHash ||
    !bytesEqual(carrier.pqCarrierCapability, accept.pqCarrierCapability)
  ) {
    fail('carrier_binding_mismatch', 'the carrier belongs to another link');
  }
  verifyCompact(compact, 'connect_accept_carrier', CompositeVerifyingKey.fromDid(carrier.signingDid, carrier.pqSigningPublicKey));
  return { carrier, compactJws: compact };
}

/**
 * Selects and verifies the leg-3 carrier. Its ML-DSA-65 key must match leg 1's commitment,
 * checked BEFORE the signature (`pq_signing_key_commitment_mismatch`).
 */
export function verifyConnectAckCarrier(
  candidates: readonly (string | Uint8Array)[],
  ack: ConnectAck,
  initiatorPqSigningKeyCommitment: Uint8Array,
): { readonly carrier: ConnectAckCarrier; readonly compactJws: string } {
  const compact = carrierText(candidates[selectCarrier(candidates, ack.pqCarrierHash)] as string | Uint8Array);
  const carrier = decodeConnectAckCarrier(asObject(parseJson(peekPayloadUnverified(compact, 'connect_ack_carrier'))));
  if (carrier.signingDid !== ack.signingDid) fail('carrier_signer_mismatch', 'the carrier is signed by another DID');
  if (
    carrier.sessionId !== ack.sessionId ||
    carrier.acceptHash !== ack.acceptHash ||
    !bytesEqual(carrier.pqCarrierCapability, ack.pqCarrierCapability)
  ) {
    fail('carrier_binding_mismatch', 'the carrier belongs to another link');
  }
  requireCommittedPqSigningKey(carrier.pqSigningPublicKey, initiatorPqSigningKeyCommitment);
  verifyCompact(compact, 'connect_ack_carrier', CompositeVerifyingKey.fromDid(carrier.signingDid, carrier.pqSigningPublicKey));
  return { carrier, compactJws: compact };
}

export { Instant };
