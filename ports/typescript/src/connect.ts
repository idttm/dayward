import { fail } from './errors.ts';
import { X25519PublicKey, Ed25519PublicKey, type Ed25519PrivateKey, type Did } from './keys.ts';
import { Instant } from './internal/time.ts';
import { checkedLowercaseSha256Hex, checkedText } from './internal/validate.ts';
import { fromBase64Std, toBase64Std } from './internal/bytes.ts';
import { asObject, canonicalBytes, optionalString, parseJson, requireString, type JsonObject } from './internal/json.ts';
import { peekPayloadUnverified, signCompact, verifyCompact } from './jws.ts';

/**
 * The three connect legs (PROTOCOL.md §8.2) and their proof-of-possession verification.
 *
 * Each leg travels wrapped as `{"jws":"<compact JWS>"}` under its OWN pinned purpose. The
 * three purposes are not interchangeable and neither are the three link path prefixes.
 */

const MAX_TEXT_SCALARS = 256;

export interface ConnectRequest {
  readonly displayName: string;
  readonly signingDid: Did;
  readonly agreementPublicKey: X25519PublicKey;
  readonly sentAt: Instant;
  readonly sessionId: string;
}

export interface ConnectAccept extends ConnectRequest {
  /** SHA-256 of the exact leg-1 compact JWS string, as transmitted. 64 lowercase hex. */
  readonly requestHash: string;
  /** The `rdv-kc-v1` tag. REQUIRED — never optional, or an attacker simply omits it. */
  readonly keyConfirmation: Uint8Array;
}

/**
 * Leg 3. Deliberately small and structurally distinct: an ack conveys no new identity, so
 * there is nothing in it for a role-confusion attack to reuse. It carries no `sent_at`, and
 * therefore has no freshness check — structurally, not by omission (§8.7).
 */
export interface ConnectAck {
  readonly sessionId: string;
  readonly signingDid: Did;
  /** SHA-256 of the exact leg-2 compact JWS string. */
  readonly acceptHash: string;
  readonly keyConfirmation: Uint8Array;
}

// ---------------------------------------------------------------------------
// Field validation
// ---------------------------------------------------------------------------

export function validateSessionId(value: string): string {
  return checkedText(value, { maxScalars: MAX_TEXT_SCALARS, requireNonEmpty: true, code: 'invalid_session_id' });
}

export function validateDisplayName(value: string): string {
  return checkedText(value, { maxScalars: MAX_TEXT_SCALARS, requireNonEmpty: true, code: 'malformed_payload' });
}

function requireDid(o: JsonObject, key: string, code: 'invalid_sender_did' | 'malformed_payload'): Did {
  const raw = requireString(o, key, code);
  if (!Ed25519PublicKey.isValidDid(raw)) fail(code, `member '${key}' is not a well-formed did:key`);
  return raw as Did;
}

function requireKeyConfirmation(o: JsonObject): Uint8Array {
  // REQUIRED on legs 2 and 3, and the failure is at DECODE — before any signature or
  // transcript check. An optional-with-fallback field is a downgrade oracle (§8.2).
  const raw = optionalString(o, 'key_confirmation');
  if (raw === undefined) fail('malformed_payload', 'key_confirmation is required');
  const bytes = fromBase64Std(raw, 'malformed_payload');
  if (bytes.length !== 32) fail('malformed_payload', 'key_confirmation must be 32 bytes');
  return bytes;
}

// ---------------------------------------------------------------------------
// Encode / decode
// ---------------------------------------------------------------------------

export function encodeConnectRequest(r: ConnectRequest): JsonObject {
  return {
    agreement_public_key: r.agreementPublicKey.toBase64(),
    display_name: validateDisplayName(r.displayName),
    sent_at: r.sentAt.toISOString(),
    session_id: validateSessionId(r.sessionId),
    signing_did: r.signingDid,
  };
}

export function decodeConnectRequest(o: JsonObject): ConnectRequest {
  return {
    displayName: validateDisplayName(requireString(o, 'display_name')),
    signingDid: requireDid(o, 'signing_did', 'malformed_payload'),
    agreementPublicKey: X25519PublicKey.fromBase64(requireString(o, 'agreement_public_key')),
    sentAt: Instant.parse(requireString(o, 'sent_at')),
    sessionId: validateSessionId(requireString(o, 'session_id')),
  };
}

export function encodeConnectAccept(a: ConnectAccept): JsonObject {
  return {
    ...encodeConnectRequest(a),
    key_confirmation: toBase64Std(a.keyConfirmation),
    request_hash: checkedLowercaseSha256Hex(a.requestHash, 'invalid_request_hash'),
  };
}

export function decodeConnectAccept(o: JsonObject): ConnectAccept {
  return {
    ...decodeConnectRequest(o),
    requestHash: checkedLowercaseSha256Hex(requireString(o, 'request_hash'), 'invalid_request_hash'),
    keyConfirmation: requireKeyConfirmation(o),
  };
}

export function encodeConnectAck(a: ConnectAck): JsonObject {
  return {
    accept_hash: checkedLowercaseSha256Hex(a.acceptHash, 'invalid_request_hash'),
    key_confirmation: toBase64Std(a.keyConfirmation),
    session_id: validateSessionId(a.sessionId),
    signing_did: a.signingDid,
  };
}

export function decodeConnectAck(o: JsonObject): ConnectAck {
  return {
    sessionId: validateSessionId(requireString(o, 'session_id')),
    signingDid: requireDid(o, 'signing_did', 'malformed_payload'),
    acceptHash: checkedLowercaseSha256Hex(requireString(o, 'accept_hash'), 'invalid_request_hash'),
    keyConfirmation: requireKeyConfirmation(o),
  };
}

// ---------------------------------------------------------------------------
// Signing and proof of possession
// ---------------------------------------------------------------------------

/** `{"jws":"…"}` — the identical JSON shape for all three legs. The shape is NOT the type. */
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
 * Signs leg 1. The signer MUST refuse to sign a payload whose `signing_did` is not its own
 * key's DID (§8.3) — that is what makes it impossible for a message to exist claiming a DID
 * it was not signed by, so the check is here and not left to the caller.
 */
export function signConnectRequest(r: ConnectRequest, key: Ed25519PrivateKey): SignedLeg {
  requireSelfDid(r.signingDid, key);
  return { jws: signCompact('connect_request', canonicalBytes(encodeConnectRequest(r)), key) };
}

export function signConnectAccept(a: ConnectAccept, key: Ed25519PrivateKey): SignedLeg {
  requireSelfDid(a.signingDid, key);
  return { jws: signCompact('connect_accept', canonicalBytes(encodeConnectAccept(a)), key) };
}

export function signConnectAck(a: ConnectAck, key: Ed25519PrivateKey): SignedLeg {
  requireSelfDid(a.signingDid, key);
  return { jws: signCompact('connect_ack', canonicalBytes(encodeConnectAck(a)), key) };
}

function requireSelfDid(claimed: string, key: Ed25519PrivateKey): void {
  if (key.toDid() !== claimed) fail('sender_binding_mismatch', 'signing_did must be this key\'s own did:key');
}

/**
 * Proof of possession (§8.3), for all three legs.
 *
 * The order is forced by the construction: the verifying key is the `signing_did` INSIDE the
 * payload, so the payload must be read before a key can be chosen. What can be ordered is
 * the header check, and it comes first — see `verifyCompact`. The peeked value is returned
 * only after the signature verifies; on failure it is discarded and never observed.
 */
export function verifyConnectRequest(compact: string): ConnectRequest {
  return verifyLeg(compact, 'connect_request', decodeConnectRequest, (v) => v.signingDid);
}

export function verifyConnectAccept(compact: string): ConnectAccept {
  return verifyLeg(compact, 'connect_accept', decodeConnectAccept, (v) => v.signingDid);
}

export function verifyConnectAck(compact: string): ConnectAck {
  return verifyLeg(compact, 'connect_ack', decodeConnectAck, (v) => v.signingDid);
}

function verifyLeg<T>(
  compact: string,
  purpose: 'connect_request' | 'connect_accept' | 'connect_ack',
  decode: (o: JsonObject) => T,
  didOf: (value: T) => string,
): T {
  // 1. The pinned header, as bytes. No key, no signature, no payload decode.
  const peeked = peekPayloadUnverified(compact, purpose);
  // 2. Unauthenticated decode, whose only purpose is to learn `signing_did`.
  const value = decode(asObject(parseJson(peeked)));
  // 3. That DID, through every check of §3.3.
  const key = Ed25519PublicKey.fromDid(didOf(value));
  // 4. The actual cryptographic check, over the transmitted bytes.
  verifyCompact(compact, purpose, key);
  // 5. Only now is the peeked value allowed to escape.
  return value;
}

export { Instant };
