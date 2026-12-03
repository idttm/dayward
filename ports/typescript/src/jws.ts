import { createHash } from 'node:crypto';

import { fail } from './errors.ts';
import { Ed25519PrivateKey, Ed25519PublicKey } from './keys.ts';
import { COMPOSITE_SIGNATURE_BYTES, CompositeSigningKey, CompositeVerifyingKey } from './pq.ts';
import { bytesEqual, fromBase64Url, toBase64Url, utf8 } from './internal/bytes.ts';

/**
 * RFC 7515 compact JWS (PROTOCOL.md §5), wire 0.2.
 *
 * Every purpose has exactly one algorithm: the composite `DW-MLDSA65-Ed25519-v1` (envelope,
 * mandate, the two connect PQ carriers) or plain RFC 8037 `EdDSA` (the three connect LINK legs,
 * under `-v2` headers). There is no JWK, no `kid`, no unprotected header, no JSON serialization,
 * no `crit`, and no algorithm agility: `alg` is never read from the token — the header is
 * compared, as bytes, against one of seven literals.
 */
export type JwsPurpose =
  | 'envelope' | 'mandate'
  | 'connect_request' | 'connect_accept' | 'connect_ack'
  | 'connect_accept_carrier' | 'connect_ack_carrier';

/** `DW-MLDSA65-Ed25519-v1` — Dayward's own construction, NOT the IETF composite draft. */
export const COMPOSITE_ALGORITHM = 'DW-MLDSA65-Ed25519-v1';

/**
 * The seven pinned protected headers (§5.2). HARD-CODED BYTE STRINGS, pinned forever — never
 * the output of a JSON encoder.
 */
export const PINNED_PROTECTED_HEADERS: Readonly<Record<JwsPurpose, string>> = {
  envelope: '{"alg":"DW-MLDSA65-Ed25519-v1","typ":"rdv-env+jws"}',
  mandate: '{"alg":"DW-MLDSA65-Ed25519-v1","typ":"rdv-mnd+jws"}',
  connect_request: '{"alg":"EdDSA","typ":"rdv-connect-req-v2+jws"}',
  connect_accept: '{"alg":"EdDSA","typ":"rdv-connect-acc-v2+jws"}',
  connect_ack: '{"alg":"EdDSA","typ":"rdv-connect-ack-v2+jws"}',
  connect_accept_carrier: '{"alg":"DW-MLDSA65-Ed25519-v1","typ":"rdv-connect-acc-pq+jws"}',
  connect_ack_carrier: '{"alg":"DW-MLDSA65-Ed25519-v1","typ":"rdv-connect-ack-pq+jws"}',
};

/** Whether a purpose is signed with the composite algorithm (else: classical EdDSA). */
export function isCompositePurpose(purpose: JwsPurpose): boolean {
  return purpose !== 'connect_request' && purpose !== 'connect_accept' && purpose !== 'connect_ack';
}

/**
 * The five exact Dayward 0.6 header literals. Recognised BEFORE the purpose check and refused
 * as `legacy_protocol` — still a refusal, never a fallback (§5.2).
 */
export const LEGACY_PROTECTED_HEADERS: readonly string[] = [
  '{"alg":"EdDSA","typ":"rdv-env+jws"}',
  '{"alg":"EdDSA","typ":"rdv-mnd+jws"}',
  '{"alg":"EdDSA","typ":"rdv-connect-req+jws"}',
  '{"alg":"EdDSA","typ":"rdv-connect-acc+jws"}',
  '{"alg":"EdDSA","typ":"rdv-connect-ack+jws"}',
];
const LEGACY_HEADER_BYTES = LEGACY_PROTECTED_HEADERS.map(utf8);

const HEADER_BYTES: Readonly<Record<JwsPurpose, Uint8Array>> = Object.freeze(
  Object.fromEntries(
    Object.entries(PINNED_PROTECTED_HEADERS).map(([k, v]) => [k, utf8(v)]),
  ) as Record<JwsPurpose, Uint8Array>,
);

const HEADER_SEGMENTS: Readonly<Record<JwsPurpose, string>> = Object.freeze(
  Object.fromEntries(
    Object.entries(HEADER_BYTES).map(([k, v]) => [k, toBase64Url(v)]),
  ) as Record<JwsPurpose, string>,
);

const SEGMENT_CHARSET = /^[A-Za-z0-9_-]+$/;

/** A key that can sign under some purpose: Ed25519 for the link legs, composite otherwise. */
export type JwsSigningKey = Ed25519PrivateKey | CompositeSigningKey;
export type JwsVerifyingKey = Ed25519PublicKey | CompositeVerifyingKey;

/**
 * Signs `payload` under `purpose`. The result is `B64URL(header).B64URL(payload).B64URL(sig)`.
 * The key's kind must match the purpose's algorithm (`algorithm_not_allowed_for_purpose`).
 */
export function signCompact(purpose: JwsPurpose, payload: Uint8Array, key: JwsSigningKey): string {
  const signingInput = `${HEADER_SEGMENTS[purpose]}.${toBase64Url(payload)}`;
  let signature: Uint8Array;
  if (isCompositePurpose(purpose)) {
    if (!(key instanceof CompositeSigningKey)) fail('algorithm_not_allowed_for_purpose', `${purpose} is composite-signed`);
    signature = key.sign(utf8(signingInput));
  } else {
    if (!(key instanceof Ed25519PrivateKey)) fail('algorithm_not_allowed_for_purpose', `${purpose} is EdDSA-signed`);
    signature = key.sign(utf8(signingInput));
  }
  return `${signingInput}.${toBase64Url(signature)}`;
}

/** Shape, legacy and purpose checks shared by verify and peek. Returns the three segments. */
function checkedSegments(compact: string, purpose: JwsPurpose): [string, string, string] {
  const parts = compact.split('.');
  if (parts.length !== 3) fail('wrong_part_count', `compact serialization has 3 segments, got ${parts.length}`);
  for (const segment of parts) {
    if (segment.length === 0) fail('wrong_part_count', 'empty segment');
    // '=' is refused outright rather than stripped, so a peer cannot smuggle a second
    // encoding of the same bytes past a digest that is taken over the compact string (§5.4).
    if (segment.includes('=')) fail('unexpected_padding', 'base64url on the wire is unpadded');
    if (!SEGMENT_CHARSET.test(segment)) fail('malformed_base64', 'segment is not base64url');
  }
  const headerBytes = fromBase64Url(parts[0] as string);
  // (0) A Dayward 0.6 header is reported apart, before the purpose check (§5.2).
  if (LEGACY_HEADER_BYTES.some((legacy) => bytesEqual(headerBytes, legacy))) {
    fail('legacy_protocol', 'a Dayward 0.6 token: the other device must update');
  }
  // (1) The header, as BYTES. Never parsed, never compared field by field.
  if (!bytesEqual(headerBytes, HEADER_BYTES[purpose])) {
    fail('invalid_header', `protected header is not the pinned header for purpose '${purpose}'`);
  }
  return parts as [string, string, string];
}

/**
 * Verifies a compact JWS under exactly one purpose and returns the payload bytes.
 *
 * THE ORDER OF THESE CHECKS IS NORMATIVE (§5.3). The protected header is compared for byte
 * equality with the expected purpose BEFORE the signature is verified and BEFORE the payload
 * is handed to any decoder:
 *
 *   (a) Domain separation. `ConnectRequest` and `ConnectAccept` are shape-compatible and JSON
 *       decoders ignore unknown members, so one payload can decode as two types.
 *
 *   (b) It decides whether an attack is *reported* as an attack: a request relabelled as an
 *       accept would otherwise fail at DECODE, indistinguishable from a version mismatch.
 *
 * A composite purpose needs a `CompositeVerifyingKey` (the DID's Ed25519 key and the PINNED
 * ML-DSA-65 key); both halves must verify. A classical purpose needs an `Ed25519PublicKey`.
 */
export function verifyCompact(compact: string, purpose: JwsPurpose, key: JwsVerifyingKey): Uint8Array {
  const [header, payload, signature] = checkedSegments(compact, purpose);
  const composite = isCompositePurpose(purpose);
  if (composite !== (key instanceof CompositeVerifyingKey)) {
    fail('algorithm_not_allowed_for_purpose', `wrong key kind for purpose '${purpose}'`);
  }

  // (2) The signature's shape, before any arithmetic. Ed25519-only or ML-DSA-only halves of a
  //     composite, and a composite under a link header, all stop here.
  const sig = fromBase64Url(signature);
  const expected = composite ? COMPOSITE_SIGNATURE_BYTES : 64;
  if (sig.length !== expected) fail('invalid_signature_length', `expected a ${expected}-byte signature, got ${sig.length}`);

  // (3) The signing input is rebuilt from the transmitted segments, never from a
  //     re-encoding of the decoded bytes (§5.4).
  if (!key.verify(utf8(`${header}.${payload}`), sig)) {
    fail('signature_verification_failed', composite ? 'composite verification failed' : 'Ed25519 verification failed');
  }

  return fromBase64Url(payload);
}

/**
 * Reads the payload WITHOUT verifying anything.
 *
 * This exists for exactly one caller: the connect handshake's proof of possession (§8.3),
 * where the verifying key lives inside the payload and so must be read before a key can be
 * chosen. It still checks the header first. The value it returns is UNAUTHENTICATED and MUST
 * be discarded if the subsequent `verifyCompact` fails.
 */
export function peekPayloadUnverified(compact: string, purpose: JwsPurpose): Uint8Array {
  return fromBase64Url(checkedSegments(compact, purpose)[1]);
}

/**
 * `HEX(SHA256(UTF8(compact)))` — the `request_hash` / `accept_hash` construction (§8.4).
 *
 * Over the EXACT TRANSMITTED BYTES of the compact string. Never over a re-serialization of
 * the decoded message: your writer is not the peer's writer, and the digests will differ the
 * first time any encoding detail does (§6.3).
 */
export function compactJwsHash(compact: string): string {
  return createHash('sha256').update(utf8(compact)).digest('hex');
}

export { Ed25519PublicKey };
