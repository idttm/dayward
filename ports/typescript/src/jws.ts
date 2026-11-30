import { createHash } from 'node:crypto';

import { fail } from './errors.ts';
import { Ed25519PublicKey, type Ed25519PrivateKey } from './keys.ts';
import { bytesEqual, fromBase64Url, toBase64Url, utf8 } from './internal/bytes.ts';

/**
 * RFC 7515 compact JWS, restricted to RFC 8037 `EdDSA` over Ed25519 (PROTOCOL.md §5).
 *
 * There is no JWK, no `kid`, no unprotected header, no JSON serialization, no `crit`, and
 * no algorithm agility. `alg` is never read from the token — it is compared, as bytes,
 * against one of five literals.
 */
export type JwsPurpose = 'envelope' | 'mandate' | 'connect_request' | 'connect_accept' | 'connect_ack';

/**
 * The five pinned protected headers (§5.2). These are HARD-CODED BYTE STRINGS, pinned
 * forever — never the output of a JSON encoder, because an encoder's member order, spacing
 * and escaping are not part of anyone's contract and these bytes are.
 */
export const PINNED_PROTECTED_HEADERS: Readonly<Record<JwsPurpose, string>> = {
  envelope: '{"alg":"EdDSA","typ":"rdv-env+jws"}',
  mandate: '{"alg":"EdDSA","typ":"rdv-mnd+jws"}',
  connect_request: '{"alg":"EdDSA","typ":"rdv-connect-req+jws"}',
  connect_accept: '{"alg":"EdDSA","typ":"rdv-connect-acc+jws"}',
  connect_ack: '{"alg":"EdDSA","typ":"rdv-connect-ack+jws"}',
};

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

/** Signs `payload` under `purpose`. The result is `B64URL(header).B64URL(payload).B64URL(sig)`. */
export function signCompact(purpose: JwsPurpose, payload: Uint8Array, key: Ed25519PrivateKey): string {
  const signingInput = `${HEADER_SEGMENTS[purpose]}.${toBase64Url(payload)}`;
  const signature = key.sign(utf8(signingInput));
  return `${signingInput}.${toBase64Url(signature)}`;
}

/**
 * Verifies a compact JWS under exactly one purpose and returns the payload bytes.
 *
 * THE ORDER OF THESE CHECKS IS NORMATIVE (§5.3). The protected header is compared for byte
 * equality with the expected purpose BEFORE the signature is verified and BEFORE the payload
 * is handed to any decoder. Two reasons, and the second is the subtle one:
 *
 *   (a) Domain separation. `ConnectRequest` and `ConnectAccept` are shape-compatible and JSON
 *       decoders ignore unknown members, so one payload can decode as two types. Distinct
 *       pinned headers make a cross-purpose replay impossible at the cheapest check available.
 *
 *   (b) It decides whether an attack is *reported* as an attack. `ConnectAccept` has a
 *       required `key_confirmation` member, so a request relabelled as an accept would fail
 *       at DECODE, on a missing field — indistinguishable from a peer on an older build, and
 *       an implementation will reasonably answer that with "you may be on different
 *       versions". A cross-purpose substitution is not a version mismatch.
 */
export function verifyCompact(compact: string, purpose: JwsPurpose, key: Ed25519PublicKey): Uint8Array {
  const parts = compact.split('.');
  if (parts.length !== 3) fail('wrong_part_count', `compact serialization has 3 segments, got ${parts.length}`);
  const [header, payload, signature] = parts as [string, string, string];

  for (const segment of parts) {
    if (segment.length === 0) fail('wrong_part_count', 'empty segment');
    // '=' is refused outright rather than stripped, so a peer cannot smuggle a second
    // encoding of the same bytes past a digest that is taken over the compact string (§5.4).
    if (segment.includes('=')) fail('unexpected_padding', 'base64url on the wire is unpadded');
    if (!SEGMENT_CHARSET.test(segment)) fail('malformed_base64', 'segment is not base64url');
  }

  // (1) The header, as BYTES. Never parsed, never compared field by field.
  const headerBytes = fromBase64Url(header);
  if (!bytesEqual(headerBytes, HEADER_BYTES[purpose])) {
    fail('invalid_header', `protected header is not the pinned header for purpose '${purpose}'`);
  }

  // (2) The signature's shape, before any curve arithmetic.
  const sig = fromBase64Url(signature);
  if (sig.length !== 64) fail('invalid_signature_length', `an Ed25519 signature is 64 bytes, got ${sig.length}`);

  // (3) The signing input is rebuilt from the transmitted segments, never from a
  //     re-encoding of the decoded bytes (§5.4).
  if (!key.verify(utf8(`${header}.${payload}`), sig)) {
    fail('signature_verification_failed', 'Ed25519 verification failed');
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
  const parts = compact.split('.');
  if (parts.length !== 3) fail('wrong_part_count', `compact serialization has 3 segments, got ${parts.length}`);
  const [header, payload] = parts as [string, string, string];
  for (const segment of parts) {
    if (segment.length === 0) fail('wrong_part_count', 'empty segment');
    if (segment.includes('=')) fail('unexpected_padding', 'base64url on the wire is unpadded');
    if (!SEGMENT_CHARSET.test(segment)) fail('malformed_base64', 'segment is not base64url');
  }
  if (!bytesEqual(fromBase64Url(header), HEADER_BYTES[purpose])) {
    fail('invalid_header', `protected header is not the pinned header for purpose '${purpose}'`);
  }
  return fromBase64Url(payload);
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
