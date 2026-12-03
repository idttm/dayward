import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from 'node:crypto';

import { fail } from './errors.ts';
import { Ed25519PublicKey, type Did, type X25519PrivateKey, type X25519PublicKey } from './keys.ts';
import type { CompositeSigningKey, CompositeVerifyingKey } from './pq.ts';
import type { PairSecret } from './pair-secret.ts';
import { signCompact, verifyCompact } from './jws.ts';
import { concat, fromBase64Std, lp32, toBase64Std, utf8 } from './internal/bytes.ts';
import { hasDisallowedControl } from './internal/validate.ts';
import { asObject, canonicalBytes, canonicalize, parseJson, requireString, type JsonObject } from './internal/json.ts';

/**
 * The end-to-end-encrypted envelope (PROTOCOL.md §7): HKDF-SHA256 → ChaCha20-Poly1305, wrapped
 * in a composite-signed JWS (wire 0.2). ENCRYPT-THEN-SIGN, in that order.
 *
 * Two key sources (§7.2): an active pair's `PairSecret` (`seal` / `openSigned`), and the
 * classical X25519 BOOTSTRAP key, used only for one-scan first contact before a pair secret
 * exists (`sealBootstrap` / `openBootstrapSigned`).
 *
 * What it does NOT provide, so you do not have to find out later: no forward secrecy (static
 * agreement keys, no ratchet, no rekey), no replay protection (dedupe on
 * `(pair_id, header.message_id)` yourself), no ordering, and no freshness.
 */

/** `rendezvous-v1`, 13 ASCII bytes: the BOOTSTRAP key's salt. PINNED FOREVER. */
export const ENVELOPE_HKDF_SALT = 'rendezvous-v1';
/** `dayward/envelope/v2`: the label of an active pair's envelope key (§7.2). */
export const ENVELOPE_KEY_LABEL_V2 = 'dayward/envelope/v2';

export interface SealedEnvelope {
  /** `nonce(12) ‖ ciphertext ‖ tag(16)`, standard padded base64. */
  readonly sealed: Uint8Array;
  readonly senderDid: Did;
  readonly recipientDid: Did;
  /**
   * Non-empty and free of ASCII control characters. Deliberately NOT required to be 64-hex
   * at this layer even though every real value is — the relay's preflight is where that
   * shape is enforced.
   */
  readonly pairId: string;
}

export function encodeSealedEnvelope(e: SealedEnvelope): JsonObject {
  validateEnvelopeFields(e.senderDid, e.recipientDid, e.pairId);
  return {
    pair_id: e.pairId,
    recipient_did: e.recipientDid,
    sealed: toBase64Std(e.sealed),
    sender_did: e.senderDid,
  };
}

export function decodeSealedEnvelope(input: Uint8Array | string): SealedEnvelope {
  const o = asObject(parseJson(input));
  // The DIDs are validated at DECODE, not merely at construction, so a hand-built JSON
  // cannot smuggle a malformed DID past a peer.
  const senderDid = requireString(o, 'sender_did', 'invalid_sender_did');
  const recipientDid = requireString(o, 'recipient_did', 'invalid_recipient_did');
  const pairId = requireString(o, 'pair_id', 'invalid_pair_id');
  validateEnvelopeFields(senderDid, recipientDid, pairId);
  return {
    sealed: fromBase64Std(requireString(o, 'sealed'), 'malformed_payload'),
    senderDid: senderDid as Did,
    recipientDid: recipientDid as Did,
    pairId,
  };
}

function validateEnvelopeFields(senderDid: string, recipientDid: string, pairId: string): void {
  if (!Ed25519PublicKey.isValidDid(senderDid)) fail('invalid_sender_did', 'sender_did is not a did:key');
  if (!Ed25519PublicKey.isValidDid(recipientDid)) fail('invalid_recipient_did', 'recipient_did is not a did:key');
  if (pairId.length === 0) fail('invalid_pair_id', 'pair_id must be non-empty');
  // SECURITY.md §15.4 on an IDENTIFIER. A `pair_id` is a derived SHA-256 hex string that
  // nothing renders to a human, so the reordering attack does not reach it; the screen is here
  // because a bidi control in an opaque identifier has no legitimate reading at all, and
  // because this layer deliberately does not require 64 hex — so nothing else on this path
  // would notice. `reject_sealed_envelope_with_bidi_control_pair_id`.
  if (hasDisallowedControl(pairId)) fail('invalid_pair_id', 'pair_id contains a control or bidi character');
}

// ---------------------------------------------------------------------------
// Key derivation and AAD
// ---------------------------------------------------------------------------

/**
 * An active pair's message key (§7.2, wire 0.2):
 * `HKDF-SHA256(PairSecret, "dayward-v2", LP32(["dayward/envelope/v2", pairId]), 32)`.
 */
export function derivePairMessageKey(pairSecret: PairSecret, pairId: string): Uint8Array {
  return pairSecret.derive(lp32([utf8(ENVELOPE_KEY_LABEL_V2), utf8(pairId)]));
}

/**
 * The BOOTSTRAP key (§7.2), one-scan first contact only:
 * `HKDF-SHA256(X25519(mine, theirs), "rendezvous-v1", UTF8(pairId), 32)`. `info` is the pairId's
 * bytes with no framing of any kind. Classical only (SECURITY.md §15.7).
 */
export function deriveMessageKey(mine: X25519PrivateKey, theirs: X25519PublicKey, pairId: string): Uint8Array {
  const z = mine.sharedSecret(theirs);
  return new Uint8Array(hkdfSync('sha256', z, utf8(ENVELOPE_HKDF_SALT), utf8(pairId), 32));
}

/** `LP32([sender_did, recipient_did])`. No separator; `pairId` is deliberately NOT in it (§7.3). */
export function envelopeAad(senderDid: string, recipientDid: string): Uint8Array {
  return lp32([utf8(senderDid), utf8(recipientDid)]);
}

// ---------------------------------------------------------------------------
// Seal / open
// ---------------------------------------------------------------------------

interface SealCommon {
  readonly plaintext: Uint8Array;
  /** Your composite key: the DID's Ed25519 key and your ML-DSA-65 key. */
  readonly mySigningKey: CompositeSigningKey;
  readonly senderDid: Did;
  readonly recipientDid: Did;
  readonly pairId: string;
}

/** Sealing for an ACTIVE pair: keyed from its `PairSecret`. */
export interface SealParams extends SealCommon {
  readonly pairSecret: PairSecret;
}

/** Sealing a one-scan first-contact body: the X25519 bootstrap key. */
export interface SealBootstrapParams extends SealCommon {
  readonly myAgreementPrivateKey: X25519PrivateKey;
  readonly peerAgreementPublicKey: X25519PublicKey;
}

/** Seal (§7.5): encrypt, build the `SealedEnvelope`, sign its canonical bytes under purpose envelope. */
export function seal(p: SealParams): string {
  return sealWithKey(p, derivePairMessageKey(p.pairSecret, p.pairId));
}

export function sealBootstrap(p: SealBootstrapParams): string {
  return sealWithKey(p, deriveMessageKey(p.myAgreementPrivateKey, p.peerAgreementPublicKey, p.pairId));
}

function sealWithKey(p: SealCommon, key: Uint8Array): string {
  // Freshly drawn from a CSPRNG for every seal. Never derived, never a counter, never reused.
  const nonce = new Uint8Array(randomBytes(12));
  const cipher = createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
  cipher.setAAD(envelopeAad(p.senderDid, p.recipientDid), { plaintextLength: p.plaintext.length });
  const ciphertext = concat(new Uint8Array(cipher.update(p.plaintext)), new Uint8Array(cipher.final()));
  const sealed = concat(nonce, ciphertext, new Uint8Array(cipher.getAuthTag()));

  const envelopeBytes = canonicalBytes(
    encodeSealedEnvelope({ sealed, senderDid: p.senderDid, recipientDid: p.recipientDid, pairId: p.pairId }),
  );
  return signCompact('envelope', envelopeBytes, p.mySigningKey);
}

/** `{"jws":"…"}`: the body of a pair message in a relay mailbox. */
export function encodeSignedEnvelope(compactJws: string): string {
  return canonicalize({ jws: compactJws });
}

/** The compact JWS inside `{"jws":"…"}`, decoded strictly. Nothing is verified yet. */
export function decodeSignedEnvelope(body: string | Uint8Array): string {
  return requireString(asObject(parseJson(body)), 'jws');
}

interface OpenCommon {
  readonly envelope: SealedEnvelope;
  readonly pairId: string;
  /** Your own DID for this pair (§7.6). Pass it; it is a MUST under a one-scan `mid`. */
  readonly expectedRecipientDid?: Did;
}

/** Opening under an active pair's `PairSecret`, read from your own record of the pair. */
export interface OpenParams extends OpenCommon {
  readonly pairSecret: PairSecret;
}

/** Opening a one-scan first-contact body under the X25519 bootstrap key. */
export interface OpenBootstrapParams extends OpenCommon {
  readonly myAgreementPrivateKey: X25519PrivateKey;
  /**
   * The peer's agreement key TAKEN FROM YOUR OWN VERIFIED RECORD (or the QR / the signed
   * deposit). Resolving it from the message's own `sender_did` defeats the sender binding.
   */
  readonly peerAgreementPublicKey: X25519PublicKey;
}

/** Steps 3–7 of §7.5 for an active pair. The signature (steps 1–2) is `openSigned`'s job. */
export function openSealed(p: OpenParams): Uint8Array {
  preKeyChecks(p);
  return decryptWithKey(p.envelope, derivePairMessageKey(p.pairSecret, p.pairId));
}

/** Steps 3–7 of §7.5 under the bootstrap key. */
export function openBootstrapSealed(p: OpenBootstrapParams): Uint8Array {
  preKeyChecks(p);
  // A degenerate peer key makes key agreement fail; the failure REPORTED is the same
  // `aead_authentication_failed` as a bad tag (§7.5 step 7: do not distinguish causes).
  let key: Uint8Array;
  try {
    key = deriveMessageKey(p.myAgreementPrivateKey, p.peerAgreementPublicKey, p.pairId);
  } catch {
    return fail('aead_authentication_failed', 'key agreement failed');
  }
  return decryptWithKey(p.envelope, key);
}

function preKeyChecks(p: OpenCommon): void {
  // 3. pair_id equality, before any crypto work.
  if (p.envelope.pairId !== p.pairId) fail('pair_id_mismatch', 'envelope names a different pair');
  // 4. The recipient check (SHOULD in general; MUST under a one-scan mid).
  if (p.expectedRecipientDid !== undefined && p.envelope.recipientDid !== p.expectedRecipientDid) {
    fail('recipient_mismatch', 'envelope is addressed to someone else');
  }
}

function decryptWithKey(envelope: SealedEnvelope, key: Uint8Array): Uint8Array {
  // 6. AAD recomputed from the DIDs AS CARRIED IN THIS ENVELOPE.
  const aad = envelopeAad(envelope.senderDid, envelope.recipientDid);
  const bytes = envelope.sealed;
  if (bytes.length < 28) fail('aead_authentication_failed', 'sealed is shorter than nonce ‖ tag');
  const nonce = bytes.subarray(0, 12);
  const ciphertext = bytes.subarray(12, bytes.length - 16);
  const tag = bytes.subarray(bytes.length - 16);
  try {
    const decipher = createDecipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
    decipher.setAAD(aad, { plaintextLength: ciphertext.length });
    decipher.setAuthTag(tag);
    return concat(new Uint8Array(decipher.update(ciphertext)), new Uint8Array(decipher.final()));
  } catch {
    // 7. Any failure is an authentication failure. Do not distinguish causes to the peer.
    return fail('aead_authentication_failed', 'ChaCha20-Poly1305 authentication failed');
  }
}

interface SignedCommon {
  /** The compact JWS as received. */
  readonly compactJws: string;
  /**
   * The peer's composite key FROM YOUR OWN RECORD: its DID's Ed25519 key and its PINNED
   * ML-DSA-65 key — never a key derived from anything inside the message.
   */
  readonly peerSigningKey: CompositeVerifyingKey;
}

export interface OpenSignedParams extends Omit<OpenParams, 'envelope'>, SignedCommon {}
export interface OpenBootstrapSignedParams extends Omit<OpenBootstrapParams, 'envelope'>, SignedCommon {}

/** The whole open path for an active pair, in the normative order. */
export function openSigned(p: OpenSignedParams): Uint8Array {
  return openSealed({ ...p, envelope: verifiedEnvelope(p) });
}

/** The whole open path under the bootstrap key (one-scan first contact). */
export function openBootstrapSigned(p: OpenBootstrapSignedParams): Uint8Array {
  return openBootstrapSealed({ ...p, envelope: verifiedEnvelope(p) });
}

function verifiedEnvelope(p: SignedCommon): SealedEnvelope {
  // 1. Verify the signature FIRST, with the key you have on record.
  const envelope = decodeSealedEnvelope(verifyCompact(p.compactJws, 'envelope', p.peerSigningKey));
  // 2. Sender binding: closes strip-and-re-sign.
  if (p.peerSigningKey.toDid() !== envelope.senderDid) {
    fail('sender_binding_mismatch', 'the verifying key is not the sender_did the envelope names');
  }
  return envelope;
}
