import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from 'node:crypto';

import { fail } from './errors.ts';
import { Ed25519PublicKey, X25519PublicKey, type Did, type Ed25519PrivateKey, type X25519PrivateKey } from './keys.ts';
import { signCompact, verifyCompact } from './jws.ts';
import { concat, fromBase64Std, lp32, toBase64Std, utf8 } from './internal/bytes.ts';
import { hasDisallowedControl } from './internal/validate.ts';
import { asObject, canonicalBytes, canonicalize, parseJson, requireString, type JsonObject } from './internal/json.ts';

/**
 * The end-to-end-encrypted envelope (PROTOCOL.md §7): X25519 → HKDF-SHA256 →
 * ChaCha20-Poly1305, wrapped in a JWS. ENCRYPT-THEN-SIGN, in that order.
 *
 * What it does NOT provide, so you do not have to find out later: no forward secrecy (static
 * agreement keys, no ratchet, no rekey), no replay protection (dedupe on
 * `(pair_id, header.message_id)` yourself), no ordering, and no freshness.
 */

/** `rendezvous-v1`, 13 ASCII bytes. PINNED FOREVER. */
export const ENVELOPE_HKDF_SALT = 'rendezvous-v1';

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
 * `K = HKDF-SHA256(IKM = X25519(mine, theirs), salt = "rendezvous-v1", info = UTF8(pairId), L = 32)`
 *
 * `info` is the `pairId` string's bytes with NO framing of any kind — no length prefix, no
 * separator, no wrapper. Binding it here is what makes the same two agreement keys derive a
 * different message key per relationship context, and it is also why `pair_id` is
 * deliberately NOT in the AAD: adding it twice would change the tag for no gain (§7.3).
 */
export function deriveMessageKey(mine: X25519PrivateKey, theirs: X25519PublicKey, pairId: string): Uint8Array {
  const z = mine.sharedSecret(theirs);
  return new Uint8Array(hkdfSync('sha256', z, utf8(ENVELOPE_HKDF_SALT), utf8(pairId), 32));
}

/**
 * `AAD = LP32([UTF8(sender_did), UTF8(recipient_did)])`
 *
 * Sender first, recipient second, always. Lengths are UTF-8 BYTE counts. THERE IS NO
 * SEPARATOR BYTE — do not join with `|`, `\0`, or anything else.
 */
export function envelopeAad(senderDid: string, recipientDid: string): Uint8Array {
  return lp32([utf8(senderDid), utf8(recipientDid)]);
}

// ---------------------------------------------------------------------------
// Seal / open
// ---------------------------------------------------------------------------

export interface SealParams {
  readonly plaintext: Uint8Array;
  readonly myAgreementPrivateKey: X25519PrivateKey;
  readonly mySigningPrivateKey: Ed25519PrivateKey;
  readonly peerAgreementPublicKey: X25519PublicKey;
  readonly senderDid: Did;
  readonly recipientDid: Did;
  readonly pairId: string;
}

/**
 * Seals and signs. The result is the compact JWS; the relay message body is
 * `encodeSignedEnvelope(jws)`, the JSON object `{"jws":"…"}` (PROTOCOL.md §7.1).
 */
export function seal(p: SealParams): string {
  const key = deriveMessageKey(p.myAgreementPrivateKey, p.peerAgreementPublicKey, p.pairId);
  // Freshly drawn from a CSPRNG for every seal. Never derived, never a counter, never reused.
  const nonce = new Uint8Array(randomBytes(12));
  const cipher = createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
  cipher.setAAD(envelopeAad(p.senderDid, p.recipientDid), { plaintextLength: p.plaintext.length });
  const ciphertext = concat(new Uint8Array(cipher.update(p.plaintext)), new Uint8Array(cipher.final()));
  const sealed = concat(nonce, ciphertext, new Uint8Array(cipher.getAuthTag()));

  const envelopeBytes = canonicalBytes(
    encodeSealedEnvelope({
      sealed,
      senderDid: p.senderDid,
      recipientDid: p.recipientDid,
      pairId: p.pairId,
    }),
  );
  return signCompact('envelope', envelopeBytes, p.mySigningPrivateKey);
}

/** `{"jws":"…"}`: the body of a pair message in a relay mailbox. */
export function encodeSignedEnvelope(compactJws: string): string {
  return canonicalize({ jws: compactJws });
}

/** The compact JWS inside `{"jws":"…"}`, decoded strictly. Nothing is verified yet. */
export function decodeSignedEnvelope(body: string | Uint8Array): string {
  return requireString(asObject(parseJson(body)), 'jws');
}

export interface OpenParams {
  /** The `SealedEnvelope`'s canonical JSON, exactly as it arrived. */
  readonly envelope: SealedEnvelope;
  readonly myAgreementPrivateKey: X25519PrivateKey;
  /**
   * The peer's agreement key TAKEN FROM YOUR OWN VERIFIED RECORD for this pair. Resolving it
   * from the message's own `sender_did` defeats the sender binding entirely (§7.5 step 5) —
   * which is why this is a parameter and not something the library looks up for you.
   */
  readonly peerAgreementPublicKey: X25519PublicKey;
  readonly pairId: string;
  /**
   * Your own DID for this pair (§7.6). Pass it.
   */
  readonly expectedRecipientDid?: Did;
}

/**
 * Opens a `SealedEnvelope`. The step order is normative (§7.5).
 *
 * Signature verification and the sender binding happen in `openSigned`, one level up; this
 * function is the half that runs once you already know who signed. Splitting them is
 * deliberate: it makes it impossible to write a caller that decrypts without having decided
 * whose key verified.
 */
export function openSealed(p: OpenParams): Uint8Array {
  // 3. pair_id equality, before any crypto work.
  if (p.envelope.pairId !== p.pairId) fail('pair_id_mismatch', 'envelope names a different pair');

  // 4. The recipient check (SHOULD in the spec; enabled whenever you pass the parameter).
  if (p.expectedRecipientDid !== undefined && p.envelope.recipientDid !== p.expectedRecipientDid) {
    fail('recipient_mismatch', 'envelope is addressed to someone else');
  }

  // 5. Key from YOUR record's peer key, never from the message.
  //
  // A degenerate peer key (the all-zero u-coordinate, say) makes key agreement fail here and
  // we never reach the AEAD with "some key" — which is the property that matters. But the
  // FAILURE REPORTED is the same `aead_authentication_failed` as a bad tag, because §7.5
  // step 7 says not to distinguish causes to the peer: a distinguishable degenerate-key error
  // is an oracle telling an attacker which of their two guesses was wrong.
  let key: Uint8Array;
  try {
    key = deriveMessageKey(p.myAgreementPrivateKey, p.peerAgreementPublicKey, p.pairId);
  } catch {
    return fail('aead_authentication_failed', 'key agreement failed');
  }

  // 6. AAD recomputed from the DIDs AS CARRIED IN THIS ENVELOPE.
  const aad = envelopeAad(p.envelope.senderDid, p.envelope.recipientDid);

  const bytes = p.envelope.sealed;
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

export interface OpenSignedParams extends Omit<OpenParams, 'envelope'> {
  /** The compact JWS as received. */
  readonly compactJws: string;
  /**
   * The peer's SIGNING key from your own record for this pair — never a key derived from
   * anything inside the message.
   */
  readonly peerSigningPublicKey: Ed25519PublicKey;
}

/** The whole open path, in the normative order. This is the function a consumer should call. */
export function openSigned(p: OpenSignedParams): Uint8Array {
  // 1. Verify the signature FIRST, with the key you have on record.
  const payload = verifyCompact(p.compactJws, 'envelope', p.peerSigningPublicKey);
  const envelope = decodeSealedEnvelope(payload);

  // 2. Sender binding. Without it, anyone who intercepts an envelope can strip the signature,
  //    re-sign the identical bytes with their own key and hand it on — a genuinely valid
  //    signature by the wrong party, with `sender_did` still naming the original sender.
  if (p.peerSigningPublicKey.toDid() !== envelope.senderDid) {
    fail('sender_binding_mismatch', 'the verifying key is not the sender_did the envelope names');
  }

  return openSealed({ ...p, envelope });
}
