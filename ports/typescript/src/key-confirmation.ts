import { createHmac, hkdfSync } from 'node:crypto';

import { fail } from './errors.ts';
import type { Did, X25519PrivateKey, X25519PublicKey } from './keys.ts';
import { validateSessionId } from './connect.ts';
import { checkedLowercaseSha256Hex } from './internal/validate.ts';
import { constantTimeEqual, lp32, utf8 } from './internal/bytes.ts';
import { PAIR_SECRET_HKDF_SALT, type PairSecret } from './pair-secret.ts';

/**
 * `rdv-kc-v1` — the key confirmation that closes the unknown-key-share (PROTOCOL.md §8.5).
 *
 * The attack, in one paragraph, because the API below only makes sense once you have it:
 * a signature can be made over ANY bytes the signer chooses, including bytes describing
 * somebody else's public key. Mallory sends B a leg 1 advertising `(DID_M, X_Alice)`, signed
 * with Mallory's own real Ed25519 key. Proof of possession verifies — that is the premise.
 * B records the peer as `(DID_M, X_Alice)` and would then seal messages to a key ONLY ALICE
 * CAN OPEN while believing it is talking to Mallory. Signing more fields does not fix it. The
 * fix has to be a statement about a computation the attacker cannot perform, and that is a
 * MAC under a key derived from an ECDH Mallory cannot compute.
 */

/** `rendezvous-connect-confirm-v1`, 29 ASCII bytes. PINNED FOREVER, and deliberately not the envelope's salt. */
export const CONFIRMATION_HKDF_SALT = 'rendezvous-connect-confirm-v1';
const HKDF_INFO_LABEL = 'rdv-kc-v1';

/** 16 bytes. */
export const LABEL_ACCEPT = 'rdv-kc-accept-v1';
/** 13 bytes. The LENGTHS differ too, so the U32BE prefixes diverge at byte 3. */
export const LABEL_ACK = 'rdv-kc-ack-v1';

const LEG_LABELS = {
  accept: LABEL_ACCEPT, ack: LABEL_ACK,
  one_scan_deposit: 'rdv-kc-osdep-v1', one_scan_claim: 'rdv-kc-osclaim-v1',
  check_code: 'rdv-checkcode-v1', one_scan_decline: 'rdv-kc-osdecline-v1',
  one_scan_receipt: 'rdv-kc-oslockreceipt-v1',
} as const;
export type ConnectLeg = keyof typeof LEG_LABELS;

/** The reason a malformed binding hash reports, per leg. */
const BINDING_HASH_CODES = {
  accept: 'invalid_request_hash', ack: 'invalid_accept_hash',
  one_scan_deposit: 'invalid_qr_payload_hash', check_code: 'invalid_qr_payload_hash',
  one_scan_claim: 'invalid_deposit_hash', one_scan_decline: 'invalid_deposit_hash',
  one_scan_receipt: 'invalid_deposit_hash',
} as const;
export type ConnectRole = 'initiator' | 'responder';

/** One party's two public facts. */
export interface PartyIdentity {
  readonly did: Did;
  readonly agreementPublicKey: X25519PublicKey;
}

/**
 * The transcript's four identity slots, KEYED BY ROLE.
 *
 * ═══ THE ROLE-SLOT RULE (§8.5.4) — the entire mechanism ═══
 *
 * `initiator` is the party that sent leg 1. `responder` is the party that sent leg 2. Full
 * stop — regardless of which device is building the transcript, and regardless of who sent
 * the message currently in hand. There is deliberately no `sender` or `receiver` anywhere in
 * this file's vocabulary, because a field named `sender` is an invitation to fill it from the
 * message.
 *
 * Keying by role is what makes both sides' transcripts identical for a given leg, so the MAC
 * can be checked at all. Sourcing every slot from LOCAL state is what makes the oracle attack
 * impossible: no honest device can be induced to emit a tag placing someone else's key beside
 * a DID that is not its owner's.
 *
 * WHY YOUR OWN TESTS WILL NOT CATCH GETTING THIS WRONG: in an honest two-party test, "who
 * sent this leg" and "which role is this" coincide for every message, so a sender-keyed port
 * builds byte-identical transcripts and passes. The divergence only appears on the side that
 * did NOT send the leg it is verifying — direction 2 of the attack, which turns on exactly
 * one field, slot 6, `responder_did`. Use `roleKeyedInputs` below rather than filling
 * `initiator`/`responder` by hand, and the mistake becomes unspellable.
 */
export interface TranscriptIdentities {
  readonly initiator: PartyIdentity;
  readonly responder: PartyIdentity;
}

/** The X25519 key source (`rdv-kc-v1`): connect leg 2 and the four one-scan bootstrap legs. */
export interface AgreementKeySource {
  readonly myAgreementPrivateKey: X25519PrivateKey;
  readonly peerAgreementPublicKey: X25519PublicKey;
}

/** The PairSecret key source (`dayward/kc/v2`): connect leg 3 and the one-scan claim (§8.5.2). */
export interface PairSecretKeySource {
  readonly pairSecret: PairSecret;
}

export type ConfirmationKeySource = AgreementKeySource | PairSecretKeySource;

export type ConfirmationInputs = TranscriptIdentities & ConfirmationKeySource & {
  readonly leg: ConnectLeg;
  readonly sessionId: string;
  /** The accept's `request_hash` on leg 2, the ack's `accept_hash` on leg 3. 64 lowercase hex. */
  readonly bindingHash: string;
};

/** Legs keyed from the PairSecret (wire 0.2). Every other leg is X25519-keyed. */
const PAIR_SECRET_LEGS: ReadonlySet<ConnectLeg> = new Set<ConnectLeg>(['ack', 'one_scan_claim']);

export function legUsesPairSecret(leg: ConnectLeg): boolean {
  return PAIR_SECRET_LEGS.has(leg);
}

/** `dayward/kc/v2` info: `LP32(["dayward/kc/v2", session_id])`. */
export function pairSecretConfirmationHkdfInfo(sessionId: string): Uint8Array {
  return lp32([utf8('dayward/kc/v2'), utf8(sessionId)]);
}

/** `K_conf = HKDF-SHA256(PairSecret, "dayward-v2", LP32(["dayward/kc/v2", session_id]), 32)`. */
export function pairSecretConfirmationKey(pairSecret: PairSecret, sessionId: string): Uint8Array {
  validateSessionId(sessionId);
  return pairSecret.derive(pairSecretConfirmationHkdfInfo(sessionId));
}

export { PAIR_SECRET_HKDF_SALT };

/** The confirmation key for a leg, refusing the wrong key source for that leg. */
export function confirmationKeyFor(inputs: ConfirmationInputs): Uint8Array {
  const usesPairSecret = legUsesPairSecret(inputs.leg);
  if ('pairSecret' in inputs) {
    if (!usesPairSecret) fail('leg_requires_agreement_keys', `leg '${inputs.leg}' is X25519-keyed (rdv-kc-v1)`);
    return pairSecretConfirmationKey(inputs.pairSecret, inputs.sessionId);
  }
  if (usesPairSecret) fail('leg_requires_pair_secret', `leg '${inputs.leg}' is keyed from the PairSecret`);
  return confirmationKey(inputs.myAgreementPrivateKey, inputs.peerAgreementPublicKey, inputs.sessionId);
}

/**
 * Builds `ConfirmationInputs` from a role rather than from a direction.
 *
 * `me` MUST be your own local identity and `peer` MUST be what you PERSISTED for that peer —
 * never a value echoed out of the message in hand. That discipline is not enforceable by a
 * type, but naming the parameters this way is the closest a library can get: there is no
 * parameter here that a message could plausibly be assigned to.
 *
 * The four call sites of §8.5.4:
 *
 *   | Where              | myRole    | me                  | peer                              |
 *   |--------------------|-----------|---------------------|-----------------------------------|
 *   | Leg 2, produce (B) | responder | B's own identity    | what B persisted from leg 1       |
 *   | Leg 2, verify  (A) | initiator | A's own identity    | the DID+key carried by the accept |
 *   | Leg 3, produce (A) | initiator | A's own identity    | the accept A just verified        |
 *   | Leg 3, verify  (B) | responder | B's own identity    | the peer identity ON B'S ROW      |
 */
export function roleKeyedInputs(params: {
  readonly leg: ConnectLeg;
  readonly sessionId: string;
  readonly bindingHash: string;
  readonly myRole: ConnectRole;
  readonly me: PartyIdentity;
  readonly peer: PartyIdentity;
  /** The X25519 private key for an `rdv-kc-v1` leg, or the pair secret for a v2 leg. */
  readonly key: X25519PrivateKey | PairSecret;
}): ConfirmationInputs {
  const initiator = params.myRole === 'initiator' ? params.me : params.peer;
  const responder = params.myRole === 'initiator' ? params.peer : params.me;
  const base = { leg: params.leg, sessionId: params.sessionId, bindingHash: params.bindingHash, initiator, responder };
  return 'derive' in params.key
    ? { ...base, pairSecret: params.key }
    : { ...base, myAgreementPrivateKey: params.key, peerAgreementPublicKey: params.peer.agreementPublicKey };
}

export function legLabel(leg: ConnectLeg): string {
  const label = Object.hasOwn(LEG_LABELS, leg) ? LEG_LABELS[leg] : undefined;
  if (!label) fail('malformed_payload', 'unknown confirmation leg');
  return label;
}

/**
 * `info = LP32([UTF8("rdv-kc-v1"), UTF8(session_id)])`
 *
 * Length-prefixed with no separator, and that is not stylistic: `session_id` is PERMITTED to
 * contain `|`, so a `"rdv-kc-v1|<session_id>"` join would be genuinely ambiguous rather than
 * ambiguous on principle.
 */
export function confirmationHkdfInfo(sessionId: string): Uint8Array {
  return lp32([utf8(HKDF_INFO_LABEL), utf8(sessionId)]);
}

/**
 * `K_conf = HKDF-SHA256(IKM = X25519(mine, peer), salt = "rendezvous-connect-confirm-v1", info, 32)`
 *
 * Binding `session_id` into `info` means a confirmation key CANNOT OUTLIVE ITS HANDSHAKE —
 * which matters precisely because the ECDH secret behind it is long-lived and never rotates.
 *
 * Fails closed if the ECDH fails AND if the shared secret is all-zero. Those are two separate
 * conditions mapping to one indistinguishable failure. OpenSSL (behind node:crypto) rejects
 * every low-order input, so the zero branch is unreachable here — which is exactly the
 * testing trap §8.5.2 warns about. `assertNonZeroSharedSecret` is therefore exercised
 * directly by a unit test on a hand-built all-zero buffer, not left to this path.
 */
export function confirmationKey(
  mine: X25519PrivateKey,
  peer: X25519PublicKey,
  sessionId: string,
): Uint8Array {
  validateSessionId(sessionId);
  const z = mine.sharedSecret(peer);
  return new Uint8Array(
    hkdfSync('sha256', z, utf8(CONFIRMATION_HKDF_SALT), confirmationHkdfInfo(sessionId), 32),
  );
}

/**
 * ```
 * transcript = LP32([ label, session_id, binding_hash,
 *                     initiator_did, initiator_agreement_public_key,   // raw 32 bytes
 *                     responder_did, responder_agreement_public_key ]) // raw 32 bytes
 * ```
 *
 * Note what is a STRING and what is RAW BYTES: the DIDs and the binding hash go in as their
 * text, the agreement keys as their 32 raw bytes — not as base64 of them.
 */
export function buildTranscript(inputs: TranscriptIdentities & {
  readonly leg: ConnectLeg; readonly sessionId: string; readonly bindingHash: string;
}): Uint8Array {
  validateSessionId(inputs.sessionId);
  checkedLowercaseSha256Hex(inputs.bindingHash, BINDING_HASH_CODES[inputs.leg]);
  return lp32([
    utf8(legLabel(inputs.leg)),
    utf8(inputs.sessionId),
    utf8(inputs.bindingHash),
    utf8(inputs.initiator.did),
    inputs.initiator.agreementPublicKey.bytes,
    utf8(inputs.responder.did),
    inputs.responder.agreementPublicKey.bytes,
  ]);
}

/** `tag = HMAC-SHA256(K_conf, transcript)`, exactly 32 bytes. */
export function computeTag(inputs: ConfirmationInputs): Uint8Array {
  const transcript = buildTranscript(inputs);
  const key = confirmationKeyFor(inputs);
  return new Uint8Array(createHmac('sha256', key).update(transcript).digest());
}

/**
 * Recomputes the tag and compares it to the one the peer sent, in constant time.
 *
 * A failure here is `tag_mismatch` and nothing more specific. A MISSING stored binding hash
 * or a MISSING stored peer key is a MISMATCH, NEVER A SKIP (§8.6) — which is why this
 * function has no nullable parameters to be tempted by.
 */
export function verifyTag(inputs: ConfirmationInputs, presented: Uint8Array): void {
  // §8.11: the receipt leg's refusal is `key_confirmation_mismatch` (named so for history);
  // every other leg's is `tag_mismatch`.
  const code = inputs.leg === 'one_scan_receipt' ? 'key_confirmation_mismatch' : 'tag_mismatch';
  if (presented.length !== 32) fail(code, 'a confirmation tag is 32 bytes');
  if (!constantTimeEqual(computeTag(inputs), presented)) fail(code, 'key confirmation failed');
}
