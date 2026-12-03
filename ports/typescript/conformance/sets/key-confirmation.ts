import { X25519PrivateKey, X25519PublicKey, type Did } from '../../src/keys.ts';
import {
  CONFIRMATION_HKDF_SALT,
  buildTranscript,
  computeTag,
  confirmationHkdfInfo,
  confirmationKeyFor,
  pairSecretConfirmationHkdfInfo,
  verifyTag,
  PAIR_SECRET_HKDF_SALT,
  type ConfirmationInputs,
  type ConfirmationKeySource,
  type ConnectLeg,
} from '../../src/key-confirmation.ts';
import { PairSecret } from '../../src/pair-secret.ts';
import { fromBase64Url } from '../../src/internal/bytes.ts';
import { expectEqual, score, type CaseHandler, type VectorCase } from '../harness.ts';

/**
 * The key source a confirmation case names: `pair_secret_b64` (the PairSecret-keyed legs,
 * `dayward/kc/v2`) or the two X25519 keys (`rdv-kc-v1`). Shared with the one-scan handler.
 * `peerKeyField` lets a case substitute the peer key (`wrong_peer_agreement_public_key_b64`).
 */
export function keySourceOf(c: VectorCase, peerKeyField = 'peer_agreement_public_key_b64'): ConfirmationKeySource {
  if (typeof c.pair_secret_b64 === 'string') return { pairSecret: PairSecret.fromBytes(fromBase64Url(c.pair_secret_b64)) };
  return {
    myAgreementPrivateKey: X25519PrivateKey.fromBytes(fromBase64Url(c.my_agreement_private_key_b64 as string)),
    peerAgreementPublicKey: X25519PublicKey.fromBytes(fromBase64Url(c[peerKeyField] as string)),
  };
}

export function confirmationInputsOf(c: VectorCase, peerKeyField?: string): ConfirmationInputs {
  return {
    leg: c.leg as ConnectLeg,
    sessionId: c.session_id as string,
    bindingHash: c.binding_hash as string,
    initiator: {
      did: c.initiator_did as Did,
      agreementPublicKey: X25519PublicKey.fromBytes(fromBase64Url(c.initiator_agreement_public_key_b64 as string)),
    },
    responder: {
      did: c.responder_did as Did,
      agreementPublicKey: X25519PublicKey.fromBytes(fromBase64Url(c.responder_agreement_public_key_b64 as string)),
    },
    ...keySourceOf(c, peerKeyField),
  };
}

/**
 * `key_confirmation.json` — the transcript, the confirmation key, and the tag.
 *
 * The API has no notion of who "sent" a leg: the vector gives `initiator_*` and `responder_*`
 * slots and a key source, and that is all it accepts. Leg 2 is X25519-keyed; leg 3 is keyed from
 * the given PairSecret, and the library refuses the other source for either.
 */
export const keyConfirmation: CaseHandler = (c) =>
  score(c, () => {
    const inputs = confirmationInputsOf(c);
    // Every case — accept and reject alike — goes through the real verification path.
    verifyTag(inputs, fromBase64Url(c.tag_b64 as string));
    if (c.expected === 'reject') return;

    expectEqual(Buffer.from(buildTranscript(inputs)).toString('base64url'), c.transcript_b64, 'transcript');
    // The PairSecret-keyed legs use `dayward-v2` / `dayward/kc/v2`; the X25519-keyed leg 2
    // (`accept_leg2_tag_x25519`) `rendezvous-connect-confirm-v1` / `rdv-kc-v1` (§8.5.2).
    const pairSecretKeyed = 'pairSecret' in inputs;
    if (c.hkdf_salt_utf8 !== undefined) {
      expectEqual(pairSecretKeyed ? PAIR_SECRET_HKDF_SALT : CONFIRMATION_HKDF_SALT, c.hkdf_salt_utf8, 'HKDF salt');
    }
    if (c.hkdf_info_b64 !== undefined) {
      const info = pairSecretKeyed ? pairSecretConfirmationHkdfInfo(inputs.sessionId) : confirmationHkdfInfo(inputs.sessionId);
      expectEqual(Buffer.from(info).toString('base64url'), c.hkdf_info_b64, 'HKDF info');
    }
    if (c.confirmation_key_b64 !== undefined) {
      expectEqual(Buffer.from(confirmationKeyFor(inputs)).toString('base64url'), c.confirmation_key_b64, 'confirmation key');
    }
    expectEqual(Buffer.from(computeTag(inputs)).toString('base64url'), c.tag_b64, 'tag');
  });
