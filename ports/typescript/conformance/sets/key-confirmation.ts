import { X25519PrivateKey, X25519PublicKey, type Did } from '../../src/keys.ts';
import {
  buildTranscript,
  computeTag,
  confirmationHkdfInfo,
  confirmationKey,
  verifyTag,
  CONFIRMATION_HKDF_SALT,
  type ConfirmationInputs,
  type ConnectLeg,
} from '../../src/key-confirmation.ts';
import { fromBase64Url } from '../../src/internal/bytes.ts';
import { expectEqual, score, type CaseHandler } from '../harness.ts';

/**
 * `key_confirmation.json` — the transcript, the confirmation key, and the tag.
 *
 * Note what this handler does NOT have available to it: any notion of who "sent" the leg. The
 * vector gives `initiator_*` and `responder_*` slots and a private key, and that is all the
 * API accepts. `accept_leg2_tag_from_responder` and `accept_leg2_tag_checked_by_initiator`
 * carry the IDENTICAL tag computed from the two different private keys — a sender-keyed port
 * passes the first and fails the second.
 */
export const keyConfirmation: CaseHandler = (c) =>
  score(c, () => {
    const inputs: ConfirmationInputs = {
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
      myAgreementPrivateKey: X25519PrivateKey.fromBytes(fromBase64Url(c.my_agreement_private_key_b64 as string)),
      peerAgreementPublicKey: X25519PublicKey.fromBytes(fromBase64Url(c.peer_agreement_public_key_b64 as string)),
    };

    const presented = fromBase64Url(c.tag_b64 as string);
    // Every case — accept and reject alike — goes through the real verification path.
    verifyTag(inputs, presented);

    if (c.expected === 'reject') return;

    expectEqual(CONFIRMATION_HKDF_SALT, c.hkdf_salt_utf8, 'HKDF salt');
    expectEqual(
      Buffer.from(confirmationHkdfInfo(inputs.sessionId)).toString('base64url'),
      c.hkdf_info_b64,
      'HKDF info',
    );
    expectEqual(Buffer.from(buildTranscript(inputs)).toString('base64url'), c.transcript_b64, 'transcript');
    expectEqual(
      Buffer.from(
        confirmationKey(inputs.myAgreementPrivateKey, inputs.peerAgreementPublicKey, inputs.sessionId),
      ).toString('base64url'),
      c.confirmation_key_b64,
      'confirmation key',
    );
    expectEqual(Buffer.from(computeTag(inputs)).toString('base64url'), c.tag_b64, 'tag');
  });
