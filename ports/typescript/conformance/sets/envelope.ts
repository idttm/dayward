import { X25519PrivateKey, X25519PublicKey, type Did } from '../../src/keys.ts';
import { decodeSealedEnvelope, deriveMessageKey, envelopeAad, openSealed } from '../../src/envelope.ts';
import { fromBase64Url } from '../../src/internal/bytes.ts';
import { expectEqual, score, type CaseHandler } from '../harness.ts';

/**
 * `envelope.json` — OPEN-ONLY. Sealing draws a random nonce, so no case here is reproducible;
 * every case opens a ciphertext someone else produced.
 *
 * The accept cases additionally pin the two intermediate values, `aad_b64` and
 * `derived_key_b64`. That matters: a port can open a message correctly by accident with an
 * AAD that is wrong in a way this plaintext happens not to expose, and only diverge from the
 * peer on the next message. Checking the intermediates removes the luck.
 */
export const envelope: CaseHandler = (c) =>
  score(c, () => {
    const mine = X25519PrivateKey.fromBytes(fromBase64Url(c.recipient_agreement_private_key_b64 as string));
    const peer = X25519PublicKey.fromBytes(fromBase64Url(c.sender_agreement_public_key_b64 as string));
    const expectedRecipient = c.expected_recipient_did as string | null;

    const parsed = decodeSealedEnvelope(c.sealed_envelope_json_utf8 as string);

    const plaintext = openSealed({
      envelope: parsed,
      myAgreementPrivateKey: mine,
      peerAgreementPublicKey: peer,
      pairId: c.pair_id as string,
      ...(expectedRecipient === null ? {} : { expectedRecipientDid: expectedRecipient as Did }),
    });

    if (c.expected === 'reject') return;

    expectEqual(
      Buffer.from(envelopeAad(parsed.senderDid, parsed.recipientDid)).toString('base64url'),
      c.aad_b64,
      'AAD bytes',
    );
    expectEqual(
      Buffer.from(deriveMessageKey(mine, peer, c.pair_id as string)).toString('base64url'),
      c.derived_key_b64,
      'derived message key',
    );
    expectEqual(Buffer.from(plaintext).toString('base64url'), c.plaintext_b64, 'plaintext');
  });
