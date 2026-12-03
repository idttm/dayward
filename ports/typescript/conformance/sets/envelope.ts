import { X25519PrivateKey, X25519PublicKey, type Did } from '../../src/keys.ts';
import {
  decodeSealedEnvelope,
  deriveMessageKey,
  derivePairMessageKey,
  envelopeAad,
  openBootstrapSealed,
  openSealed,
} from '../../src/envelope.ts';
import { PairSecret } from '../../src/pair-secret.ts';
import { fromBase64Url } from '../../src/internal/bytes.ts';
import { ConformanceMismatch, expectEqual, score, type CaseHandler } from '../harness.ts';

/**
 * `envelope.json` — OPEN-ONLY. Sealing draws a random nonce, so no case here is reproducible;
 * every case opens a ciphertext someone else produced.
 *
 * `key_source` picks the key: `pair_secret` (an active pair, wire 0.2) or `bootstrap_x25519`
 * (one-scan first contact). The accept cases also pin `aad_b64` and `derived_key_b64`, so a
 * port cannot open a message correctly by accident with a wrong intermediate.
 */
export const envelope: CaseHandler = (c) =>
  score(c, () => {
    const expectedRecipient = c.expected_recipient_did as string | null;
    const recipient = expectedRecipient === null ? {} : { expectedRecipientDid: expectedRecipient as Did };
    const parsed = decodeSealedEnvelope(c.sealed_envelope_json_utf8 as string);
    const pairId = c.pair_id as string;

    let plaintext: Uint8Array;
    let derivedKey: () => Uint8Array;
    if (c.key_source === 'pair_secret') {
      const pairSecret = PairSecret.fromBytes(fromBase64Url(c.pair_secret_b64 as string));
      plaintext = openSealed({ envelope: parsed, pairSecret, pairId, ...recipient });
      derivedKey = () => derivePairMessageKey(pairSecret, pairId);
    } else if (c.key_source === 'bootstrap_x25519') {
      const mine = X25519PrivateKey.fromBytes(fromBase64Url(c.recipient_agreement_private_key_b64 as string));
      const peer = X25519PublicKey.fromBytes(fromBase64Url(c.sender_agreement_public_key_b64 as string));
      plaintext = openBootstrapSealed({
        envelope: parsed, myAgreementPrivateKey: mine, peerAgreementPublicKey: peer, pairId, ...recipient,
      });
      derivedKey = () => deriveMessageKey(mine, peer, pairId);
    } else {
      throw new ConformanceMismatch(`unknown key_source ${String(c.key_source)}`);
    }

    if (c.expected === 'reject') return;

    expectEqual(
      Buffer.from(envelopeAad(parsed.senderDid, parsed.recipientDid)).toString('base64url'),
      c.aad_b64,
      'AAD bytes',
    );
    expectEqual(Buffer.from(derivedKey()).toString('base64url'), c.derived_key_b64, 'derived message key');
    expectEqual(Buffer.from(plaintext).toString('base64url'), c.plaintext_b64, 'plaintext');
  });
