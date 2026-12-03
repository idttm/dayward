import { derivePairSecretFromParts, pairSecretHkdfInfo, pairSecretTranscript, PAIR_SECRET_HKDF_SALT } from '../../src/pair-secret.ts';
import { X25519PublicKey, type Did } from '../../src/keys.ts';
import { fromHex, toHexLower } from '../../src/internal/bytes.ts';
import { createHash } from 'node:crypto';
import { ConformanceMismatch, expectEqual, score, type CaseHandler } from '../harness.ts';

interface Field { readonly name: string; readonly hex: string }

const TEN = ['label', 'initiator_did', 'initiator_agreement_public_key', 'initiator_pq_signing_public_key',
  'initiator_pq_signing_key_commitment', 'responder_did', 'responder_agreement_public_key',
  'responder_pq_signing_public_key', 'responder_kem_public_key', 'kem_ciphertext'];
const CARRIERS = ['accept_carrier_capability', 'accept_carrier_hash', 'ack_carrier_capability', 'ack_carrier_hash'];

/**
 * `pair_secret.json` — the hybrid PairSecret (PROTOCOL.md §8.9), every input in hex.
 *
 * Accept cases rebuild the transcript FROM THE PARTIES with this port's own transcript builder
 * (label, commitment and order are ours, not the vector's), compare it with `transcript_hex`, then
 * derive the secret. Reject cases run the HKDF step on the given transcript.
 */
export const pairSecret: CaseHandler = (c) =>
  score(c, () => {
    const z = fromHex(c.z_hex as string);
    const ss = fromHex(c.ss_hex as string);
    const pairId = c.pair_id as string;
    if (c.expected === 'reject') {
      derivePairSecretFromParts(z, ss, pairId, fromHex(c.transcript_hex as string));
      return;
    }
    const fields = c.transcript_fields as readonly Field[];
    const connect = fields.length === 14;
    const names = fields.map((f) => f.name);
    expectEqual(names.join(','), [...TEN, ...(connect ? CARRIERS : [])].join(','), 'transcript field order');
    const f = (name: string): Uint8Array => fromHex((fields.find((x) => x.name === name) as Field).hex);
    const text = (name: string): string => Buffer.from(f(name)).toString('utf8');

    const transcript = pairSecretTranscript(
      {
        initiatorDid: text('initiator_did') as Did,
        initiatorAgreementPublicKey: X25519PublicKey.fromBytes(f('initiator_agreement_public_key')),
        initiatorPqSigningPublicKey: f('initiator_pq_signing_public_key'),
        responderDid: text('responder_did') as Did,
        responderAgreementPublicKey: X25519PublicKey.fromBytes(f('responder_agreement_public_key')),
        responderPqSigningPublicKey: f('responder_pq_signing_public_key'),
        responderKemPublicKey: f('responder_kem_public_key'),
      },
      f('kem_ciphertext'),
      connect
        ? {
            acceptCarrierCapability: f('accept_carrier_capability'),
            acceptCarrierHash: f('accept_carrier_hash'),
            ackCarrierCapability: f('ack_carrier_capability'),
            ackCarrierHash: f('ack_carrier_hash'),
          }
        : undefined,
    );
    if (toHexLower(transcript) !== c.transcript_hex) throw new ConformanceMismatch('transcript bytes differ');
    expectEqual(createHash('sha256').update(transcript).digest('hex'), c.transcript_sha256_hex, 'transcript SHA-256');
    expectEqual(PAIR_SECRET_HKDF_SALT, c.hkdf_salt_utf8, 'HKDF salt');
    expectEqual(toHexLower(pairSecretHkdfInfo(pairId, transcript)), c.hkdf_info_hex, 'HKDF info');
    expectEqual(toHexLower(derivePairSecretFromParts(z, ss, pairId, transcript).bytes), c.pair_secret_hex, 'pair secret');
  });
