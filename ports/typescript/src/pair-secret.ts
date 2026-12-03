import { createHash, hkdfSync } from 'node:crypto';

import { fail } from './errors.ts';
import { assertNonZeroSharedSecret, type Did, type X25519PrivateKey, type X25519PublicKey } from './keys.ts';
import { derivePairId } from './pair-id.ts';
import {
  checkedKemCiphertext,
  checkedKemPublicKey,
  checkedPqSigningKey,
  pqSigningKeyCommitment,
  xwingEncapsulate,
  type XWingPrivateKey,
} from './pq.ts';
import { concat, lp32, utf8 } from './internal/bytes.ts';

/**
 * The pair secret of wire 0.2 (PROTOCOL.md §8.9): one 32-byte hybrid secret per active pair,
 * from which the envelope key (§7.2), the leg-3/claim confirmation key (§8.5.2) and the
 * long-term mailbox address (TRANSPORT.md §13.11) derive.
 *
 * ```
 * PairSecret = HKDF-SHA256(IKM  = Z ‖ ss,
 *                          salt = "dayward-v2",
 *                          info = LP32(["dayward/pair-secret/v2", pairId, SHA256(transcript)]),
 *                          L    = 32)
 * ```
 */

/** `dayward-v2`, 10 ASCII bytes: the salt of every PairSecret-based derivation. */
export const PAIR_SECRET_HKDF_SALT = 'dayward-v2';
const PAIR_SECRET_INFO_LABEL = 'dayward/pair-secret/v2';
export const PAIR_SECRET_TRANSCRIPT_LABEL = 'dayward/pair-secret-transcript/v2';
export const CONNECT_PAIR_SECRET_TRANSCRIPT_LABEL = 'dayward/pair-secret-transcript/connect/v2';

/** A 32-byte, non-zero pair secret. Long-term: keep it in the platform keychain. */
export class PairSecret {
  readonly #bytes: Uint8Array;

  private constructor(bytes: Uint8Array) {
    this.#bytes = bytes;
  }

  /** The persistence boundary. Refuses anything but 32 bytes, and 32 zero bytes. */
  static fromBytes(bytes: Uint8Array): PairSecret {
    if (bytes.length !== 32) fail('invalid_pair_secret_length', `a pair secret is 32 bytes, got ${bytes.length}`);
    let acc = 0;
    for (const b of bytes) acc |= b;
    if (acc === 0) fail('degenerate_pair_secret', 'a pair secret of 32 zero bytes');
    return new PairSecret(Uint8Array.from(bytes));
  }

  /** The raw secret. Only for persistence and for the HKDFs of this library. */
  get bytes(): Uint8Array {
    return Uint8Array.from(this.#bytes);
  }

  /** `HKDF-SHA256(PairSecret, "dayward-v2", info, 32)` — the one shape every derived key takes. */
  derive(info: Uint8Array): Uint8Array {
    return new Uint8Array(hkdfSync('sha256', this.#bytes, utf8(PAIR_SECRET_HKDF_SALT), info, 32));
  }
}

/** Every public value of both parties that the transcript binds, in ROLE order. */
export interface PairSecretParties {
  readonly initiatorDid: Did;
  readonly initiatorAgreementPublicKey: X25519PublicKey;
  /** The initiator's ML-DSA-65 key (1952 bytes). Its commitment is computed from it. */
  readonly initiatorPqSigningPublicKey: Uint8Array;
  readonly responderDid: Did;
  readonly responderAgreementPublicKey: X25519PublicKey;
  readonly responderPqSigningPublicKey: Uint8Array;
  /** The responder's X-Wing key (1216 bytes): the one the initiator encapsulates to. */
  readonly responderKemPublicKey: Uint8Array;
}

/** The four carrier values the three-leg connect flow adds to its transcript (§8.9, §8.10). */
export interface ConnectCarrierBinding {
  readonly acceptCarrierCapability: Uint8Array;
  readonly acceptCarrierHash: Uint8Array;
  readonly ackCarrierCapability: Uint8Array;
  readonly ackCarrierHash: Uint8Array;
}

/**
 * The ten-field (one-scan) or fourteen-field (connect) transcript, LP32-framed.
 * Pass `connectCarriers` for the three-leg connect flow, and only then.
 */
export function pairSecretTranscript(
  parties: PairSecretParties,
  kemCiphertext: Uint8Array,
  connectCarriers?: ConnectCarrierBinding,
): Uint8Array {
  const initiatorPq = checkedPqSigningKey(parties.initiatorPqSigningPublicKey);
  const fields: Uint8Array[] = [
    utf8(connectCarriers ? CONNECT_PAIR_SECRET_TRANSCRIPT_LABEL : PAIR_SECRET_TRANSCRIPT_LABEL),
    utf8(parties.initiatorDid),
    parties.initiatorAgreementPublicKey.bytes,
    initiatorPq,
    pqSigningKeyCommitment(initiatorPq),
    utf8(parties.responderDid),
    parties.responderAgreementPublicKey.bytes,
    checkedPqSigningKey(parties.responderPqSigningPublicKey),
    checkedKemPublicKey(parties.responderKemPublicKey),
    checkedKemCiphertext(kemCiphertext),
  ];
  if (connectCarriers) {
    const c = connectCarriers;
    if (c.acceptCarrierCapability.length !== 16 || c.ackCarrierCapability.length !== 16) {
      fail('invalid_pq_carrier_capability', 'a carrier capability is 16 bytes');
    }
    if (c.acceptCarrierHash.length !== 32 || c.ackCarrierHash.length !== 32) {
      fail('invalid_pq_carrier_hash', 'a carrier hash is 32 bytes');
    }
    fields.push(c.acceptCarrierCapability, c.acceptCarrierHash, c.ackCarrierCapability, c.ackCarrierHash);
  }
  return lp32(fields);
}

/** `LP32(["dayward/pair-secret/v2", pairId, SHA256(transcript)])`. */
export function pairSecretHkdfInfo(pairId: string, transcript: Uint8Array): Uint8Array {
  const digest = new Uint8Array(createHash('sha256').update(transcript).digest());
  return lp32([utf8(PAIR_SECRET_INFO_LABEL), utf8(pairId), digest]);
}

/**
 * The HKDF step alone, from `Z`, `ss`, the `pairId` and a finished transcript. `Z` all zero is
 * `degenerate_agreement_key`; an `ss` that is not 32 bytes is `decapsulation_failed`.
 */
export function derivePairSecretFromParts(z: Uint8Array, ss: Uint8Array, pairId: string, transcript: Uint8Array): PairSecret {
  if (z.length !== 32) fail('degenerate_agreement_key', 'Z is not 32 bytes');
  assertNonZeroSharedSecret(z);
  if (ss.length !== 32) fail('decapsulation_failed', 'the X-Wing shared secret is not 32 bytes');
  const okm = hkdfSync('sha256', concat(z, ss), utf8(PAIR_SECRET_HKDF_SALT), pairSecretHkdfInfo(pairId, transcript), 32);
  return PairSecret.fromBytes(new Uint8Array(okm));
}

/**
 * The INITIATOR's side (connect leg 3, the one-scan confirm): encapsulate to the responder's
 * X-Wing key and derive the pair secret. Returns the ciphertext to send.
 *
 * For the connect flow the transcript needs the ack carrier's hash, which needs the ciphertext,
 * so the flow encapsulates first (`xwingEncapsulate`) and derives with `derivePairSecret` after.
 */
export function encapsulatePairSecret(params: {
  readonly myAgreementPrivateKey: X25519PrivateKey;
  readonly parties: PairSecretParties;
}): { readonly pairSecret: PairSecret; readonly kemCiphertext: Uint8Array } {
  const { ciphertext, sharedSecret } = xwingEncapsulate(params.parties.responderKemPublicKey);
  const pairSecret = derivePairSecret({
    myAgreementPrivateKey: params.myAgreementPrivateKey,
    peerAgreementPublicKey: params.parties.responderAgreementPublicKey,
    parties: params.parties,
    sharedSecret,
    kemCiphertext: ciphertext,
  });
  return { pairSecret, kemCiphertext: ciphertext };
}

/** The RESPONDER's side: decapsulate the initiator's ciphertext and derive the pair secret. */
export function decapsulatePairSecret(params: {
  readonly myAgreementPrivateKey: X25519PrivateKey;
  readonly myKemPrivateKey: XWingPrivateKey;
  readonly parties: PairSecretParties;
  readonly kemCiphertext: Uint8Array;
  readonly connectCarriers?: ConnectCarrierBinding;
}): PairSecret {
  return derivePairSecret({
    myAgreementPrivateKey: params.myAgreementPrivateKey,
    peerAgreementPublicKey: params.parties.initiatorAgreementPublicKey,
    parties: params.parties,
    sharedSecret: params.myKemPrivateKey.decapsulate(params.kemCiphertext),
    kemCiphertext: params.kemCiphertext,
    ...(params.connectCarriers ? { connectCarriers: params.connectCarriers } : {}),
  });
}

/** Either side, given `ss` already in hand. `pairId` is derived from the two DIDs. */
export function derivePairSecret(params: {
  readonly myAgreementPrivateKey: X25519PrivateKey;
  readonly peerAgreementPublicKey: X25519PublicKey;
  readonly parties: PairSecretParties;
  readonly sharedSecret: Uint8Array;
  readonly kemCiphertext: Uint8Array;
  readonly connectCarriers?: ConnectCarrierBinding;
}): PairSecret {
  const transcript = pairSecretTranscript(params.parties, params.kemCiphertext, params.connectCarriers);
  const z = params.myAgreementPrivateKey.sharedSecret(params.peerAgreementPublicKey);
  const pairId = derivePairId(params.parties.initiatorDid, params.parties.responderDid);
  return derivePairSecretFromParts(z, params.sharedSecret, pairId, transcript);
}
