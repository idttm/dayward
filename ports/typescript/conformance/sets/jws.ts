import { Ed25519PublicKey } from '../../src/keys.ts';
import { CompositeVerifyingKey } from '../../src/pq.ts';
import { PINNED_PROTECTED_HEADERS, isCompositePurpose, verifyCompact, type JwsPurpose } from '../../src/jws.ts';
import { fromBase64Url } from '../../src/internal/bytes.ts';
import { expectEqual, score, type CaseHandler } from '../harness.ts';

/**
 * `jws.json` — VERIFY-ONLY. Ed25519 and ML-DSA-65 signing are both hedged, so no signature here
 * can be reproduced; every case checks verification, never production.
 *
 * Each case also asserts that OUR pinned header literal for the named purpose is byte-equal to
 * the vector's `protected_header_utf8`, so a typo in the table is caught even on reject cases.
 * The verifying key follows the PURPOSE (never the token): composite purposes get the DID's
 * Ed25519 key with the given ML-DSA-65 key, the three link legs the Ed25519 key alone.
 */
export const jws: CaseHandler = (c) =>
  score(c, () => {
    const purpose = c.purpose as JwsPurpose;
    expectEqual(PINNED_PROTECTED_HEADERS[purpose], c.protected_header_utf8, `pinned header for ${purpose}`);

    const ed = Ed25519PublicKey.fromBytes(fromBase64Url(c.public_key_b64 as string));
    const key = isCompositePurpose(purpose)
      ? CompositeVerifyingKey.from(ed, fromBase64Url(c.pq_public_key_b64 as string))
      : ed;
    const payload = verifyCompact(c.compact_jws as string, purpose, key);

    if (c.payload_b64 !== undefined) {
      expectEqual(Buffer.from(payload).toString('base64url'), c.payload_b64, 'verified payload bytes');
    }
  });
