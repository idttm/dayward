import { Ed25519PublicKey } from '../../src/keys.ts';
import { PINNED_PROTECTED_HEADERS, verifyCompact, type JwsPurpose } from '../../src/jws.ts';
import { fromBase64Url } from '../../src/internal/bytes.ts';
import { expectEqual, score, type CaseHandler } from '../harness.ts';

/**
 * `jws.json` — VERIFY-ONLY. CryptoKit's Ed25519 signing is hedged, so no signature here can
 * be reproduced; every case checks verification, never production.
 *
 * Each case also asserts that OUR pinned header literal for the named purpose is byte-equal
 * to the vector's `protected_header_utf8`, so a typo in the table is caught even on the
 * reject cases (where the header under test is a different one).
 */
export const jws: CaseHandler = (c) =>
  score(c, () => {
    const purpose = c.purpose as JwsPurpose;
    expectEqual(PINNED_PROTECTED_HEADERS[purpose], c.protected_header_utf8, `pinned header for ${purpose}`);

    const key = Ed25519PublicKey.fromBytes(fromBase64Url(c.public_key_b64 as string));
    const payload = verifyCompact(c.compact_jws as string, purpose, key);

    if (c.payload_b64 !== undefined) {
      expectEqual(
        Buffer.from(payload).toString('base64url'),
        c.payload_b64,
        'verified payload bytes',
      );
    }
  });
