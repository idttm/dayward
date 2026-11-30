import { Ed25519PublicKey } from '../../src/keys.ts';
import { fromBase64Url } from '../../src/internal/bytes.ts';
import { expectEqual, score, type CaseHandler } from '../harness.ts';

/**
 * `did_key.json` — encode, decode, and the two point-validation gates.
 *
 * An accept case is scored in BOTH directions: the DID must decode to the given key bytes,
 * and those bytes must re-encode to the given DID. A one-directional check would let an
 * encoder and a decoder be wrong in the same way and still agree with each other.
 */
export const didKey: CaseHandler = (c) =>
  score(c, () => {
    const key = Ed25519PublicKey.fromDid(c.did as string);
    if (c.expected !== 'reject') {
      const wanted = fromBase64Url(c.public_key_b64 as string);
      expectEqual(Buffer.from(key.bytes).toString('hex'), Buffer.from(wanted).toString('hex'), 'decoded key bytes');
      expectEqual(Ed25519PublicKey.fromBytes(wanted).toDid(), c.did, 're-encoded did');
    }
  });
