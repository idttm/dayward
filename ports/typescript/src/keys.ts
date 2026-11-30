import {
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  sign as nodeSign,
  verify as nodeVerify,
  type KeyObject,
} from 'node:crypto';

import { fail } from './errors.ts';
import { base58Decode, base58Encode, isBase58 } from './internal/base58.ts';
import { bytesEqual, fromBase64Std, toBase64Std, toHexLower, utf8ByteLength } from './internal/bytes.ts';

/**
 * A `did:key` string. Values of this type have been through every check in §3.3 —
 * a plain `string` has not, and the difference is the whole of §3.4.
 */
export type Did = string & { readonly __brand: 'Did' };

const DID_PREFIX = 'did:key:';
/** Multicodec `ed25519-pub`, as an unsigned varint. */
const ED25519_MULTICODEC = Uint8Array.of(0xed, 0x01);
/**
 * Every Ed25519 `did:key` has exactly 47 base58 characters after the `z`. The leading
 * 0xED byte pins the represented integer inside a range too narrow to cross a base58
 * digit-count boundary, so this is exact, not approximate (§3.2).
 */
const MAX_BASE58_BYTES = 47;

// ---------------------------------------------------------------------------
// Field arithmetic shared by both curves' canonicality gates
// ---------------------------------------------------------------------------

/** p = 2^255 − 19, little-endian: ED FF … FF 7F. */
const P_LE = (() => {
  const p = new Uint8Array(32).fill(0xff);
  p[0] = 0xed;
  p[31] = 0x7f;
  return p;
})();

/** Little-endian unsigned comparison: true when `a >= p`. */
function isAtLeastP(a: Uint8Array): boolean {
  for (let i = 31; i >= 0; i -= 1) {
    const x = a[i] as number;
    const y = P_LE[i] as number;
    if (x > y) return true;
    if (x < y) return false;
  }
  return true; // exactly equal to p
}

/**
 * THE ED25519 CANONICALITY RULE — mask bit 255, THEN compare (§3.4.1).
 *
 * Bit 255 of an RFC 8032 point encoding is *not part of y*. It carries the low bit of x
 * so the verifier can pick a square root, and it is set for very close to half of all
 * honest keys (2040 of 4000 measured in the reference). Comparing the raw 32 bytes
 * against p without clearing it therefore rejects roughly 51% of legitimate identities —
 * a total outage that presents as "the other person's link is broken sometimes".
 *
 * Contrast `isCanonicalX25519` below, which must NOT mask. The two rules look identical
 * and are exactly inverted; they are deliberately not factored into a shared helper.
 */
function isCanonicalEd25519(key: Uint8Array): boolean {
  const y = Uint8Array.from(key);
  y[31] = (y[31] as number) & 0x7f; // <- LOAD-BEARING
  return !isAtLeastP(y);
}

/**
 * THE X25519 CANONICALITY RULE — do NOT mask, just compare (§3.5).
 *
 * An X25519 public key is a bare Montgomery u-coordinate. There is no sign bit to carry,
 * and X25519 masks bit 255 away internally before scalar multiplication — so a key with
 * that bit set is a *different* 32-byte string yielding a *byte-identical* shared secret.
 * Masking here would make a key-confirmation tag prove possession of an equivalence class
 * of byte strings rather than of the exact bytes the peer advertised, which is precisely
 * the property the tag exists to establish. `value >= p` also covers the unreduced
 * representatives p, p+1, p+2.
 */
function isCanonicalX25519(key: Uint8Array): boolean {
  return !isAtLeastP(key);
}

/**
 * The 14 small-order Ed25519 encodings — libsodium's `has_small_order` blacklist,
 * byte for byte (§3.4.2).
 *
 * This MUST be enforced here and not left to a crypto library. Ed25519 verification
 * checks [S]B == R + [h]A; with S = 0 and R = A that reduces to [h+1]A == O, which for
 * the identity point holds for *every* message. So the 64-byte "signature" formed by
 * concatenating a small-order public key's own encoding with 32 zero bytes verifies with
 * no private key involved anywhere. Node's `createPublicKey` constructs all 14 of these
 * without complaint (verified), so the set lookup below is the only thing standing
 * between an attacker and a DID nobody owns.
 *
 * Ten of the fourteen actually reach this check; the four spelling a `y >= p` value are
 * caught one step earlier by the canonicality gate, which is why §3.3 fixes the order.
 */
const SMALL_ORDER_KEYS: readonly string[] = [
  '0000000000000000000000000000000000000000000000000000000000000000',
  '0000000000000000000000000000000000000000000000000000000000000080',
  '0100000000000000000000000000000000000000000000000000000000000000',
  '0100000000000000000000000000000000000000000000000000000000000080',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
  'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
  'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
];

const SMALL_ORDER_SET = new Set(SMALL_ORDER_KEYS);

// ---------------------------------------------------------------------------
// DER framing, so raw 32-byte keys can meet node:crypto's KeyObject API
// ---------------------------------------------------------------------------

const ED25519_SPKI_PREFIX = Uint8Array.of(0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00);
const ED25519_PKCS8_PREFIX = Uint8Array.of(
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
);
const X25519_SPKI_PREFIX = Uint8Array.of(0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00);
const X25519_PKCS8_PREFIX = Uint8Array.of(
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20,
);

function wrap(prefix: Uint8Array, raw: Uint8Array): Buffer {
  const out = Buffer.allocUnsafe(prefix.length + raw.length);
  out.set(prefix, 0);
  out.set(raw, prefix.length);
  return out;
}

function rawFromSpki(key: KeyObject): Uint8Array {
  const der = key.export({ format: 'der', type: 'spki' });
  return Uint8Array.from(der.subarray(der.length - 32));
}

// ---------------------------------------------------------------------------
// Ed25519
// ---------------------------------------------------------------------------

/** A validated Ed25519 verification key. Construction runs §3.3's checks 7–9. */
export class Ed25519PublicKey {
  readonly #bytes: Uint8Array;
  #keyObject: KeyObject | undefined;

  private constructor(bytes: Uint8Array) {
    this.#bytes = bytes;
  }

  /**
   * Validates 32 raw bytes as an Ed25519 public key: canonicality first, then the
   * small-order blacklist. The order is normative and decides which of the two errors
   * four of the blacklist entries report (§3.3).
   */
  static fromBytes(bytes: Uint8Array): Ed25519PublicKey {
    if (bytes.length !== 32) fail('invalid_key_length', `expected 32 bytes, got ${bytes.length}`);
    if (!isCanonicalEd25519(bytes)) fail('non_canonical_public_key', 'y >= p once bit 255 is cleared');
    if (SMALL_ORDER_SET.has(toHexLower(bytes))) {
      fail('small_order_public_key', 'the point has order 1, 2, 4 or 8');
    }
    return new Ed25519PublicKey(Uint8Array.from(bytes));
  }

  /** Decodes a `did:key`, running all nine checks of §3.3 in order, rejecting on the first failure. */
  static fromDid(did: string): Ed25519PublicKey {
    // 1. exact method prefix
    if (!did.startsWith(DID_PREFIX)) fail('missing_prefix', 'not a did:key');
    const methodSpecificId = did.slice(DID_PREFIX.length);

    // 2. multibase prefix
    if (!methodSpecificId.startsWith('z')) fail('invalid_multibase', 'only base58btc (z) is legal');
    const payload = methodSpecificId.slice(1);

    // 3. length cap BEFORE decoding. base58 decoding is O(n^2) and this string arrives
    //    from an unauthenticated link fragment, decoded before any signature is checked.
    //    Without the cap an attacker picks the CPU cost by picking the length.
    if (utf8ByteLength(payload) > MAX_BASE58_BYTES) {
      fail('oversized_base58_payload', `at most ${MAX_BASE58_BYTES} base58 characters`);
    }

    // 4. alphabet
    if (!isBase58(payload)) fail('invalid_base58', 'character outside the base58btc alphabet');

    const decoded = base58Decode(payload);

    // 5. multicodec framing
    if (decoded.length < 2 || decoded[0] !== ED25519_MULTICODEC[0] || decoded[1] !== ED25519_MULTICODEC[1]) {
      fail('invalid_multicodec', 'expected the 0xED 0x01 ed25519-pub prefix');
    }

    // 6. exactly 32 key bytes
    const raw = decoded.subarray(2);
    if (raw.length !== 32) fail('invalid_key_length', `expected 32 key bytes, got ${raw.length}`);

    // 7, 8, 9.
    return Ed25519PublicKey.fromBytes(raw);
  }

  /** True when `did` survives every check in §3.3. Never throws. */
  static isValidDid(did: string): did is Did {
    try {
      Ed25519PublicKey.fromDid(did);
      return true;
    } catch {
      return false;
    }
  }

  get bytes(): Uint8Array {
    return Uint8Array.from(this.#bytes);
  }

  toDid(): Did {
    const framed = new Uint8Array(2 + 32);
    framed.set(ED25519_MULTICODEC, 0);
    framed.set(this.#bytes, 2);
    return `${DID_PREFIX}z${base58Encode(framed)}` as Did;
  }

  equals(other: Ed25519PublicKey): boolean {
    return bytesEqual(this.#bytes, other.#bytes);
  }

  /** Raw Ed25519 verification. Callers should be going through `jws.ts`, not this. */
  verify(message: Uint8Array, signature: Uint8Array): boolean {
    if (signature.length !== 64) return false;
    this.#keyObject ??= createPublicKey({
      key: wrap(ED25519_SPKI_PREFIX, this.#bytes),
      format: 'der',
      type: 'spki',
    });
    return nodeVerify(null, message, this.#keyObject, signature);
  }
}

/** An Ed25519 signing key. */
export class Ed25519PrivateKey {
  readonly #keyObject: KeyObject;
  readonly #publicKey: Ed25519PublicKey;

  private constructor(keyObject: KeyObject) {
    this.#keyObject = keyObject;
    this.#publicKey = Ed25519PublicKey.fromBytes(rawFromSpki(createPublicKey(keyObject)));
  }

  static generate(): Ed25519PrivateKey {
    const { privateKey } = generateKeyPairSync('ed25519');
    return new Ed25519PrivateKey(privateKey);
  }

  /** From a 32-byte RFC 8032 seed. */
  static fromSeed(seed: Uint8Array): Ed25519PrivateKey {
    if (seed.length !== 32) fail('invalid_key_length', 'an Ed25519 seed is 32 bytes');
    return new Ed25519PrivateKey(
      createPrivateKey({ key: wrap(ED25519_PKCS8_PREFIX, seed), format: 'der', type: 'pkcs8' }),
    );
  }

  get publicKey(): Ed25519PublicKey {
    return this.#publicKey;
  }

  toDid(): Did {
    return this.#publicKey.toDid();
  }

  sign(message: Uint8Array): Uint8Array {
    return Uint8Array.from(nodeSign(null, message, this.#keyObject));
  }
}

// ---------------------------------------------------------------------------
// X25519
// ---------------------------------------------------------------------------

/**
 * A validated X25519 agreement key: raw 32 bytes, standard-base64 on the wire, never a DID.
 * Nothing in this protocol encodes an agreement key as a `did:key` (§3.1).
 */
export class X25519PublicKey {
  readonly #bytes: Uint8Array;
  #keyObject: KeyObject | undefined;

  private constructor(bytes: Uint8Array) {
    this.#bytes = bytes;
  }

  static fromBytes(bytes: Uint8Array): X25519PublicKey {
    if (bytes.length !== 32) fail('malformed_agreement_key', `expected 32 bytes, got ${bytes.length}`);
    if (!isCanonicalX25519(bytes)) fail('non_canonical_agreement_key', 'value >= p (bit 255 is NOT masked here)');
    return new X25519PublicKey(Uint8Array.from(bytes));
  }

  /** Decodes the `agreement_public_key` wire form: standard base64, WITH padding (§6.1 rule 8). */
  static fromBase64(text: string): X25519PublicKey {
    return X25519PublicKey.fromBytes(fromBase64Std(text, 'malformed_agreement_key'));
  }

  get bytes(): Uint8Array {
    return Uint8Array.from(this.#bytes);
  }

  toBase64(): string {
    return toBase64Std(this.#bytes);
  }

  equals(other: X25519PublicKey): boolean {
    return bytesEqual(this.#bytes, other.#bytes);
  }

  /** @internal */
  get keyObject(): KeyObject {
    this.#keyObject ??= createPublicKey({
      key: wrap(X25519_SPKI_PREFIX, this.#bytes),
      format: 'der',
      type: 'spki',
    });
    return this.#keyObject;
  }
}

/** An X25519 agreement private key. */
export class X25519PrivateKey {
  readonly #keyObject: KeyObject;
  readonly #publicKey: X25519PublicKey;

  private constructor(keyObject: KeyObject) {
    this.#keyObject = keyObject;
    this.#publicKey = X25519PublicKey.fromBytes(rawFromSpki(createPublicKey(keyObject)));
  }

  static generate(): X25519PrivateKey {
    const { privateKey } = generateKeyPairSync('x25519');
    return new X25519PrivateKey(privateKey);
  }

  static fromBytes(bytes: Uint8Array): X25519PrivateKey {
    if (bytes.length !== 32) fail('malformed_agreement_key', 'an X25519 private key is 32 bytes');
    return new X25519PrivateKey(
      createPrivateKey({ key: wrap(X25519_PKCS8_PREFIX, bytes), format: 'der', type: 'pkcs8' }),
    );
  }

  get publicKey(): X25519PublicKey {
    return this.#publicKey;
  }

  /**
   * Raw X25519. Throws `degenerate_agreement_key` when key agreement fails OR yields an
   * all-zero secret — two separate conditions that MUST map to one indistinguishable
   * failure (§8.5.2).
   *
   * OpenSSL, which backs node:crypto, already fails for every low-order input, so the
   * all-zero branch below is unreachable *here*. That is exactly the testing trap the
   * spec warns about: a test that feeds a low-order point passes via the throw and never
   * exercises the zero check. `assertNonZeroSharedSecret` is therefore exported and
   * tested directly, on a hand-built all-zero buffer.
   */
  sharedSecret(peer: X25519PublicKey): Uint8Array {
    let z: Buffer;
    try {
      z = diffieHellman({ privateKey: this.#keyObject, publicKey: peer.keyObject });
    } catch {
      return fail('degenerate_agreement_key', 'X25519 key agreement failed');
    }
    const secret = Uint8Array.from(z);
    assertNonZeroSharedSecret(secret);
    return secret;
  }
}

/**
 * Rejects an all-zero X25519 shared secret. Separate and exported precisely so it can be
 * tested without relying on the crypto backend's behaviour: a BoringSSL-based backend
 * returns the contributory zero secret instead of failing, and then this is the only
 * thing that saves you (§3.5, §8.5.2).
 */
export function assertNonZeroSharedSecret(secret: Uint8Array): void {
  let acc = 0;
  for (let i = 0; i < secret.length; i += 1) acc |= secret[i] as number;
  if (acc === 0) fail('degenerate_agreement_key', 'all-zero shared secret');
}

/** Exposed for the conformance suite and for anyone auditing §3.4.2. */
export const SMALL_ORDER_ED25519_KEYS: readonly string[] = SMALL_ORDER_KEYS;
