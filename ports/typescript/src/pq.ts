import { createHash, randomBytes } from 'node:crypto';

import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';

import { fail } from './errors.ts';
import { Ed25519PrivateKey, Ed25519PublicKey, X25519PrivateKey, type Did } from './keys.ts';
import { bytesEqual, concat, lp32, utf8 } from './internal/bytes.ts';

/**
 * The post-quantum keys of wire 0.2 (PROTOCOL.md §3.6) and the composite signature
 * `DW-MLDSA65-Ed25519-v1` (§5.1).
 *
 * ML-DSA-65 (FIPS 204) and X-Wing (X25519 + ML-KEM-768, draft-connolly-cfrg-xwing-kem) come from
 * `@noble/post-quantum`; nothing here re-implements either. Both private keys are persisted as
 * their 32-byte seeds.
 */

export const MLDSA65_PUBLIC_KEY_BYTES = 1952;
export const MLDSA65_SIGNATURE_BYTES = 3309;
export const XWING_PUBLIC_KEY_BYTES = 1216;
export const XWING_CIPHERTEXT_BYTES = 1120;
export const PQ_SEED_BYTES = 32;
/** `ML-DSA-65 (3309) ‖ Ed25519 (64)`. */
export const COMPOSITE_SIGNATURE_BYTES = MLDSA65_SIGNATURE_BYTES + 64;

/** The domain label of `M'` and the FIPS 204 context string. PINNED FOREVER. */
export const COMPOSITE_LABEL = 'dayward-composite-v1';
const COMPOSITE_LABEL_BYTES = utf8(COMPOSITE_LABEL);

function sha256(b: Uint8Array): Uint8Array {
  return new Uint8Array(createHash('sha256').update(b).digest());
}

function requireSeed(seed: Uint8Array): Uint8Array {
  if (!(seed instanceof Uint8Array) || seed.length !== PQ_SEED_BYTES) {
    fail('malformed_payload', `a post-quantum seed is ${PQ_SEED_BYTES} bytes`);
  }
  return Uint8Array.from(seed);
}

// ---------------------------------------------------------------------------
// ML-DSA-65
// ---------------------------------------------------------------------------

/** Validates the length of an ML-DSA-65 public key (§3.6) and returns a copy. */
export function checkedPqSigningKey(bytes: Uint8Array): Uint8Array {
  if (bytes.length !== MLDSA65_PUBLIC_KEY_BYTES) {
    fail('invalid_pq_signing_key', `an ML-DSA-65 public key is ${MLDSA65_PUBLIC_KEY_BYTES} bytes, got ${bytes.length}`);
  }
  return Uint8Array.from(bytes);
}

/** An ML-DSA-65 signing key, derived from (and persisted as) its 32-byte seed ξ. */
export class MlDsa65PrivateKey {
  readonly #seed: Uint8Array;
  readonly #secretKey: Uint8Array;
  readonly #publicKey: Uint8Array;

  private constructor(seed: Uint8Array) {
    this.#seed = seed;
    const keys = ml_dsa65.keygen(seed);
    this.#secretKey = keys.secretKey;
    this.#publicKey = keys.publicKey;
  }

  static generate(): MlDsa65PrivateKey {
    return new MlDsa65PrivateKey(new Uint8Array(randomBytes(PQ_SEED_BYTES)));
  }

  /** FIPS 204 `ML-DSA.KeyGen_internal(ξ)`. */
  static fromSeed(seed: Uint8Array): MlDsa65PrivateKey {
    return new MlDsa65PrivateKey(requireSeed(seed));
  }

  /** The persisted form. Store it like any other private key. */
  get seed(): Uint8Array {
    return Uint8Array.from(this.#seed);
  }

  /** 1952 bytes. */
  get publicKey(): Uint8Array {
    return Uint8Array.from(this.#publicKey);
  }

  /** Hedged (FIPS 204 §3.4): fresh randomness per signature, so signatures are not reproducible. */
  sign(message: Uint8Array, context: Uint8Array): Uint8Array {
    return ml_dsa65.sign(message, this.#secretKey, { context });
  }
}

/** Pure ML-DSA-65 verification with a context string. Never throws on bad input; returns false. */
export function mlDsa65Verify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array, context: Uint8Array): boolean {
  if (publicKey.length !== MLDSA65_PUBLIC_KEY_BYTES || signature.length !== MLDSA65_SIGNATURE_BYTES) return false;
  try {
    return ml_dsa65.verify(signature, message, publicKey, { context });
  } catch {
    return false;
  }
}

/** `SHA-256(mldsa65PublicKey)` — the 32-byte commitment of leg 1 and the one-scan QR (§3.6). */
export function pqSigningKeyCommitment(publicKey: Uint8Array): Uint8Array {
  return sha256(checkedPqSigningKey(publicKey));
}

/** Refuses `presented` unless `SHA-256(presented)` is `commitment` (§3.6). Constant inputs, public values. */
export function requireCommittedPqSigningKey(presented: Uint8Array, commitment: Uint8Array): Uint8Array {
  const key = checkedPqSigningKey(presented);
  if (commitment.length !== 32) fail('invalid_pq_signing_key_commitment', 'a commitment is 32 bytes');
  if (!bytesEqual(sha256(key), commitment)) {
    fail('pq_signing_key_commitment_mismatch', 'the ML-DSA-65 key does not match its commitment');
  }
  return key;
}

// ---------------------------------------------------------------------------
// X-Wing
// ---------------------------------------------------------------------------

/** The ML-KEM-768 modulus q (FIPS 203). */
const MLKEM_Q = 3329;
/** The encoded `t` vector of an ML-KEM-768 encapsulation key: 3 × 384 bytes of 12-bit coefficients. */
const MLKEM768_T_BYTES = 1152;

/**
 * The FIPS 203 §7.2 modulus check, explicit rather than left to the library (PROTOCOL.md §3.6):
 * every 12-bit coefficient of the first 1152 bytes (little-endian pairs packed in 3 bytes) is
 * below q = 3329. True when the key passes.
 */
export function xwingPublicKeyPassesModulusCheck(publicKey: Uint8Array): boolean {
  for (let i = 0; i + 3 <= MLKEM768_T_BYTES; i += 3) {
    const b0 = publicKey[i] as number;
    const b1 = publicKey[i + 1] as number;
    const b2 = publicKey[i + 2] as number;
    if ((b0 | ((b1 & 0x0f) << 8)) >= MLKEM_Q) return false;
    if (((b1 >> 4) | (b2 << 4)) >= MLKEM_Q) return false;
  }
  return true;
}

/**
 * An X-Wing public key at decode and before encapsulation: exactly 1216 bytes, and its ML-KEM part
 * passes the modulus check, else `invalid_kem_public_key` — whatever the library would do.
 */
export function checkedKemPublicKey(bytes: Uint8Array): Uint8Array {
  if (bytes.length !== XWING_PUBLIC_KEY_BYTES) {
    fail('invalid_kem_public_key', `an X-Wing public key is ${XWING_PUBLIC_KEY_BYTES} bytes, got ${bytes.length}`);
  }
  if (!xwingPublicKeyPassesModulusCheck(bytes)) {
    fail('invalid_kem_public_key', 'the ML-KEM-768 part fails the FIPS 203 modulus check');
  }
  return Uint8Array.from(bytes);
}

/**
 * The seven low-order X25519 u-coordinates (PROTOCOL.md §8.9): 0, 1, the two points of order 8,
 * p−1, p, p+1 — little-endian, compared after clearing the top bit of byte 31 as X25519 does.
 */
const LOW_ORDER_X25519_POINTS: readonly string[] = [
  '0000000000000000000000000000000000000000000000000000000000000000',
  '0100000000000000000000000000000000000000000000000000000000000000',
  'e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800',
  '5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
];

/** Whether `ct_X`, the last 32 bytes of an X-Wing ciphertext, is a low-order X25519 point. */
export function xwingCiphertextHasLowOrderX25519Part(ciphertext: Uint8Array): boolean {
  const ctX = Uint8Array.from(ciphertext.subarray(ciphertext.length - 32));
  ctX[31] = (ctX[31] as number) & 0x7f;
  const hex = Buffer.from(ctX).toString('hex');
  return LOW_ORDER_X25519_POINTS.includes(hex);
}

export function checkedKemCiphertext(bytes: Uint8Array): Uint8Array {
  if (bytes.length !== XWING_CIPHERTEXT_BYTES) {
    fail('invalid_kem_ciphertext', `an X-Wing ciphertext is ${XWING_CIPHERTEXT_BYTES} bytes, got ${bytes.length}`);
  }
  return Uint8Array.from(bytes);
}

/** An X-Wing decapsulation key, derived from (and persisted as) its 32-byte seed. */
export class XWingPrivateKey {
  readonly #seed: Uint8Array;
  readonly #secretKey: Uint8Array;
  readonly #publicKey: Uint8Array;

  private constructor(seed: Uint8Array) {
    this.#seed = seed;
    const keys = ml_kem768_x25519.keygen(seed);
    this.#secretKey = keys.secretKey;
    this.#publicKey = keys.publicKey;
  }

  static generate(): XWingPrivateKey {
    return new XWingPrivateKey(new Uint8Array(randomBytes(PQ_SEED_BYTES)));
  }

  /** X-Wing `GenerateKeyPairDerand(seed)`. */
  static fromSeed(seed: Uint8Array): XWingPrivateKey {
    return new XWingPrivateKey(requireSeed(seed));
  }

  get seed(): Uint8Array {
    return Uint8Array.from(this.#seed);
  }

  /** 1216 bytes: `pk_M (1184) ‖ pk_X (32)`. */
  get publicKey(): Uint8Array {
    return Uint8Array.from(this.#publicKey);
  }

  /**
   * 32-byte shared secret. ML-KEM's implicit rejection means a well-formed but wrong ciphertext
   * yields a pseudorandom secret, not an error: the key-confirmation tag is what catches it (§8.9).
   */
  decapsulate(ciphertext: Uint8Array): Uint8Array {
    const ct = checkedKemCiphertext(ciphertext);
    // Explicit, before decapsulating, whatever the library does (§8.9): a low-order X25519 part
    // would make the classical half contribute 32 zero bytes for every private key.
    if (xwingCiphertextHasLowOrderX25519Part(ct)) {
      fail('decapsulation_failed', 'the X25519 part of the X-Wing ciphertext is a low-order point');
    }
    let ss: Uint8Array;
    try {
      ss = ml_kem768_x25519.decapsulate(ct, this.#secretKey);
    } catch {
      return fail('decapsulation_failed', 'X-Wing decapsulation failed');
    }
    if (ss.length !== 32) fail('decapsulation_failed', 'X-Wing shared secret is not 32 bytes');
    return ss;
  }
}

/** Encapsulates to the responder's X-Wing key. Randomized: the ciphertext is never reproducible. */
export function xwingEncapsulate(publicKey: Uint8Array): { ciphertext: Uint8Array; sharedSecret: Uint8Array } {
  const pk = checkedKemPublicKey(publicKey);
  try {
    const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(pk);
    return { ciphertext: cipherText, sharedSecret };
  } catch {
    return fail('invalid_kem_public_key', 'X-Wing encapsulation refused the public key');
  }
}

// ---------------------------------------------------------------------------
// The composite signature, DW-MLDSA65-Ed25519-v1 (§5.1)
// ---------------------------------------------------------------------------

/** The verifying half: the DID's Ed25519 key and the PINNED ML-DSA-65 key. */
export class CompositeVerifyingKey {
  readonly ed25519: Ed25519PublicKey;
  readonly #mldsa65: Uint8Array;

  private constructor(ed25519: Ed25519PublicKey, mldsa65: Uint8Array) {
    this.ed25519 = ed25519;
    this.#mldsa65 = mldsa65;
  }

  static from(ed25519: Ed25519PublicKey, mldsa65PublicKey: Uint8Array): CompositeVerifyingKey {
    return new CompositeVerifyingKey(ed25519, checkedPqSigningKey(mldsa65PublicKey));
  }

  static fromDid(did: string, mldsa65PublicKey: Uint8Array): CompositeVerifyingKey {
    return CompositeVerifyingKey.from(Ed25519PublicKey.fromDid(did), mldsa65PublicKey);
  }

  get mldsa65PublicKey(): Uint8Array {
    return Uint8Array.from(this.#mldsa65);
  }

  toDid(): Did {
    return this.ed25519.toDid();
  }

  /** Both halves MUST verify over the same `M'`. Never throws; returns false. */
  verify(signingInput: Uint8Array, signature: Uint8Array): boolean {
    if (signature.length !== COMPOSITE_SIGNATURE_BYTES) return false;
    const m = compositeMessage(this.ed25519.bytes, this.#mldsa65, signingInput);
    // Both are computed before combining, so neither half short-circuits the other.
    const pq = mlDsa65Verify(this.#mldsa65, m, signature.subarray(0, MLDSA65_SIGNATURE_BYTES), COMPOSITE_LABEL_BYTES);
    const ed = this.ed25519.verify(m, signature.subarray(MLDSA65_SIGNATURE_BYTES));
    return pq && ed;
  }
}

/** The signing half: the identity's Ed25519 key and its ML-DSA-65 key. */
export class CompositeSigningKey {
  readonly ed25519: Ed25519PrivateKey;
  readonly mldsa65: MlDsa65PrivateKey;

  constructor(ed25519: Ed25519PrivateKey, mldsa65: MlDsa65PrivateKey) {
    this.ed25519 = ed25519;
    this.mldsa65 = mldsa65;
  }

  get publicKey(): CompositeVerifyingKey {
    return CompositeVerifyingKey.from(this.ed25519.publicKey, this.mldsa65.publicKey);
  }

  toDid(): Did {
    return this.ed25519.toDid();
  }

  /** `ML-DSA-65.Sign(M', ctx) ‖ Ed25519.Sign(M')`, 3373 bytes. */
  sign(signingInput: Uint8Array): Uint8Array {
    const m = compositeMessage(this.ed25519.publicKey.bytes, this.mldsa65.publicKey, signingInput);
    return concat(this.mldsa65.sign(m, COMPOSITE_LABEL_BYTES), this.ed25519.sign(m));
  }
}

/** `M' = LP32([UTF8("dayward-composite-v1"), ed25519PublicKey, mldsa65PublicKey, signingInput])`. */
export function compositeMessage(ed25519PublicKey: Uint8Array, mldsa65PublicKey: Uint8Array, signingInput: Uint8Array): Uint8Array {
  return lp32([COMPOSITE_LABEL_BYTES, ed25519PublicKey, mldsa65PublicKey, signingInput]);
}

// ---------------------------------------------------------------------------
// A pair identity: the four private keys a device mints per pairing
// ---------------------------------------------------------------------------

/** The four seeds a client persists for one pair identity (keychain material). */
export interface PairIdentitySeeds {
  readonly ed25519Seed: Uint8Array;
  readonly x25519PrivateKey: Uint8Array;
  readonly mldsa65Seed: Uint8Array;
  readonly xwingSeed: Uint8Array;
}

export class PairIdentity {
  readonly signing: CompositeSigningKey;
  readonly agreement: X25519PrivateKey;
  readonly kem: XWingPrivateKey;

  constructor(signing: CompositeSigningKey, agreement: X25519PrivateKey, kem: XWingPrivateKey) {
    this.signing = signing;
    this.agreement = agreement;
    this.kem = kem;
  }

  static generate(): PairIdentity {
    return new PairIdentity(
      new CompositeSigningKey(Ed25519PrivateKey.generate(), MlDsa65PrivateKey.generate()),
      X25519PrivateKey.generate(),
      XWingPrivateKey.generate(),
    );
  }

  static fromSeeds(seeds: PairIdentitySeeds): PairIdentity {
    return new PairIdentity(
      new CompositeSigningKey(Ed25519PrivateKey.fromSeed(seeds.ed25519Seed), MlDsa65PrivateKey.fromSeed(seeds.mldsa65Seed)),
      X25519PrivateKey.fromBytes(seeds.x25519PrivateKey),
      XWingPrivateKey.fromSeed(seeds.xwingSeed),
    );
  }

  get did(): Did {
    return this.signing.toDid();
  }

  get pqSigningPublicKey(): Uint8Array {
    return this.signing.mldsa65.publicKey;
  }

  get pqSigningKeyCommitment(): Uint8Array {
    return pqSigningKeyCommitment(this.signing.mldsa65.publicKey);
  }
}
