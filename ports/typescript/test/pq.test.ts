import { deepStrictEqual, ok, strictEqual, throws } from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, it } from 'node:test';

import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';

import {
  COMPOSITE_SIGNATURE_BYTES,
  Ed25519PrivateKey,
  LEGACY_PROTECTED_HEADERS,
  MLDSA65_SIGNATURE_BYTES,
  PairIdentity,
  PairSecret,
  X25519PrivateKey,
  XWingPrivateKey,
  compositeMessage,
  derivePairSecretFromParts,
  pqSigningKeyCommitment,
  signCompact,
  verifyCompact,
} from '../src/index.ts';

const hex = (s: string): Uint8Array => Uint8Array.from(Buffer.from(s, 'hex'));
const toHex = (b: Uint8Array): string => Buffer.from(b).toString('hex');
const b64u = (b: Uint8Array | string): string => Buffer.from(b).toString('base64url');
const code = (c: string) => (e: { code?: string }) => e.code === c;

describe('composite signature DW-MLDSA65-Ed25519-v1', () => {
  const me = PairIdentity.generate();
  const payload = Buffer.from('{"hello":"world"}');
  const compact = signCompact('envelope', payload, me.signing);
  const [header, body, sig] = compact.split('.') as [string, string, string];
  const raw = Buffer.from(sig, 'base64url');
  const resign = (bytes: Uint8Array): string => `${header}.${body}.${b64u(bytes)}`;

  it('is ML-DSA-65 (3309) then Ed25519 (64) over one M\'', () => {
    strictEqual(raw.length, COMPOSITE_SIGNATURE_BYTES);
    deepStrictEqual(verifyCompact(compact, 'envelope', me.signing.publicKey), Uint8Array.from(payload));
    const m = compositeMessage(me.signing.ed25519.publicKey.bytes, me.pqSigningPublicKey, Buffer.from(`${header}.${body}`, 'ascii'));
    ok(me.signing.ed25519.publicKey.verify(m, raw.subarray(MLDSA65_SIGNATURE_BYTES)), 'the Ed25519 half signs M\', not the signing input');
  });

  it('needs BOTH halves: a tampered ML-DSA half or a tampered Ed25519 half fails', () => {
    for (const at of [0, MLDSA65_SIGNATURE_BYTES - 1, MLDSA65_SIGNATURE_BYTES, COMPOSITE_SIGNATURE_BYTES - 1]) {
      const bad = Uint8Array.from(raw);
      bad[at] = (bad[at] as number) ^ 1;
      throws(() => verifyCompact(resign(bad), 'envelope', me.signing.publicKey), code('signature_verification_failed'));
    }
  });

  it('refuses either half alone, and a half from another signer', () => {
    throws(() => verifyCompact(resign(raw.subarray(0, MLDSA65_SIGNATURE_BYTES)), 'envelope', me.signing.publicKey), code('invalid_signature_length'));
    throws(() => verifyCompact(resign(raw.subarray(MLDSA65_SIGNATURE_BYTES)), 'envelope', me.signing.publicKey), code('invalid_signature_length'));
    // Same Ed25519 key, a different ML-DSA key: the Ed25519 half is genuine, the ML-DSA half is not.
    const other = PairIdentity.generate();
    const theirs = Buffer.from((signCompact('envelope', payload, other.signing).split('.')[2] as string), 'base64url');
    const mixed = Uint8Array.from([...theirs.subarray(0, MLDSA65_SIGNATURE_BYTES), ...raw.subarray(MLDSA65_SIGNATURE_BYTES)]);
    throws(() => verifyCompact(resign(mixed), 'envelope', me.signing.publicKey), code('signature_verification_failed'));
  });

  it('refuses an Ed25519 key for a composite purpose and a composite key for a link leg', () => {
    throws(() => signCompact('envelope', payload, me.signing.ed25519), code('algorithm_not_allowed_for_purpose'));
    throws(() => signCompact('connect_request', payload, me.signing), code('algorithm_not_allowed_for_purpose'));
    throws(() => verifyCompact(compact, 'envelope', me.signing.ed25519.publicKey), code('algorithm_not_allowed_for_purpose'));
  });
});

describe('legacy (0.6) tokens', () => {
  it('a genuinely EdDSA-signed 0.6 header is legacy_protocol, before any signature work', () => {
    const ed = Ed25519PrivateKey.generate();
    for (const h of LEGACY_PROTECTED_HEADERS) {
      const input = `${b64u(h)}.${b64u('{}')}`;
      const legacy = `${input}.${b64u(ed.sign(Buffer.from(input, 'ascii')))}`;
      for (const purpose of ['envelope', 'mandate', 'connect_request', 'connect_accept', 'connect_ack', 'connect_accept_carrier'] as const) {
        throws(() => verifyCompact(legacy, purpose, PairIdentity.generate().signing.publicKey), code('legacy_protocol'));
      }
    }
  });
});

describe('PairSecret', () => {
  it('matches the PROTOCOL.md §8.9 known answer', () => {
    // Z: RFC 7748 §6.1; ss: bytes 0x20..0x3f; pairId: "0123456789abcdef" × 4.
    const alice = X25519PrivateKey.fromBytes(hex('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a'));
    const bob = X25519PrivateKey.fromBytes(hex('5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb'));
    const z = alice.sharedSecret(bob.publicKey);
    strictEqual(toHex(z), '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742');
    const ss = Uint8Array.from({ length: 32 }, (_, i) => 0x20 + i);
    const secret = derivePairSecretFromParts(z, ss, '0123456789abcdef'.repeat(4), Buffer.from('dayward-test-transcript'));
    strictEqual(toHex(secret.bytes), 'fd86a87dfdd41ea56e23380d9d6e65520a9902b77e38cb51a49067cb0864cfee');
  });

  it('refuses a zero Z, a short ss, and a stored secret that is not 32 non-zero bytes', () => {
    const ss = new Uint8Array(32).fill(1);
    throws(() => derivePairSecretFromParts(new Uint8Array(32), ss, 'p', new Uint8Array()), code('degenerate_agreement_key'));
    throws(() => derivePairSecretFromParts(new Uint8Array(32).fill(1), ss.subarray(1), 'p', new Uint8Array()), code('decapsulation_failed'));
    throws(() => PairSecret.fromBytes(new Uint8Array(31).fill(1)), code('invalid_pair_secret_length'));
    throws(() => PairSecret.fromBytes(new Uint8Array(32)), code('degenerate_pair_secret'));
  });

  it('the commitment is SHA-256 over the 1952-byte ML-DSA-65 key', () => {
    const me = PairIdentity.generate();
    strictEqual(toHex(pqSigningKeyCommitment(me.pqSigningPublicKey)), createHash('sha256').update(me.pqSigningPublicKey).digest('hex'));
    throws(() => pqSigningKeyCommitment(new Uint8Array(1951)), code('invalid_pq_signing_key'));
  });
});

describe('X-Wing (draft-connolly-cfrg-xwing-kem-09, Appendix C, vector 1)', () => {
  it('keygen, encapsulation with the draft\'s eseed, and decapsulation match the draft', () => {
    const key = XWingPrivateKey.fromSeed(hex('7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26'));
    const pk = toHex(key.publicKey);
    ok(pk.startsWith('e2236b35a8c24b39b10aa1323a96a919a2ced88400633a7b07131713fc14b2b5'));
    ok(pk.endsWith('859edb06eff389b27dce59844570216223593d4ba32d9abac8cd049040ef6534'));
    const eseed = hex('3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e235b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2');
    const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(key.publicKey, eseed);
    const ct = toHex(cipherText);
    ok(ct.startsWith('b83aa828d4d62b9a83ceffe1d3d3bb1ef31264643c070c5798927e41fb07914a'));
    ok(ct.endsWith('e56f17576740ce2a32fc5145030145cfb97e63e0e41d354274a079d3e6fb2e15'));
    const ss = 'd2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384';
    strictEqual(toHex(sharedSecret), ss);
    strictEqual(toHex(key.decapsulate(cipherText)), ss);
  });
});
