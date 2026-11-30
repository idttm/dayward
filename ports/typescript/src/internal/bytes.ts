import { timingSafeEqual as nodeTimingSafeEqual } from 'node:crypto';
import { fail } from '../errors.ts';
import type { DaywardErrorCode } from '../errors.ts';

const encoder = new TextEncoder();
const strictDecoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

export function utf8(s: string): Uint8Array {
  return encoder.encode(s);
}

export function fromUtf8(b: Uint8Array): string {
  return strictDecoder.decode(b);
}

export function utf8ByteLength(s: string): number {
  return encoder.encode(s).length;
}

/** Whether `s` holds no unpaired surrogate, so that its UTF-8 encoding is exact. */
export function isWellFormed(s: string): boolean {
  return !/\p{Surrogate}/u.test(s);
}

/** Number of Unicode scalar values (code points), not UTF-16 units. */
export function scalarCount(s: string): number {
  let n = 0;
  for (const _ of s) n += 1;
  return n;
}

export function concat(...parts: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

/** `n` as a 4-byte big-endian unsigned integer (PROTOCOL.md §2.2). */
export function u32be(n: number): Uint8Array {
  if (!Number.isInteger(n) || n < 0 || n > 0xffff_ffff) {
    throw new RangeError(`u32be out of range: ${n}`);
  }
  return new Uint8Array([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);
}

/**
 * `LP32([f1, f2, ...])` = U32BE(len(f1)) ‖ f1 ‖ U32BE(len(f2)) ‖ f2 ‖ ...
 *
 * There is NO separator byte anywhere, ever (PROTOCOL.md §2.2). The whole point of the
 * construction is that a length prefix makes concatenation injective without one, so a
 * `session_id` containing a `|` cannot forge a different field split. The one place the
 * protocol does use a separator — `pairId` (§4) — is frozen legacy, not a pattern to copy.
 */
export function lp32(fields: readonly Uint8Array[]): Uint8Array {
  const parts: Uint8Array[] = [];
  for (const f of fields) {
    parts.push(u32be(f.length), f);
  }
  return concat(...parts);
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= (a[i] as number) ^ (b[i] as number);
  return diff === 0;
}

/** Constant-time comparison. Used for every MAC and tag check. */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  return nodeTimingSafeEqual(a, b);
}

// ---------------------------------------------------------------------------
// hex
// ---------------------------------------------------------------------------

const LOWER_HEX = /^[0-9a-f]*$/;

export function toHexLower(b: Uint8Array): string {
  let out = '';
  for (let i = 0; i < b.length; i += 1) out += (b[i] as number).toString(16).padStart(2, '0');
  return out;
}

export function isLowercaseHex(s: string, expectedChars?: number): boolean {
  if (expectedChars !== undefined && s.length !== expectedChars) return false;
  return LOWER_HEX.test(s);
}

export function fromHex(s: string, code: DaywardErrorCode = 'malformed_payload'): Uint8Array {
  if (s.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(s)) fail(code, 'not hexadecimal');
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i += 1) out[i] = Number.parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
}

// ---------------------------------------------------------------------------
// base64 — the protocol uses BOTH flavours and mixing them up is a wire break.
//
//   standard, WITH '=' padding  -> every binary field of the protocol wire format
//                                  (`sealed`, `agreement_public_key`, `key_confirmation`)
//   base64url, WITHOUT padding  -> JWS compact segments and link fragments
//
// (PROTOCOL.md §6.1 rule 8, §5.1, TRANSPORT.md §14.2.)
// ---------------------------------------------------------------------------

const STD_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const URL_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

function buildLookup(alphabet: string): Int16Array {
  const table = new Int16Array(128).fill(-1);
  for (let i = 0; i < alphabet.length; i += 1) table[alphabet.charCodeAt(i)] = i;
  return table;
}

const STD_LOOKUP = buildLookup(STD_ALPHABET);
const URL_LOOKUP = buildLookup(URL_ALPHABET);

function encodeBase64(b: Uint8Array, alphabet: string, pad: boolean): string {
  let out = '';
  let i = 0;
  for (; i + 3 <= b.length; i += 3) {
    const n = ((b[i] as number) << 16) | ((b[i + 1] as number) << 8) | (b[i + 2] as number);
    out +=
      alphabet[(n >> 18) & 63]! +
      alphabet[(n >> 12) & 63]! +
      alphabet[(n >> 6) & 63]! +
      alphabet[n & 63]!;
  }
  const rest = b.length - i;
  if (rest === 1) {
    const n = (b[i] as number) << 16;
    out += alphabet[(n >> 18) & 63]! + alphabet[(n >> 12) & 63]!;
    if (pad) out += '==';
  } else if (rest === 2) {
    const n = ((b[i] as number) << 16) | ((b[i + 1] as number) << 8);
    out += alphabet[(n >> 18) & 63]! + alphabet[(n >> 12) & 63]! + alphabet[(n >> 6) & 63]!;
    if (pad) out += '=';
  }
  return out;
}

/**
 * Decodes a base64 group, rejecting non-canonical trailing bits.
 *
 * A 2-character tail encodes 12 bits for 8 bytes' worth of payload, so the low 4 bits of
 * the second character MUST be zero; a 3-character tail leaves 2 spare bits. Accepting a
 * non-zero remainder means several distinct strings decode to identical bytes — which, for
 * a JWS whose digest is used as `request_hash`, would let one message hold several
 * identities (PROTOCOL.md §5.4).
 */
function decodeBody(
  s: string,
  lookup: Int16Array,
  code: DaywardErrorCode,
): Uint8Array {
  const n = s.length;
  if (n % 4 === 1) fail(code, 'impossible base64 length');
  const fullGroups = Math.floor(n / 4);
  const rest = n % 4;
  const out = new Uint8Array(fullGroups * 3 + (rest === 2 ? 1 : rest === 3 ? 2 : 0));

  const at = (i: number): number => {
    const ch = s.charCodeAt(i);
    const v = ch < 128 ? (lookup[ch] as number) : -1;
    if (v < 0) fail(code, `character not in alphabet at index ${i}`);
    return v;
  };

  let o = 0;
  let i = 0;
  for (; i + 4 <= n; i += 4) {
    const v = (at(i) << 18) | (at(i + 1) << 12) | (at(i + 2) << 6) | at(i + 3);
    out[o++] = (v >> 16) & 0xff;
    out[o++] = (v >> 8) & 0xff;
    out[o++] = v & 0xff;
  }
  if (rest === 2) {
    const a = at(i);
    const b = at(i + 1);
    if ((b & 0x0f) !== 0) fail(code, 'non-canonical base64: trailing bits set');
    out[o++] = ((a << 2) | (b >> 4)) & 0xff;
  } else if (rest === 3) {
    const a = at(i);
    const b = at(i + 1);
    const c = at(i + 2);
    if ((c & 0x03) !== 0) fail(code, 'non-canonical base64: trailing bits set');
    out[o++] = ((a << 2) | (b >> 4)) & 0xff;
    out[o++] = ((b << 4) | (c >> 2)) & 0xff;
  }
  return out;
}

/** Standard base64, RFC 4648 §4, WITH padding. The protocol wire format's binary encoding. */
export function toBase64Std(b: Uint8Array): string {
  return encodeBase64(b, STD_ALPHABET, true);
}

export function fromBase64Std(
  s: string,
  code: DaywardErrorCode = 'malformed_payload',
): Uint8Array {
  if (s.length % 4 !== 0) fail(code, 'standard base64 must be padded to a multiple of 4');
  let body = s;
  if (body.endsWith('==')) body = body.slice(0, -2);
  else if (body.endsWith('=')) body = body.slice(0, -1);
  if (body.includes('=')) fail(code, 'padding character inside the payload');
  return decodeBody(body, STD_LOOKUP, code);
}

/** base64url, RFC 4648 §5, WITHOUT padding. JWS segments and link fragments. */
export function toBase64Url(b: Uint8Array): string {
  return encodeBase64(b, URL_ALPHABET, false);
}

export function fromBase64Url(
  s: string,
  code: DaywardErrorCode = 'malformed_base64',
  paddingCode: DaywardErrorCode = 'unexpected_padding',
): Uint8Array {
  if (s.includes('=')) fail(paddingCode, 'base64url on the wire is unpadded');
  return decodeBody(s, URL_LOOKUP, code);
}
