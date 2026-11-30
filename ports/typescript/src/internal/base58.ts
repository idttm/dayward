import { fail } from '../errors.ts';

/**
 * base58btc — the multibase `z` alphabet (PROTOCOL.md §3.2).
 * No `0`, no `O`, no `I`, no `l`, so a hand-copied DID cannot be misread.
 */
export const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

const LOOKUP = new Int16Array(128).fill(-1);
for (let i = 0; i < BASE58_ALPHABET.length; i += 1) {
  LOOKUP[BASE58_ALPHABET.charCodeAt(i)] = i;
}

export function isBase58(s: string): boolean {
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i);
    if (c >= 128 || (LOOKUP[c] as number) < 0) return false;
  }
  return true;
}

export function base58Encode(bytes: Uint8Array): string {
  if (bytes.length === 0) return '';

  // Leading zero BYTES map to leading '1' CHARACTERS, one each.
  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) zeros += 1;

  const digits: number[] = [];
  for (let i = zeros; i < bytes.length; i += 1) {
    let carry = bytes[i] as number;
    for (let j = 0; j < digits.length; j += 1) {
      const v = (digits[j] as number) * 256 + carry;
      digits[j] = v % 58;
      carry = Math.floor(v / 58);
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = Math.floor(carry / 58);
    }
  }

  let out = '1'.repeat(zeros);
  for (let i = digits.length - 1; i >= 0; i -= 1) out += BASE58_ALPHABET[digits[i] as number];
  return out;
}

/**
 * Decodes base58btc. The caller is responsible for bounding the input length FIRST:
 * this loop is O(n²) and runs on unauthenticated bytes lifted straight out of a link
 * fragment (PROTOCOL.md §3.3 check 3).
 */
export function base58Decode(s: string): Uint8Array {
  if (s.length === 0) return new Uint8Array(0);

  let zeros = 0;
  while (zeros < s.length && s[zeros] === '1') zeros += 1;

  const bytes: number[] = [];
  for (let i = zeros; i < s.length; i += 1) {
    const c = s.charCodeAt(i);
    const value = c < 128 ? (LOOKUP[c] as number) : -1;
    if (value < 0) fail('invalid_base58', `character '${s[i]}' is not base58btc`);

    let carry = value;
    for (let j = 0; j < bytes.length; j += 1) {
      const v = (bytes[j] as number) * 58 + carry;
      bytes[j] = v & 0xff;
      carry = v >> 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }

  const out = new Uint8Array(zeros + bytes.length);
  for (let i = 0; i < bytes.length; i += 1) out[zeros + i] = bytes[bytes.length - 1 - i] as number;
  return out;
}
