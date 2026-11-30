import { fail } from '../errors.ts';
import type { DaywardErrorCode } from '../errors.ts';
import { isWellFormed, utf8 } from './bytes.ts';

/** A JSON document, as this library models it. `null` is never a legal *output* value. */
export type JsonValue = string | number | boolean | null | JsonValue[] | JsonObject;
export interface JsonObject {
  [key: string]: JsonValue;
}

/**
 * The canonical serializer (PROTOCOL.md §6).
 *
 * `JSON.stringify` cannot be used for anything that gets signed, hashed or encrypted:
 * it preserves insertion order, and it never escapes `/`. Both details change the bytes,
 * and every signature in this protocol is over exactly these bytes.
 *
 * The rules, all of them:
 *   1. UTF-8, no BOM, no trailing newline, no insignificant whitespace.
 *   2. Object keys sorted ascending by UTF-8 byte value, at EVERY nesting level.
 *   3. Array order is meaningful and is never sorted.
 *   4. Absent optional members are omitted; `null` is never emitted.
 *   5. `/` is written as `\/`.
 *
 * Rule 5 deserves a note, because it is the one that will bite a port. Escaping the
 * forward solidus is legal but optional JSON, and almost no writer outside Foundation
 * does it. The reference encoder does, so the signed bytes contain it, and roughly one
 * base64 character in 64 is a `/` — meaning a port that emits a bare `/` produces a
 * different signature for a large fraction of all real messages, intermittently.
 * PROTOCOL.md §6.1 rule 12 states this, and `vectors/wire_encoding.json` pins it.
 */
export function canonicalize(value: JsonValue): string {
  const out: string[] = [];
  writeValue(value, out);
  return out.join('');
}

export function canonicalBytes(value: JsonValue): Uint8Array {
  return utf8(canonicalize(value));
}

function writeValue(value: JsonValue, out: string[]): void {
  if (value === null) {
    // Reaching here means a caller built an object with an explicit null member. The wire
    // format has no such thing: an absent optional is absent (§6.1 rule 9).
    throw new TypeError('canonical JSON never contains null; omit the member instead');
  }
  switch (typeof value) {
    case 'string':
      writeString(value, out);
      return;
    case 'boolean':
      out.push(value ? 'true' : 'false');
      return;
    case 'number':
      if (!Number.isInteger(value)) {
        // Every number this protocol defines (`round`, `seq`, `received_at`) is an
        // integer. A float would raise a formatting question with no canonical answer.
        throw new TypeError(`canonical JSON carries integers only, got ${value}`);
      }
      out.push(String(value));
      return;
    default:
      break;
  }
  if (Array.isArray(value)) {
    out.push('[');
    for (let i = 0; i < value.length; i += 1) {
      if (i > 0) out.push(',');
      writeValue(value[i] as JsonValue, out);
    }
    out.push(']');
    return;
  }
  writeObject(value, out);
}

function writeObject(value: JsonObject, out: string[]): void {
  const keys = Object.keys(value).sort(compareByUtf8Bytes);
  out.push('{');
  let first = true;
  for (const key of keys) {
    const member = value[key];
    if (member === undefined) continue;
    if (!first) out.push(',');
    first = false;
    writeString(key, out);
    out.push(':');
    writeValue(member, out);
  }
  out.push('}');
}

/**
 * Sorts by UTF-8 byte value. Every key this protocol defines matches `[a-z_]`, where
 * JavaScript's default string comparison happens to agree — but only happens to. `_` is
 * 0x5F and sorts before every lowercase letter; a key outside that set would make the two
 * orders diverge above U+FFFF, so the comparison is done on bytes and not left to luck.
 */
function compareByUtf8Bytes(a: string, b: string): number {
  if (a === b) return 0;
  const ab = utf8(a);
  const bb = utf8(b);
  const n = Math.min(ab.length, bb.length);
  for (let i = 0; i < n; i += 1) {
    const d = (ab[i] as number) - (bb[i] as number);
    if (d !== 0) return d;
  }
  return ab.length - bb.length;
}

function writeString(s: string, out: string[]): void {
  if (!isWellFormed(s)) fail('malformed_payload', 'an unpaired surrogate has no UTF-8 encoding');
  out.push('"');
  for (const ch of s) {
    switch (ch) {
      case '"':
        out.push('\\"');
        continue;
      case '\\':
        out.push('\\\\');
        continue;
      case '/':
        out.push('\\/');
        continue;
      case '\b':
        out.push('\\b');
        continue;
      case '\f':
        out.push('\\f');
        continue;
      case '\n':
        out.push('\\n');
        continue;
      case '\r':
        out.push('\\r');
        continue;
      case '\t':
        out.push('\\t');
        continue;
      default:
        break;
    }
    const code = ch.codePointAt(0) as number;
    if (code < 0x20) out.push(`\\u${code.toString(16).padStart(4, '0')}`);
    else out.push(ch);
  }
  out.push('"');
}

// ---------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------

/** Fatal UTF-8, with a BOM kept so that the parser refuses it (§6.1 rule 1). */
const jsonDecoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

/**
 * Strict JSON: UTF-8 without a BOM, no repeated member (compared after unescaping, so `"a"` and
 * `"a"` collide), no unpaired surrogate. Every failure, including nesting too deep for the
 * stack, is a `DaywardError` with `code`.
 */
export function parseJson(bytes: Uint8Array | string, code: DaywardErrorCode = 'malformed_payload'): JsonValue {
  return parseText(bytes, code, true);
}

/**
 * `parseJson` without the surrogate rule, for relay responses only. Anyone who can write to a
 * mailbox can store a body holding an unpaired surrogate; refusing the page would let that one
 * row block every other row. The body is refused when it is parsed itself.
 */
export function parseRelayJson(text: string, code: DaywardErrorCode = 'malformed_payload'): JsonValue {
  return parseText(text, code, false);
}

function parseText(bytes: Uint8Array | string, code: DaywardErrorCode, pairedOnly: boolean): JsonValue {
  try {
    return new JsonParser(typeof bytes === 'string' ? bytes : jsonDecoder.decode(bytes), pairedOnly).parse();
  } catch {
    return fail(code, 'not well-formed JSON');
  }
}

/**
 * A parser rather than `JSON.parse`, which applies last-wins semantics to repeated members and
 * rounds every number before a caller can see whether it was an integer. The grammar is
 * RFC 8259 exactly.
 */
class JsonParser {
  #index = 0;
  readonly #text: string;
  readonly #pairedOnly: boolean;

  constructor(text: string, pairedOnly: boolean) {
    this.#text = text;
    this.#pairedOnly = pairedOnly;
  }

  parse(): JsonValue {
    const value = this.#value();
    this.#skipWhitespace();
    if (this.#index !== this.#text.length) throw new Error('trailing JSON data');
    return value;
  }

  #skipWhitespace(): void {
    for (;;) {
      const c = this.#text.charCodeAt(this.#index);
      if (c !== 0x20 && c !== 0x09 && c !== 0x0a && c !== 0x0d) return;
      this.#index += 1;
    }
  }

  #string(): string {
    const text = this.#text;
    if (text[this.#index] !== '"') throw new Error('invalid JSON string');
    this.#index += 1;
    let value = '';
    let start = this.#index;
    for (;;) {
      if (this.#index >= text.length) throw new Error('unterminated JSON string');
      const c = text.charCodeAt(this.#index);
      if (c === 0x22) break;
      if (c < 0x20) throw new Error('unescaped JSON control');
      if (c !== 0x5c) {
        this.#index += 1;
        continue;
      }
      value += text.slice(start, this.#index);
      value += this.#escape();
      start = this.#index;
    }
    value += text.slice(start, this.#index);
    this.#index += 1;
    if (this.#pairedOnly && !isWellFormed(value)) throw new Error('unpaired surrogate');
    return value;
  }

  #escape(): string {
    const letter = this.#text[this.#index + 1];
    this.#index += 2;
    switch (letter) {
      case '"':
      case '\\':
      case '/':
        return letter;
      case 'b':
        return '\b';
      case 'f':
        return '\f';
      case 'n':
        return '\n';
      case 'r':
        return '\r';
      case 't':
        return '\t';
      case 'u': {
        const hex = this.#text.slice(this.#index, this.#index + 4);
        if (!/^[0-9a-fA-F]{4}$/.test(hex)) throw new Error('invalid Unicode escape');
        this.#index += 4;
        return String.fromCharCode(Number.parseInt(hex, 16));
      }
      default:
        throw new Error('invalid JSON escape');
    }
  }

  #value(): JsonValue {
    this.#skipWhitespace();
    switch (this.#text[this.#index]) {
      case '"':
        return this.#string();
      case '{':
        return this.#object();
      case '[':
        return this.#array();
      case 't':
        return this.#literal('true', true);
      case 'f':
        return this.#literal('false', false);
      case 'n':
        return this.#literal('null', null);
      default:
        return this.#number();
    }
  }

  #literal(word: string, value: boolean | null): boolean | null {
    if (!this.#text.startsWith(word, this.#index)) throw new Error('invalid JSON value');
    this.#index += word.length;
    return value;
  }

  #number(): number {
    const pattern = /(-?)(0|[1-9][0-9]*)(?:\.([0-9]+))?(?:[eE]([+-]?[0-9]+))?/y;
    pattern.lastIndex = this.#index;
    const match = pattern.exec(this.#text);
    if (match === null) throw new Error('invalid JSON value');
    this.#index += match[0].length;
    const value = Number(match[0]);
    // A double can round a fraction away (`1.00000000000000000001`). Such a value becomes NaN,
    // which every integer field refuses and every unknown member ignores (§6.1 rule 10).
    if (Number.isInteger(value) && !isIntegerToken(match[2]!, match[3] ?? '', match[4] ?? '0')) return Number.NaN;
    return value;
  }

  #object(): JsonObject {
    this.#index += 1; // {
    const out: JsonObject = {};
    const keys = new Set<string>();
    this.#skipWhitespace();
    if (this.#text[this.#index] === '}') {
      this.#index += 1;
      return out;
    }
    for (;;) {
      this.#skipWhitespace();
      const key = this.#string();
      if (keys.has(key)) throw new Error('duplicate JSON object member');
      keys.add(key);
      this.#skipWhitespace();
      if (this.#text[this.#index] !== ':') throw new Error('missing JSON member separator');
      this.#index += 1;
      // defineProperty, so that a member named `__proto__` is only a member.
      Object.defineProperty(out, key, {
        value: this.#value(),
        writable: true,
        enumerable: true,
        configurable: true,
      });
      if (this.#end('}')) return out;
    }
  }

  #array(): JsonValue[] {
    this.#index += 1; // [
    const out: JsonValue[] = [];
    this.#skipWhitespace();
    if (this.#text[this.#index] === ']') {
      this.#index += 1;
      return out;
    }
    for (;;) {
      out.push(this.#value());
      if (this.#end(']')) return out;
    }
  }

  #end(close: string): boolean {
    this.#skipWhitespace();
    const ch = this.#text[this.#index];
    this.#index += 1;
    if (ch === close) return true;
    if (ch !== ',') throw new Error('invalid JSON separator');
    return false;
  }
}

/** Whether a decimal token names an integer exactly, decided on its digits. */
function isIntegerToken(whole: string, fraction: string, exponent: string): boolean {
  const digits = whole + fraction;
  let end = digits.length;
  while (end > 0 && digits.charCodeAt(end - 1) === 0x30) end -= 1;
  return end === 0 || Number(exponent) - fraction.length + (digits.length - end) >= 0;
}

export function asObject(value: unknown, code: DaywardErrorCode = 'malformed_payload'): JsonObject {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    fail(code, 'expected a JSON object');
  }
  return value as JsonObject;
}

/** Reads a required string member. An explicit `null` is not a valid string (§6.1 rule 9). */
export function requireString(
  obj: JsonObject,
  key: string,
  code: DaywardErrorCode = 'malformed_payload',
): string {
  const v = obj[key];
  if (typeof v !== 'string') fail(code, `member '${key}' must be a string`);
  return v;
}

/**
 * Reads an optional string member. Absent and explicitly-null both read as absent: a
 * conformant sender never emits `null`, but a reader that chokes on one is needlessly
 * brittle (see `wire_encoding.json`'s `accept_header_with_explicit_null_causation` —
 * lenient read, strict write).
 */
export function optionalString(
  obj: JsonObject,
  key: string,
  code: DaywardErrorCode = 'malformed_payload',
): string | undefined {
  const v = obj[key];
  if (v === undefined || v === null) return undefined;
  if (typeof v !== 'string') fail(code, `member '${key}' must be a string when present`);
  return v;
}

/**
 * Reads a required integer member, per PROTOCOL.md §6.1 rule 10: a value carrying a decimal
 * point or exponent is accepted when its fractional part is exactly zero (`1.0`, `1e0` all
 * denote `1`), and a value overflowing the field's integer width is rejected — same reason as
 * a value that never decodes to an integer at all (a nonzero fraction), since neither reaches
 * business validation.
 *
 * The overflow gate is `Number.isSafeInteger`: a JavaScript number is exact only up to 2^53 − 1.
 * A fraction that a double would round away is already NaN here, see `JsonParser`.
 */
export function requireInteger(
  obj: JsonObject,
  key: string,
  code: DaywardErrorCode = 'malformed_payload',
): number {
  const v = obj[key];
  if (typeof v !== 'number' || !Number.isSafeInteger(v)) fail(code, `member '${key}' must be an integer`);
  return v === 0 ? 0 : v; // never -0
}

export function requireArray(
  obj: JsonObject,
  key: string,
  code: DaywardErrorCode = 'malformed_payload',
): JsonValue[] {
  const v = obj[key];
  if (!Array.isArray(v)) fail(code, `member '${key}' must be an array`);
  return v;
}
