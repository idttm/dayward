import { strictEqual, throws } from 'node:assert/strict';
import { describe, it } from 'node:test';

import { Instant, canonicalize, encodeMessageHeader } from '../src/index.ts';
import { fromBase64Std, fromBase64Url, toBase64Std, toBase64Url } from '../src/internal/bytes.ts';

/**
 * Canonical encoding — the section most likely to make a port fail with no diagnostic. If two
 * implementations disagree about the bytes, every signature fails and every error message
 * says "invalid signature" while both sides are behaving correctly.
 */

describe('canonical JSON', () => {
  it('sorts keys at EVERY nesting level, not just the outermost', () => {
    strictEqual(
      canonicalize({ b: { z: 1, a: [{ y: 2, x: 3 }] }, a: 4 }),
      '{"a":4,"b":{"a":[{"x":3,"y":2}],"z":1}}',
    );
  });

  it('never sorts arrays — element order is meaningful', () => {
    strictEqual(canonicalize({ s: ['c', 'a', 'b'] }), '{"s":["c","a","b"]}');
  });

  it('escapes the forward solidus, which almost no other JSON writer does', () => {
    // Legal but optional JSON escaping. The reference encoder does it, the signature is over
    // these bytes, and roughly 1 in 64 base64 characters is a '/' — so a port that emits a
    // bare '/' produces a different signature for a large fraction of real messages,
    // INTERMITTENTLY. PROTOCOL.md §6.1 rule 12 states this; wire_encoding.json
    // pinned it first and still does.
    strictEqual(canonicalize({ sealed: 'AAH7//5/Pj8=' }), '{"sealed":"AAH7\\/\\/5\\/Pj8="}');
    strictEqual(JSON.stringify({ sealed: 'AAH7//5/Pj8=' }), '{"sealed":"AAH7//5/Pj8="}');
  });

  it('sorts by UTF-8 byte value, so `_` (0x5F) comes before every lowercase letter', () => {
    strictEqual(canonicalize({ ab: 1, a_b: 2 }), '{"a_b":2,"ab":1}');
  });

  it('refuses to emit null — an absent optional is ABSENT', () => {
    throws(() => canonicalize({ causation_id: null }), TypeError);
  });

  it('refuses a non-integer number, which has no canonical spelling here', () => {
    throws(() => canonicalize({ round: 1.5 }), TypeError);
  });

  it('omits an absent optional and keeps the rest sorted', () => {
    strictEqual(
      canonicalize(
        encodeMessageHeader({
          protocolVersion: '0.2',
          contextId: 'ctx',
          messageId: 'm-1',
          sentAt: Instant.parse('2026-08-02T12:34:56Z'),
        }),
      ),
      '{"context_id":"ctx","message_id":"m-1","protocol_version":"0.2","sent_at":"2026-08-02T12:34:56Z"}',
    );
  });
});

describe('timestamps', () => {
  it('floors fractional seconds at DECODE, never rounds', () => {
    strictEqual(Instant.parse('2026-08-02T12:34:56.789Z').toISOString(), '2026-08-02T12:34:56Z');
  });

  it('normalises a numeric offset to Z', () => {
    strictEqual(Instant.parse('2026-08-02T14:34:56+02:00').toISOString(), '2026-08-02T12:34:56Z');
  });

  it('rejects a timestamp with no zone designator at all', () => {
    throws(() => Instant.parse('2026-08-02T12:34:56'), (e: { code?: string }) => e.code === 'invalid_timestamp');
  });

  // PROTOCOL.md §6.1 rule 7's day-of-month requirement. `Date.UTC` does not
  // validate: it turns 2026-02-31 into 2026-03-03, an expiry days after the
  // one the sender wrote.
  const invalidDays = ['2026-02-31', '2027-02-29', '2026-04-31', '2026-06-31', '2026-09-31', '2026-11-31', '1900-02-29'];
  for (const day of invalidDays) {
    it(`refuses ${day}, and does not roll it forward`, () => {
      throws(
        () => Instant.parse(`${day}T12:00:00Z`),
        (e: { code?: string }) => e.code === 'invalid_timestamp',
      );
    });
  }

  // The guard must not eat real days. A port that writes "reject a day past
  // the end of the month" with a fixed 28 for February, or with the wrong
  // leap rule, passes every case above and fails these.
  for (const day of ['2028-02-29', '2000-02-29', '2026-02-28', '2026-08-31', '2026-04-30']) {
    it(`still accepts ${day}, which is a real date`, () => {
      strictEqual(Instant.parse(`${day}T12:34:56Z`).toISOString(), `${day}T12:34:56Z`);
    });
  }

  it('refuses a leap second: the specification names none, so none is rolled', () => {
    throws(() => Instant.parse('2026-08-31T23:59:60Z'), (e: { code?: string }) => e.code === 'invalid_timestamp');
  });

  it('refuses a 5,000-digit fraction and never echoes the rejected value', () => {
    throws(() => Instant.parse(`2026-08-02T12:34:56.${'1'.repeat(5000)}Z`), (e: { code?: string }) => e.code === 'invalid_timestamp');
    throws(() => Instant.parse('2026-08-02T12:34:56+99:00'),
      (e: { code?: string; message?: string }) => e.code === 'invalid_timestamp' && !String(e.message).includes('+99:00'));
  });

  it('decodes the edges of the representable range', () => {
    strictEqual(Instant.parse('0001-01-01T00:00:00Z').epochSeconds, -62135596800);
    strictEqual(Instant.parse('9999-12-31T23:59:59.999999999Z').epochSeconds, 253402300799);
  });
});

describe('the two base64 flavours, which are not interchangeable', () => {
  const bytes = Uint8Array.of(0x00, 0x01, 0xfb, 0xff, 0xfe, 0x7f, 0x3e, 0x3f);

  it('protocol wire binary is STANDARD base64, with padding', () => {
    strictEqual(toBase64Std(bytes), 'AAH7//5/Pj8=');
  });

  it('JWS segments and link fragments are base64url, WITHOUT padding', () => {
    strictEqual(toBase64Url(bytes), 'AAH7__5_Pj8');
  });

  it('rejects padding in a base64url segment rather than stripping it', () => {
    throws(() => fromBase64Url('AAH7__5_Pj8='), (e: { code?: string }) => e.code === 'unexpected_padding');
  });

  it('rejects the standard alphabet inside a base64url segment', () => {
    throws(() => fromBase64Url('AAH7//5/Pj8'), (e: { code?: string }) => e.code === 'malformed_base64');
  });

  it('rejects NON-CANONICAL base64url — trailing bits that are not zero', () => {
    // A MUST (PROTOCOL.md §5.4). Without it, changing the last character of a signature segment
    // yields 15 more strings that decode to identical bytes but hash to different digests, and
    // `request_hash` would not identify a message uniquely.
    strictEqual(Buffer.from(fromBase64Url('AA')).toString('hex'), '00');
    throws(() => fromBase64Url('AB'), (e: { code?: string }) => e.code === 'malformed_base64');
  });

  it('rejects an unpadded string where standard base64 is expected', () => {
    throws(() => fromBase64Std('AAH7//5/Pj8'), (e: { code?: string }) => e.code === 'malformed_payload');
  });
});
