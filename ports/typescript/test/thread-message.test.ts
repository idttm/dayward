import { deepStrictEqual, strictEqual, throws } from 'node:assert/strict';
import { describe, it } from 'node:test';

import {
  ASK_TEXT_MAX_SCALARS,
  Instant,
  TELL_TEXT_MAX_SCALARS,
  THREAD_EXPIRES_AT_RANGE,
  canonicalize,
  decodeBody,
  decodeProtocolMessage,
  encodeBody,
  encodeProtocolMessage,
  makeAsk,
  makeTell,
} from '../src/index.ts';

/**
 * The `ask`/`tell` thread bodies (MESSAGES.md §9.8) — the traps the ten committed vectors
 * cannot reach, because a vector can only pin one input at a time.
 *
 * Everything here is about the three properties a reasonable port gets subtly wrong: the
 * NORMATIVE ORDER of the three `text` checks, the ASYMMETRIC caps, and the fact that
 * `expires_at` is range-checked against a fixed window rather than against a clock.
 */

const code = (c: string) => (e: { code?: string }) => e.code === c;

const header = (extra: Record<string, string> = {}): Record<string, string> => ({
  context_id: 'ctx-1',
  message_id: 'm-1',
  protocol_version: '0.1',
  sent_at: '2026-08-02T12:34:56Z',
  ...extra,
});

const message = (bodyType: string, body: unknown, extraHeader?: Record<string, string>): string =>
  JSON.stringify({
    body,
    body_type: bodyType,
    header: header(extraHeader),
    intent: 'thread.message.v1',
  });

describe('ask/tell — the order of the three text checks is normative', () => {
  it('reports a control character BEFORE emptiness, the reverse of proposal.title', () => {
    // "\t\n" fails check 1 and check 2 both, and each has its own port-facing reason string.
    // §9.8 settles it: control-character first, over the UNTRIMMED value. A port that checks
    // emptiness first says `thread_text_empty` here and diverges on a one-line input.
    throws(() => makeAsk({ text: '\t\n' }), code('thread_text_control_character'));
    throws(() => makeTell({ text: '\t\n' }), code('thread_text_control_character'));
  });

  it('still reports emptiness for whitespace that holds no control character', () => {
    // The ordering rule does not mean "control character wins always" — U+0020 is not one.
    throws(() => makeAsk({ text: '   ' }), code('thread_text_empty'));
    throws(() => makeAsk({ text: '' }), code('thread_text_empty'));
  });

  it('reports the control character before the cap, too', () => {
    throws(() => makeAsk({ text: `\u0007${'a'.repeat(ASK_TEXT_MAX_SCALARS)}` }), code('thread_text_control_character'));
  });

  it('rejects DEL (0x7F), not only the C0 block below 0x20', () => {
    throws(() => makeAsk({ text: 'before\u007fafter' }), code('thread_text_control_character'));
  });

  it('leaves U+0085 and U+2028 alone — neither is an ASCII control NOR a bidi control', () => {
    // Check 1 is the ASCII controls plus the twelve Bidi_Control scalars (SECURITY.md §15.4).
    // These are the two near-misses that mark its boundary.
    //
    // U+0085 NEXT LINE is a C1 control and IS in the trim set, so it is deliberately not in
    // check 1 (`reject_ask_next_line_only_text` pins a lone U+0085 as `thread_text_empty`);
    // here it sits between content, so it is simply accepted. U+2028 LINE SEPARATOR is Zl,
    // which §15.4 does not include (`accept_title_line_separator_not_escaped`).
    strictEqual(makeAsk({ text: 'a\u0085b' }).text, 'a\u0085b');
    strictEqual(makeAsk({ text: 'a\u2028b' }).text, 'a\u2028b');
  });

  it('refuses all twelve Bidi_Control scalars, in ask and in tell (SECURITY.md \u00a715.4)', () => {
    // Transcribed by hand from the Unicode property, deliberately NOT imported from
    // `src/internal/validate.ts`: a test that reads the implementation's own list can only
    // ever prove the list equals itself. The vectors pin three of the twelve
    // (`reject_ask_right_to_left_override_in_text`, `reject_ask_directional_isolate_only_text`,
    // `reject_tell_arabic_letter_mark_in_text`); this pins the SET, in both bodies.
    const BIDI = [
      0x061c, 0x200e, 0x200f, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069,
    ];
    strictEqual(BIDI.length, 12);
    for (const cp of BIDI) {
      const ch = String.fromCodePoint(cp);
      throws(() => makeAsk({ text: `before${ch}after` }), code('thread_text_control_character'));
      throws(() => makeTell({ text: `before${ch}after` }), code('thread_text_control_character'));
      // Alone, too \u2014 and the reason is the CONTROL one, never `thread_text_empty`, because
      // none of the twelve is in the trim set and check 1 runs before the emptiness check.
      // That is exactly what `reject_ask_directional_isolate_only_text` exists to catch.
      throws(() => makeAsk({ text: ch }), code('thread_text_control_character'));
    }
  });

  it('does not widen to Cf: ZWJ emoji sequences and ZWNJ Persian are CONTENT', () => {
    // The line the \u00a715.4 refusals must not cross. U+200D and U+200C are Cf exactly like the
    // twelve, and \u00a715.4's original SHOULD said "reject Cf" \u2014 which would refuse every
    // multi-person emoji and every correctly-spelled Persian/Arabic/Indic word.
    // `accept_display_name_zero_width_joiner_emoji_sequence` and
    // `accept_display_name_zero_width_non_joiner_persian` pin the display_name half; this is
    // the ask/tell half. Over-rejection drops good traffic, which is the worse direction.
    const zwj = '\u{1f469}\u200d\u{1f469}\u200d\u{1f467}';
    const zwnj = '\u0628\u06cc\u200c\u0646\u0638\u06cc\u0631';
    strictEqual(makeAsk({ text: zwj }).text, zwj);
    strictEqual(makeTell({ text: zwnj }).text, zwnj);
  });
});

/**
 * THE TRIM SET (§9.8) — 26 scalars, enumerated by the spec because naming it was not enough.
 *
 * `String.prototype.trim()` is wrong here in THREE directions at once, which is why this port
 * needed the most repair of the three and why the block below is exhaustive rather than
 * example-driven. Swept over U+0000..U+10FFFF, the built-in trims 25 scalars: it MISSES
 * `U+0085` and `U+200B`, and it STRIPS `U+FEFF`, which is not in the set. That last one is the
 * dangerous direction — it makes the port REFUSE text the reference ACCEPTS, dropping real
 * traffic rather than admitting junk. `\s` in a JavaScript regex makes the same two `U+FEFF` /
 * `U+200B` errors.
 */
describe('ask/tell — the 26-scalar trim set, which is no language built-in', () => {
  // Transcribed from MESSAGES.md §9.8's enumeration. Deliberately NOT imported from
  // `src/internal/validate.ts`: a test that reads the implementation's own list can only ever
  // prove the list equals itself.
  const TRIM_SET = [
    0x0009, 0x000a, 0x000b, 0x000c, 0x000d, 0x0020, 0x0085, 0x00a0, 0x1680,
    0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008,
    0x2009, 0x200a, 0x200b, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000,
  ];

  it('trims U+200B, which Unicode REMOVED from White_Space in 4.0.1', () => {
    // The one scalar separating this set from `White_Space=Yes`, and the reason "just use the
    // Unicode property" is not a restatement of §9.8 but a silent 25-scalar behaviour change.
    // It belongs to the shared text check, so BOTH bodies must refuse it — a port that
    // patched only `ask.text` passes one committed vector and fails the other.
    throws(() => makeAsk({ text: '\u200b\u200b\u200b' }), code('thread_text_empty'));
    throws(() => makeTell({ text: '\u200b\u200b\u200b' }), code('thread_text_empty'));
  });

  it('trims U+0085 NEXT LINE and calls it EMPTY, not a control character', () => {
    // U+0085 is above U+007F, so check 1 (`< 0x20 || == 0x7F`) does not touch it and it
    // reaches check 2. A port implementing check 1 as "any C0 OR C1 control" reports the
    // wrong reason string here. `String.prototype.trim()` misses it outright and ACCEPTS.
    throws(() => makeAsk({ text: '\u0085' }), code('thread_text_empty'));
  });

  it('treats U+FEFF as CONTENT — the direction that drops good traffic when wrong', () => {
    // `.trim()` strips U+FEFF and would REFUSE a message the protocol accepts.
    // Of the four ways to be wrong about a trim set this is the only one that loses data.
    strictEqual(makeAsk({ text: '\ufeff' }).text, '\ufeff');
    strictEqual(makeTell({ text: '\ufeff' }).text, '\ufeff');
  });

  it('treats every other look-alike as content too', () => {
    // §9.8 names these explicitly. The set is a pinned finite list whose job is to make two
    // implementations agree — NOT an attempt to enumerate everything that renders as blank,
    // which has no principled closure.
    for (const cp of [0x180e, 0x200c, 0x200d, 0x2060, 0x2800, 0x3164]) {
      const text = String.fromCodePoint(cp);
      strictEqual(makeAsk({ text }).text, text);
    }
  });

  it('is VALIDATION-ONLY: the untrimmed value is what gets stored, encoded and signed', () => {
    // The obvious wrong fix for a trim-set divergence is to normalise `text` to its trimmed
    // form. That produces different signed bytes for the identical logical input and breaks
    // every downstream signature, silently. Both U+200Bs must survive into the canonical JSON
    // as raw UTF-8.
    const text = '\u200bhi\u200b';
    strictEqual(makeAsk({ text }).text, text);
    strictEqual(canonicalize(encodeBody(decodeBody('ask', { text }))), `{"text":"${text}"}`);
    strictEqual(canonicalize(encodeBody(decodeBody('tell', { text }))), `{"text":"${text}"}`);
  });

  it('is EXACTLY these 26 scalars, swept over the whole of U+0000..U+10FFFF', () => {
    // Exhaustive. Driven through
    // the public `makeAsk` rather than the internal predicate, so it pins the check ORDER
    // across the whole range at the same time: the five C0 scalars that are in the trim set
    // still report as control characters, because check 1 runs first.
    //
    // CHECK 1 IS NOT ONLY THE ASCII CONTROLS — SECURITY.md §15.4 adds the
    // twelve Bidi_Control scalars, transcribed below from the Unicode property by hand and
    // NOT imported from the port. This sweep is what proves the two sets stayed DISJOINT:
    // `expectedEmpty` is still 21, because subtracting the check-1 set from the 26
    // removes the five C0 scalars and no more. If check 1 caught a trim-set member — U+2028 and
    // U+2029 are the near-misses — that count would move and this test would fail with the
    // scalar named.
    const BIDI_CONTROLS = [
      0x061c, 0x200e, 0x200f, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069,
    ];
    const expectedControl = new Set([...Array(0x20).keys(), 0x7f, ...BIDI_CONTROLS]);
    strictEqual(expectedControl.size, 33 + 12);
    const expectedEmpty = new Set(TRIM_SET.filter((cp) => !expectedControl.has(cp)));
    strictEqual(expectedEmpty.size, 21);

    const control = new Set<number>();
    const empty = new Set<number>();
    for (let cp = 0; cp <= 0x10ffff; cp++) {
      try {
        makeAsk({ text: String.fromCodePoint(cp) });
      } catch (e) {
        const c = (e as { code?: string }).code;
        if (c === 'thread_text_control_character') control.add(cp);
        else if (c === 'thread_text_empty') empty.add(cp);
        else throw e;
      }
    }
    const show = (s: Set<number>) =>
      [...s].map((cp) => `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`).join(' ');
    const diff = (got: Set<number>, want: Set<number>) => ({
      extra: show(new Set([...got].filter((cp) => !want.has(cp)))),
      missing: show(new Set([...want].filter((cp) => !got.has(cp)))),
    });
    deepStrictEqual(diff(empty, expectedEmpty), { extra: '', missing: '' });
    deepStrictEqual(diff(control, expectedControl), { extra: '', missing: '' });
  });
});

describe('ask/tell — the caps are asymmetric and counted in Unicode scalars', () => {
  it('caps ask at 2000 and tell at 4000, inclusive', () => {
    strictEqual(ASK_TEXT_MAX_SCALARS, 2000);
    strictEqual(TELL_TEXT_MAX_SCALARS, 4000);
    strictEqual(makeAsk({ text: 'a'.repeat(2000) }).text.length, 2000);
    throws(() => makeAsk({ text: 'a'.repeat(2001) }), code('thread_text_too_long'));
    strictEqual(makeTell({ text: 'a'.repeat(4000) }).text.length, 4000);
    throws(() => makeTell({ text: 'a'.repeat(4001) }), code('thread_text_too_long'));
  });

  it('refuses as an ask exactly what it accepts as a tell', () => {
    // The pair of over-cap vectors exists so that a port with ONE shared cap passes exactly
    // one of them. This is that property stated directly.
    const text = 'a'.repeat(3000);
    throws(() => makeAsk({ text }), code('thread_text_too_long'));
    strictEqual(makeTell({ text }).text, text);
  });

  it('counts SCALARS, not UTF-16 code units — the trap JavaScript sets specifically', () => {
    // 2000 non-BMP emoji are 2000 scalars and 4000 UTF-16 units. `text.length` says 4000 and
    // would reject a legitimate ask; `for...of` says 2000 and accepts it. The all-ASCII
    // over-cap vectors agree with both readings, so only this test separates them.
    const emoji = '\u{1f600}'.repeat(2000);
    strictEqual(emoji.length, 4000);
    strictEqual(makeAsk({ text: emoji }).text, emoji);
    throws(() => makeAsk({ text: '\u{1f600}'.repeat(2001) }), code('thread_text_too_long'));
  });
});

describe('ask.expires_at — a plausibility check, never a freshness check', () => {
  it('accepts both ends of the window, inclusive', () => {
    const { minEpochSeconds, maxEpochSeconds } = THREAD_EXPIRES_AT_RANGE;
    strictEqual(Instant.fromEpochSeconds(minEpochSeconds).toISOString(), '2026-01-01T00:00:00Z');
    strictEqual(Instant.fromEpochSeconds(maxEpochSeconds).toISOString(), '2100-01-01T00:00:00Z');
    makeAsk({ text: 'q', expiresAt: Instant.fromEpochSeconds(minEpochSeconds) });
    makeAsk({ text: 'q', expiresAt: Instant.fromEpochSeconds(maxEpochSeconds) });
  });

  it('refuses one second outside either end', () => {
    throws(
      () => makeAsk({ text: 'q', expiresAt: Instant.fromEpochSeconds(THREAD_EXPIRES_AT_RANGE.minEpochSeconds - 1) }),
      code('thread_expires_at_out_of_range'),
    );
    throws(
      () => makeAsk({ text: 'q', expiresAt: Instant.fromEpochSeconds(THREAD_EXPIRES_AT_RANGE.maxEpochSeconds + 1) }),
      code('thread_expires_at_out_of_range'),
    );
  });

  it('ACCEPTS an expiry that has already passed — the ask is expired, not invalid', () => {
    // The whole distinction §9.8 draws. A port that consults a clock here rejects perfectly
    // good late messages; what an expired ask means is the application's judgment.
    const past = Instant.parse('2026-01-02T00:00:00Z');
    strictEqual(makeAsk({ text: 'q', expiresAt: past }).expiresAt?.epochSeconds, past.epochSeconds);
  });

  it('floors a fractional expiry to the whole second on the DECODE path', () => {
    const body = decodeBody('ask', { text: 'q', expires_at: '2026-08-02T15:34:56.500+02:00' });
    strictEqual(canonicalize(encodeBody(body)), '{"expires_at":"2026-08-02T13:34:56Z","text":"q"}');
  });

  it('validates text BEFORE the expiry, so a doubly-wrong ask gets one answer', () => {
    throws(
      () => makeAsk({ text: '', expiresAt: Instant.fromEpochSeconds(0) }),
      code('thread_text_empty'),
    );
  });

  it('reads an explicit null as absent and writes omission — byte-identical either way', () => {
    const omitted = canonicalize(encodeBody(decodeBody('ask', { text: 'q' })));
    const nulled = canonicalize(encodeBody(decodeBody('ask', { text: 'q', expires_at: null })));
    strictEqual(nulled, omitted);
    strictEqual(omitted, '{"text":"q"}');
  });
});

describe('one intent carries both bodies, and neither body carries an id', () => {
  it('round-trips an ask and a tell under the SAME intent', () => {
    for (const [bodyType, body] of [
      ['ask', { text: 'Still on for 7?' }],
      ['tell', { text: 'Yes, table for two at seven.' }],
    ] as const) {
      const m = decodeProtocolMessage(message(bodyType, body));
      strictEqual(m.intent, 'thread.message.v1');
      strictEqual(m.body.bodyType, bodyType);
    }
  });

  it('decodes a body with no intent in hand at all — routing is on body_type alone', () => {
    // `decodeBody` takes no intent parameter, deliberately: a port that keys its body decoder
    // off `intent` cannot decode `thread.message.v1` at all, because one intent names two
    // bodies here. This is that independence, made unfakeable.
    strictEqual(decodeBody('ask', { text: 'q' }).bodyType, 'ask');
    strictEqual(decodeBody('tell', { text: 'a' }).bodyType, 'tell');
  });

  it('never echoes a body-level identity claim, however insistently one is supplied', () => {
    // §9.8: no `kind`, no `ask_id`, no `thread_id`, and a conformant implementation MUST NOT
    // add one. An unknown member is ignored on the way in and absent on the way out — the
    // deliberate opposite of `unpair_notice`, whose `kind` IS read and IS enforced.
    const body = decodeBody('ask', { ask_id: 'a-1', kind: 'rdv-ask-v1', text: 'q', thread_id: 't-1' });
    strictEqual(canonicalize(encodeBody(body)), '{"text":"q"}');
  });

  it('carries `causation_id` on a tell that answers, and omits it on one that does not', () => {
    // The body is byte-identical in the two cases; only the header differs. That is why the
    // fact lives in the header.
    const answer = decodeProtocolMessage(message('tell', { text: 'Yes.' }, { causation_id: 'm-ask-1' }));
    const unsolicited = decodeProtocolMessage(message('tell', { text: 'Yes.' }));
    strictEqual(answer.header.causationId, 'm-ask-1');
    strictEqual(unsolicited.header.causationId, undefined);
    strictEqual(
      canonicalize(encodeBody(answer.body)),
      canonicalize(encodeBody(unsolicited.body)),
    );
    strictEqual(canonicalize(encodeProtocolMessage(unsolicited)).includes('causation_id'), false);
  });

  it('still refuses an unrecognised intent, and refuses it before the body is looked at', () => {
    throws(
      () => decodeProtocolMessage(JSON.stringify({
        body: { text: 'q' },
        body_type: 'ask',
        header: header(),
        intent: 'thread.message.v2',
      })),
      code('unknown_intent'),
    );
  });

  it('requires `text`: a body without it is not an ask at all', () => {
    throws(() => decodeBody('ask', { expires_at: '2026-08-02T12:00:00Z' }), code('malformed_payload'));
    throws(() => decodeBody('tell', {}), code('malformed_payload'));
  });
});
