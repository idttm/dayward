import { fail } from '../errors.ts';
import type { DaywardErrorCode } from '../errors.ts';
import { scalarCount, utf8ByteLength } from './bytes.ts';

/**
 * THE TRIM SET — the 26 Unicode scalars, and no others, that every "non-empty after
 * trimming" check in this protocol strips from both ends of a value
 * ([MESSAGES.md §9.8](../../../../Spec/MESSAGES.md), [PROTOCOL.md §8.2](../../../../Spec/PROTOCOL.md)).
 * Copied scalar by scalar from the spec's own enumeration, which is the only correct way to
 * obtain it.
 *
 * THIS IS NOT `String.prototype.trim()`, AND IT IS NOT UNICODE `White_Space=Yes`. Those are
 * three different sets and the reference is neither of the other two:
 *
 *   - `White_Space=Yes` is 25 scalars. `U+200B` ZERO WIDTH SPACE was REMOVED from the property
 *     in Unicode 4.0.1 and is not in it today; the reference's
 *     `CharacterSet.whitespacesAndNewlines` trims it anyway, so the set is `White_Space=Yes`
 *     PLUS `U+200B`. Any implementation reaching for a property lookup, for `\s`, or for a
 *     library that wraps one silently gets 25 and diverges on the scalar a human is most
 *     likely to paste in by accident.
 *   - `String.prototype.trim()` is wrong in BOTH directions, which is worse than being short:
 *     it misses `U+200B` and `U+0085`, and it strips `U+FEFF`, which is NOT in this set. The
 *     `U+FEFF` error is the dangerous one — it makes this port REFUSE text the reference
 *     ACCEPTS, i.e. drop real traffic rather than admit junk. `\s` in a JavaScript regex has
 *     the same `U+FEFF`/`U+200B` pair of errors and is equally unusable here.
 *
 * WHY THE LIST AND NOT A CHARACTER CLASS. The list is the single source of truth and the
 * predicate below is derived from it, so there is no second spelling of the set to drift out
 * of step with the first. A hand-written character class such as
 * `/[\u2000-\u200A]/u` reads compactly and hides exactly the kind of off-by-one range
 * edit that this entire divergence was: the range has to end at `\u200B`, one past where
 * `White_Space` stops, and a class typed from memory ends at `\u200A` and looks right.
 *
 * WIRE CONTRACT: PINNED. Changing this set changes which peer messages are accepted.
 */
export const TRIM_SET: ReadonlySet<number> = new Set([
  0x0009, // CHARACTER TABULATION
  0x000a, // LINE FEED
  0x000b, // LINE TABULATION
  0x000c, // FORM FEED
  0x000d, // CARRIAGE RETURN
  0x0020, // SPACE
  0x0085, // NEXT LINE (NEL)
  0x00a0, // NO-BREAK SPACE
  0x1680, // OGHAM SPACE MARK
  0x2000, // EN QUAD
  0x2001, // EM QUAD
  0x2002, // EN SPACE
  0x2003, // EM SPACE
  0x2004, // THREE-PER-EM SPACE
  0x2005, // FOUR-PER-EM SPACE
  0x2006, // SIX-PER-EM SPACE
  0x2007, // FIGURE SPACE
  0x2008, // PUNCTUATION SPACE
  0x2009, // THIN SPACE
  0x200a, // HAIR SPACE
  0x200b, // ZERO WIDTH SPACE — in this set, NOT in `White_Space=Yes`
  0x2028, // LINE SEPARATOR
  0x2029, // PARAGRAPH SEPARATOR
  0x202f, // NARROW NO-BREAK SPACE
  0x205f, // MEDIUM MATHEMATICAL SPACE
  0x3000, // IDEOGRAPHIC SPACE
]);

/**
 * Whether `value` is empty once every leading and trailing scalar drawn from `TRIM_SET` is
 * removed — which, since trimming only ever removes from the ends, is exactly "every scalar
 * in `value` is in the set". Iterates code points via `for...of`, never UTF-16 units, so a
 * lone surrogate counts as the one non-set scalar it is.
 *
 * WHY THERE IS NO `trim()` FUNCTION HERE TO GO WITH IT. The trim is a VALIDATION-ONLY step:
 * `text`, `display_name` and `title` are stored, encoded and SIGNED exactly as received, and
 * normalising any of them to a trimmed form produces different signed bytes for the identical
 * logical input and silently breaks every downstream signature
 * (`accept_ask_trim_is_validation_only_untrimmed_text_is_signed` is the vector that catches
 * it). Exposing a trimmer would be handing a caller the one thing it must never do, so this
 * module answers the only question the protocol actually asks.
 */
export function isEmptyAfterTrim(value: string): boolean {
  for (const ch of value) {
    if (!TRIM_SET.has(ch.codePointAt(0) as number)) return false;
  }
  return true;
}

/**
 * "No ASCII control character" means scalar < 0x20 or scalar == 0x7F, checked over Unicode
 * scalars rather than UTF-16 units. The distinction is not academic: a lone surrogate in a
 * JavaScript string is neither, and iterating by index would see two units where the protocol
 * counts one scalar.
 *
 * NOT "any C0 or C1 control", and the difference is pinned by a vector. `U+0085` NEXT LINE is a
 * C1 control AND a member of `TRIM_SET` above, and `reject_ask_next_line_only_text` pins an ask
 * of one `U+0085` as `thread_text_empty` — the EMPTINESS reason, reached only because this
 * predicate does not fire on it. Widening to C1 flips that vector's reason string.
 * SECURITY.md §15.4 records it as a deliberate known delta.
 *
 * This predicate is HALF the screen. `hasDisallowedControl` below is what call sites use.
 */
export function hasControlCharacter(s: string): boolean {
  for (const ch of s) {
    const code = ch.codePointAt(0) as number;
    if (code < 0x20 || code === 0x7f) return true;
  }
  return false;
}

/**
 * The twelve scalars with the Unicode property `Bidi_Control=Yes`, and only those:
 * `U+061C` ARABIC LETTER MARK; `U+200E`/`U+200F` LEFT-TO-RIGHT and RIGHT-TO-LEFT MARK;
 * `U+202A`–`U+202E` EMBEDDING/OVERRIDE/POP; `U+2066`–`U+2069` ISOLATE/POP.
 *
 * SECURITY.md §15.4: `U+202E` RIGHT-TO-LEFT OVERRIDE reorders the application's OWN trusted
 * sentence on the one screen whose job is to state what a human is authorising —
 * "«name» wants to connect with you." with `display_name` interpolated into it.
 *
 * WHY A NAMED UNICODE PROPERTY AND NOT A HAND-PICKED LIST. Every implementation reproduces this
 * exactly. "The bidi controls" is a property a port can look up and re-derive; "some format
 * characters" is a list a port copies wrong, and the vectors say which members it drops:
 * `reject_connect_request_display_name_directional_isolate` (the isolates arrived in Unicode
 * 6.3, after the RLO became famous) and `reject_tell_arabic_letter_mark_in_text` (`U+061C`,
 * which a source grepped for `202E` does not turn up).
 *
 * DELIBERATELY NOT THE WHOLE `Cf` CATEGORY. `Cf` contains `U+200D` ZERO WIDTH JOINER, which
 * carries every multi-person and skin-tone-modified emoji sequence, and `U+200C` ZERO WIDTH
 * NON-JOINER, which carries ordinary Persian, Arabic and Indic text.
 * `accept_display_name_zero_width_joiner_emoji_sequence` and
 * `accept_display_name_zero_width_non_joiner_persian` pin both as ACCEPTED. Over-rejection
 * drops a legitimate name, which is the more dangerous direction.
 *
 * DELIBERATELY NOT `Zl`/`Zp` (`U+2028` LINE SEPARATOR, `U+2029` PARAGRAPH SEPARATOR), even
 * though they are invisible too.
 * `accept_title_line_separator_not_escaped` pins a mid-string `U+2028` in a proposal title as
 * ACCEPTED, and neither scalar reorders rendered text the way an override does. Note both ARE
 * in `TRIM_SET` above; the two sets are otherwise disjoint, which is why adding this screen
 * moved no input between the emptiness and control reasons.
 *
 * WIRE CONTRACT: PINNED. Changing this set changes which peer messages are accepted.
 */
export const BIDI_CONTROLS: ReadonlySet<number> = new Set([
  0x061c, // ARABIC LETTER MARK
  0x200e, // LEFT-TO-RIGHT MARK
  0x200f, // RIGHT-TO-LEFT MARK
  0x202a, // LEFT-TO-RIGHT EMBEDDING
  0x202b, // RIGHT-TO-LEFT EMBEDDING
  0x202c, // POP DIRECTIONAL FORMATTING
  0x202d, // LEFT-TO-RIGHT OVERRIDE
  0x202e, // RIGHT-TO-LEFT OVERRIDE
  0x2066, // LEFT-TO-RIGHT ISOLATE
  0x2067, // RIGHT-TO-LEFT ISOLATE
  0x2068, // FIRST STRONG ISOLATE
  0x2069, // POP DIRECTIONAL ISOLATE
]);

/** Whether `s` contains any member of `BIDI_CONTROLS`. Iterates scalars, never UTF-16 units. */
export function hasBidiControl(s: string): boolean {
  for (const ch of s) {
    if (BIDI_CONTROLS.has(ch.codePointAt(0) as number)) return true;
  }
  return false;
}

/**
 * `hasControlCharacter(s) || hasBidiControl(s)` — the single screen every peer-supplied text
 * field in this port applies, spelled once so a call site cannot pick up one half and miss the
 * other. There are three call sites (`checkedText`, `checkedThreadText`, and `pair_id` in
 * `envelope.ts`).
 *
 * BOTH HALVES REPORT THROUGH THE SAME REASON STRING at every call site. MESSAGES.md §9.8 pins
 * the reason as a CLASS of rejection — "there is an invisible character in this text, remove it".
 *
 * WHAT IS SHARED IS THE SET, NOT THE ORDER: `checkedText` runs emptiness first and this second,
 * `checkedThreadText` the other way round. See `checkedThreadText`'s doc for why.
 */
export function hasDisallowedControl(s: string): boolean {
  return hasControlCharacter(s) || hasBidiControl(s);
}

/**
 * The shape shared by `display_name`, `session_id`, `title`, `location` and `note`:
 * optionally non-empty after trimming, never containing a control character in the
 * UNTRIMMED value, and capped in Unicode scalars — inclusive (PROTOCOL.md §8.2,
 * MESSAGES.md §10.2).
 *
 * The emptiness check uses `TRIM_SET`, the SAME 26 scalars `checkedThreadText` uses:
 * PROTOCOL.md §8.2 pins one set for every "non-empty after trimming" field in the protocol.
 * Nothing about these fields' set differs; only the check ORDER does, and that difference is
 * explained on `checkedThreadText`.
 *
 * THE CHARACTER SCREEN IS `hasDisallowedControl`, NOT `hasControlCharacter`, and this function
 * is where SECURITY.md §15.4 reaches `display_name` — the one peer-supplied string the protocol
 * asks an application to interpolate into the application's OWN consent sentence. It also
 * reaches `session_id`, which nothing renders: a bidi control in an opaque handle has no
 * legitimate reading at all, and a rule enforced at some fields is the rule that gets forgotten
 * at the rest.
 *
 * `BIDI_CONTROLS` and `TRIM_SET` are disjoint, so the order of the two checks never depends on
 * which set a scalar is in.
 */
export function checkedText(
  value: string,
  opts: {
    readonly maxScalars?: number;
    /** A cap in UTF-8 BYTES instead (`display_name`, wire 0.2, PROTOCOL.md §8.2). */
    readonly maxUtf8Bytes?: number;
    readonly requireNonEmpty: boolean;
    readonly code: DaywardErrorCode;
  },
): string {
  if (opts.requireNonEmpty && isEmptyAfterTrim(value)) fail(opts.code, 'empty after trimming');
  if (hasDisallowedControl(value)) fail(opts.code, 'contains a control or bidi character');
  if (opts.maxScalars !== undefined && scalarCount(value) > opts.maxScalars) {
    fail(opts.code, `over ${opts.maxScalars} Unicode scalars`);
  }
  if (opts.maxUtf8Bytes !== undefined && utf8ByteLength(value) > opts.maxUtf8Bytes) {
    fail(opts.code, `over ${opts.maxUtf8Bytes} UTF-8 bytes`);
  }
  return value;
}

/**
 * `display_name` is capped at 256 UTF-8 BYTES since wire 0.2 (PROTOCOL.md §8.2), not 256 scalars:
 * 256 four-byte scalars pushed the accept link past its 1536-byte ceiling.
 */
export const MAX_DISPLAY_NAME_UTF8_BYTES = 256;

/**
 * Receiver side: every `display_name` (connect legs 1–2, the one-scan invite and deposit). Any
 * failure is `invalid_display_name` (§8.11): empty after the trim, a control or `Bidi_Control`
 * scalar, or more than 256 UTF-8 bytes (inclusive cap).
 */
export function checkedDisplayName(value: string): string {
  return checkedText(value, { maxUtf8Bytes: MAX_DISPLAY_NAME_UTF8_BYTES, requireNonEmpty: true, code: 'invalid_display_name' });
}

const GRAPHEMES = new Intl.Segmenter(undefined, { granularity: 'grapheme' });

/**
 * Sender side (§8.2): a sender never refuses a long name a person typed, it sends the longest
 * prefix of whole extended grapheme clusters (UAX #29, `Intl.Segmenter`) that fits in 256 UTF-8
 * bytes, so no emoji sequence, flag or letter-with-marks is cut in half. The result is a byte
 * prefix of the original; the other checks still run on it when the message is built.
 */
export function truncatedDisplayName(value: string, maxUtf8Bytes: number = MAX_DISPLAY_NAME_UTF8_BYTES): string {
  if (utf8ByteLength(value) <= maxUtf8Bytes) return value;
  let bytes = 0;
  let end = 0;
  for (const { segment, index } of GRAPHEMES.segment(value)) {
    const size = utf8ByteLength(segment);
    if (bytes + size > maxUtf8Bytes) break;
    bytes += size;
    end = index + segment.length;
  }
  return value.slice(0, end);
}

/**
 * The free-form `text` shared by the `ask` and `tell` bodies (MESSAGES.md §9.8) — the same
 * three checks `checkedText` above runs, IN THE OPPOSITE ORDER AND WITH THREE DISTINCT
 * REASON STRINGS.
 *
 * The order is normative, and the difference from `checkedText` is deliberate rather than an
 * inconsistency anyone should tidy up. `"\t\n"` fails the control-character check and the
 * emptiness check both, and each failure has its own port-facing reason string that
 * `wire_encoding.json` pins — so one input must produce exactly one answer in every
 * implementation. §9.8 settles it as control-character first, over the UNTRIMMED value, then
 * emptiness after trimming, then the scalar cap. `checkedText`'s fields (`title`, `note`,
 * `display_name`) resolve the same ambiguity the other way and no vector pins a reason for
 * any of them, which is why that order can stay as it is.
 *
 * The cap is the caller's: `ask` is 2000 scalars and `tell` is 4000, and the two MUST NOT be
 * collapsed to one number (§9.8 — a question is a question, an answer can carry what the
 * question asked for).
 *
 * EMPTINESS IS DECIDED BY `TRIM_SET`, NEVER BY `String.prototype.trim()`. §9.8 enumerates the
 * set precisely because the built-in is wrong here in three directions at once; see
 * `TRIM_SET`'s own doc. Two consequences that read as bugs until you know the set:
 * `U+0085` NEXT LINE is above `U+007F` and is not a bidi control, so check 1 does NOT catch it
 * and a text of nothing but `U+0085` is `thread_text_empty`; and `U+FEFF` is CONTENT, so a
 * text of nothing but `U+FEFF` is ACCEPTED and reaches the cap check unrefused.
 *
 * CHECK 1 IS `hasDisallowedControl` — ASCII controls AND SECURITY.md §15.4's twelve bidi
 * controls — AND THE PLACEMENT IS THE POINT. It is not a fourth check appended after emptiness.
 * `reject_ask_directional_isolate_only_text` is a text of one `U+2069` and nothing else: it is
 * not in `TRIM_SET`, so it does NOT trim to empty, and because the bidi screen joined check 1
 * the answer is `thread_text_control_character` rather than `thread_text_empty`. A port that
 * bolted the rule on as a fourth check reaches the same verdict with the wrong reason, and that
 * vector is what catches it. §9.8's one-input-one-answer guarantee stays trivially intact for
 * the same reason.
 *
 * A bidi refusal reports `thread_text_control_character`, the same string the BEL case gets.
 */
export function checkedThreadText(value: string, maxScalars: number, field: string): string {
  if (hasDisallowedControl(value)) {
    fail('thread_text_control_character', `${field} contains a control or bidi character`);
  }
  if (isEmptyAfterTrim(value)) fail('thread_text_empty', `${field} is empty after trimming`);
  if (scalarCount(value) > maxScalars) {
    fail('thread_text_too_long', `${field} is over ${maxScalars} Unicode scalars`);
  }
  return value;
}

/** 64 lowercase hex characters — `pair_id`, `request_hash`, `accept_hash` (§6.1 rule 11). */
export function checkedLowercaseSha256Hex(value: string, code: DaywardErrorCode): string {
  if (value.length !== 64 || !/^[0-9a-f]{64}$/.test(value)) fail(code, 'expected 64 lowercase hex characters');
  return value;
}
