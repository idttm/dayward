package dayward.internal

import dayward.DaywardError

val TRIM_SET: Set<Int> = setOf(
    0x0009, 0x000A, 0x000B, 0x000C, 0x000D,
    0x0020, 0x0085, 0x00A0, 0x1680,
    0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200A, 0x200B,
    0x2028, 0x2029, 0x202F, 0x205F, 0x3000
)

fun isEmptyAfterTrim(value: String): Boolean {
    for (cp in value.codePoints().toArray()) {
        if (cp !in TRIM_SET) return false
    }
    return true
}

/**
 * The ASCII controls: U+0000..U+001F and U+007F.
 *
 * NOT "any C0 or C1 control", and the difference is pinned. U+0085 NEXT LINE is a C1 control
 * AND a member of [TRIM_SET], and `wire_encoding.json`'s `reject_ask_next_line_only_text` pins
 * an ask of one U+0085 as `thread_text_empty` — the EMPTINESS reason, reached only because this
 * predicate does not fire on it. Widening to C1 flips that vector's reason string.
 *
 * HALF THE SCREEN. [hasDisallowedControl] is what call sites use.
 */
fun hasControlCharacter(s: String): Boolean {
    for (cp in s.codePoints().toArray()) {
        if (cp < 0x20 || cp == 0x7F) return true
    }
    return false
}

/**
 * The twelve scalars with the Unicode property `Bidi_Control=Yes`, and only those: U+061C
 * ARABIC LETTER MARK; U+200E/U+200F LEFT-TO-RIGHT and RIGHT-TO-LEFT MARK; U+202A..U+202E
 * EMBEDDING/OVERRIDE/POP; U+2066..U+2069 ISOLATE/POP. Mirrors
 * `WireTextValidation.hasBidiControl` in the Swift reference scalar for scalar.
 *
 * SECURITY.md §15.4, a MUST: U+202E RIGHT-TO-LEFT OVERRIDE reorders the application's OWN
 * trusted sentence on the one screen whose job is to state what a human is authorising. It
 * applies to EVERY peer-supplied text field, prose and identifiers alike — a bidi control in an
 * opaque handle such as `session_id` or `pair_id` has no legitimate reading at all, and a rule
 * enforced at some fields is the rule that gets forgotten at the rest.
 *
 * WHY A NAMED UNICODE PROPERTY AND NOT A HAND-PICKED LIST. Every implementation reproduces this
 * exactly. "The bidi controls" is a property a port can look up and re-derive; "some format
 * characters" is a list a port copies wrong, and the vectors name the members it drops:
 * `reject_connect_request_display_name_directional_isolate` (the isolates arrived in Unicode
 * 6.3, long after the RLO became famous) and `reject_tell_arabic_letter_mark_in_text` (U+061C,
 * which a source grepped for `202E` does not turn up).
 *
 * DELIBERATELY NOT THE WHOLE `Cf` CATEGORY. `Cf` contains U+200D ZERO WIDTH JOINER, which
 * carries every multi-person and skin-tone-modified emoji sequence, and U+200C ZERO WIDTH
 * NON-JOINER, which carries ordinary Persian, Arabic and Indic text — both pinned ACCEPTED by
 * `accept_display_name_zero_width_joiner_emoji_sequence` and
 * `accept_display_name_zero_width_non_joiner_persian`. Over-rejection drops a legitimate name,
 * which is the more dangerous direction.
 *
 * DELIBERATELY NOT `Zl`/`Zp` (U+2028, U+2029):
 * `accept_title_line_separator_not_escaped` pins a mid-string U+2028 in a proposal title as
 * ACCEPTED. Note both ARE in [TRIM_SET]; [TRIM_SET] and this set are disjoint.
 *
 * WIRE CONTRACT: PINNED.
 */
val BIDI_CONTROLS: Set<Int> = setOf(
    0x061C,                                 // ARABIC LETTER MARK
    0x200E, 0x200F,                         // LEFT-TO-RIGHT, RIGHT-TO-LEFT MARK
    0x202A, 0x202B,                         // LEFT-TO-RIGHT, RIGHT-TO-LEFT EMBEDDING
    0x202C,                                 // POP DIRECTIONAL FORMATTING
    0x202D, 0x202E,                         // LEFT-TO-RIGHT, RIGHT-TO-LEFT OVERRIDE
    0x2066, 0x2067,                         // LEFT-TO-RIGHT, RIGHT-TO-LEFT ISOLATE
    0x2068,                                 // FIRST STRONG ISOLATE
    0x2069                                  // POP DIRECTIONAL ISOLATE
)

/** Whether [s] carries any member of [BIDI_CONTROLS]. Iterates code points, never UTF-16 units. */
fun hasBidiControl(s: String): Boolean {
    for (cp in s.codePoints().toArray()) {
        if (cp in BIDI_CONTROLS) return true
    }
    return false
}

/**
 * `hasControlCharacter(s) || hasBidiControl(s)` — the single screen every peer-supplied text
 * field in this port applies, spelled once so a call site cannot pick up one half and miss the
 * other. The call sites are [checkedText], [checkedThreadText],
 * `KeyConfirmation.validateSessionId`, and `SealedEnvelope`'s `init` and `fromWire`.
 *
 * BOTH HALVES REPORT THROUGH THE SAME REASON STRING at every call site. MESSAGES.md §9.8 pins
 * the reason as a port-observable CLASS of rejection.
 *
 * WHAT IS SHARED IS THE SET, NOT THE ORDER: [checkedText] runs emptiness first and this second,
 * [checkedThreadText] the other way round. See [checkedThreadText] for why.
 */
fun hasDisallowedControl(s: String): Boolean = hasControlCharacter(s) || hasBidiControl(s)

/**
 * `display_name`, `session_id`, `title`, `location`, `note`: optionally non-empty after
 * trimming, never carrying a control or bidi character in the UNTRIMMED value, capped in
 * Unicode scalars.
 *
 * This is where SECURITY.md §15.4 reaches `display_name` — the one peer-supplied string the
 * protocol asks an application to interpolate into the application's OWN consent sentence.
 * [BIDI_CONTROLS] and [TRIM_SET] are disjoint, so the bidi half never competes with emptiness.
 */
/** The `display_name` cap: 256 UTF-8 BYTES, inclusive (wire 0.2, PROTOCOL.md §8.2). */
const val MAX_DISPLAY_NAME_UTF8_BYTES = 256

/**
 * A received `display_name` (connect legs 1 and 2, the one-scan initiator and responder names):
 * non-empty after the trim, no control or bidi character, and at most 256 UTF-8 BYTES — not
 * scalars, so a name of 4-byte characters cannot reach 1 KB. Every failure is `invalid_display_name`.
 */
fun checkedDisplayName(value: String): String {
    val code = "invalid_display_name"
    if (isEmptyAfterTrim(value)) throw DaywardError(code, "empty after trimming")
    if (hasDisallowedControl(value)) throw DaywardError(code, "contains a control or bidi character")
    if (utf8ByteLength(value) > MAX_DISPLAY_NAME_UTF8_BYTES) throw DaywardError(code, "over $MAX_DISPLAY_NAME_UTF8_BYTES UTF-8 bytes")
    return value
}

private val GRAPHEME_CLUSTER = Regex("\\X")

/**
 * What a SENDER puts on the wire for a name a person typed (PROTOCOL.md §8.2): the longest prefix
 * of whole extended grapheme clusters (UAX #29, `java.util.regex` `\X`) that fits in 256 UTF-8
 * bytes, so no emoji sequence, flag or letter-with-marks is cut in half. A name that fits is
 * returned unchanged. The other `display_name` checks still run on the result.
 */
fun truncatedDisplayName(name: String): String {
    if (utf8ByteLength(name) <= MAX_DISPLAY_NAME_UTF8_BYTES) return name
    var bytes = 0
    var end = 0
    for (cluster in GRAPHEME_CLUSTER.findAll(name)) {
        val size = utf8ByteLength(cluster.value)
        if (bytes + size > MAX_DISPLAY_NAME_UTF8_BYTES) break
        bytes += size
        end = cluster.range.last + 1
    }
    return name.substring(0, end)
}

fun checkedText(value: String, maxScalars: Int, requireNonEmpty: Boolean, code: String): String {
    if (requireNonEmpty && isEmptyAfterTrim(value)) throw DaywardError(code, "empty after trimming")
    if (hasDisallowedControl(value)) throw DaywardError(code, "contains a control or bidi character")
    if (scalarCount(value) > maxScalars) throw DaywardError(code, "over $maxScalars Unicode scalars")
    return value
}

/**
 * `ask.text` / `tell.text`: MESSAGES.md §9.8's three checks, in the order §9.8 makes normative —
 * control characters over the UNTRIMMED value, then emptiness after trimming, then the cap.
 * The reverse of [checkedText]'s, deliberately: `"\t\n"` fails checks 1 and 2 both and each has
 * its own vector-pinned reason string, so one input must produce one answer in every port.
 *
 * CHECK 1 IS [hasDisallowedControl] — ASCII controls AND §15.4's twelve bidi controls — AND THE
 * PLACEMENT IS THE POINT. It is not a fourth check appended after emptiness.
 * `reject_ask_directional_isolate_only_text` is a text of one U+2069 and nothing else: it is not
 * in [TRIM_SET], so it does NOT trim to empty, and because the bidi screen joined check 1 the
 * answer is `thread_text_control_character` rather than `thread_text_empty`. A port that bolted
 * the rule on as a fourth check reaches the same verdict with the wrong reason, and that vector
 * is what catches it.
 */
fun checkedThreadText(value: String, maxScalars: Int, field: String): String {
    if (hasDisallowedControl(value)) throw DaywardError("thread_text_control_character", "$field contains a control or bidi character")
    if (isEmptyAfterTrim(value)) throw DaywardError("thread_text_empty", "$field is empty after trimming")
    if (scalarCount(value) > maxScalars) throw DaywardError("thread_text_too_long", "$field is over $maxScalars Unicode scalars")
    return value
}

fun checkedLowercaseSha256Hex(value: String, code: String): String {
    if (!value.matches(Regex("^[0-9a-f]{64}$"))) throw DaywardError(code, "expected 64 lowercase hex characters")
    return value
}
