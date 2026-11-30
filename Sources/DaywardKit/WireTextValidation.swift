// WireTextValidation.swift
// DaywardKit
//
// THE ONE COPY of the character-class predicates every peer-supplied text
// field in this protocol is validated against (`Spec/SECURITY.md` §15.4).
//
// WHAT THIS FILE IS NOT. It is not a shared *validator*: it holds
// PREDICATES, not the check order. Every call site keeps its own
// emptiness/control ordering, because the order determines which reason
// string a given input gets and §9.8 pins those reasons as
// port-observable. `Lifecycle/ThreadMessage.swift` scans for control
// characters FIRST; `Negotiation/Negotiation.swift` and
// `ConnectValidation.validateSessionId` check emptiness FIRST. Both are
// deliberate, both are documented at their own call site, and
// `ports/go/validate.go`'s own comment says the same thing from the other
// side: *the shared thing is the SET, not the order.*

/// Character classes that peer-supplied text is screened for.
///
/// Internal on purpose: these are how this package keeps nine validators
/// telling the same story, not a vocabulary it offers callers. An
/// application that wants to screen its own strings should be calling the
/// message type's initializer, which is where the policy lives.
enum WireTextValidation {

    /// The ASCII control characters: `U+0000`–`U+001F` and `U+007F`.
    ///
    /// NOT "any C0 or C1 control." U+0085 NEXT LINE is a C1 control and is
    /// also a member of `Spec/MESSAGES.md` §9.8's 26-scalar trim set, and
    /// `Spec/vectors/wire_encoding.json`'s `reject_ask_next_line_only_text`
    /// pins an ask of one U+0085 as `thread_text_empty` — the EMPTINESS
    /// reason, reached only because this predicate does not fire on it.
    /// Widening to C1 flips that vector's reason string in every port that
    /// follows it. See §15.4's known-delta note.
    static func hasASCIIControl(_ value: String) -> Bool {
        value.unicodeScalars.contains { $0.isASCII && ($0.value < 0x20 || $0.value == 0x7F) }
    }

    /// The twelve scalars with `Bidi_Control=Yes`, and only those: U+061C
    /// ARABIC LETTER MARK; U+200E/U+200F LEFT-TO-RIGHT and RIGHT-TO-LEFT
    /// MARK; U+202A–U+202E EMBEDDING/OVERRIDE/POP; U+2066–U+2069
    /// ISOLATE/POP. Mirrors `ports/go/validate.go`'s `hasBidiControl`
    /// scalar set.
    ///
    /// WHY A NAMED UNICODE PROPERTY AND NOT A HAND-PICKED LIST. Every port
    /// has to reproduce this exactly. "The bidi controls" is a property a
    /// port can look up and re-derive; "some format characters" is a list a
    /// port copies wrong.
    ///
    /// DELIBERATELY NOT THE WHOLE `Cf` CATEGORY. `Cf` contains U+200D
    /// ZERO WIDTH JOINER, which carries every multi-person and
    /// skin-tone-modified emoji sequence, and U+200C ZERO WIDTH
    /// NON-JOINER, which carries ordinary Persian, Arabic and Indic text.
    /// Rejecting `Cf` wholesale refuses a legitimate "👩‍👩‍👧" or "بی‌نظیر"
    /// for no security value.
    ///
    /// DELIBERATELY NOT `Zl`/`Zp` (U+2028 LINE SEPARATOR, U+2029 PARAGRAPH
    /// SEPARATOR), even though they also have a layout effect.
    /// `Spec/vectors/wire_encoding.json`'s
    /// `accept_title_line_separator_not_escaped` pins a mid-string U+2028
    /// in a proposal title as ACCEPTED, every port conforms to it, and
    /// neither scalar reorders rendered text the way an override does.
    /// §15.4 says the same.
    static func hasBidiControl(_ value: String) -> Bool {
        value.unicodeScalars.contains { scalar in
            switch scalar.value {
            case 0x061C, 0x200E, 0x200F, 0x202A...0x202E, 0x2066...0x2069:
                return true
            default:
                return false
            }
        }
    }

    /// `hasASCIIControl(value) || hasBidiControl(value)` — the single
    /// screen every peer-supplied field in this package applies, spelled
    /// once so a site cannot pick up one half and miss the other.
    ///
    /// Both halves report through the SAME reason string at every call site
    /// (`invalid_display_name`, `invalid_pair_id`, `invalid_text`,
    /// `thread_text_control_character`, …). That is a decision, not an
    /// oversight: §9.8 pins the reason as a port-observable CLASS of
    /// rejection — "there is an invisible character in this text, remove
    /// it". A second reason string would force every port's reason table to
    /// change and would give a caller nothing it could act on differently.
    static func hasDisallowedControl(_ value: String) -> Bool {
        hasASCIIControl(value) || hasBidiControl(value)
    }
}
