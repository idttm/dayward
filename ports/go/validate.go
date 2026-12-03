package dayward

import "unicode/utf8"

// Scalar-count caps from PROTOCOL.md §8.2 and MESSAGES.md §10.2, §9.8.
// "Unicode scalars" means code points, which is what Go's runes are. All caps
// are inclusive.
const (
	// MaxDisplayNameUTF8Bytes caps display_name in UTF-8 BYTES, not scalars
	// (PROTOCOL.md §8.2, wire 0.2): receivers refuse a longer one as
	// invalid_display_name; senders truncate (TruncateDisplayName).
	MaxDisplayNameUTF8Bytes = 256
	MaxSessionIDScalars     = 256
	MaxTitleScalars         = 200
	MaxLocationScalars      = 500
	MaxNoteScalars          = 2000
	// MaxAskTextScalars and MaxTellTextScalars are MESSAGES.md §9.8's two
	// free-form text caps, and they are DELIBERATELY NOT THE SAME NUMBER: a
	// question is a question, an answer can legitimately carry the
	// information the question asked for. A port that collapses them to one
	// shared cap passes exactly one of wire_encoding.json's
	// reject_ask_text_over_cap / reject_tell_text_over_cap pair, which is why
	// both cases ship. Enforced by validateThreadText (threadmessage.go), not
	// by validateIdentifier: the ORDER of the three checks differs there, on
	// purpose.
	MaxAskTextScalars  = 2000
	MaxTellTextScalars = 4000
)

// hasASCIIControl reports whether s contains a character below 0x20 or 0x7F.
//
// NOT "any C0 or C1 control", and the difference is pinned. U+0085 NEXT LINE is
// a C1 control and is ALSO a member of MESSAGES.md §9.8's 26-scalar trim set,
// and wire_encoding.json's reject_ask_next_line_only_text pins an ask of one
// U+0085 as thread_text_empty — the EMPTINESS reason, reached only because this
// predicate does not fire on it. Widening to C1 flips that vector's reason
// string. SECURITY.md §15.4 records it as deliberate.
func hasASCIIControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7F {
			return true
		}
	}
	return false
}

// hasBidiControl reports whether s contains one of the twelve scalars with the
// Unicode property Bidi_Control=Yes, and only those:
//
//	U+061C ARABIC LETTER MARK
//	U+200E / U+200F  LEFT-TO-RIGHT and RIGHT-TO-LEFT MARK
//	U+202A…U+202E    EMBEDDING / OVERRIDE / POP
//	U+2066…U+2069    ISOLATE / POP
//
// It mirrors WireTextValidation.hasBidiControl in the Swift implementation
// (Sources/DaywardKit/WireTextValidation.swift) scalar for scalar.
//
// SECURITY.md §15.4: U+202E RIGHT-TO-LEFT OVERRIDE reorders the application's
// OWN trusted sentence on the one screen whose job is to state what is being
// authorised. §15.4 is a MUST and it applies to EVERY peer-supplied text field
// this port validates — prose AND identifiers. It is reached from
// hasDisallowedControl below, which is the only thing any validator here calls.
//
// WHY A NAMED UNICODE PROPERTY AND NOT A HAND-PICKED LIST. Every other
// language reproduces this exactly. "The bidi controls" is a property a port
// can look up and re-derive; "some format characters" is a list a port copies
// wrong — reject_connect_request_display_name_directional_isolate and
// reject_tell_arabic_letter_mark_in_text exist because the isolates (Unicode
// 6.3) and U+061C are the members a remembered list drops.
//
// DELIBERATELY NOT THE WHOLE Cf CATEGORY. Cf contains U+200D ZERO WIDTH JOINER,
// which carries every multi-person and skin-tone-modified emoji sequence, and
// U+200C ZERO WIDTH NON-JOINER, which carries ordinary Persian, Arabic and
// Indic text. accept_display_name_zero_width_joiner_emoji_sequence and
// accept_display_name_zero_width_non_joiner_persian pin both as ACCEPTED.
//
// DELIBERATELY NOT Zl/Zp (U+2028 LINE SEPARATOR, U+2029 PARAGRAPH SEPARATOR).
// accept_title_line_separator_not_escaped pins a mid-string U+2028 in a
// proposal title as ACCEPTED, and neither scalar reorders rendered text the way
// an override does.
func hasBidiControl(s string) bool {
	for _, r := range s {
		switch {
		case r == 0x061C, // ARABIC LETTER MARK
			r == 0x200E, r == 0x200F, // LEFT/RIGHT-TO-LEFT MARK
			r >= 0x202A && r <= 0x202E, // EMBEDDING / OVERRIDE / POP
			r >= 0x2066 && r <= 0x2069: // ISOLATE / POP
			return true
		}
	}
	return false
}

// hasDisallowedControl is hasASCIIControl || hasBidiControl — the single screen
// every peer-supplied text field in this port applies, spelled once so a call
// site cannot pick up one half and miss the other.
//
// BOTH HALVES REPORT THROUGH THE SAME REASON STRING at every call site
// (invalid_text, invalid_session_id, invalid_pair_id,
// thread_text_control_character). MESSAGES.md §9.8 pins the reason as a
// port-observable CLASS of rejection — "there is an invisible character in this
// text, remove it".
//
// WHAT IS SHARED IS THE SET, NOT THE ORDER. validateIdentifier below checks
// emptiness first and this predicate second; validateThreadText
// (threadmessage.go) runs them the other way round. Both are deliberate and
// documented at their own call site.
func hasDisallowedControl(s string) bool {
	return hasASCIIControl(s) || hasBidiControl(s)
}

// validateIdentifier applies the rule PROTOCOL.md §8.2 gives session_id,
// display_name and title: non-empty after trimming, no ASCII control character
// and no bidi control anywhere in the UNTRIMMED value, at most maxScalars code
// points. The header ids (context_id, message_id, causation_id) and proposal_id
// do not get it: MESSAGES.md §9.2 and §10.2 leave them unrestricted.
//
// THE BIDI HALF IS NOT DECORATION HERE. session_id and display_name reach this
// function (connect.go), and display_name is the one peer-supplied string the
// protocol asks an application to interpolate into the application's OWN
// sentence on the consent screen.
//
// A bidi control in an opaque identifier such as session_id or pair_id has no
// legitimate reading at all; the vectors screen it there too
// (reject_connect_request_session_id_right_to_left_override,
// reject_sealed_envelope_with_bidi_control_pair_id) because a rule enforced at
// eight of nine call sites is the rule that gets forgotten at the ninth.
//
// THE TRIM IS trimCutset (trimset.go), THE SAME 26-SCALAR SET
// validateThreadText uses — not strings.TrimSpace, which is 25 and is missing
// U+200B. MESSAGES.md §9.8 enumerates the set for ask/tell and PROTOCOL.md §8.2
// points display_name/session_id/title at that same enumeration, so ONE helper
// serves both validators here.
//
// NOTE THE ORDER — emptiness FIRST, then control characters — and note that
// validateThreadText (threadmessage.go) deliberately runs the same three
// checks the OTHER way round. Both are correct: this one's reason strings are
// not pinned by any vector, so "\t\n" reporting emptiness costs nothing,
// while §9.8 pins ask/tell's reason strings and therefore has to make one
// input produce exactly one answer in every port. Do not "unify" the two —
// the shared thing is the SET, not the order.
//
// None of hasBidiControl's twelve scalars is in trimCutset's 26, so the bidi
// scan cannot move an input from the emptiness reason to the control reason.
func validateIdentifier(value, field string, maxScalars int, r Reason) error {
	if isBlankAfterTrim(value) {
		return fail(r, field+" is empty after trimming")
	}
	if hasDisallowedControl(value) {
		return fail(r, field+" contains a control or bidi character")
	}
	if utf8.RuneCountInString(value) > maxScalars {
		return fail(r, field+" is over its scalar cap")
	}
	return nil
}

// validateDisplayName is the receiver's display_name rule (PROTOCOL.md §8.2):
// non-empty after the trim, no control or bidi character, at most 256 UTF-8
// BYTES. Every failure is invalid_display_name (§8.11), the byte cap included.
func validateDisplayName(value, field string) error {
	if isBlankAfterTrim(value) {
		return fail(ReasonInvalidDisplayName, field+" is empty after trimming")
	}
	if hasDisallowedControl(value) {
		return fail(ReasonInvalidDisplayName, field+" contains a control or bidi character")
	}
	if len(value) > MaxDisplayNameUTF8Bytes {
		return fail(ReasonInvalidDisplayName, field+" is over 256 UTF-8 bytes")
	}
	return nil
}

// validateDisplayText is validateIdentifier under ReasonInvalidText, for the
// human-facing prose fields (title, location, note).
func validateDisplayText(value, field string, maxScalars int) error {
	return validateIdentifier(value, field, maxScalars, ReasonInvalidText)
}

// validateOptionalText is validateDisplayText for a field that may be absent
// but, when present, may not be empty-after-trimming only if required is set.
func validateOptionalText(value *string, field string, maxScalars int) error {
	if value == nil {
		return nil
	}
	if hasDisallowedControl(*value) {
		return fail(ReasonInvalidText, field+" contains a control or bidi character")
	}
	if utf8.RuneCountInString(*value) > maxScalars {
		return fail(ReasonInvalidText, field+" is over its scalar cap")
	}
	return nil
}

// isLowercaseHex reports whether s is exactly n characters of 0-9a-f.
// Uppercase is rejected: PROTOCOL.md §6.1 rule 11 makes pair_id, request_hash
// and accept_hash lowercase-only on the wire.
func isLowercaseHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// isASCIIHex reports whether s is exactly n characters of 0-9a-fA-F. Strict
// ASCII only: a leading "+" and fullwidth digit forms are rejected, which a
// permissive integer parser would not do.
func isASCIIHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f', c >= 'A' && c <= 'F':
		default:
			return false
		}
	}
	return true
}

// validatePairIDField applies the SealedEnvelope rule (PROTOCOL.md §7.1):
// non-empty and free of ASCII control and bidi control characters. Note it is
// deliberately NOT required to be 64 hex at this layer, even though every real
// value is — which is precisely why the character screen has to be here:
// nothing else on this path would notice.
//
// A pair_id is a derived SHA-256 hex string that nothing renders to a human, so
// §15.4's reordering attack does not reach it
// (reject_sealed_envelope_with_bidi_control_pair_id says so in as many words).
// The rule is here because a bidi control in an opaque identifier has no
// legitimate reading at all.
func validatePairIDField(pairID string) error {
	if pairID == "" {
		return fail(ReasonInvalidPairID, "pair_id is empty")
	}
	if hasDisallowedControl(pairID) {
		return fail(ReasonInvalidPairID, "pair_id contains a control or bidi character")
	}
	return nil
}
