package dayward

import "strings"

// trimCutset is the protocol's trim set: the 26 Unicode scalars MESSAGES.md
// §9.8 enumerates, and the ONLY scalars an emptiness-after-trimming check in
// this port may strip.
//
// THIS IS NOT strings.TrimSpace, AND IT IS NOT unicode.IsSpace. Both denote
// Unicode White_Space=Yes, which is 25 scalars: it is missing U+200B ZERO WIDTH
// SPACE, removed from White_Space in Unicode 4.0.1. One scalar of divergence is
// enough to make two implementations disagree about whether a message exists at
// all: a text of nothing but zero-width spaces is EMPTY under §9.8 and a valid
// three-character question to a port that reached for its language's built-in
// trim. wire_encoding.json ships reject_ask_zero_width_space_only_text and
// reject_tell_zero_width_space_only_text to catch exactly that.
//
// DO NOT "SIMPLIFY" THIS TO A White_Space PROPERTY LOOKUP, in any of its
// spellings — unicode.IsSpace, unicode.White_Space, strings.TrimSpace,
// strings.TrimFunc(s, unicode.IsSpace). Every one of them silently yields 25
// scalars and looks correct while doing it. The set is a pinned, finite LIST
// copied from the spec, precisely because no property lookup expresses it.
//
// AND IT IS NOT "everything that renders blank" EITHER — the list is closed at
// both ends. U+FEFF ZERO WIDTH NO-BREAK SPACE is NOT in it, and neither are
// U+180E, U+200C, U+200D, U+2060, U+2800 and U+3164: a text of nothing but one
// of those is CONTENT and MUST be accepted — see
// accept_ask_zero_width_no_break_space_is_content. Adding U+FEFF here "for
// symmetry" would make this port REFUSE a message other implementations ACCEPT,
// which is the dangerous direction: it drops real peer traffic rather than
// merely admitting junk.
//
// Five of the 26 (U+0009, U+000A, U+000B, U+000C, U+000D) can never decide a verdict in ask/tell, because
// validateThreadText's control-character check runs first and owns them. They
// stay in the set anyway: the SAME set backs validateIdentifier (validate.go),
// whose emptiness check runs FIRST — and one trim set shared by both is the
// whole reason this constant exists instead of a cutset literal at each call
// site. U+0085 NEXT LINE is NOT one of the five: it is above U+007F, so it is
// not an ASCII control character, it survives check 1, and check 2 trims it
// (reject_ask_next_line_only_text).
//
// The 26, in the spec's own order:
//
//	U+0009 CHARACTER TABULATION     U+2004 THREE-PER-EM SPACE
//	U+000A LINE FEED                U+2005 FOUR-PER-EM SPACE
//	U+000B LINE TABULATION          U+2006 SIX-PER-EM SPACE
//	U+000C FORM FEED                U+2007 FIGURE SPACE
//	U+000D CARRIAGE RETURN          U+2008 PUNCTUATION SPACE
//	U+0020 SPACE                    U+2009 THIN SPACE
//	U+0085 NEXT LINE (NEL)          U+200A HAIR SPACE
//	U+00A0 NO-BREAK SPACE           U+200B ZERO WIDTH SPACE
//	U+1680 OGHAM SPACE MARK         U+2028 LINE SEPARATOR
//	U+2000 EN QUAD                  U+2029 PARAGRAPH SEPARATOR
//	U+2001 EM QUAD                  U+202F NARROW NO-BREAK SPACE
//	U+2002 EN SPACE                 U+205F MEDIUM MATHEMATICAL SPACE
//	U+2003 EM SPACE                 U+3000 IDEOGRAPHIC SPACE
//
// Spelled with \u escapes and never with the literal characters: half of them
// are invisible, several are indistinguishable from a plain SPACE in every
// editor, and a reviewer has to be able to see the set by reading it.
// TestTrimSetIsExactlyTheTwentySixScalars (traps_test.go) enumerates
// U+0000–U+10FFFF against this literal, so a typo here is a failing test and
// not a silent behaviour change.
const trimCutset = "\u0009\u000a\u000b\u000c\u000d\u0020" + // U+0009 U+000A U+000B U+000C U+000D U+0020
	"\u0085\u00a0\u1680" + // U+0085 U+00A0 U+1680
	"\u2000\u2001\u2002\u2003\u2004\u2005" + // U+2000 U+2001 U+2002 U+2003 U+2004 U+2005
	"\u2006\u2007\u2008\u2009\u200a\u200b" + // U+2006 U+2007 U+2008 U+2009 U+200A U+200B
	"\u2028\u2029\u202f\u205f\u3000" // U+2028 U+2029 U+202F U+205F U+3000

// isBlankAfterTrim reports whether value is empty once every leading and
// trailing scalar drawn from trimCutset has been removed.
//
// THE TRIM IS A VALIDATION-ONLY STEP, and this signature is what enforces it:
// the function returns a bool and never a string, so no caller can store,
// encode or sign the trimmed form even by accident. The wire carries — and the
// signature covers, and the scalar cap is measured on — the ORIGINAL UNTRIMMED
// value. Normalising text to its trimmed form is the obvious wrong fix for a
// trim-set disagreement, and it yields different signed bytes for the identical
// logical input; accept_ask_trim_is_validation_only_untrimmed_text_is_signed is
// the vector that catches it.
//
// strings.Trim's cutset is a set of UTF-8-encoded code points, not a substring,
// so this is a scalar-wise trim in both directions — which is what §9.8's
// "every leading and trailing scalar" asks for.
func isBlankAfterTrim(value string) bool {
	return strings.Trim(value, trimCutset) == ""
}
