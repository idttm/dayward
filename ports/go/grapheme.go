package dayward

import (
	"unicode"
	"unicode/utf8"
)

// Extended grapheme cluster boundaries, for the sender's display_name
// truncation (PROTOCOL.md §8.2): a sender sends the longest prefix of whole
// extended grapheme clusters (Unicode UAX #29) that fits in 256 UTF-8 bytes, so
// no emoji sequence, flag or letter-with-marks is cut in half.
//
// The standard library has no UAX #29 segmenter and this module keeps
// golang.org/x/crypto as its only dependency, so the rules are written here
// from the general categories package unicode carries, plus the few code-point
// lists UAX #29 needs that it does not. The rules are CONSERVATIVE: where a
// property is not available they join rather than split (every Mn/Me/Mc
// extends the cluster; nothing breaks between a ZWJ and a symbol, or between an
// Indic virama and a letter). So every boundary reported here is a UAX #29
// boundary, and a cluster here is one or more whole UAX #29 clusters: a
// truncation may end earlier than a full segmenter's, never inside a cluster.

const graphemeZWJ = 0x200D

// GB9b Prepend: the Prepended_Concatenation_Mark scalars and the Indic prepends.
var graphemePrepend = map[rune]bool{
	0x0600: true, 0x0601: true, 0x0602: true, 0x0603: true, 0x0604: true, 0x0605: true,
	0x06DD: true, 0x070F: true, 0x0890: true, 0x0891: true, 0x08E2: true, 0x0D4E: true,
	0x110BD: true, 0x110CD: true, 0x111C2: true, 0x111C3: true, 0x1193F: true, 0x11941: true,
	0x11A3A: true, 0x11A84: true, 0x11A85: true, 0x11A86: true, 0x11A87: true, 0x11A88: true,
	0x11A89: true, 0x11D46: true, 0x11F02: true,
}

// GB9c InCB=Linker: the six viramas of Unicode 15.1.
var graphemeLinkers = map[rune]bool{
	0x094D: true, 0x09CD: true, 0x0ACD: true, 0x0B4D: true, 0x0C4D: true, 0x0D4D: true,
}

func graphemeExtend(r rune) bool {
	// Of the Cf scalars only ZWNJ and the emoji tag characters are Extend (ZWJ
	// is handled on its own); the other format characters are Control.
	// Also Extend: the emoji modifiers, the halfwidth katakana sound marks, and
	// (GB9a SpacingMark, not Mc) THAI / LAO SIGN SARA AM.
	return unicode.In(r, unicode.Mn, unicode.Me, unicode.Mc) ||
		r == 0x200C ||
		(r >= 0xE0020 && r <= 0xE007F) ||
		(r >= 0x1F3FB && r <= 0x1F3FF) ||
		r == 0xFF9E || r == 0xFF9F || r == 0x0E33 || r == 0x0EB3
}

func graphemeControl(r rune) bool {
	if unicode.In(r, unicode.Cc, unicode.Zl, unicode.Zp) {
		return true
	}
	return unicode.Is(unicode.Cf, r) && !graphemePrepend[r] && !graphemeExtend(r) && r != graphemeZWJ
}

func graphemeHangul(r rune) string {
	switch {
	case (r >= 0x1100 && r <= 0x115F) || (r >= 0xA960 && r <= 0xA97C):
		return "L"
	case (r >= 0x1160 && r <= 0x11A7) || (r >= 0xD7B0 && r <= 0xD7C6):
		return "V"
	case (r >= 0x11A8 && r <= 0x11FF) || (r >= 0xD7CB && r <= 0xD7FB):
		return "T"
	case r >= 0xAC00 && r <= 0xD7A3:
		if (r-0xAC00)%28 == 0 {
			return "LV"
		}
		return "LVT"
	}
	return ""
}

func regionalIndicator(r rune) bool { return r >= 0x1F1E6 && r <= 0x1F1FF }

// graphemeJoins reports whether there is NO boundary between prev and r.
func graphemeJoins(prev, r rune, riRun int, linkerPending bool) bool {
	if prev == '\r' && r == '\n' { // GB3
		return true
	}
	if graphemeControl(prev) || graphemeControl(r) { // GB4, GB5
		return false
	}
	switch hp, h := graphemeHangul(prev), graphemeHangul(r); { // GB6–GB8
	case hp == "L" && (h == "L" || h == "V" || h == "LV" || h == "LVT"):
		return true
	case (hp == "LV" || hp == "V") && (h == "V" || h == "T"):
		return true
	case (hp == "LVT" || hp == "T") && h == "T":
		return true
	}
	if graphemeExtend(r) || r == graphemeZWJ { // GB9, GB9a
		return true
	}
	if graphemePrepend[prev] { // GB9b
		return true
	}
	// GB9c, conservatively: any letter after a virama (InCB=Consonant spans
	// scripts: a Malayalam virama joins a Devanagari consonant).
	if linkerPending && unicode.IsLetter(r) {
		return true
	}
	// GB11, conservatively: after a ZWJ, anything Extended_Pictographic could be
	// (every such scalar below U+1F000 is a symbol or punctuation, or U+2139).
	if prev == graphemeZWJ && (unicode.IsSymbol(r) || unicode.IsPunct(r) || r >= 0x1F000 || r == 0x2139) {
		return true
	}
	if regionalIndicator(prev) && regionalIndicator(r) { // GB12, GB13
		return riRun%2 == 1
	}
	return false // GB999
}

// graphemeBoundaries returns the byte offsets where a cluster ends, in order;
// the last is len(s). Empty for an empty string.
func graphemeBoundaries(s string) []int {
	if s == "" {
		return nil
	}
	var out []int
	prev, size := utf8.DecodeRuneInString(s)
	riRun := 0
	if regionalIndicator(prev) {
		riRun = 1
	}
	linkerPending := graphemeLinkers[prev]
	for i := size; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		if !graphemeJoins(prev, r, riRun, linkerPending) {
			out = append(out, i)
			riRun = 0
			linkerPending = false
		}
		if regionalIndicator(r) {
			riRun++
		} else {
			riRun = 0
		}
		if graphemeLinkers[r] {
			linkerPending = true
		} else if !(graphemeExtend(r) || r == graphemeZWJ) {
			linkerPending = false
		}
		prev = r
		i += n
	}
	return append(out, len(s))
}

// TruncateDisplayName is the SENDER's side of the display_name cap
// (PROTOCOL.md §8.2): never refuse a long name a person typed; send the longest
// prefix of whole extended grapheme clusters that fits in 256 UTF-8 bytes. The
// result is a byte prefix of name; a name already within the cap is returned
// unchanged. MakeConnectRequest, MakeConnectAccept and the one-scan invite and
// deposit encoders apply it; receivers refuse a longer name as
// invalid_display_name.
func TruncateDisplayName(name string) string {
	if len(name) <= MaxDisplayNameUTF8Bytes {
		return name
	}
	end := 0
	for _, b := range graphemeBoundaries(name) {
		if b > MaxDisplayNameUTF8Bytes {
			break
		}
		end = b
	}
	return name[:end]
}
