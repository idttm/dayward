// Package exactint reads a JSON number token as an exact int64.
package exactint

import (
	"strconv"
	"strings"
)

// Parse returns the integer a JSON number token denotes (PROTOCOL.md §6.1 rule
// 10): "1", "1.0" and "1e0" are all 1. It reports false for a token with a
// nonzero fractional part, for a value outside int64, and for anything that is
// not a JSON number.
//
// The arithmetic is on the decimal digits, so nothing is rounded, and the
// exponent is bounded before any zero is written, so a short token such as
// 1e600000000 costs nothing.
func Parse(token string) (int64, bool) {
	rest, negative := strings.CutPrefix(token, "-")

	mantissa, exponent := rest, ""
	hasExponent := false
	if i := strings.IndexAny(rest, "eE"); i >= 0 {
		mantissa, exponent, hasExponent = rest[:i], rest[i+1:], true
	}
	whole, fraction, hasPoint := strings.Cut(mantissa, ".")
	if !isDigits(whole) || (hasPoint && !isDigits(fraction)) {
		return 0, false
	}
	if len(whole) > 1 && whole[0] == '0' {
		return 0, false
	}
	if hasExponent {
		unsigned := exponent
		if unsigned != "" && (unsigned[0] == '+' || unsigned[0] == '-') {
			unsigned = unsigned[1:]
		}
		if !isDigits(unsigned) {
			return 0, false
		}
	}

	digits := strings.TrimLeft(whole+fraction, "0")
	if digits == "" {
		return 0, true
	}
	var shift int64
	if hasExponent {
		n, err := strconv.ParseInt(exponent, 10, 64)
		if err != nil {
			// Beyond int64: far too large, or far too small to be an integer.
			return 0, false
		}
		shift = n
	}
	// No token is long enough for its digits to bring an exponent this large
	// back into range, and the bound keeps the sum below from overflowing.
	if shift > 1<<40 || shift < -(1<<40) {
		return 0, false
	}
	significant := strings.TrimRight(digits, "0")
	shift += int64(len(digits)-len(significant)) - int64(len(fraction))
	if shift < 0 || int64(len(significant))+shift > 19 {
		return 0, false
	}
	text := significant + strings.Repeat("0", int(shift))
	if negative {
		text = "-" + text
	}
	v, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
