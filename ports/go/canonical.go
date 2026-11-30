package dayward

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"time"
)

// CanonicalMarshaler is implemented by every value that crosses the Dayward
// protocol wire. The bytes it returns are the bytes that get signed, hashed and
// encrypted; a verifier must never re-serialize a received value in order to
// check a signature over it (PROTOCOL.md §6.3).
type CanonicalMarshaler interface {
	CanonicalJSON() ([]byte, error)
}

// obj and arr are the intermediate tree the canonical writer walks. Using a
// tree rather than struct tags is what makes "absent optionals are omitted,
// never null" a property of the code you can read, instead of a property of a
// reflection library's defaults.
type obj map[string]any

type arr []any

// canonicalBytes serializes a value tree per PROTOCOL.md §6.
//
// encoding/json cannot be used for this. It sorts map keys but emits struct
// fields in declaration order, it HTML-escapes < > and & by default, and it
// does not escape the forward slash. The canonical encoding escapes "/" as "\/"
// (legal but optional JSON) and does not touch < > &. Roughly one in 64 base64
// characters is a "/", so a port that emits a bare slash produces a different
// signature for a large fraction of all real messages.
func canonicalBytes(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := writeCanonical(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCanonical(buf *bytes.Buffer, v any) error {
	switch t := v.(type) {
	case nil:
		// An absent optional must be dropped by the value's own builder before
		// it reaches here. Reaching this branch is a bug in this package.
		return fmt.Errorf("dayward: nil reached the canonical writer; absent optionals must be omitted")
	case string:
		writeCanonicalString(buf, t)
	case bool:
		if t {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case int:
		buf.WriteString(strconv.FormatInt(int64(t), 10))
	case int64:
		buf.WriteString(strconv.FormatInt(t, 10))
	case Time:
		writeCanonicalString(buf, t.String())
	case []byte:
		// Every binary field on the Dayward protocol wire is STANDARD
		// base64 with "+", "/" and "=" padding — not base64url. base64url
		// without padding belongs to JWS segments and link fragments only.
		writeCanonicalString(buf, base64.StdEncoding.EncodeToString(t))
	case obj:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		// Byte-value ascending. Every key this protocol defines matches
		// [a-z_], and "_" is 0x5F which sorts before every lowercase letter.
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeCanonicalString(buf, k)
			buf.WriteByte(':')
			if err := writeCanonical(buf, t[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	case arr:
		// Array order is meaningful and is never sorted.
		buf.WriteByte('[')
		for i, e := range t {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, e); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	default:
		return fmt.Errorf("dayward: %T is not a canonical JSON value", v)
	}
	return nil
}

func writeCanonicalString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"':
			buf.WriteString(`\"`)
		case c == '\\':
			buf.WriteString(`\\`)
		case c == '/':
			// Optional in JSON, mandatory here: the signature is over these
			// bytes.
			buf.WriteString(`\/`)
		case c == '\b':
			buf.WriteString(`\b`)
		case c == '\f':
			buf.WriteString(`\f`)
		case c == '\n':
			buf.WriteString(`\n`)
		case c == '\r':
			buf.WriteString(`\r`)
		case c == '\t':
			buf.WriteString(`\t`)
		case c < 0x20:
			buf.WriteString(`\u00`)
			const hexDigits = "0123456789abcdef"
			buf.WriteByte(hexDigits[c>>4])
			buf.WriteByte(hexDigits[c&0x0F])
		default:
			// Multi-byte UTF-8 passes through unescaped, byte by byte.
			buf.WriteByte(c)
		}
	}
	buf.WriteByte('"')
}

// canonicalTimeLayout is the only spelling a conformant writer may produce.
const canonicalTimeLayout = "2006-01-02T15:04:05Z"

// Time is a protocol timestamp: UTC, whole seconds, always spelled with a "Z".
//
// The floor happens at construction AND at decode (PROTOCOL.md §6.1 rule 6).
// Without that, two values that encode identically would compare unequal in
// memory, which a signing layer cannot tolerate.
//
// Reading is the rule-7 grammar (see UnmarshalText): fractional seconds of 1-9
// digits and +-HH:MM offsets are accepted and normalised away; everything else,
// including a missing zone designator, is rejected.
type Time struct {
	sec int64
}

// NewTime floors t to the whole second.
func NewTime(t time.Time) Time { return Time{sec: t.Unix()} }

// Time returns the instant as a UTC time.Time.
func (t Time) Time() time.Time { return time.Unix(t.sec, 0).UTC() }

// Unix returns the instant as whole Unix seconds.
func (t Time) Unix() int64 { return t.sec }

// IsZero reports whether the value was never set.
func (t Time) IsZero() bool { return t.sec == 0 }

// String renders the canonical spelling.
func (t Time) String() string { return t.Time().Format(canonicalTimeLayout) }

// MarshalJSON writes the canonical spelling.
func (t Time) MarshalJSON() ([]byte, error) {
	var buf bytes.Buffer
	writeCanonicalString(&buf, t.String())
	return buf.Bytes(), nil
}

// UnmarshalJSON decodes a JSON string (escapes included, exactly as every other
// implementation's JSON layer does) and parses it with the rule-7 grammar.
func (t *Time) UnmarshalJSON(b []byte) error {
	if len(b) < 2 || b[0] != '"' {
		return fail(ReasonInvalidTimestamp, "timestamp must be a JSON string")
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fail(ReasonInvalidTimestamp, "timestamp must be a JSON string")
	}
	return t.UnmarshalText([]byte(s))
}

// Bounds of the representable range, as Unix seconds.
const (
	earliestEpochSecond = -62135596800 // 0001-01-01T00:00:00Z
	latestEpochSecond   = 253402300799 // 9999-12-31T23:59:59Z
	maxTimestampLength  = 35           // 19 + "." + 9 digits + "+HH:MM"
)

// UnmarshalText parses the ONE receive grammar every implementation shares
// (PROTOCOL.md §6.1 rule 7):
//
//	YYYY-MM-DDTHH:MM:SS(.f{1,9})?(Z|[+-]HH:MM)
//
// ASCII digits only, fully anchored, uppercase T and Z only. Year 0001-9999,
// month 01-12, a day that exists in that month, hour 00-23, minute 00-59,
// second 00-59 (no leap second), offset hours 00-23 and minutes 00-59, and the
// instant after the offset within 0001-01-01T00:00:00Z..9999-12-31T23:59:59Z.
// time.Parse(time.RFC3339) is not used: it accepts a lowercase t and z and
// fractions of any length, which the grammar refuses. The
// fraction is validated and dropped, never rounded. The rejected value is never
// echoed into the error. Pinned by Spec/vectors/timestamps.json.
func (t *Time) UnmarshalText(b []byte) error {
	sec, ok := parseTimestamp(b)
	if !ok {
		return fail(ReasonInvalidTimestamp, "not a protocol timestamp (PROTOCOL.md §6.1 rule 7)")
	}
	*t = Time{sec: sec}
	return nil
}

func parseTimestamp(b []byte) (int64, bool) {
	n := len(b)
	if n < 20 || n > maxTimestampLength {
		return 0, false
	}
	digit := func(i int) bool { return b[i] >= '0' && b[i] <= '9' }
	num := func(from, to int) (int, bool) {
		v := 0
		for i := from; i <= to; i++ {
			if !digit(i) {
				return 0, false
			}
			v = v*10 + int(b[i]-'0')
		}
		return v, true
	}
	if b[4] != '-' || b[7] != '-' || b[10] != 'T' || b[13] != ':' || b[16] != ':' {
		return 0, false
	}
	year, ok1 := num(0, 3)
	month, ok2 := num(5, 6)
	day, ok3 := num(8, 9)
	hour, ok4 := num(11, 12)
	minute, ok5 := num(14, 15)
	second, ok6 := num(17, 18)
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6) {
		return 0, false
	}
	i := 19
	if b[i] == '.' {
		j := i + 1
		for j < n && digit(j) {
			j++
		}
		if d := j - i - 1; d < 1 || d > 9 {
			return 0, false
		}
		i = j
	}
	if i >= n {
		return 0, false
	}
	offset := 0
	switch b[i] {
	case 'Z':
		if i+1 != n {
			return 0, false
		}
	case '+', '-':
		if i+6 != n || b[i+3] != ':' {
			return 0, false
		}
		oh, okh := num(i+1, i+2)
		om, okm := num(i+4, i+5)
		if !okh || !okm || oh > 23 || om > 59 {
			return 0, false
		}
		offset = oh*3600 + om*60
		if b[i] == '-' {
			offset = -offset
		}
	default:
		return 0, false
	}
	if year < 1 || year > 9999 || month < 1 || month > 12 || day < 1 || day > daysInMonth(year, month) ||
		hour > 23 || minute > 59 || second > 59 {
		return 0, false
	}
	sec := daysFromCivil(year, month, day)*86400 + int64(hour*3600+minute*60+second) - int64(offset)
	if sec < earliestEpochSecond || sec > latestEpochSecond {
		return 0, false
	}
	return sec, true
}

func daysInMonth(year, month int) int {
	switch month {
	case 4, 6, 9, 11:
		return 30
	case 2:
		if (year%4 == 0 && year%100 != 0) || year%400 == 0 {
			return 29
		}
		return 28
	}
	return 31
}

// daysFromCivil counts days from 1970-01-01 to a proleptic Gregorian date
// (H. Hinnant's days_from_civil). year is 1..9999 here, so y >= 0.
func daysFromCivil(year, month, day int) int64 {
	y := int64(year)
	if month <= 2 {
		y--
	}
	era := y / 400
	yoe := y - era*400
	mp := int64(month + 9)
	if month > 2 {
		mp = int64(month - 3)
	}
	doy := (153*mp+2)/5 + int64(day) - 1
	doe := yoe*365 + yoe/4 - yoe/100 + doy
	return era*146097 + doe - 719468
}

// ParseTime parses a protocol timestamp from a string.
func ParseTime(s string) (Time, error) {
	var t Time
	err := t.UnmarshalText([]byte(s))
	return t, err
}
