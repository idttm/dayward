package dayward_test

import (
	"encoding/json"
	"strings"
	"testing"

	dayward "github.com/idttm/dayward/ports/go"
)

// TestTimestampJSONEscapesAreDecodedFirst pins that a timestamp is read from
// the DECODED JSON string, as every other implementation reads it: a \u0030
// escape is the digit 0, not six bytes the grammar refuses.
func TestTimestampJSONEscapesAreDecodedFirst(t *testing.T) {
	var v dayward.Time
	if err := json.Unmarshal([]byte(`"2\u003026-\u00308-02T12:34:56Z"`), &v); err != nil {
		t.Fatalf("an escaped digit must decode like the digit: %v", err)
	}
	if v.Unix() != 1785674096 {
		t.Fatalf("got %d", v.Unix())
	}
	if err := json.Unmarshal([]byte(`1785674096`), &v); dayward.ReasonOf(err) != dayward.ReasonInvalidTimestamp {
		t.Fatalf("a bare number is not a timestamp, got %v", err)
	}
}

// TestTimestampRefusalsNeverEchoTheValue covers what the shared vectors cannot:
// a 5,000-digit fraction, and an error that carries no peer bytes.
func TestTimestampRefusalsNeverEchoTheValue(t *testing.T) {
	huge := "2026-08-02T12:34:56." + strings.Repeat("1", 5000) + "Z"
	if _, err := dayward.ParseTime(huge); dayward.ReasonOf(err) != dayward.ReasonInvalidTimestamp {
		t.Fatalf("a 5,000-digit fraction must be refused, got %v", err)
	}
	_, err := dayward.ParseTime("2026-08-02T12:34:56+99:00")
	if err == nil || strings.Contains(err.Error(), "+99:00") {
		t.Fatalf("refusal must not echo the value: %v", err)
	}
}
