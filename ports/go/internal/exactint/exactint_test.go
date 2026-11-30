package exactint

import (
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	accept := map[string]int64{
		"0": 0, "-0": 0, "0.0": 0, "0e600000000": 0, "0e99999999999999999999": 0,
		"1": 1, "1.0": 1, "1e0": 1, "1E0": 1, "1e+0": 1, "-1.00": -1,
		"10e-1": 1, "0.1e1": 1, "1.5e1": 15, "1200e-2": 12, "100": 100,

		"9007199254740991":     9007199254740991,
		"9223372036854775807":  9223372036854775807,
		"-9223372036854775808": -9223372036854775808,
	}
	for token, want := range accept {
		if got, ok := Parse(token); !ok || got != want {
			t.Errorf("Parse(%q) = %d, %v; want %d", token, got, ok, want)
		}
	}
	if got, ok := Parse("1" + strings.Repeat("0", 40) + "e-40"); !ok || got != 1 {
		t.Errorf("a large mantissa with a matching negative exponent is 1, got %d, %v", got, ok)
	}
	reject := []string{
		"", "-", "+1", "01", "1.", ".5", "1e", "1e+", "0x1", "1_0", "Infinity", "NaN", `"1"`, "null", "true", "1 ",
		"1.5", "-0.5", "1e-1", "15e-1",
		"1." + strings.Repeat("0", 100) + "1",
		"9223372036854775808", "-9223372036854775809", "1e19",
		"1e600000000", "-1e600000000", "1e-600000000",
		"1e99999999999999999999", "1e-99999999999999999999",
	}
	for _, token := range reject {
		if got, ok := Parse(token); ok {
			t.Errorf("Parse(%q) = %d, want a refusal", token, got)
		}
	}
}
