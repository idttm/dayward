package conformance

import (
	"encoding/json"
	"testing"

	dayward "github.com/idttm/dayward/ports/go"
)

func init() { runners["timestamps"] = runTimestamps }

// runTimestamps runs one case of timestamps.json — the PROTOCOL.md §6.1 rule 7
// receive grammar — through both public entry points: ParseTime on the decoded
// string, and json.Unmarshal into a Time from the JSON string literal (the path
// every wire decoder takes). The two must agree.
func runTimestamps(t *testing.T, _ *Set, c *Case) {
	input := c.Str(t, "input")
	parsed, err := dayward.ParseTime(input)
	literal, _ := json.Marshal(input)
	var viaJSON dayward.Time
	jsonErr := json.Unmarshal(literal, &viaJSON)
	if c.Expected(t) == "reject" {
		checkReject(t, c, err, reason)
		if jsonErr == nil {
			t.Fatalf("case %q: the JSON path accepted what ParseTime refused", c.Name)
		}
		return
	}
	checkAccept(t, c, err)
	checkAccept(t, c, jsonErr)
	want := c.Int(t, "epoch_seconds")
	if parsed.Unix() != want || viaJSON.Unix() != want {
		t.Fatalf("case %q: got %d / %d, vector says %d", c.Name, parsed.Unix(), viaJSON.Unix(), want)
	}
}
