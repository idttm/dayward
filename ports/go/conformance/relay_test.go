package conformance

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/idttm/dayward/ports/go/relay"
)

func init() { runners["relay_http"] = runRelayHTTP }

func relayReason(err error) string { return string(relay.CodeOf(err)) }

// caseValue resolves a preflight case's input, expanding the value_repeat form
// the size-boundary cases use.
func caseValue(t *testing.T, c *Case) string {
	t.Helper()
	if v, ok := c.OptStr("value"); ok {
		return v
	}
	raw, ok := c.raw["value_repeat"]
	if !ok {
		t.Fatalf("case %q has neither value nor value_repeat", c.Name)
	}
	var r struct {
		Unit  string `json:"unit"`
		Count int    `json:"count"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatalf("case %q: bad value_repeat: %v", c.Name, err)
	}
	return strings.Repeat(r.Unit, r.Count)
}

func runRelayHTTP(t *testing.T, _ *Set, c *Case) {
	switch c.Str(t, "kind") {
	case "append_request_encode":
		got, err := relay.MarshalAppendRequest(relay.AppendRequest{
			Body:      c.Str(t, "body"),
			MessageID: c.Str(t, "message_id"),
		})
		checkAccept(t, c, err)
		if want := c.Str(t, "json_utf8"); string(got) != want {
			t.Fatalf("append body\n got: %s\nwant: %s", got, want)
		}

	case "append_response_decode":
		var out relay.AppendResponse
		err := json.Unmarshal([]byte(c.Str(t, "json_utf8")), &out)
		checkAccept(t, c, err)
		if want := c.Int(t, "expected_seq"); out.Seq != want {
			t.Fatalf("seq %d, want %d", out.Seq, want)
		}
		if want := c.Bool("expected_duplicate"); out.Duplicate != want {
			t.Fatalf("duplicate %v, want %v", out.Duplicate, want)
		}

	case "cursor":
		var page relay.ListResponse
		if err := json.Unmarshal([]byte(c.Str(t, "json_utf8")), &page); err != nil {
			t.Fatalf("list page did not decode: %v", err)
		}
		next, ok := relay.NextCursor(page, c.Int(t, "current_cursor"))
		want, wantOK := c.OptInt("expected_next_cursor")
		if ok != wantOK {
			t.Fatalf("NextCursor ok=%v, want %v (an empty page means hold the cursor, never jump to latest)", ok, wantOK)
		}
		if ok && next != want {
			t.Fatalf("next cursor %d, want %d", next, want)
		}
		if !ok && !relay.GapAhead(page, c.Int(t, "current_cursor")) && page.Latest > c.Int(t, "current_cursor") {
			t.Fatalf("an empty page with latest ahead of the cursor must report a gap")
		}

	case "error_mapping":
		var body []byte
		if s, ok := c.OptStr("body_json_utf8"); ok {
			body = []byte(s)
		}
		header := ""
		if n, ok := c.OptInt("retry_after_seconds"); ok {
			header = strconv.FormatInt(n, 10)
		}
		got := relay.Classify(int(c.Int(t, "status_code")), body, header)
		if want := c.Str(t, "expected_case"); string(got.Code) != want {
			t.Fatalf("classified as %q, want %q", got.Code, want)
		}
		if want, ok := c.OptInt("expected_retry_after_seconds"); ok {
			if int64(got.RetryAfter) != want {
				t.Fatalf("retry-after %d, want %d", got.RetryAfter, want)
			}
		}
		if want, ok := c.OptInt("expected_undecodable_status"); ok {
			if int64(got.Status) != want {
				t.Fatalf("undecodable status %d, want %d", got.Status, want)
			}
		}

	case "preflight":
		value := caseValue(t, c)
		var err error
		switch f := c.Str(t, "field"); f {
		case "pair_id":
			err = relay.PreflightPairID(value)
		case "message_id":
			err = relay.PreflightMessageID(value)
		case "body":
			err = relay.PreflightBody(value)
		default:
			t.Fatalf("case %q: unknown preflight field %q", c.Name, f)
		}
		if c.Expected(t) == "reject" {
			checkReject(t, c, err, relayReason)
			return
		}
		checkAccept(t, c, err)

	default:
		t.Fatalf("case %q: unknown kind %q", c.Name, c.Str(t, "kind"))
	}
}

// TestRelayDocumentedEndpointsAreNotScored records, in the report itself, that
// relay_http's documented_endpoints block sits OUTSIDE `cases` on purpose: it is
// transcribed HTTP-surface reference material this package cannot execute, and
// scoring it would hand a port a free pass for content it never touched.
func TestRelayDocumentedEndpointsAreNotScored(t *testing.T) {
	sets := loadSets(t)
	for _, s := range sets {
		if s.Name != "relay_http" {
			continue
		}
		if _, ok := s.Top["documented_endpoints"]; !ok {
			t.Fatal("relay_http no longer publishes documented_endpoints")
		}
		t.Log("relay_http/documented_endpoints: reference material, not executable — not counted in the summary")
		return
	}
	t.Fatal("relay_http set not found")
}
