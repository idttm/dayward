package conformance

import (
	"testing"

	dayward "github.com/idttm/dayward/ports/go"
)

func init() { runners["wire_encoding"] = runWireEncoding }

// decodeAndReencode is the whole point of this set: read the hostile input,
// then write the canonical bytes back. A port that preserves input order, keeps
// fractional seconds, echoes unknown members, or emits a bare '/' produces
// different bytes here and therefore a different signature for every message.
func decodeAndReencode(typ string, input []byte) ([]byte, error) {
	switch typ {
	case "message_header":
		h, err := dayward.DecodeMessageHeader(input)
		if err != nil {
			return nil, err
		}
		return h.CanonicalJSON()
	case "protocol_message":
		m, err := dayward.DecodeProtocolMessage(input)
		if err != nil {
			return nil, err
		}
		return m.CanonicalJSON()
	case "sealed_envelope":
		e, err := dayward.DecodeSealedEnvelope(input)
		if err != nil {
			return nil, err
		}
		return e.CanonicalJSON()
	case "connect_request":
		r, err := dayward.DecodeConnectRequest(input)
		if err != nil {
			return nil, err
		}
		return r.CanonicalJSON()
	case "connect_accept":
		a, err := dayward.DecodeConnectAccept(input)
		if err != nil {
			return nil, err
		}
		return a.CanonicalJSON()
	}
	return nil, errUnknownVectorType(typ)
}

type errUnknownVectorType string

func (e errUnknownVectorType) Error() string { return "unknown vector type " + string(e) }

func runWireEncoding(t *testing.T, _ *Set, c *Case) {
	typ := c.Str(t, "type")
	input := []byte(c.Str(t, "input_json_utf8"))

	got, err := decodeAndReencode(typ, input)
	if c.Expected(t) == "reject" {
		checkReject(t, c, err, reason)
		return
	}
	checkAccept(t, c, err)
	want := c.Str(t, "canonical_json_utf8")
	if string(got) != want {
		t.Fatalf("canonical bytes differ\n got: %s\nwant: %s", got, want)
	}
	// Canonical output must be a fixed point: re-reading it yields the same
	// bytes again. Otherwise a signature made over a re-read value diverges.
	again, err := decodeAndReencode(typ, got)
	if err != nil {
		t.Fatalf("canonical output does not re-decode: %v", err)
	}
	if string(again) != want {
		t.Fatalf("canonical encoding is not idempotent:\n%s\n%s", again, want)
	}
}
