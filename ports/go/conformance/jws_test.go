package conformance

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	dayward "github.com/idttm/dayward/ports/go"
)

func init() { runners["jws"] = runJWS }

func runJWS(t *testing.T, _ *Set, c *Case) {
	name := c.Str(t, "purpose")
	purpose, ok := dayward.PurposeByName(name)
	if !ok {
		t.Fatalf("this port does not know purpose %q", name)
	}
	// The vector publishes the header it expects the purpose to pin. Check it
	// as bytes, so a port that got a literal wrong fails here rather than
	// mysteriously later.
	if want := c.Str(t, "protected_header_utf8"); string(purpose.ProtectedHeader()) != want {
		t.Fatalf("purpose %s pins %q, vector says %q", name, purpose.ProtectedHeader(), want)
	}

	key := dayward.CompositeVerifyingKey{
		Ed25519: ed25519.PublicKey(c.B64(t, "public_key_b64")),
		MLDSA65: c.B64(t, "pq_public_key_b64"),
	}
	compact := c.Str(t, "compact_jws")
	if alg, ok := c.OptStr("alg"); ok {
		if want := alg == dayward.CompositeAlgorithm; purpose.IsComposite() != want {
			t.Fatalf("purpose %s: composite=%v, vector alg %q", name, purpose.IsComposite(), alg)
		}
	}

	payload, err := dayward.VerifyJWS(compact, purpose, key)
	if c.Expected(t) == "reject" {
		checkReject(t, c, err, reason)
		return
	}
	checkAccept(t, c, err)
	if want, ok := c.OptStr("payload_b64"); ok {
		if got := c.B64(t, "payload_b64"); !bytes.Equal(payload, got) {
			t.Fatalf("payload %q, want %q", payload, want)
		}
	}
}
