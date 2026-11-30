package conformance

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	dayward "github.com/idttm/dayward/ports/go"
)

func reason(err error) string { return string(dayward.ReasonOf(err)) }

func init() {
	runners["did_key"] = runDIDKey
	runners["pair_id"] = runPairID
}

func runDIDKey(t *testing.T, _ *Set, c *Case) {
	did := c.Str(t, "did")
	pub, err := dayward.DecodeDIDKey(did)

	if c.Expected(t) == "reject" {
		checkReject(t, c, err, reason)
		return
	}
	checkAccept(t, c, err)

	want := c.B64(t, "public_key_b64")
	if !bytes.Equal(pub, want) {
		t.Fatalf("decoded key %x, want %x", pub, want)
	}
	// The encode direction too: a key that decodes must re-encode to the same
	// string, or one identity has two spellings and therefore two pairIds.
	got, err := dayward.EncodeDIDKey(want)
	if err != nil {
		t.Fatalf("encoding the same key failed: %v", err)
	}
	if got != did {
		t.Fatalf("re-encoded to %q, want %q", got, did)
	}
	if len(did) != dayward.DIDKeyLength {
		t.Fatalf("did length %d, spec pins %d", len(did), dayward.DIDKeyLength)
	}
}

func runPairID(t *testing.T, _ *Set, c *Case) {
	didA := c.Str(t, "did_a")
	didB := c.Str(t, "did_b")

	got, err := dayward.DerivePairIDChecked(didA, didB)
	if c.Expected(t) == "reject" {
		checkReject(t, c, err, reason)
		return
	}
	checkAccept(t, c, err)

	want := c.Str(t, "pair_id_hex")
	if got != want {
		t.Fatalf("pairId %q, want %q", got, want)
	}
	// The preimage the vector publishes must be the one this port hashes,
	// including the sorted-DID rule. Deriving in argument order rather than
	// sorted order puts the two devices in different mailboxes.
	sum := sha256.Sum256([]byte(c.Str(t, "preimage_utf8")))
	if hex.EncodeToString(sum[:]) != want {
		t.Fatalf("the vector's own preimage does not hash to its pair_id_hex")
	}
	if swapped := dayward.DerivePairID(didB, didA); swapped != want {
		t.Fatalf("derivation is not symmetric: %q vs %q", swapped, want)
	}
	if r := dayward.RedactPairID(got); len(r) > 12 || r == got {
		t.Fatalf("RedactPairID must truncate a bearer capability, got %q", r)
	}
}
