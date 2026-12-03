package dayward_test

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"

	dayward "github.com/idttm/dayward/ports/go"
)

// RFC 7748 section 6.1 shared secret, the Z of the PROTOCOL.md §8.9 known
// answer. Pinned here independently of Spec/vectors.
const (
	rfcShared             = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
	pairSecretKnownAnswer = "fd86a87dfdd41ea56e23380d9d6e65520a9902b77e38cb51a49067cb0864cfee"
)

var mailboxPairID = strings.Repeat("0123456789abcdef", 4)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func lp32(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = binary.BigEndian.AppendUint32(out, uint32(len(p)))
		out = append(out, p...)
	}
	return out
}

// TestPairSecretKnownAnswer is the §8.9 worked example: Z is the RFC 7748
// shared secret, ss the bytes 0x20..0x3f, the transcript a fixed string.
func TestPairSecretKnownAnswer(t *testing.T) {
	z := mustHex(t, rfcShared)
	ss := make([]byte, 32)
	for i := range ss {
		ss[i] = byte(0x20 + i)
	}
	transcript := []byte("dayward-test-transcript")
	ps, err := dayward.DerivePairSecret(z, ss, mailboxPairID, transcript)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(ps.Bytes()); got != pairSecretKnownAnswer {
		t.Fatalf("PairSecret %s, want %s", got, pairSecretKnownAnswer)
	}
	// The same derivation written out from the spec text with crypto/hkdf.
	th := sha256.Sum256(transcript)
	info := lp32([]byte("dayward/pair-secret/v2"), []byte(mailboxPairID), th[:])
	want, err := hkdf.Key(sha256.New, append(append([]byte{}, z...), ss...), []byte("dayward-v2"), string(info), 32)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ps.Bytes(), want) {
		t.Fatalf("PairSecret differs from the spec text")
	}
	// Every input is bound: changing any of them changes the secret.
	derive := func(z, ss []byte, pairID string, tr []byte) []byte {
		p, err := dayward.DerivePairSecret(z, ss, pairID, tr)
		if err != nil {
			t.Fatal(err)
		}
		return p.Bytes()
	}
	flip := func(b []byte) []byte { c := append([]byte{}, b...); c[0] ^= 1; return c }
	for name, got := range map[string][]byte{
		"z":          derive(flip(z), ss, mailboxPairID, transcript),
		"ss":         derive(z, flip(ss), mailboxPairID, transcript),
		"pairId":     derive(z, ss, strings.Repeat("f", 64), transcript),
		"transcript": derive(z, ss, mailboxPairID, flip(transcript)),
	} {
		if bytes.Equal(got, ps.Bytes()) {
			t.Fatalf("%s is not bound into the PairSecret", name)
		}
	}
}

func TestPairSecretRefusals(t *testing.T) {
	z, ss := mustHex(t, rfcShared), make([]byte, 32)
	ss[0] = 1
	if _, err := dayward.DerivePairSecret(make([]byte, 32), ss, mailboxPairID, nil); dayward.ReasonOf(err) != dayward.ReasonDegenerateAgreementKey {
		t.Fatalf("all-zero Z: %v", err)
	}
	if _, err := dayward.DerivePairSecret(z, ss[:31], mailboxPairID, nil); err == nil {
		t.Fatalf("short ss accepted")
	}
	if _, err := dayward.NewPairSecret(make([]byte, 32)); dayward.ReasonOf(err) != dayward.ReasonDegeneratePairSecret {
		t.Fatalf("zero PairSecret: %v", err)
	}
	for _, n := range []int{0, 31, 33} {
		if _, err := dayward.NewPairSecret(bytes.Repeat([]byte{7}, n)); dayward.ReasonOf(err) != dayward.ReasonInvalidPairSecretLength {
			t.Fatalf("length %d: %v", n, err)
		}
	}
}

func TestMailboxAddressV2FromSpecText(t *testing.T) {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i)
	}
	got, err := dayward.MailboxAddressFromPairSecret(raw, mailboxPairID)
	if err != nil {
		t.Fatal(err)
	}
	want, err := hkdf.Key(sha256.New, raw, []byte("dayward-v2"), "dayward/mailbox-address/v2|"+mailboxPairID, 32)
	if err != nil {
		t.Fatal(err)
	}
	if got != hex.EncodeToString(want) {
		t.Fatalf("mailbox %s, want %x", got, want)
	}
	ps, _ := dayward.NewPairSecret(raw)
	envKey, err := ps.EnvelopeKey(mailboxPairID)
	if err != nil {
		t.Fatal(err)
	}
	if got == mailboxPairID || got == hex.EncodeToString(envKey) {
		t.Fatalf("mailbox equals the pairId or the envelope key")
	}
}

func TestMailboxAddressRefusals(t *testing.T) {
	raw := bytes.Repeat([]byte{9}, 32)
	bad := []string{"", strings.ToUpper(mailboxPairID), mailboxPairID[:63], mailboxPairID + "0",
		mailboxPairID + "\n", mailboxPairID[:63] + "g", "dayward/mailbox-address/v2|" + mailboxPairID}
	for _, pairID := range bad {
		// pairId is checked before the secret: even a zero secret reports it.
		if _, err := dayward.MailboxAddressFromPairSecret(make([]byte, 32), pairID); dayward.ReasonOf(err) != dayward.ReasonInvalidPairID {
			t.Fatalf("pairId %q: got %v, want invalid_pair_id", pairID, err)
		}
		if _, err := dayward.MailboxAddressFromPairSecret(raw, pairID); dayward.ReasonOf(err) != dayward.ReasonInvalidPairID {
			t.Fatalf("pairId %q: got %v, want invalid_pair_id", pairID, err)
		}
	}
	if _, err := dayward.MailboxAddressFromPairSecret(make([]byte, 32), mailboxPairID); dayward.ReasonOf(err) != dayward.ReasonDegeneratePairSecret {
		t.Fatalf("zero secret: %v", err)
	}
	if _, err := dayward.MailboxAddressFromPairSecret(raw[:16], mailboxPairID); dayward.ReasonOf(err) != dayward.ReasonInvalidPairSecretLength {
		t.Fatalf("short secret: %v", err)
	}
}
