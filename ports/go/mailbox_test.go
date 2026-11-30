package dayward_test

import (
	"encoding/hex"
	"strings"
	"testing"

	dayward "github.com/idttm/dayward/ports/go"
)

// RFC 7748 section 6.1 test keys. The known answer is pinned here independently
// of Spec/vectors/mailbox_address.json.
const (
	rfcAlicePrivate = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
	rfcBobPrivate   = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"
	rfcShared       = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
	mailboxAnswer   = "f9210a2fb18315868350c6f8ee555e30e8253908b368ed472b36a12a49dda7f7"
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

func TestMailboxAddressRFC7748KnownAnswerFromBothSides(t *testing.T) {
	alice, bob := mustHex(t, rfcAlicePrivate), mustHex(t, rfcBobPrivate)
	alicePublic, err := dayward.AgreementPublicKey(alice)
	if err != nil {
		t.Fatal(err)
	}
	bobPublic, err := dayward.AgreementPublicKey(bob)
	if err != nil {
		t.Fatal(err)
	}
	for _, got := range []func() (string, error){
		func() (string, error) { return dayward.MailboxAddress(alice, bobPublic, mailboxPairID) },
		func() (string, error) { return dayward.MailboxAddress(bob, alicePublic, mailboxPairID) },
		func() (string, error) { return dayward.MailboxAddressFromSharedSecret(mustHex(t, rfcShared), mailboxPairID) },
	} {
		address, err := got()
		if err != nil || address != mailboxAnswer {
			t.Fatalf("got %q, %v; want %s", address, err, mailboxAnswer)
		}
	}
}

func TestMailboxAddressIsSymmetricAndNeverThePairIDOrEnvelopeKey(t *testing.T) {
	for i := 0; i < 16; i++ {
		a, err := dayward.NewPairIdentity()
		if err != nil {
			t.Fatal(err)
		}
		b, err := dayward.NewPairIdentity()
		if err != nil {
			t.Fatal(err)
		}
		pairID := dayward.DerivePairID(a.DID, b.DID)
		x, err := dayward.MailboxAddress(a.AgreementPrivateKey, b.AgreementPublicKey, pairID)
		if err != nil {
			t.Fatal(err)
		}
		y, err := dayward.MailboxAddress(b.AgreementPrivateKey, a.AgreementPublicKey, pairID)
		if err != nil {
			t.Fatal(err)
		}
		key, err := dayward.MessageKey(a.AgreementPrivateKey, b.AgreementPublicKey, pairID)
		if err != nil {
			t.Fatal(err)
		}
		if x != y || x == pairID || x == hex.EncodeToString(key) {
			t.Fatalf("x=%s y=%s pairId=%s", x, y, pairID)
		}
	}
}

func TestMailboxAddressRefusals(t *testing.T) {
	alice := mustHex(t, rfcAlicePrivate)
	zeroPoint := make([]byte, 32)
	bad := []string{"", strings.ToUpper(mailboxPairID), mailboxPairID[:63], mailboxPairID + "0",
		mailboxPairID + "\n", mailboxPairID[:63] + "g", "dayward/mailbox-address/v1|" + mailboxPairID}
	for _, pairID := range bad {
		if _, err := dayward.MailboxAddress(alice, zeroPoint, pairID); dayward.ReasonOf(err) != dayward.ReasonInvalidPairID {
			t.Fatalf("pairId %q: got %v, want invalid_pair_id before key agreement", pairID, err)
		}
		if _, err := dayward.MailboxAddressFromSharedSecret(make([]byte, 32), pairID); dayward.ReasonOf(err) != dayward.ReasonInvalidPairID {
			t.Fatalf("pairId %q: got %v, want invalid_pair_id", pairID, err)
		}
	}
	one := make([]byte, 32)
	one[0] = 1
	for _, point := range [][]byte{zeroPoint, one} {
		if _, err := dayward.MailboxAddress(alice, point, mailboxPairID); dayward.ReasonOf(err) != dayward.ReasonDegenerateAgreementKey {
			t.Fatalf("low-order point %x: got %v", point, err)
		}
	}
	for _, secret := range [][]byte{make([]byte, 32), {}} {
		if _, err := dayward.MailboxAddressFromSharedSecret(secret, mailboxPairID); dayward.ReasonOf(err) != dayward.ReasonDegenerateAgreementKey {
			t.Fatalf("secret %x: got %v", secret, err)
		}
	}
}
