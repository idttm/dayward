package conformance

import (
	"testing"

	dayward "github.com/idttm/dayward/ports/go"
)

func init() { runners["mailbox_address"] = runMailboxAddress }

// runMailboxAddress runs one case of mailbox_address.json — the secret
// long-term mailbox address of an active pair (TRANSPORT.md §13.11).
// key_agreement cases run X25519 then HKDF; shared_secret cases run the HKDF
// step alone. Accept cases also pin the HKDF info and the intermediate secret.
func runMailboxAddress(t *testing.T, s *Set, c *Case) {
	if want, ok := topString(s, "hkdf_salt_utf8"); ok && want != dayward.PairSecretHKDFSalt {
		t.Fatalf("salt %q, set says %q", dayward.PairSecretHKDFSalt, want)
	}
	pairID := c.Str(t, "pair_id")
	address, err := dayward.MailboxAddressFromPairSecret(c.B64(t, "pair_secret_b64"), pairID)
	if c.Expected(t) == "reject" {
		checkReject(t, c, err, reason)
		return
	}
	checkAccept(t, c, err)
	if want := c.Str(t, "mailbox_address"); address != want {
		t.Fatalf("case %q: address %s, vector says %s", c.Name, address, want)
	}
	if info := dayward.MailboxAddressInfoPrefix + pairID; info != c.Str(t, "hkdf_info_utf8") {
		t.Fatalf("case %q: HKDF info %q, vector says %q", c.Name, info, c.Str(t, "hkdf_info_utf8"))
	}
}
