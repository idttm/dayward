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
func runMailboxAddress(t *testing.T, _ *Set, c *Case) {
	pairID := c.Str(t, "pair_id")
	var address string
	var err error
	switch kind := c.Str(t, "kind"); kind {
	case "key_agreement":
		address, err = dayward.MailboxAddress(c.B64(t, "my_agreement_private_key_b64"), c.B64(t, "peer_agreement_public_key_b64"), pairID)
	case "shared_secret":
		address, err = dayward.MailboxAddressFromSharedSecret(c.B64(t, "shared_secret_b64"), pairID)
	default:
		t.Fatalf("case %q: unhandled mailbox_address kind %q", c.Name, kind)
	}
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
	fromSecret, err := dayward.MailboxAddressFromSharedSecret(c.B64(t, "shared_secret_b64"), pairID)
	checkAccept(t, c, err)
	if fromSecret != address {
		t.Fatalf("case %q: the stated shared secret gives %s, not %s", c.Name, fromSecret, address)
	}
}
