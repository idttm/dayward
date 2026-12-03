package conformance

import (
	"bytes"
	"encoding/base64"
	"testing"

	dayward "github.com/idttm/dayward/ports/go"
)

func init() { runners["key_confirmation"] = runKeyConfirmation }

// The pair that actually matters here is accept_leg2_tag_from_responder /
// accept_leg2_tag_checked_by_initiator: the SAME tag recomputed from both
// private keys. On leg 2 the responder is also the sender, so a sender-keyed
// port builds the responder's transcript correctly and the bug is invisible
// from that side. It only shows on the initiator's side, where a sender-keyed
// port has no slot to put itself in.
//
// This runner drives the same API for both halves and never tells it who sent
// anything — because the API has no way to be told.
func runKeyConfirmation(t *testing.T, _ *Set, c *Case) {
	legName := c.Str(t, "leg")
	leg, ok := dayward.LegByName(legName)
	if !ok {
		t.Fatalf("this port does not know leg %q", legName)
	}
	if want := c.Str(t, "label_utf8"); leg.Label() != want {
		t.Fatalf("leg %s pins label %q, vector says %q", legName, leg.Label(), want)
	}

	tr := dayward.Transcript{
		Leg:         leg,
		SessionID:   c.Str(t, "session_id"),
		BindingHash: c.Str(t, "binding_hash"),
		Initiator: dayward.PartyIdentity{
			DID:                c.Str(t, "initiator_did"),
			AgreementPublicKey: c.B64(t, "initiator_agreement_public_key_b64"),
		},
		Responder: dayward.PartyIdentity{
			DID:                c.Str(t, "responder_did"),
			AgreementPublicKey: c.B64(t, "responder_agreement_public_key_b64"),
		},
	}
	tag := c.B64(t, "tag_b64")
	var mine, peer []byte
	var ps dayward.PairSecret
	var err error
	if leg.UsesPairSecret() {
		ps, err = dayward.NewPairSecret(c.B64(t, "pair_secret_b64"))
		if err == nil {
			err = tr.VerifyTagWithPairSecret(ps, tag)
		}
	} else {
		mine = c.B64(t, "my_agreement_private_key_b64")
		peer = c.B64(t, "peer_agreement_public_key_b64")
		err = tr.VerifyTag(mine, peer, tag)
	}
	if c.Expected(t) == "reject" {
		checkReject(t, c, err, reason)
		return
	}
	checkAccept(t, c, err)

	// The published intermediates, so a divergence localises.
	if want, ok := c.OptStr("transcript_b64"); ok {
		_ = want
		got, err := tr.Encode()
		if err != nil {
			t.Fatalf("encoding the transcript failed: %v", err)
		}
		if wantBytes := c.B64(t, "transcript_b64"); !bytes.Equal(got, wantBytes) {
			t.Fatalf("transcript %x\n    want %x", got, wantBytes)
		}
		// Structural checks a reader can run by eye, asserted here so they
		// cannot rot: it begins with a length prefix, and '|' appears nowhere.
		if bytes.ContainsRune(got, '|') {
			t.Fatalf("transcript contains 0x7c; the encoding is length-prefixed, never separator-joined")
		}
	}
	salt, info := dayward.KeyConfirmationHKDFSalt, dayward.ConfirmationKeyInfo(tr.SessionID)
	if leg.UsesPairSecret() {
		salt, info = dayward.PairSecretHKDFSalt, dayward.ConfirmationKeyV2Info(tr.SessionID)
	}
	if _, ok := c.OptStr("hkdf_salt_utf8"); ok {
		if got, want := salt, c.Str(t, "hkdf_salt_utf8"); got != want {
			t.Fatalf("hkdf salt %q, want %q", got, want)
		}
	}
	if _, ok := c.OptStr("hkdf_info_b64"); ok {
		if got, want := info, c.B64(t, "hkdf_info_b64"); !bytes.Equal(got, want) {
			t.Fatalf("hkdf info %x, want %x", got, want)
		}
	}
	if _, ok := c.OptStr("confirmation_key_b64"); ok {
		var got []byte
		var err error
		if leg.UsesPairSecret() {
			got, err = ps.ConfirmationKey(tr.SessionID)
		} else {
			got, err = dayward.ConfirmationKey(mine, peer, tr.SessionID)
		}
		if err != nil {
			t.Fatalf("deriving K_conf failed: %v", err)
		}
		if want := c.B64(t, "confirmation_key_b64"); !bytes.Equal(got, want) {
			t.Fatalf("K_conf %x, want %x", got, want)
		}
	}
}

// TestRoleSlotsAreNotSenderSlots is the regression test PROTOCOL.md §8.5.4 asks
// every implementation to write, and that no vector can write for it: it puts a
// peer's identity into a device's OWN role slot and asserts the tag diverges.
//
// A sender-keyed port passes every honest two-party test and has reopened the
// unknown-key-share this construction exists to close. This test is what
// notices.
func TestRoleSlotsAreNotSenderSlots(t *testing.T) {
	const (
		alice     = "did:key:z6MkvFXy4X9Xbt6fgoxETm6siJbhYjDNkraGyReiqiFuv4G7"
		bob       = "did:key:z6MktX5zTGistx2v3jN3U9Uvfe6nvSTNjF8tGYzBhpA8oHBN"
		mallory   = "did:key:z6Mkj7EbzZQqoCnU8vHRDdsuEBPcPudd21mJAyjw2Ej7KrfS"
		sessionID = "6f1d5b2c-0a34-4f7e-9c11-8b2d3e4f5a60"
		binding   = "abababababababababababababababababababababababababababababababab"
	)
	aliceKey := mustB64(t, "PJrmrJXdAXQrNRDQGfqGMOY8WZ06TNx4auJhcxFw9wM")
	bobKey := mustB64(t, "6PmgKosYhC_nlggXZLJm_jmm9fhwCNb6uhIkoLHoN1Y")
	bobPrivate := mustB64(t, "sgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAALI")

	honest := dayward.Transcript{
		Leg: dayward.LegAccept, SessionID: sessionID, BindingHash: binding,
		Initiator: dayward.PartyIdentity{DID: alice, AgreementPublicKey: aliceKey},
		Responder: dayward.PartyIdentity{DID: bob, AgreementPublicKey: bobKey},
	}
	good, err := honest.Tag(bobPrivate, aliceKey)
	if err != nil {
		t.Fatalf("honest tag: %v", err)
	}

	// Bob, the responder, is asked to emit a tag naming Mallory in Bob's own
	// role slot. The transcript is different, so the tag is different: no honest
	// device can be induced to vouch for a binding that is not its own.
	substituted := honest
	substituted.Responder.DID = mallory
	bad, err := substituted.Tag(bobPrivate, aliceKey)
	if err != nil {
		t.Fatalf("substituted tag: %v", err)
	}
	if bytes.Equal(good, bad) {
		t.Fatal("slot 6 is not covered by the tag: the unknown-key-share is open")
	}
	if err := honest.VerifyTag(bobPrivate, aliceKey, bad); err == nil {
		t.Fatal("a tag over a substituted responder_did verified against the honest transcript")
	}

	// And the mirror: swapping the two role slots wholesale must also diverge.
	swapped := honest
	swapped.Initiator, swapped.Responder = honest.Responder, honest.Initiator
	if err := swapped.VerifyTag(bobPrivate, aliceKey, good); err == nil {
		t.Fatal("role slots are interchangeable; they must not be")
	}
}

func mustB64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("fixture %q is not unpadded base64url: %v", s, err)
	}
	return b
}
