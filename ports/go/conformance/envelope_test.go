package conformance

import (
	"bytes"
	"testing"

	dayward "github.com/idttm/dayward/ports/go"
)

func init() { runners["envelope"] = runEnvelope }

// This set is OPEN-ONLY: sealing draws a random nonce, so no case here can be
// reproduced byte for byte. What it does pin is the whole chain — X25519, then
// HKDF-SHA256 with the pinned salt and the pairId as info, then
// ChaCha20-Poly1305 authenticating the length-prefixed AAD over the two DIDs.
func runEnvelope(t *testing.T, _ *Set, c *Case) {
	envelopeJSON := []byte(c.Str(t, "sealed_envelope_json_utf8"))
	opts := dayward.OpenOptions{PairID: c.Str(t, "pair_id")}
	var ps *dayward.PairSecret
	switch src := c.Str(t, "key_source"); src {
	case "pair_secret":
		p, err := dayward.NewPairSecret(c.B64(t, "pair_secret_b64"))
		if err != nil {
			t.Fatalf("case %q: pair secret: %v", c.Name, err)
		}
		ps = &p
		opts.PairSecret = ps
	case "bootstrap_x25519":
		opts.MyAgreementPrivateKey = c.B64(t, "recipient_agreement_private_key_b64")
		opts.PeerAgreementPublicKey = c.B64(t, "sender_agreement_public_key_b64")
	default:
		t.Fatalf("case %q: unknown key_source %q", c.Name, src)
	}
	if did, ok := c.OptStr("expected_recipient_did"); ok {
		opts.ExpectedRecipientDID = did
	}

	env, err := dayward.DecodeSealedEnvelope(envelopeJSON)
	var plaintext []byte
	if err == nil {
		plaintext, err = env.Open(opts)
	}

	if c.Expected(t) == "reject" {
		checkReject(t, c, err, reason)
		return
	}
	checkAccept(t, c, err)

	if want := c.B64(t, "plaintext_b64"); !bytes.Equal(plaintext, want) {
		t.Fatalf("plaintext %q, want %q", plaintext, want)
	}
	// The intermediate values the set publishes, so a failure localises to the
	// step that actually diverged rather than to "the tag did not match".
	var key []byte
	if ps != nil {
		key, err = ps.EnvelopeKey(opts.PairID)
	} else {
		key, err = dayward.BootstrapMessageKey(opts.MyAgreementPrivateKey, opts.PeerAgreementPublicKey, opts.PairID)
	}
	if err != nil {
		t.Fatalf("deriving the message key failed: %v", err)
	}
	if want := c.B64(t, "derived_key_b64"); !bytes.Equal(key, want) {
		t.Fatalf("derived key %x, want %x", key, want)
	}
	if want := c.B64(t, "aad_b64"); !bytes.Equal(dayward.EnvelopeAAD(env.SenderDID, env.RecipientDID), want) {
		t.Fatalf("AAD %x, want %x", dayward.EnvelopeAAD(env.SenderDID, env.RecipientDID), want)
	}
	// Round trip: what this port seals, this port opens, under the same AAD.
	resealed, err := dayward.Seal(plaintext, dayward.SealOptions{
		PairID:                 opts.PairID,
		SenderDID:              env.SenderDID,
		RecipientDID:           env.RecipientDID,
		PairSecret:             ps,
		MyAgreementPrivateKey:  opts.MyAgreementPrivateKey,
		PeerAgreementPublicKey: opts.PeerAgreementPublicKey,
	})
	if err != nil {
		t.Fatalf("resealing failed: %v", err)
	}
	back, err := resealed.Open(opts)
	if err != nil {
		t.Fatalf("reopening our own seal failed: %v", err)
	}
	if !bytes.Equal(back, plaintext) {
		t.Fatalf("seal/open round trip lost the plaintext")
	}
}
