package conformance

import (
	"bytes"
	dayward "github.com/idttm/dayward/ports/go"
	"testing"
)

func init() {
	runners["one_scan"] = runOneScan
	// Same case kinds as one_scan: the receipt leg, the lock receipt and the
	// first-contact wrapper.
	runners["one_scan_receipt"] = runOneScan
}
func runOneScan(t *testing.T, _ *Set, c *Case) {
	var err error
	var got, want string
	var canonical dayward.CanonicalMarshaler
	switch c.Str(t, "kind") {
	case "invite_canonical_encoding":
		canonical, err = dayward.DecodeOneScanInvite(c.B64(t, "input_json_b64"))
	case "deposit_canonical_encoding":
		canonical, err = dayward.DecodeOneScanDeposit(c.B64(t, "input_json_b64"))
	case "confirm_canonical_encoding":
		canonical, err = dayward.DecodeOneScanConfirm(c.B64(t, "input_json_b64"))
	case "decline_canonical_encoding":
		canonical, err = dayward.DecodeOneScanDecline(c.B64(t, "input_json_b64"))
	case "receipt_canonical_encoding":
		canonical, err = dayward.DecodeOneScanLockReceipt(c.B64(t, "input_json_b64"))
	case "first_contact_canonical_encoding":
		canonical, err = dayward.DecodeOneScanFirstContactMessage(c.B64(t, "input_json_b64"))
	case "mailbox_derivation":
		got, err = dayward.OneScanMailbox(c.B64(t, "capability_b64"))
		want = c.Str(t, "mailbox_id_hex")
	case "qr_code":
		var invite *dayward.OneScanInvite
		var raw []byte
		invite, raw, err = dayward.DecodeOneScanQR(c.Str(t, "qr_text"))
		if err == nil {
			if !bytes.Equal(raw, c.B64(t, "canonical_bytes_b64")) {
				t.Fatal("QR raw mismatch")
			}
			got, err = dayward.EncodeOneScanQR(invite)
			want = c.Str(t, "qr_text")
		}
	case "check_code_digits":
		got, err = dayward.RenderOneScanCheckCode(c.B64(t, "material_b64"))
		want = c.Str(t, "check_code")
	case "deposit_binding_hash":
		for _, field := range []string{"wrapper_json_b64", "reserialized_wrapper_json_b64"} {
			msg, e := dayward.DecodeOneScanFirstContactMessage(c.B64(t, field))
			if e != nil {
				t.Fatal(e)
			}
			if msg.DepositBindingHash() != c.Str(t, "deposit_hash_hex") {
				t.Fatal("deposit hash mismatch")
			}
		}
	case "key_confirmation":
		leg, ok := dayward.LegByName(c.Str(t, "leg"))
		if !ok {
			t.Fatal("unknown leg")
		}
		tr := dayward.Transcript{Leg: leg, SessionID: c.Str(t, "session_id"), BindingHash: c.Str(t, "binding_hash"),
			Initiator: dayward.PartyIdentity{DID: c.Str(t, "initiator_did"), AgreementPublicKey: c.B64(t, "initiator_agreement_public_key_b64")},
			Responder: dayward.PartyIdentity{DID: c.Str(t, "responder_did"), AgreementPublicKey: c.B64(t, "responder_agreement_public_key_b64")}}
		if leg.UsesPairSecret() {
			// .oneScanClaim is keyed from the PairSecret (wire 0.2).
			var ps dayward.PairSecret
			if ps, err = dayward.NewPairSecret(c.B64(t, "pair_secret_b64")); err == nil {
				err = tr.VerifyTagWithPairSecret(ps, c.B64(t, "tag_b64"))
			}
			break
		}
		peer := c.B64(t, "peer_agreement_public_key_b64")
		if c.Has("wrong_peer_agreement_public_key_b64") {
			peer = c.B64(t, "wrong_peer_agreement_public_key_b64")
		}
		err = tr.VerifyTag(c.B64(t, "my_agreement_private_key_b64"), peer, c.B64(t, "tag_b64"))
		if err == nil && c.Has("check_code") {
			got, err = dayward.RenderOneScanCheckCode(c.B64(t, "tag_b64"))
			want = c.Str(t, "check_code")
		}
	default:
		t.Fatal("unknown one_scan kind")
	}
	if c.Expected(t) == "reject" {
		checkReject(t, c, err, reason)
		return
	}
	checkAccept(t, c, err)
	if canonical != nil {
		raw, e := canonical.CanonicalJSON()
		checkAccept(t, c, e)
		if !bytes.Equal(raw, c.B64(t, "canonical_bytes_b64")) {
			t.Fatal("canonical mismatch")
		}
	}
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}
