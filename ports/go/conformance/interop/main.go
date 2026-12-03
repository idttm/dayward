// Test-only JSON-lines adapter; never handles production keys.
//
// Wire 0.2 (field names shared by every runtime, see tools/interop/matrix.py):
// seal/first_seal also take "pq_seed" (the 32-byte ML-DSA-65 seed), because
// every envelope is composite-signed; seal (an active pair) and open are keyed
// from "pair_secret", and open takes "signing_pq_public" (the pinned ML-DSA-65
// key); tag/verify on a PairSecret-keyed leg (one_scan_claim, ack) take
// "pair_secret" instead of private/peer.
package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	dayward "github.com/idttm/dayward/ports/go"
	"os"
)

func run(r map[string]string) ([]byte, error) {
	b := func(k string) []byte {
		v, err := base64.StdEncoding.DecodeString(r[k])
		if err != nil {
			panic(err)
		}
		return v
	}
	switch r["op"] {
	case "canonical":
		decoders := map[string]func([]byte) (dayward.CanonicalMarshaler, error){
			"invite":  func(p []byte) (dayward.CanonicalMarshaler, error) { return dayward.DecodeOneScanInvite(p) },
			"deposit": func(p []byte) (dayward.CanonicalMarshaler, error) { return dayward.DecodeOneScanDeposit(p) },
			"confirm": func(p []byte) (dayward.CanonicalMarshaler, error) { return dayward.DecodeOneScanConfirm(p) },
			"decline": func(p []byte) (dayward.CanonicalMarshaler, error) { return dayward.DecodeOneScanDecline(p) },
			"receipt": func(p []byte) (dayward.CanonicalMarshaler, error) { return dayward.DecodeOneScanLockReceipt(p) }}
		v, e := decoders[r["kind"]](b("payload"))
		if e != nil {
			return nil, e
		}
		return v.CanonicalJSON()
	case "tag", "verify":
		leg, ok := dayward.LegByName(r["leg"])
		if !ok {
			return nil, fmt.Errorf("unknown leg")
		}
		tr := dayward.Transcript{Leg: leg, SessionID: r["session"], BindingHash: r["hash"], Initiator: dayward.PartyIdentity{DID: r["a_did"], AgreementPublicKey: b("a_key")}, Responder: dayward.PartyIdentity{DID: r["b_did"], AgreementPublicKey: b("b_key")}}
		if leg.UsesPairSecret() {
			ps, e := dayward.NewPairSecret(b("pair_secret"))
			if e != nil {
				return nil, e
			}
			if r["op"] == "verify" {
				if e := tr.VerifyTagWithPairSecret(ps, b("tag")); e != nil {
					return nil, e
				}
				return []byte{}, nil
			}
			return tr.TagWithPairSecret(ps)
		}
		if r["op"] == "verify" {
			// The port's own constant-time verification.
			if e := tr.VerifyTag(b("private"), b("peer"), b("tag")); e != nil {
				return nil, e
			}
			return []byte{}, nil
		}
		return tr.Tag(b("private"), b("peer"))
	case "qr_hash":
		// The raw QR bytes as this port's QR decoder returns them, hashed.
		_, raw, e := dayward.DecodeOneScanQR(r["qr"])
		if e != nil {
			return nil, e
		}
		sum := sha256.Sum256(raw)
		return []byte(hex.EncodeToString(sum[:])), nil
	case "mailbox":
		invite, e := dayward.DecodeOneScanInvite(b("payload"))
		if e != nil {
			return nil, e
		}
		mailbox, e := invite.MailboxID()
		return []byte(mailbox), e
	case "deposit_hash":
		v, e := dayward.DecodeOneScanFirstContactMessage(b("payload"))
		if e != nil {
			return nil, e
		}
		return []byte(v.DepositBindingHash()), nil
	case "seal", "first_seal":
		ed := ed25519.NewKeyFromSeed(b("signing"))
		did, e := dayward.EncodeDIDKey(ed.Public().(ed25519.PublicKey))
		if e != nil {
			return nil, e
		}
		pq, e := dayward.NewMLDSA65PrivateKey(b("pq_seed"))
		if e != nil {
			return nil, e
		}
		signing := dayward.CompositeSigningKey{Ed25519: ed, MLDSA65: pq}
		opts := dayward.SealOptions{PairID: r["mailbox"], SenderDID: did, RecipientDID: r["recipient"], MyAgreementPrivateKey: b("private"), PeerAgreementPublicKey: b("peer")}
		if r["op"] == "first_seal" {
			v, e := dayward.SealOneScanFirstContact(b("payload"), opts, signing)
			if e != nil {
				return nil, e
			}
			return v.CanonicalJSON()
		}
		ps, e := dayward.NewPairSecret(b("pair_secret"))
		if e != nil {
			return nil, e
		}
		// An active pair's envelope is keyed from the PairSecret alone.
		opts.PairSecret, opts.MyAgreementPrivateKey, opts.PeerAgreementPublicKey = &ps, nil, nil
		v, e := dayward.Seal(b("payload"), opts)
		if e != nil {
			return nil, e
		}
		s, e := dayward.SignEnvelope(v, signing)
		if e != nil {
			return nil, e
		}
		return s.MarshalJSON()
	case "first_open":
		v, e := dayward.DecodeOneScanFirstContactMessage(b("payload"))
		if e != nil {
			return nil, e
		}
		pt, _, e := v.OpenFirstContact(b("private"), r["mailbox"], r["recipient"])
		return pt, e
	case "open":
		var s dayward.SignedEnvelope
		if e := s.UnmarshalJSON(b("payload")); e != nil {
			return nil, e
		}
		ps, e := dayward.NewPairSecret(b("pair_secret"))
		if e != nil {
			return nil, e
		}
		_, pt, e := dayward.OpenSigned(&s, dayward.CompositeVerifyingKey{Ed25519: ed25519.PublicKey(b("signing_public")), MLDSA65: b("signing_pq_public")}, dayward.OpenOptions{PairID: r["mailbox"], PairSecret: &ps, ExpectedRecipientDID: r["recipient"]})
		return pt, e
	}
	return nil, fmt.Errorf("unknown operation")
}
func main() {
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 4096), 1024*1024)
	out := json.NewEncoder(os.Stdout)
	for scanner.Scan() {
		var r map[string]string
		if e := json.Unmarshal(scanner.Bytes(), &r); e != nil {
			panic(e)
		}
		data, e := run(r)
		if e != nil {
			out.Encode(map[string]any{"ok": false, "error": e.Error()})
		} else {
			out.Encode(map[string]any{"ok": true, "data": base64.StdEncoding.EncodeToString(data)})
		}
	}
	if e := scanner.Err(); e != nil {
		panic(e)
	}
}
