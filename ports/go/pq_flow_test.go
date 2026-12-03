package dayward_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	dayward "github.com/idttm/dayward/ports/go"
)

// ---------------------------------------------------------------------------
// X-Wing: an independent cross-check
// ---------------------------------------------------------------------------

// TestXWingMatchesGoHPKEVectors checks this port's hand-written draft-09
// combiner against the MLKEM768-X25519 (X-Wing) KEM vectors shipped with Go's
// crypto/hpke (testdata/xwing_hpke_pq.json is an exact extract). Those vectors
// were produced outside this port and outside CryptoKit, which made the
// Spec/vectors pq_keys set.
func TestXWingMatchesGoHPKEVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/xwing_hpke_pq.json")
	if err != nil {
		t.Fatal(err)
	}
	var wrapper struct {
		Vectors []map[string]string `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &wrapper); err != nil {
		t.Fatal(err)
	}
	vectors := wrapper.Vectors
	if len(vectors) == 0 {
		t.Fatal("no vectors")
	}
	for i, v := range vectors {
		k, err := dayward.NewXWingPrivateKey(mustHex(t, v["skRm"]))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(k.PublicKey(), mustHex(t, v["pkRm"])) {
			t.Fatalf("vector %d: public key differs", i)
		}
		ss, err := k.Decapsulate(mustHex(t, v["enc"]))
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(ss) != v["shared_secret"] {
			t.Fatalf("vector %d: shared secret %x, want %s", i, ss, v["shared_secret"])
		}
	}
}

// TestXWingKeysAgreeWithCryptoHPKE derives public keys from random seeds with
// both this port and crypto/hpke's X-Wing.
func TestXWingKeysAgreeWithCryptoHPKE(t *testing.T) {
	kem := hpke.MLKEM768X25519()
	for range 8 {
		seed := make([]byte, 32)
		rand.Read(seed)
		ours, err := dayward.NewXWingPrivateKey(seed)
		if err != nil {
			t.Fatal(err)
		}
		theirs, err := kem.NewPrivateKey(seed)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(ours.PublicKey(), theirs.PublicKey().Bytes()) {
			t.Fatalf("seed %x: public keys differ", seed)
		}
	}
}

func TestXWingRoundTripAndRefusals(t *testing.T) {
	k, err := dayward.GenerateXWingPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	ss, ct, err := dayward.XWingEncapsulate(k.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if len(ct) != dayward.XWingCiphertextSize || len(ss) != 32 {
		t.Fatalf("sizes %d, %d", len(ct), len(ss))
	}
	got, err := k.Decapsulate(ct)
	if err != nil || !bytes.Equal(got, ss) {
		t.Fatalf("round trip: %v", err)
	}
	// ML-KEM rejects implicitly: a changed ct_M decapsulates to another secret.
	bad := bytes.Clone(ct)
	bad[0] ^= 1
	if other, err := k.Decapsulate(bad); err != nil || bytes.Equal(other, ss) {
		t.Fatalf("tampered ct_M: %v", err)
	}
	// A low-order ct_X makes crypto/ecdh fail: decapsulation_failed.
	low := bytes.Clone(ct)
	clear(low[1088:])
	if _, err := k.Decapsulate(low); dayward.ReasonOf(err) != dayward.ReasonDecapsulationFailed {
		t.Fatalf("low-order ct_X: %v", err)
	}
	if _, err := k.Decapsulate(ct[:1119]); dayward.ReasonOf(err) != dayward.ReasonInvalidKEMCiphertext {
		t.Fatalf("short ct: %v", err)
	}
	if _, _, err := dayward.XWingEncapsulate(k.PublicKey()[:1215]); dayward.ReasonOf(err) != dayward.ReasonInvalidKEMPublicKey {
		t.Fatalf("short pk: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Composite JWS
// ---------------------------------------------------------------------------

func splitSig(t *testing.T, compact string) (string, []byte) {
	t.Helper()
	i := strings.LastIndexByte(compact, '.')
	sig, err := base64.RawURLEncoding.DecodeString(compact[i+1:])
	if err != nil {
		t.Fatal(err)
	}
	return compact[:i], sig
}

func TestCompositeSignatureNeedsBothHalves(t *testing.T) {
	alice, _ := dayward.NewPairIdentity()
	mallory, _ := dayward.NewPairIdentity()
	key := alice.CompositeSigningKey()
	pub := key.VerifyingKey()
	compact, err := dayward.SignJWS(dayward.PurposeEnvelope, []byte(`{"a":1}`), key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dayward.VerifyJWS(compact, dayward.PurposeEnvelope, pub); err != nil {
		t.Fatalf("honest signature refused: %v", err)
	}
	input, sig := splitSig(t, compact)
	if len(sig) != dayward.CompositeSignatureSize {
		t.Fatalf("signature is %d bytes", len(sig))
	}
	verifyFails := func(name, compact string, key dayward.CompositeVerifyingKey, want dayward.Reason) {
		t.Helper()
		_, err := dayward.VerifyJWS(compact, dayward.PurposeEnvelope, key)
		if dayward.ReasonOf(err) != want {
			t.Fatalf("%s: got %v, want %s", name, err, want)
		}
	}
	with := func(sig []byte) string { return input + "." + base64.RawURLEncoding.EncodeToString(sig) }

	// Each half alone is not enough: break one, keep the other valid.
	mldsaBroken := bytes.Clone(sig)
	mldsaBroken[100] ^= 1
	verifyFails("ML-DSA half broken", with(mldsaBroken), pub, dayward.ReasonSignatureVerificationFail)
	edBroken := bytes.Clone(sig)
	edBroken[dayward.MLDSA65SignatureSize+5] ^= 1
	verifyFails("Ed25519 half broken", with(edBroken), pub, dayward.ReasonSignatureVerificationFail)

	// The Ed25519 half verifies on its own under M' (it is a valid Ed25519
	// signature), yet the composite fails when the ML-DSA key is someone else's.
	m := dayward.CompositeMessage(pub.Ed25519, pub.MLDSA65, []byte(input))
	if !ed25519.Verify(pub.Ed25519, m, sig[dayward.MLDSA65SignatureSize:]) {
		t.Fatal("the Ed25519 half is not over M'")
	}
	verifyFails("wrong ML-DSA key", compact, dayward.CompositeVerifyingKey{Ed25519: pub.Ed25519, MLDSA65: mallory.PQSigningPublicKey()}, dayward.ReasonSignatureVerificationFail)
	verifyFails("wrong Ed25519 key", compact, dayward.CompositeVerifyingKey{Ed25519: mallory.SigningPublicKey(), MLDSA65: pub.MLDSA65}, dayward.ReasonSignatureVerificationFail)

	// Halves spliced from two signatures over the same input do not combine:
	// M' binds both public keys, so Mallory's halves never verify with Alice's.
	other, _ := dayward.SignJWS(dayward.PurposeEnvelope, []byte(`{"a":1}`), mallory.CompositeSigningKey())
	_, otherSig := splitSig(t, other)
	spliced := append(bytes.Clone(sig[:dayward.MLDSA65SignatureSize]), otherSig[dayward.MLDSA65SignatureSize:]...)
	verifyFails("spliced halves", with(spliced), pub, dayward.ReasonSignatureVerificationFail)

	// An Ed25519-only signature (64 bytes) or the ML-DSA half alone is refused
	// on length before any verification.
	verifyFails("Ed25519 only", with(sig[dayward.MLDSA65SignatureSize:]), pub, dayward.ReasonInvalidSignatureLength)
	verifyFails("ML-DSA only", with(sig[:dayward.MLDSA65SignatureSize]), pub, dayward.ReasonInvalidSignatureLength)

	// A composite purpose needs the ML-DSA key on both sides.
	if _, err := dayward.SignJWS(dayward.PurposeEnvelope, []byte(`{}`), dayward.CompositeSigningKey{Ed25519: key.Ed25519}); err == nil {
		t.Fatal("signed a composite purpose without an ML-DSA key")
	}
	if _, err := dayward.VerifyJWS(compact, dayward.PurposeEnvelope, dayward.CompositeVerifyingKey{Ed25519: pub.Ed25519}); err == nil {
		t.Fatal("verified a composite purpose without an ML-DSA key")
	}
}

// TestLegacyEdDSAHeadersAreRefused: a Dayward 0.6 JWS (bare EdDSA under the
// five old headers) is legacy_protocol whatever purpose was asked for, and the
// signature is never looked at.
func TestLegacyEdDSAHeadersAreRefused(t *testing.T) {
	alice, _ := dayward.NewPairIdentity()
	purposes := []dayward.Purpose{dayward.PurposeEnvelope, dayward.PurposeMandate,
		dayward.PurposeConnectRequest, dayward.PurposeConnectAccept, dayward.PurposeConnectAck}
	for _, typ := range []string{"rdv-env+jws", "rdv-mnd+jws", "rdv-connect-req+jws", "rdv-connect-acc+jws", "rdv-connect-ack+jws"} {
		header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","typ":"` + typ + `"}`))
		input := header + "." + base64.RawURLEncoding.EncodeToString([]byte(`{}`))
		sig := ed25519.Sign(alice.SigningPrivateKey, []byte(input))
		compact := input + "." + base64.RawURLEncoding.EncodeToString(sig)
		for _, p := range purposes {
			_, err := dayward.VerifyJWS(compact, p, alice.CompositeSigningKey().VerifyingKey())
			if dayward.ReasonOf(err) != dayward.ReasonLegacyProtocol {
				t.Fatalf("%s as %v: got %v", typ, p, err)
			}
		}
	}
	// The connect legs' -v2 headers are still plain EdDSA and are not legacy.
	req, err := dayward.MakeConnectRequest(alice, "Alex", dayward.NewTime(time.Now()), "6f1d5b2c-0a34-4f7e-9c11-8b2d3e4f5a60")
	if err != nil {
		t.Fatal(err)
	}
	if _, sig := splitSig(t, req.JWS); len(sig) != ed25519.SignatureSize {
		t.Fatalf("connect_request signature is %d bytes", len(sig))
	}
}

// ---------------------------------------------------------------------------
// Connect flow with PQ carriers over an in-memory relay
// ---------------------------------------------------------------------------

const flowSession = "6f1d5b2c-0a34-4f7e-9c11-8b2d3e4f5a60"

type connectRun struct {
	alice, bob *dayward.PairIdentity
	relay      *memoryRelay
	request    *dayward.ConnectOutgoingRequest
	accept     *dayward.ConnectOutgoingAccept
	ack        *dayward.ConnectOutgoingAck
}

func newConnectRun(t *testing.T, aliceName, bobName string) *connectRun {
	t.Helper()
	r := &connectRun{relay: newMemoryRelay()}
	r.alice, _ = dayward.NewPairIdentity()
	r.bob, _ = dayward.NewPairIdentity()
	now := dayward.NewTime(time.Date(2026, 8, 2, 12, 34, 56, 0, time.UTC))
	var err error
	if r.request, err = dayward.MakeConnectRequest(r.alice, aliceName, now, flowSession); err != nil {
		t.Fatal(err)
	}
	if r.accept, err = dayward.MakeConnectAccept(r.request.JWS, r.bob, bobName, now); err != nil {
		t.Fatal(err)
	}
	r.relay.Append(r.accept.CarrierMailbox, r.accept.CarrierMessageID, r.accept.CarrierBytes)
	if r.ack, err = dayward.MakeConnectAck(r.request.JWS, r.accept.JWS, r.relay.List(r.accept.CarrierMailbox), r.alice); err != nil {
		t.Fatal(err)
	}
	r.relay.Append(r.ack.CarrierMailbox, r.ack.CarrierMessageID, r.ack.CarrierBytes)
	return r
}

func (r *connectRun) complete() (*dayward.ConnectEstablishedPair, error) {
	return dayward.CompleteConnectAsResponder(r.request.JWS, r.accept.JWS, r.ack.JWS, r.relay.List(r.ack.CarrierMailbox), r.bob)
}

func TestConnectFlowEstablishesOnePair(t *testing.T) {
	r := newConnectRun(t, "Alex", "Blake")
	bobPair, err := r.complete()
	if err != nil {
		t.Fatal(err)
	}
	a := r.ack.Pair
	if a.PairID != bobPair.PairID || !bytes.Equal(a.PairSecret.Bytes(), bobPair.PairSecret.Bytes()) || a.MailboxAddress != bobPair.MailboxAddress {
		t.Fatal("the two sides disagree")
	}
	if a.PeerDID != r.bob.DID || bobPair.PeerDID != r.alice.DID {
		t.Fatal("peer DIDs")
	}
	if !bytes.Equal(a.PeerPQSigningPublicKey, r.bob.PQSigningPublicKey()) || !bytes.Equal(bobPair.PeerPQSigningPublicKey, r.alice.PQSigningPublicKey()) {
		t.Fatal("pinned ML-DSA keys")
	}
	// The carrier mailboxes are the spec's hash of the capability, and the
	// message ids the hash of the carrier bytes.
	sum := sha256.Sum256(append([]byte(dayward.PQCarrierMailboxLabel), r.accept.Accept.PQCarrierCapability...))
	if r.accept.CarrierMailbox != hex.EncodeToString(sum[:]) {
		t.Fatal("accept carrier mailbox")
	}
	if id := sha256.Sum256(r.ack.CarrierBytes); r.ack.CarrierMessageID != hex.EncodeToString(id[:]) {
		t.Fatal("ack carrier message id")
	}
	// The secret is not derivable without the KEM: a fresh run differs.
	if bytes.Equal(newConnectRun(t, "Alex", "Blake").ack.Pair.PairSecret.Bytes(), a.PairSecret.Bytes()) {
		t.Fatal("two runs gave one PairSecret")
	}
}

func TestConnectFlowCarrierFailures(t *testing.T) {
	r := newConnectRun(t, "Alex", "Blake")
	// Missing: the responder fetched an empty mailbox.
	_, err := dayward.CompleteConnectAsResponder(r.request.JWS, r.accept.JWS, r.ack.JWS, nil, r.bob)
	if dayward.ReasonOf(err) != dayward.ReasonCarrierMissing {
		t.Fatalf("missing: %v", err)
	}
	// Tampered: one byte of the carrier changed in transit.
	tampered := bytes.Clone(r.ack.CarrierBytes)
	tampered[len(tampered)/2] ^= 1
	_, err = dayward.CompleteConnectAsResponder(r.request.JWS, r.accept.JWS, r.ack.JWS, [][]byte{tampered}, r.bob)
	if dayward.ReasonOf(err) != dayward.ReasonCarrierHashMismatch {
		t.Fatalf("tampered: %v", err)
	}
	// Swapped: another session's valid carrier sits in the mailbox.
	other := newConnectRun(t, "Alex", "Blake")
	_, err = dayward.CompleteConnectAsResponder(r.request.JWS, r.accept.JWS, r.ack.JWS, [][]byte{other.ack.CarrierBytes}, r.bob)
	if dayward.ReasonOf(err) != dayward.ReasonCarrierHashMismatch {
		t.Fatalf("swapped: %v", err)
	}
	// Junk and oversize bodies next to the real one are skipped.
	junk := [][]byte{bytes.Repeat([]byte{'x'}, dayward.MaxPQCarrierBytes+1), []byte("junk"), r.ack.CarrierBytes}
	if _, err := dayward.CompleteConnectAsResponder(r.request.JWS, r.accept.JWS, r.ack.JWS, junk, r.bob); err != nil {
		t.Fatalf("junk next to the carrier: %v", err)
	}
	if _, err := dayward.CompleteConnectAsResponder(r.request.JWS, r.accept.JWS, r.ack.JWS, junk[:1], r.bob); dayward.ReasonOf(err) != dayward.ReasonCarrierTooLarge {
		t.Fatalf("oversize only: %v", err)
	}
	// The accept carrier the initiator fetched is checked the same way.
	_, err = dayward.MakeConnectAck(r.request.JWS, r.accept.JWS, [][]byte{other.accept.CarrierBytes}, r.alice)
	if dayward.ReasonOf(err) != dayward.ReasonCarrierHashMismatch {
		t.Fatalf("swapped accept carrier: %v", err)
	}
	// Leg-3 commitment: the ack carrier's ML-DSA key must hash to the
	// commitment from leg 1, checked before the composite signature.
	_, err = dayward.VerifyAckCarrier(r.ack.CarrierBytes, r.ack.Ack, other.alice.PQSigningKeyCommitment())
	if dayward.ReasonOf(err) != dayward.ReasonPQSigningKeyCommitmentMismatch {
		t.Fatalf("commitment: %v", err)
	}
	if _, err := dayward.VerifyAckCarrier(r.ack.CarrierBytes, r.ack.Ack, r.alice.PQSigningKeyCommitment()); err != nil {
		t.Fatalf("honest ack carrier: %v", err)
	}
	// A carrier signed for another leg's binding is carrier_binding_mismatch.
	_, err = dayward.VerifyAckCarrier(other.ack.CarrierBytes, r.ack.Ack, other.alice.PQSigningKeyCommitment())
	if r := dayward.ReasonOf(err); r != dayward.ReasonCarrierSignerMismatch && r != dayward.ReasonCarrierBindingMismatch {
		t.Fatalf("foreign ack carrier: %v", err)
	}
}

func TestConnectFlowBindingFailures(t *testing.T) {
	r := newConnectRun(t, "Alex", "Blake")
	now := dayward.NewTime(time.Date(2026, 8, 2, 12, 35, 0, 0, time.UTC))
	// Self-connect, from either side.
	if _, err := dayward.MakeConnectAccept(r.request.JWS, r.alice, "Alex", now); dayward.ReasonOf(err) != dayward.ReasonPeerMismatch {
		t.Fatalf("self accept: %v", err)
	}
	// Request hash: the accept answers a different request from the same
	// person and session.
	second, _ := dayward.MakeConnectRequest(r.alice, "Alex", now, flowSession)
	_, err := dayward.MakeConnectAck(second.JWS, r.accept.JWS, r.relay.List(r.accept.CarrierMailbox), r.alice)
	if dayward.ReasonOf(err) != dayward.ReasonRequestHashMismatch {
		t.Fatalf("request hash: %v", err)
	}
	// Not our own request.
	_, err = dayward.MakeConnectAck(r.request.JWS, r.accept.JWS, r.relay.List(r.accept.CarrierMailbox), r.bob)
	if dayward.ReasonOf(err) != dayward.ReasonNotOwnMessage {
		t.Fatalf("not own request: %v", err)
	}
	// Accept hash: the ack answers a different accept from the same responder.
	accept2, _ := dayward.MakeConnectAccept(r.request.JWS, r.bob, "Blake", now)
	r.relay.Append(accept2.CarrierMailbox, accept2.CarrierMessageID, accept2.CarrierBytes)
	_, err = dayward.CompleteConnectAsResponder(r.request.JWS, accept2.JWS, r.ack.JWS, r.relay.List(r.ack.CarrierMailbox), r.bob)
	if dayward.ReasonOf(err) != dayward.ReasonAcceptHashMismatch {
		t.Fatalf("accept hash: %v", err)
	}
}

func TestConnectLinkSizes(t *testing.T) {
	links := dayward.LinkConfig{Host: "share.example"}
	long := strings.Repeat("W", 256)
	r := newConnectRun(t, long, long)
	for _, c := range []struct {
		leg dayward.ConnectLeg
		jws string
	}{
		{dayward.ConnectLegRequest, r.request.JWS},
		{dayward.ConnectLegAccept, r.accept.JWS},
		{dayward.ConnectLegAck, r.ack.JWS},
	} {
		link, err := links.BuildConnectLink(c.leg, flowSession, c.jws)
		if err != nil {
			t.Fatalf("%v: %v", c.leg, err)
		}
		if len(link) > dayward.MaxConnectLinkUTF8Bytes || !strings.Contains(link, "#j=") {
			t.Fatalf("%v: %d bytes", c.leg, len(link))
		}
		t.Logf("%v link with 256-character names: %d bytes", c.leg, len(link))
		if _, jws, err := links.ParseConnectLink(c.leg, link); err != nil || jws != c.jws {
			t.Fatalf("%v: round trip %v", c.leg, err)
		}
	}
	// Over the cap: refused when building.
	parts := strings.SplitN(r.request.JWS, ".", 3)
	padded := parts[0] + "." + parts[1] + strings.Repeat("A", 1600) + "." + parts[2]
	if _, err := links.BuildConnectLink(dayward.ConnectLegRequest, flowSession, padded); dayward.ReasonOf(err) != dayward.ReasonLinkTooLong {
		t.Fatalf("over the cap: %v", err)
	}
}

// ---------------------------------------------------------------------------
// One-scan with the QR commitment
// ---------------------------------------------------------------------------

func TestOneScanWithQRCommitment(t *testing.T) {
	shower, _ := dayward.NewPairIdentity()
	scanner, _ := dayward.NewPairIdentity()
	mallory, _ := dayward.NewPairIdentity()
	capability := make([]byte, 16)
	rand.Read(capability)
	invite := &dayward.OneScanInvite{
		InitiatorDisplayName:            "Alex",
		Capability:                      hex.EncodeToString(capability),
		InitiatorDID:                    shower.DID,
		InitiatorAgreementPublicKey:     shower.AgreementPublicKey,
		InitiatorPQSigningKeyCommitment: shower.PQSigningKeyCommitment(),
		SessionID:                       "os-1",
		ExpiresAt:                       dayward.NewTime(time.Date(2026, 8, 2, 13, 0, 0, 0, time.UTC)),
	}
	qr, err := dayward.EncodeOneScanQR(invite)
	if err != nil {
		t.Fatal(err)
	}
	scanned, qrBytes, err := dayward.DecodeOneScanQR(qr)
	if err != nil {
		t.Fatal(err)
	}
	mid, _ := scanned.MailboxID()
	qrSum := sha256.Sum256(qrBytes)
	qrHash := hex.EncodeToString(qrSum[:])

	// The scanner deposits its X25519, ML-DSA-65 and X-Wing keys.
	depTag, err := dayward.Transcript{
		Leg: dayward.LegOneScanDeposit, SessionID: scanned.SessionID, BindingHash: qrHash,
		Initiator: dayward.PartyIdentity{DID: scanned.InitiatorDID, AgreementPublicKey: scanned.InitiatorAgreementPublicKey},
		Responder: dayward.PartyIdentity{DID: scanner.DID, AgreementPublicKey: scanner.AgreementPublicKey},
	}.Tag(scanner.AgreementPrivateKey, scanned.InitiatorAgreementPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	deposit := &dayward.OneScanDeposit{
		ResponderDisplayName: "Blake", SessionID: scanned.SessionID, QRPayloadHash: qrHash,
		ResponderDID: scanner.DID, ResponderAgreementPublicKey: scanner.AgreementPublicKey, KeyConfirmation: depTag,
		ResponderKEMPublicKey: scanner.KEMPublicKey(), ResponderPQSigningPublicKey: scanner.PQSigningPublicKey(),
	}
	depJSON, err := deposit.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	depMsg, err := dayward.SealOneScanFirstContact(depJSON, dayward.SealOptions{
		PairID: mid, SenderDID: scanner.DID, RecipientDID: scanned.InitiatorDID,
		MyAgreementPrivateKey: scanner.AgreementPrivateKey, PeerAgreementPublicKey: scanned.InitiatorAgreementPublicKey,
	}, scanner.CompositeSigningKey())
	if err != nil {
		t.Fatal(err)
	}

	// The shower opens it and cross-checks the wrapper's ML-DSA key.
	got, err := dayward.OpenOneScanDeposit(depMsg, shower.AgreementPrivateKey, mid, shower.DID)
	if err != nil {
		t.Fatal(err)
	}
	swapped := *depMsg
	swapped.SenderPQSigningPublicKey = mallory.PQSigningPublicKey()
	if _, err := dayward.OpenOneScanDeposit(&swapped, shower.AgreementPrivateKey, mid, shower.DID); err == nil {
		t.Fatal("deposit opened under a swapped ML-DSA key")
	}

	// Confirm: the shower encapsulates to the deposit's X-Wing key.
	ss, ct, err := dayward.XWingEncapsulate(got.ResponderKEMPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	parties := dayward.OneScanPairSecretParties(invite, shower.PQSigningPublicKey(), got)
	showerPS, err := parties.DeriveAsInitiator(shower.AgreementPrivateKey, ss, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	depositHash := depMsg.DepositBindingHash()
	claim := dayward.Transcript{
		Leg: dayward.LegOneScanClaim, SessionID: invite.SessionID, BindingHash: depositHash,
		Initiator: dayward.PartyIdentity{DID: shower.DID, AgreementPublicKey: shower.AgreementPublicKey},
		Responder: dayward.PartyIdentity{DID: scanner.DID, AgreementPublicKey: scanner.AgreementPublicKey},
	}
	claimTag, err := claim.TagWithPairSecret(showerPS)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := claim.Tag(shower.AgreementPrivateKey, scanner.AgreementPublicKey); dayward.ReasonOf(err) != dayward.ReasonLegRequiresPairSecret {
		t.Fatalf("claim keyed from X25519: %v", err)
	}
	confirm := &dayward.OneScanConfirm{SessionID: invite.SessionID, DepositHash: depositHash, KEMCiphertext: ct, KeyConfirmation: claimTag}
	confirmJSON, err := confirm.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	sealOpts := dayward.SealOptions{
		PairID: mid, SenderDID: shower.DID, RecipientDID: scanner.DID,
		MyAgreementPrivateKey: shower.AgreementPrivateKey, PeerAgreementPublicKey: scanner.AgreementPublicKey,
	}
	confirmMsg, err := dayward.SealOneScanFirstContact(confirmJSON, sealOpts, shower.CompositeSigningKey())
	if err != nil {
		t.Fatal(err)
	}

	// The scanner: the shower's ML-DSA key must match the QR's commitment.
	pt, pinned, err := confirmMsg.OpenCommitted(scanner.AgreementPrivateKey, mid, scanner.DID, scanned)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pinned, shower.PQSigningPublicKey()) {
		t.Fatal("pinned the wrong key")
	}
	impostor, _ := dayward.SealOneScanFirstContact(confirmJSON, sealOpts, dayward.CompositeSigningKey{Ed25519: shower.SigningPrivateKey, MLDSA65: mallory.PQSigningKey})
	if _, _, err := impostor.OpenCommitted(scanner.AgreementPrivateKey, mid, scanner.DID, scanned); dayward.ReasonOf(err) != dayward.ReasonPQSigningKeyCommitmentMismatch {
		t.Fatalf("uncommitted ML-DSA key: %v", err)
	}
	gotConfirm, err := dayward.DecodeOneScanConfirm(pt)
	if err != nil {
		t.Fatal(err)
	}
	scannerPS, err := dayward.OneScanPairSecretParties(scanned, pinned, deposit).DeriveAsResponder(scanner.AgreementPrivateKey, scanner.KEMKey, gotConfirm.KEMCiphertext, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(scannerPS.Bytes(), showerPS.Bytes()) {
		t.Fatal("the two sides derived different PairSecrets")
	}
	if err := claim.VerifyTagWithPairSecret(scannerPS, gotConfirm.KeyConfirmation); err != nil {
		t.Fatalf("claim tag: %v", err)
	}
	// Later shower messages are opened against the pinned key.
	if _, err := confirmMsg.OpenPinned(scanner.AgreementPrivateKey, mid, scanner.DID, shower.DID, shower.AgreementPublicKey, pinned); err != nil {
		t.Fatalf("pinned: %v", err)
	}
	if _, err := impostor.OpenPinned(scanner.AgreementPrivateKey, mid, scanner.DID, shower.DID, shower.AgreementPublicKey, pinned); dayward.ReasonOf(err) != dayward.ReasonPinnedPQSigningKeyMismatch {
		t.Fatalf("re-keyed shower: %v", err)
	}

	// A Dayward 0.6 QR (no commitment) is legacy_protocol at the scan.
	var legacy map[string]any
	_ = json.Unmarshal(qrBytes, &legacy)
	delete(legacy, "initiator_pq_signing_key_commitment")
	legacyBytes, _ := json.Marshal(legacy)
	if _, _, err := dayward.DecodeOneScanQR("rdv1p:" + base64.RawURLEncoding.EncodeToString(legacyBytes)); dayward.ReasonOf(err) != dayward.ReasonLegacyProtocol {
		t.Fatalf("0.6 QR: %v", err)
	}
}
