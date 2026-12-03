package dayward_test

// The 0.7 spec pass: flow-level rules that have no vector (PROTOCOL.md §8.2,
// §8.6, §8.9, §8.11; TRANSPORT.md §13.10.3, §14.3, §14.4).

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	dayward "github.com/idttm/dayward/ports/go"
)

const family = "\U0001F468‍\U0001F469‍\U0001F467‍\U0001F466" // 25 UTF-8 bytes, one cluster

func wantReason(t *testing.T, what string, err error, want dayward.Reason) {
	t.Helper()
	if got := dayward.ReasonOf(err); got != want {
		t.Fatalf("%s: got %q (%v), want %q", what, got, err, want)
	}
}

// ---------------------------------------------------------------------------
// display_name (§8.2)
// ---------------------------------------------------------------------------

func TestTruncateDisplayNameKeepsWholeClusters(t *testing.T) {
	long := strings.Repeat(family, 20) // 500 bytes
	if got := dayward.TruncateDisplayName(long); got != strings.Repeat(family, 10) {
		t.Fatalf("family emoji: %d bytes", len(got)) // an eleventh would be 275
	}
	if got := dayward.TruncateDisplayName(strings.Repeat("a", 255) + "é"); got != strings.Repeat("a", 255) {
		t.Fatalf("a combining mark was cut off its letter: %q", got[250:])
	}
	flag := "\U0001F1FA\U0001F1F8" // 8 bytes
	if got := dayward.TruncateDisplayName(strings.Repeat(flag, 40)); got != strings.Repeat(flag, 32) {
		t.Fatalf("flags: %d bytes", len(got))
	}
	if got := dayward.TruncateDisplayName("Alice"); got != "Alice" {
		t.Fatal("a short name changed")
	}
	// Hangul jamo and an Indic conjunct stay whole.
	ga := "각" // one L V T cluster, 9 bytes
	if got := dayward.TruncateDisplayName(strings.Repeat("a", 250) + ga); got != strings.Repeat("a", 250) {
		t.Fatalf("hangul: %q", got[250:])
	}
	ksha := "क्ष" // क्ष, 9 bytes
	if got := dayward.TruncateDisplayName(strings.Repeat("a", 250) + ksha); got != strings.Repeat("a", 250) {
		t.Fatalf("conjunct: %q", got[250:])
	}
}

func TestDisplayNameByteCap(t *testing.T) {
	alice, _ := dayward.NewPairIdentity()
	req := &dayward.ConnectRequest{
		DisplayName: strings.Repeat("é", 128), SigningDID: alice.DID, AgreementPublicKey: alice.AgreementPublicKey,
		SentAt: dayward.NewTime(time.Now()), SessionID: flowSession, InitiatorPQSigningKeyCommitment: alice.PQSigningKeyCommitment(),
	}
	if err := req.Validate(); err != nil { // 256 bytes, 128 scalars
		t.Fatalf("256 bytes: %v", err)
	}
	req.DisplayName += "a"
	wantReason(t, "257 bytes", req.Validate(), dayward.ReasonInvalidDisplayName)
	req.DisplayName = "​"
	wantReason(t, "zero-width space only", req.Validate(), dayward.ReasonInvalidDisplayName)
}

func TestSendersTruncateDisplayNames(t *testing.T) {
	long := strings.Repeat(family, 20)
	cut := strings.Repeat(family, 10)
	r := newConnectRun(t, long, long)
	req, err := dayward.VerifyConnectRequestJWS(r.request.JWS)
	if err != nil || req.DisplayName != cut {
		t.Fatalf("request name: %v", err)
	}
	acc, err := dayward.VerifyConnectAcceptJWS(r.accept.JWS)
	if err != nil || acc.DisplayName != cut {
		t.Fatalf("accept name: %v", err)
	}
	s := newOneScan(t)
	s.invite.InitiatorDisplayName = long
	qr, err := dayward.EncodeOneScanQR(s.invite)
	if err != nil {
		t.Fatal(err)
	}
	scanned, _, err := dayward.DecodeOneScanQR(qr)
	if err != nil || scanned.InitiatorDisplayName != cut {
		t.Fatalf("invite name: %v", err)
	}
	dep := s.depositFields()
	dep.ResponderDisplayName = long
	raw, err := dep.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	back, err := dayward.DecodeOneScanDeposit(raw)
	if err != nil || back.ResponderDisplayName != cut {
		t.Fatalf("deposit name: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Connect links (§14.3, §14.4)
// ---------------------------------------------------------------------------

func TestConnectLinkParseOrderAndReasons(t *testing.T) {
	cfg := dayward.LinkConfig{}
	host := dayward.DefaultLinkHost
	link := func(h, path, fragment string) string { return "https://" + h + path + flowSession + fragment }
	ok := "#j=e30.e30.AAAA"
	for _, c := range []struct {
		name string
		leg  dayward.ConnectLeg
		url  string
		want dayward.Reason
	}{
		{"scheme", dayward.ConnectLegRequest, "http://" + host + "/connect/" + flowSession + ok, dayward.ReasonWrongScheme},
		{"space", dayward.ConnectLegRequest, link(host, "/connect/", " "+ok), dayward.ReasonInvalidLink},
		{"userinfo", dayward.ConnectLegRequest, link("u@"+host, "/connect/", ok), dayward.ReasonInvalidLink},
		{"port", dayward.ConnectLegRequest, link(host+":443", "/connect/", ok), dayward.ReasonInvalidLink},
		{"query", dayward.ConnectLegRequest, link(host, "/connect/", "?x=1"+ok), dayward.ReasonInvalidLink},
		{"percent", dayward.ConnectLegRequest, link(host, "/connect/%2e/", ok), dayward.ReasonInvalidLink},
		{"dot segment", dayward.ConnectLegRequest, link(host, "/connect/../connect/", ok), dayward.ReasonInvalidLink},
		{"host", dayward.ConnectLegRequest, link("other.example.com", "/connect/", ok), dayward.ReasonWrongHost},
		{"another leg's prefix", dayward.ConnectLegRequest, link(host, "/connect-ack/", ok), dayward.ReasonUnsupportedPath},
		{"too long", dayward.ConnectLegRequest, link(host, "/connect/", ok+strings.Repeat("A", 1600)), dayward.ReasonLinkTooLong},
		{"not a uuid", dayward.ConnectLegRequest, "https://" + host + "/connect/not-a-uuid" + ok, dayward.ReasonInvalidLink},
		{"no fragment", dayward.ConnectLegRequest, link(host, "/connect/", ""), dayward.ReasonMissingFragment},
		{"empty fragment", dayward.ConnectLegRequest, link(host, "/connect/", "#"), dayward.ReasonMissingFragment},
		{"0.6 request", dayward.ConnectLegRequest, link(host, "/connect/", "#p=e30"), dayward.ReasonLegacyProtocol},
		{"0.6 accept", dayward.ConnectLegAccept, link(host, "/connect-accept/", "#p=e30"), dayward.ReasonLegacyProtocol},
		{"0.6 ack", dayward.ConnectLegAck, link(host, "/connect-ack/", "#p=e30"), dayward.ReasonLegacyProtocol},
		{"empty j", dayward.ConnectLegRequest, link(host, "/connect/", "#j="), dayward.ReasonInvalidFragmentPayload},
		{"two segments", dayward.ConnectLegRequest, link(host, "/connect/", "#j=e30.e30"), dayward.ReasonInvalidFragmentPayload},
		{"other prefix", dayward.ConnectLegRequest, link(host, "/connect/", "#x=e30.e30.AAAA"), dayward.ReasonInvalidFragmentPayload},
	} {
		_, _, err := cfg.ParseConnectLink(c.leg, c.url)
		wantReason(t, c.name, err, c.want)
	}
}

func TestConnectLinkBuilderCapAndProofOfPossession(t *testing.T) {
	cfg := dayward.LinkConfig{}
	base, err := cfg.BuildConnectLink(dayward.ConnectLegRequest, flowSession, "e30.e30.A")
	if err != nil {
		t.Fatal(err)
	}
	fill := strings.Repeat("A", dayward.MaxConnectLinkUTF8Bytes-len(base)+1)
	atCap, err := cfg.BuildConnectLink(dayward.ConnectLegRequest, flowSession, "e30.e30."+fill)
	if err != nil || len(atCap) != dayward.MaxConnectLinkUTF8Bytes {
		t.Fatalf("at the cap: %d bytes, %v", len(atCap), err)
	}
	_, err = cfg.BuildConnectLink(dayward.ConnectLegRequest, flowSession, "e30.e30."+fill+"A")
	wantReason(t, "one byte over", err, dayward.ReasonLinkTooLong)

	// Every JWS failure of a link leg is proof_of_possession_failed; the JWS
	// layer keeps its own name underneath.
	r := newConnectRun(t, "Alex", "Blake")
	parts := strings.Split(r.request.JWS, ".")
	sig := []byte(parts[2])
	if sig[0] == 'B' {
		sig[0] = 'C'
	} else {
		sig[0] = 'B'
	}
	tampered := parts[0] + "." + parts[1] + "." + string(sig)
	reqLink, _ := cfg.BuildConnectLink(dayward.ConnectLegRequest, flowSession, tampered)
	_, _, err = cfg.VerifyConnectRequestLink(reqLink)
	wantReason(t, "bad signature", err, dayward.ReasonProofOfPossessionFailed)
	_, err = dayward.VerifyConnectRequestJWS(tampered)
	wantReason(t, "the JWS layer", err, dayward.ReasonSignatureVerificationFail)
	wrongLeg, _ := cfg.BuildConnectLink(dayward.ConnectLegRequest, flowSession, r.accept.JWS)
	_, _, err = cfg.VerifyConnectRequestLink(wrongLeg)
	wantReason(t, "an accept under /connect/", err, dayward.ReasonProofOfPossessionFailed)
	// The one exception (§14.3 step 11): a 0.6 header inside a #j= link is
	// legacy_protocol, passed through from the JWS layer. The header is checked
	// before the signature, so leg 1's own signature segment serves.
	legacyHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","typ":"rdv-connect-req+jws"}`))
	v06Link, _ := cfg.BuildConnectLink(dayward.ConnectLegRequest, flowSession, legacyHeader+"."+parts[1]+"."+parts[2])
	_, _, err = cfg.VerifyConnectRequestLink(v06Link)
	wantReason(t, "a 0.6 JWS in a #j= link", err, dayward.ReasonLegacyProtocol)
	honest, _ := cfg.BuildConnectLink(dayward.ConnectLegRequest, flowSession, r.request.JWS)
	if _, _, err := cfg.VerifyConnectRequestLink(honest); err != nil {
		t.Fatalf("honest link: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Connect flow (§8.6, §8.11)
// ---------------------------------------------------------------------------

func signAccept(t *testing.T, acc dayward.ConnectAccept, by *dayward.PairIdentity) string {
	t.Helper()
	jws, err := dayward.SignConnectLeg(dayward.PurposeConnectAccept, &acc, by.DID, by.SigningPrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	return jws
}

func signAck(t *testing.T, ack dayward.ConnectAck, by *dayward.PairIdentity) string {
	t.Helper()
	jws, err := dayward.SignConnectLeg(dayward.PurposeConnectAck, &ack, by.DID, by.SigningPrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	return jws
}

func TestSelfConnectAndSelfAckArePeerMismatch(t *testing.T) {
	r := newConnectRun(t, "Alex", "Blake")
	// Leg 2 signed by the initiator itself, answering its own request.
	selfAccept := *r.accept.Accept
	selfAccept.SigningDID = r.alice.DID
	selfAccept.AgreementPublicKey = r.alice.AgreementPublicKey
	_, err := dayward.MakeConnectAck(r.request.JWS, signAccept(t, selfAccept, r.alice), r.relay.List(r.accept.CarrierMailbox), r.alice)
	wantReason(t, "self accept", err, dayward.ReasonPeerMismatch)

	// Leg 3 signed by the responder itself: Blake's own request, accept and ack.
	now := dayward.NewTime(time.Date(2026, 8, 2, 12, 34, 56, 0, time.UTC))
	own, err := dayward.MakeConnectRequest(r.bob, "Blake", now, flowSession)
	if err != nil {
		t.Fatal(err)
	}
	ownAccept := *r.accept.Accept
	ownAccept.RequestHash = dayward.JWSDigest(own.JWS)
	acceptJWS := signAccept(t, ownAccept, r.bob)
	ack := *r.ack.Ack
	ack.SigningDID = r.bob.DID
	ack.AcceptHash = dayward.JWSDigest(acceptJWS)
	_, err = dayward.CompleteConnectAsResponder(own.JWS, acceptJWS, signAck(t, ack, r.bob), r.relay.List(r.ack.CarrierMailbox), r.bob)
	wantReason(t, "self ack", err, dayward.ReasonPeerMismatch)
}

func TestConnectFlowKeyConfirmationIsTagMismatch(t *testing.T) {
	r := newConnectRun(t, "Alex", "Blake")
	badAccept := *r.accept.Accept
	badAccept.KeyConfirmation = make([]byte, 32)
	_, err := dayward.MakeConnectAck(r.request.JWS, signAccept(t, badAccept, r.bob), r.relay.List(r.accept.CarrierMailbox), r.alice)
	wantReason(t, "leg 2", err, dayward.ReasonTagMismatch)
	badAck := *r.ack.Ack
	badAck.KeyConfirmation = make([]byte, 32)
	_, err = dayward.CompleteConnectAsResponder(r.request.JWS, r.accept.JWS, signAck(t, badAck, r.alice), r.relay.List(r.ack.CarrierMailbox), r.bob)
	wantReason(t, "leg 3", err, dayward.ReasonTagMismatch)
}

func TestFreshnessReasons(t *testing.T) {
	now := time.Date(2026, 8, 2, 12, 0, 0, 0, time.UTC)
	err := dayward.CheckFreshness(dayward.NewTime(now.Add(-dayward.DefaultMaxAge-time.Second)), now, dayward.DefaultMaxAge, dayward.DefaultFutureTolerance)
	wantReason(t, "old leg", err, dayward.ReasonExpired)
	err = dayward.CheckFreshness(dayward.NewTime(now.Add(time.Hour)), now, dayward.DefaultMaxAge, dayward.DefaultFutureTolerance)
	wantReason(t, "future leg", err, dayward.ReasonSentInFuture)
	if err := dayward.CheckOneScanFreshness(now, now); err != nil {
		t.Fatalf("at the deadline: %v", err)
	}
	wantReason(t, "past the deadline", dayward.CheckOneScanFreshness(now, now.Add(time.Second)), dayward.ReasonExpired)
}

// ---------------------------------------------------------------------------
// One-scan (§13.10.3)
// ---------------------------------------------------------------------------

type oneScan struct {
	shower, scanner, mallory *dayward.PairIdentity
	invite, scanned          *dayward.OneScanInvite
	mid, qrHash              string
}

func newOneScan(t *testing.T) *oneScan {
	t.Helper()
	s := &oneScan{}
	s.shower, _ = dayward.NewPairIdentity()
	s.scanner, _ = dayward.NewPairIdentity()
	s.mallory, _ = dayward.NewPairIdentity()
	capability := make([]byte, 16)
	rand.Read(capability)
	s.invite = &dayward.OneScanInvite{
		InitiatorDisplayName: "Alex", Capability: hex.EncodeToString(capability),
		InitiatorDID: s.shower.DID, InitiatorAgreementPublicKey: s.shower.AgreementPublicKey,
		InitiatorPQSigningKeyCommitment: s.shower.PQSigningKeyCommitment(), SessionID: "os-1",
		ExpiresAt: dayward.NewTime(time.Date(2026, 8, 2, 13, 0, 0, 0, time.UTC)),
	}
	qr, err := dayward.EncodeOneScanQR(s.invite)
	if err != nil {
		t.Fatal(err)
	}
	scanned, raw, err := dayward.DecodeOneScanQR(qr)
	if err != nil {
		t.Fatal(err)
	}
	s.scanned = scanned
	s.mid, _ = scanned.MailboxID()
	sum := sha256.Sum256(raw)
	s.qrHash = hex.EncodeToString(sum[:])
	return s
}

func (s *oneScan) depositFields() *dayward.OneScanDeposit {
	tag, _ := dayward.Transcript{
		Leg: dayward.LegOneScanDeposit, SessionID: s.scanned.SessionID, BindingHash: s.qrHash,
		Initiator: dayward.PartyIdentity{DID: s.scanned.InitiatorDID, AgreementPublicKey: s.scanned.InitiatorAgreementPublicKey},
		Responder: dayward.PartyIdentity{DID: s.scanner.DID, AgreementPublicKey: s.scanner.AgreementPublicKey},
	}.Tag(s.scanner.AgreementPrivateKey, s.scanned.InitiatorAgreementPublicKey)
	return &dayward.OneScanDeposit{
		ResponderDisplayName: "Blake", SessionID: s.scanned.SessionID, QRPayloadHash: s.qrHash,
		ResponderDID: s.scanner.DID, ResponderAgreementPublicKey: s.scanner.AgreementPublicKey, KeyConfirmation: tag,
		ResponderKEMPublicKey: s.scanner.KEMPublicKey(), ResponderPQSigningPublicKey: s.scanner.PQSigningPublicKey(),
	}
}

// sealDeposit seals d as the scanner (signed and wrapped with its keys).
func (s *oneScan) sealDeposit(t *testing.T, d *dayward.OneScanDeposit) *dayward.OneScanFirstContactMessage {
	t.Helper()
	raw, err := d.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	msg, err := dayward.SealOneScanFirstContact(raw, dayward.SealOptions{
		PairID: s.mid, SenderDID: s.scanner.DID, RecipientDID: s.scanned.InitiatorDID,
		MyAgreementPrivateKey: s.scanner.AgreementPrivateKey, PeerAgreementPublicKey: s.scanned.InitiatorAgreementPublicKey,
	}, s.scanner.CompositeSigningKey())
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

// showerMessage seals plaintext from the shower to the scanner.
func (s *oneScan) showerMessage(t *testing.T, plaintext []byte) *dayward.OneScanFirstContactMessage {
	t.Helper()
	msg, err := dayward.SealOneScanFirstContact(plaintext, dayward.SealOptions{
		PairID: s.mid, SenderDID: s.shower.DID, RecipientDID: s.scanner.DID,
		MyAgreementPrivateKey: s.shower.AgreementPrivateKey, PeerAgreementPublicKey: s.scanner.AgreementPublicKey,
	}, s.shower.CompositeSigningKey())
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

func TestOneScanScannerCrossChecksTheWrapperAgreementKey(t *testing.T) {
	s := newOneScan(t)
	receipt := &dayward.OneScanLockReceipt{SessionID: "os-1", AcceptedDepositHash: strings.Repeat("a", 64), KeyConfirmation: make([]byte, 32)}
	raw, _ := receipt.CanonicalJSON()
	msg := s.showerMessage(t, raw)
	if _, _, err := msg.OpenCommitted(s.scanner.AgreementPrivateKey, s.mid, s.scanner.DID, s.scanned); err != nil {
		t.Fatalf("honest receipt: %v", err)
	}
	swapped := *msg
	swapped.SenderAgreementPublicKey = s.mallory.AgreementPublicKey
	_, _, err := swapped.OpenCommitted(s.scanner.AgreementPrivateKey, s.mid, s.scanner.DID, s.scanned)
	wantReason(t, "first shower message", err, dayward.ReasonSenderAgreementKeyMismatch)
	_, err = swapped.OpenPinned(s.scanner.AgreementPrivateKey, s.mid, s.scanner.DID, s.shower.DID, s.shower.AgreementPublicKey, s.shower.PQSigningPublicKey())
	wantReason(t, "pinned shower", err, dayward.ReasonSenderAgreementKeyMismatch)
}

func TestOneScanShowerDepositChecksInOrder(t *testing.T) {
	s := newOneScan(t)
	open := func(d *dayward.OneScanDeposit) error {
		_, err := dayward.OpenOneScanDeposit(s.sealDeposit(t, d), s.shower.AgreementPrivateKey, s.mid, s.shower.DID)
		return err
	}
	if err := open(s.depositFields()); err != nil {
		t.Fatalf("honest deposit: %v", err)
	}
	d := s.depositFields()
	d.ResponderAgreementPublicKey, d.ResponderDID = s.mallory.AgreementPublicKey, s.mallory.DID
	wantReason(t, "agreement key first", open(d), dayward.ReasonSenderAgreementKeyMismatch)
	d = s.depositFields()
	d.ResponderDID = s.mallory.DID
	wantReason(t, "responder_did", open(d), dayward.ReasonResponderDIDMismatch)
	d = s.depositFields()
	d.ResponderPQSigningPublicKey = s.mallory.PQSigningPublicKey()
	wantReason(t, "ML-DSA key", open(d), dayward.ReasonPinnedPQSigningKeyMismatch)

	// Then the session and the QR hash, before the tag.
	d = s.depositFields()
	d.SessionID = "other"
	wantReason(t, "session", d.CheckBinding(s.invite, s.qrHash), dayward.ReasonSessionMismatch)
	d = s.depositFields()
	d.QRPayloadHash = strings.Repeat("0", 64)
	wantReason(t, "qr hash", d.CheckBinding(s.invite, s.qrHash), dayward.ReasonQRPayloadHashMismatch)
	if err := s.depositFields().CheckBinding(s.invite, s.qrHash); err != nil {
		t.Fatalf("honest binding: %v", err)
	}

	// A scanner decline to the shower: the pinned (deposit's) keys.
	decline := s.sealDeposit(t, s.depositFields())
	decline.SenderAgreementPublicKey = s.mallory.AgreementPublicKey
	_, err := decline.OpenPinned(s.shower.AgreementPrivateKey, s.mid, s.shower.DID, s.scanner.DID, s.scanner.AgreementPublicKey, s.scanner.PQSigningPublicKey())
	wantReason(t, "decline wrapper key", err, dayward.ReasonSenderAgreementKeyMismatch)
}

func TestOneScanScannerGatesBeforeTheTag(t *testing.T) {
	s := newOneScan(t)
	held := strings.Repeat("ab", 32)
	receipt := &dayward.OneScanLockReceipt{SessionID: "other", AcceptedDepositHash: held, KeyConfirmation: make([]byte, 32)}
	wantReason(t, "receipt session", receipt.CheckBinding(s.scanned, held), dayward.ReasonSessionMismatch)
	receipt.SessionID = "os-1"
	wantReason(t, "receipt hash", receipt.CheckBinding(s.scanned, strings.Repeat("cd", 32)), dayward.ReasonDepositHashMismatch)
	confirm := &dayward.OneScanConfirm{SessionID: "os-1", DepositHash: strings.Repeat("0", 64)}
	wantReason(t, "confirm hash", confirm.CheckBinding(s.scanned, held), dayward.ReasonDepositHashMismatch)
	decline := &dayward.OneScanDecline{SessionID: "os-1", DeclinedDepositHash: strings.Repeat("0", 64)}
	wantReason(t, "decline hash", decline.CheckBinding(s.scanned, held), dayward.ReasonDepositHashMismatch)

	// The receipt's tag is the one key_confirmation_mismatch of §8.11; the
	// other one-scan legs say tag_mismatch.
	tr := dayward.Transcript{
		SessionID: "os-1", BindingHash: held,
		Initiator: dayward.PartyIdentity{DID: s.shower.DID, AgreementPublicKey: s.shower.AgreementPublicKey},
		Responder: dayward.PartyIdentity{DID: s.scanner.DID, AgreementPublicKey: s.scanner.AgreementPublicKey},
	}
	for leg, want := range map[dayward.ConfirmationLeg]dayward.Reason{
		dayward.LegOneScanReceipt: dayward.ReasonKeyConfirmationMismatch,
		dayward.LegOneScanDecline: dayward.ReasonTagMismatch,
		dayward.LegOneScanDeposit: dayward.ReasonTagMismatch,
	} {
		tr.Leg = leg
		wantReason(t, leg.String(), tr.VerifyTag(s.scanner.AgreementPrivateKey, s.shower.AgreementPublicKey, make([]byte, 32)), want)
	}
	tr.Leg = dayward.LegOneScanClaim
	ps, err := dayward.NewPairSecret(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	wantReason(t, "claim", tr.VerifyTagWithPairSecret(ps, make([]byte, 32)), dayward.ReasonTagMismatch)
}

// ---------------------------------------------------------------------------
// X-Wing (§3.6, §8.9)
// ---------------------------------------------------------------------------

func TestXWingModulusCheck(t *testing.T) {
	k, _ := dayward.GenerateXWingPrivateKey()
	withCoefficient := func(v uint16) []byte {
		pk := k.PublicKey()
		pk[0] = byte(v)
		pk[1] = pk[1]&0xF0 | byte(v>>8)
		return pk
	}
	if err := dayward.ValidateKEMPublicKey(withCoefficient(3328)); err != nil {
		t.Fatalf("q-1: %v", err)
	}
	bad := withCoefficient(3329)
	if dayward.XWingPublicKeyPassesModulusCheck(bad) {
		t.Fatal("a coefficient of q passed")
	}
	wantReason(t, "decode", dayward.ValidateKEMPublicKey(bad), dayward.ReasonInvalidKEMPublicKey)
	_, _, err := dayward.XWingEncapsulate(bad)
	wantReason(t, "encapsulate", err, dayward.ReasonInvalidKEMPublicKey)
}

func TestXWingLowOrderCiphertextPart(t *testing.T) {
	k, _ := dayward.GenerateXWingPrivateKey()
	_, ct, err := dayward.XWingEncapsulate(k.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	pPlus1 := append(bytes.Repeat([]byte{0xff}, 31), 0x7f)
	pPlus1[0] = 0xee
	for name, point := range map[string][]byte{
		"zero":              make([]byte, 32),
		"one":               append([]byte{1}, make([]byte, 31)...),
		"p+1, high bit set": append(append([]byte(nil), pPlus1[:31]...), 0xff),
	} {
		bad := append(append([]byte(nil), ct[:len(ct)-32]...), point...)
		if !dayward.XWingCiphertextHasLowOrderX25519Part(bad) {
			t.Fatalf("%s: not recognised", name)
		}
		_, err := k.Decapsulate(bad)
		wantReason(t, name, err, dayward.ReasonDecapsulationFailed)
	}
	if dayward.XWingCiphertextHasLowOrderX25519Part(ct) {
		t.Fatal("an honest ciphertext was flagged")
	}
	if _, err := k.Decapsulate(ct); err != nil {
		t.Fatalf("honest ciphertext: %v", err)
	}
}
