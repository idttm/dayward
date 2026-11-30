package dayward_test

import (
	"errors"
	"fmt"
	"time"

	dayward "github.com/idttm/dayward/ports/go"
)

// Example_connectTwoPeersAndSendAMessage runs the whole thing: the three-leg
// connect handshake carried as links a human forwards, and then one encrypted,
// signed message over the resulting pair.
//
// Every step a real application must not skip is present and commented. The
// "row" structs stand in for whatever you persist; the point of writing them
// out is that the key-confirmation transcript is filled from THEM, never from
// the message in hand.
func Example_connectTwoPeersAndSendAMessage() {
	const sessionID = "6f1d5b2c-0a34-4f7e-9c11-8b2d3e4f5a60"
	now := time.Date(2026, 8, 2, 12, 34, 56, 0, time.UTC)
	links := dayward.LinkConfig{Host: "share.example"}

	// Each side generates a fresh identity FOR THIS RELATIONSHIP ONLY.
	alice, _ := dayward.NewPairIdentity()
	bob, _ := dayward.NewPairIdentity()

	// What each device persists about the handshake.
	type row struct {
		peerDID     string
		peerKey     []byte
		bindingHash string
		sessionID   string
	}
	var aliceRow, bobRow row
	aliceRow.sessionID, bobRow.sessionID = sessionID, sessionID

	// --- Leg 1: Alice → human → Bob -------------------------------------
	request := &dayward.ConnectRequest{
		DisplayName:        "Alex",
		SigningDID:         alice.DID,
		AgreementPublicKey: alice.AgreementPublicKey,
		SentAt:             dayward.NewTime(now),
		SessionID:          sessionID,
	}
	// SignConnectLeg refuses when signing_did is not this key's own DID, so a
	// message claiming a DID it was not signed by cannot exist.
	requestJWS, err := dayward.SignConnectLeg(dayward.PurposeConnectRequest, request, alice.DID, alice.SigningPrivateKey)
	if err != nil {
		panic(err)
	}
	leg1Link, _ := links.BuildConnectLink(dayward.ConnectLegRequest, sessionID, requestJWS)
	// Alice records the digest of the request SHE ACTUALLY SENT.
	aliceRow.bindingHash = dayward.JWSDigest(requestJWS)

	// --- Bob receives leg 1 ---------------------------------------------
	gotSession, gotJWS, err := links.ParseConnectLink(dayward.ConnectLegRequest, leg1Link)
	if err != nil {
		panic(err)
	}
	req, err := dayward.VerifyConnectRequestJWS(gotJWS)
	if err != nil {
		panic(err)
	}
	if req.SessionID != gotSession {
		panic("signed session_id must equal the unsigned path segment")
	}
	if err := dayward.CheckFreshness(req.SentAt, now, dayward.DefaultMaxAge, dayward.DefaultFutureTolerance); err != nil {
		panic(err)
	}
	// A HUMAN sees req.DisplayName and accepts. Nothing is persisted before
	// that, and the name is self-asserted — never present it as verified.
	bobRow.peerDID, bobRow.peerKey = req.SigningDID, req.AgreementPublicKey
	bobRow.bindingHash = dayward.JWSDigest(gotJWS)

	// --- Leg 2: Bob → human → Alice -------------------------------------
	// Slot 4/5 = the peer identity Bob PERSISTED. Slot 6/7 = Bob's OWN.
	bobTranscript := dayward.Transcript{
		Leg:         dayward.LegAccept,
		SessionID:   bobRow.sessionID,
		BindingHash: bobRow.bindingHash,
		Initiator:   dayward.PartyIdentity{DID: bobRow.peerDID, AgreementPublicKey: bobRow.peerKey},
		Responder:   dayward.PartyIdentity{DID: bob.DID, AgreementPublicKey: bob.AgreementPublicKey},
	}
	bobTag, err := bobTranscript.Tag(bob.AgreementPrivateKey, bobRow.peerKey)
	if err != nil {
		panic(err)
	}
	accept := &dayward.ConnectAccept{
		DisplayName:        "Blake",
		SigningDID:         bob.DID,
		AgreementPublicKey: bob.AgreementPublicKey,
		SentAt:             dayward.NewTime(now),
		SessionID:          sessionID,
		RequestHash:        bobRow.bindingHash,
		KeyConfirmation:    bobTag,
	}
	acceptJWS, _ := dayward.SignConnectLeg(dayward.PurposeConnectAccept, accept, bob.DID, bob.SigningPrivateKey)
	leg2Link, _ := links.BuildConnectLink(dayward.ConnectLegAccept, sessionID, acceptJWS)

	// --- Alice receives leg 2 -------------------------------------------
	gotSession, gotJWS, _ = links.ParseConnectLink(dayward.ConnectLegAccept, leg2Link)
	acc, err := dayward.VerifyConnectAcceptJWS(gotJWS)
	if err != nil {
		panic(err)
	}
	if acc.SessionID != gotSession || acc.SigningDID == alice.DID {
		panic("session mismatch or self-connect")
	}
	// The cheap gate BEFORE the ECDH: it keeps "the wrong link got pasted"
	// reporting as a hash mismatch rather than as an alarming key-confirmation
	// failure, and the ECDH never runs on input a cheaper check already refused.
	if acc.RequestHash != aliceRow.bindingHash {
		panic("request_hash does not match what Alice sent")
	}
	aliceCheck := dayward.Transcript{
		Leg:         dayward.LegAccept,
		SessionID:   aliceRow.sessionID,
		BindingHash: aliceRow.bindingHash, // from the row, not from the message
		Initiator:   dayward.PartyIdentity{DID: alice.DID, AgreementPublicKey: alice.AgreementPublicKey},
		Responder:   dayward.PartyIdentity{DID: acc.SigningDID, AgreementPublicKey: acc.AgreementPublicKey},
	}
	if err := aliceCheck.VerifyTag(alice.AgreementPrivateKey, acc.AgreementPublicKey, acc.KeyConfirmation); err != nil {
		panic(err)
	}
	// Only now does Alice write anything.
	aliceRow.peerDID, aliceRow.peerKey = acc.SigningDID, acc.AgreementPublicKey
	alicePairID, _ := dayward.DerivePairIDChecked(alice.DID, aliceRow.peerDID)

	// --- Leg 3: Alice → human → Bob -------------------------------------
	acceptHash := dayward.JWSDigest(gotJWS)
	ackTranscript := dayward.Transcript{
		Leg:         dayward.LegAck,
		SessionID:   sessionID,
		BindingHash: acceptHash,
		Initiator:   dayward.PartyIdentity{DID: alice.DID, AgreementPublicKey: alice.AgreementPublicKey},
		Responder:   dayward.PartyIdentity{DID: aliceRow.peerDID, AgreementPublicKey: aliceRow.peerKey},
	}
	ackTag, _ := ackTranscript.Tag(alice.AgreementPrivateKey, aliceRow.peerKey)
	ack := &dayward.ConnectAck{
		SessionID:       sessionID,
		SigningDID:      alice.DID,
		AcceptHash:      acceptHash,
		KeyConfirmation: ackTag,
	}
	ackJWS, _ := dayward.SignConnectLeg(dayward.PurposeConnectAck, ack, alice.DID, alice.SigningPrivateKey)
	// Mint or persist this link BEFORE any irreversible transition: if the human
	// dismisses the screen holding it, the two devices are stranded forever.
	leg3Link, _ := links.BuildConnectLink(dayward.ConnectLegAck, sessionID, ackJWS)

	// --- Bob receives leg 3 ---------------------------------------------
	bobRow.bindingHash = dayward.JWSDigest(acceptJWS)
	_, gotJWS, _ = links.ParseConnectLink(dayward.ConnectLegAck, leg3Link)
	gotAck, err := dayward.VerifyConnectAckJWS(gotJWS)
	if err != nil {
		panic(err)
	}
	// Not merely "some valid DID" — the specific peer DID on this row.
	if gotAck.SigningDID != bobRow.peerDID || gotAck.AcceptHash != bobRow.bindingHash {
		panic("ack does not belong to this row")
	}
	bobCheck := dayward.Transcript{
		Leg:         dayward.LegAck,
		SessionID:   bobRow.sessionID,
		BindingHash: bobRow.bindingHash,
		Initiator:   dayward.PartyIdentity{DID: bobRow.peerDID, AgreementPublicKey: bobRow.peerKey},
		Responder:   dayward.PartyIdentity{DID: bob.DID, AgreementPublicKey: bob.AgreementPublicKey},
	}
	if err := bobCheck.VerifyTag(bob.AgreementPrivateKey, bobRow.peerKey, gotAck.KeyConfirmation); err != nil {
		panic(err)
	}
	bobPairID, _ := dayward.DerivePairIDChecked(bob.DID, bobRow.peerDID)
	if alicePairID != bobPairID {
		panic("pairId mismatch")
	}
	// The relay mailbox is NOT the pairId. It comes from the shared secret, which
	// only these two devices can compute (TRANSPORT.md §13.11).
	aliceMailbox, err := dayward.MailboxAddress(alice.AgreementPrivateKey, aliceRow.peerKey, alicePairID)
	if err != nil {
		panic(err)
	}
	bobMailbox, err := dayward.MailboxAddress(bob.AgreementPrivateKey, bobRow.peerKey, bobPairID)
	if err != nil {
		panic(err)
	}
	fmt.Println("both sides derived the same mailbox:", aliceMailbox == bobMailbox)

	// --- One message over the pair --------------------------------------
	message := &dayward.ProtocolMessage{
		Header: dayward.MessageHeader{
			ProtocolVersion: dayward.ProtocolVersion,
			ContextID:       "ctx-1",
			MessageID:       "m-1",
			SentAt:          dayward.NewTime(now),
		},
		Intent: dayward.IntentMeetInviteV1,
		Body: &dayward.Proposal{
			ProposalID: "p-1",
			Title:      "Coffee",
			Slots: []dayward.TimeSlot{{
				Start: dayward.NewTime(now.Add(24 * time.Hour)),
				End:   dayward.NewTime(now.Add(25 * time.Hour)),
			}},
		},
	}
	plaintext, _ := message.CanonicalJSON()
	sealed, err := dayward.Seal(plaintext, dayward.SealOptions{
		PairID:                 alicePairID,
		SenderDID:              alice.DID,
		RecipientDID:           aliceRow.peerDID,
		MyAgreementPrivateKey:  alice.AgreementPrivateKey,
		PeerAgreementPublicKey: aliceRow.peerKey,
	})
	if err != nil {
		panic(err)
	}
	signed, _ := dayward.SignEnvelope(sealed, alice.SigningPrivateKey)
	// {"jws":"…"}: the body you POST to the relay under aliceMailbox.
	body, _ := signed.MarshalJSON()

	// Bob's side. The verifying key is the one ON BOB'S ROW — never one derived
	// from anything inside the message.
	var received dayward.SignedEnvelope
	if err := received.UnmarshalJSON(body); err != nil {
		panic(err)
	}
	peerSigningKey, _ := dayward.DecodeDIDKey(bobRow.peerDID)
	_, opened, err := dayward.OpenSigned(&received, peerSigningKey, dayward.OpenOptions{
		PairID:                 bobPairID,
		MyAgreementPrivateKey:  bob.AgreementPrivateKey,
		PeerAgreementPublicKey: bobRow.peerKey,
		ExpectedRecipientDID:   bob.DID,
	})
	if err != nil {
		panic(err)
	}
	decoded, err := dayward.DecodeProtocolMessage(opened)
	if err != nil {
		panic(err)
	}
	proposal := decoded.Body.(*dayward.Proposal)
	fmt.Printf("Blake received %q from %s\n", proposal.Title, "Alex")

	// A message that verifies but names somebody else as sender is refused.
	_, _, err = dayward.OpenSigned(&received, peerSigningKey, dayward.OpenOptions{
		PairID:                 bobPairID,
		MyAgreementPrivateKey:  bob.AgreementPrivateKey,
		PeerAgreementPublicKey: bobRow.peerKey,
		ExpectedRecipientDID:   "did:key:z6Mkj7EbzZQqoCnU8vHRDdsuEBPcPudd21mJAyjw2Ej7KrfS",
	})
	fmt.Println("misaddressed envelope refused:", errors.Is(err, dayward.ErrRecipientMismatch))

	// Output:
	// both sides derived the same mailbox: true
	// Blake received "Coffee" from Alex
	// misaddressed envelope refused: true
}
