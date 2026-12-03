package dayward_test

import (
	"bytes"
	"errors"
	"fmt"
	"time"

	dayward "github.com/idttm/dayward/ports/go"
)

// memoryRelay stands in for the relay's mailbox API (TRANSPORT.md §13.3):
// append with first-writer-wins dedupe by messageId, and list.
type memoryRelay struct {
	boxes map[string][][]byte
	seen  map[string]bool
}

func newMemoryRelay() *memoryRelay {
	return &memoryRelay{boxes: map[string][][]byte{}, seen: map[string]bool{}}
}

func (r *memoryRelay) Append(mailbox, messageID string, body []byte) {
	if r.seen[mailbox+"/"+messageID] {
		return // a retried carrier POST is idempotent
	}
	r.seen[mailbox+"/"+messageID] = true
	r.boxes[mailbox] = append(r.boxes[mailbox], append([]byte(nil), body...))
}

func (r *memoryRelay) List(mailbox string) [][]byte { return r.boxes[mailbox] }

// Example_connectTwoPeersAndSendAMessage runs the whole wire-0.2 flow: the
// three-leg connect handshake carried as small links a human forwards, with the
// post-quantum material on two relay-carried PQ carriers, and then one
// encrypted, composite-signed message over the resulting pair.
//
// The Make*/Complete* functions are pure: the application does the relay IO,
// the persistence and the human confirmation between them.
func Example_connectTwoPeersAndSendAMessage() {
	const sessionID = "6f1d5b2c-0a34-4f7e-9c11-8b2d3e4f5a60"
	now := time.Date(2026, 8, 2, 12, 34, 56, 0, time.UTC)
	links := dayward.LinkConfig{Host: "share.example"}
	relay := newMemoryRelay()

	// Each side generates a fresh identity FOR THIS RELATIONSHIP ONLY:
	// Ed25519 + X25519 + ML-DSA-65 + X-Wing.
	alice, _ := dayward.NewPairIdentity()
	bob, _ := dayward.NewPairIdentity()

	// --- Leg 1: Alice → human → Bob (commits to Alice's ML-DSA-65 key) ----
	request, err := dayward.MakeConnectRequest(alice, "Alex", dayward.NewTime(now), sessionID)
	if err != nil {
		panic(err)
	}
	link1, _ := links.BuildConnectLink(dayward.ConnectLegRequest, sessionID, request.JWS)

	// Bob receives leg 1: parse, verify, check freshness, show the name.
	gotSession, received1, err := links.ParseConnectLink(dayward.ConnectLegRequest, link1)
	if err != nil {
		panic(err)
	}
	req, err := dayward.VerifyConnectRequestJWS(received1)
	if err != nil || req.SessionID != gotSession {
		panic("bad request link")
	}
	if err := dayward.CheckFreshness(req.SentAt, now, dayward.DefaultMaxAge, dayward.DefaultFutureTolerance); err != nil {
		panic(err)
	}

	// --- Leg 2: Bob → human → Alice. POST the carrier FIRST, then share ----
	accept, err := dayward.MakeConnectAccept(received1, bob, "Blake", dayward.NewTime(now))
	if err != nil {
		panic(err)
	}
	relay.Append(accept.CarrierMailbox, accept.CarrierMessageID, accept.CarrierBytes)
	link2, _ := links.BuildConnectLink(dayward.ConnectLegAccept, sessionID, accept.JWS)

	// Alice receives leg 2, fetches the carrier the accept names, builds leg 3.
	_, received2, err := links.ParseConnectLink(dayward.ConnectLegAccept, link2)
	if err != nil {
		panic(err)
	}
	acc, _ := dayward.VerifyConnectAcceptJWS(received2)
	box2, _ := dayward.PQCarrierMailbox(acc.PQCarrierCapability)
	ack, err := dayward.MakeConnectAck(request.JWS, received2, relay.List(box2), alice)
	if err != nil {
		panic(err)
	}
	// POST the ack carrier, persist ack.Pair (Alice is now active), and only
	// then mint the link: if the human dismisses it, the pair is stranded.
	relay.Append(ack.CarrierMailbox, ack.CarrierMessageID, ack.CarrierBytes)
	link3, _ := links.BuildConnectLink(dayward.ConnectLegAck, sessionID, ack.JWS)

	// --- Bob receives leg 3 ------------------------------------------------
	_, received3, err := links.ParseConnectLink(dayward.ConnectLegAck, link3)
	if err != nil {
		panic(err)
	}
	gotAck, _ := dayward.VerifyConnectAckJWS(received3)
	box3, _ := dayward.PQCarrierMailbox(gotAck.PQCarrierCapability)
	bobPair, err := dayward.CompleteConnectAsResponder(received1, accept.JWS, received3, relay.List(box3), bob)
	if err != nil {
		panic(err)
	}
	alicePair := ack.Pair

	fmt.Println("both sides derived the same pair secret:",
		bytes.Equal(alicePair.PairSecret.Bytes(), bobPair.PairSecret.Bytes()))
	// The relay mailbox is NOT the pairId. It comes from the PairSecret, which
	// only these two devices hold (TRANSPORT.md §13.11).
	fmt.Println("both sides derived the same mailbox:", alicePair.MailboxAddress == bobPair.MailboxAddress)
	fmt.Println("every connect link fits 1536 bytes:",
		len(link1) <= dayward.MaxConnectLinkUTF8Bytes &&
			len(link2) <= dayward.MaxConnectLinkUTF8Bytes &&
			len(link3) <= dayward.MaxConnectLinkUTF8Bytes)

	// --- One message over the pair ------------------------------------------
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
		PairID:       alicePair.PairID,
		SenderDID:    alice.DID,
		RecipientDID: alicePair.PeerDID,
		PairSecret:   &alicePair.PairSecret,
	})
	if err != nil {
		panic(err)
	}
	signed, _ := dayward.SignEnvelope(sealed, alice.CompositeSigningKey())
	body, _ := signed.MarshalJSON() // {"jws":"…"}: POST under alicePair.MailboxAddress

	// Bob's side. The verifying key is the one ON BOB'S ROW: Alice's DID and
	// her PINNED ML-DSA-65 key, never anything taken from the message.
	var received dayward.SignedEnvelope
	if err := received.UnmarshalJSON(body); err != nil {
		panic(err)
	}
	peerKey, _ := bobPair.PeerVerifyingKey()
	_, opened, err := dayward.OpenSigned(&received, peerKey, dayward.OpenOptions{
		PairID:               bobPair.PairID,
		PairSecret:           &bobPair.PairSecret,
		ExpectedRecipientDID: bob.DID,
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

	// A message that verifies but is addressed to somebody else is refused.
	_, _, err = dayward.OpenSigned(&received, peerKey, dayward.OpenOptions{
		PairID:               bobPair.PairID,
		PairSecret:           &bobPair.PairSecret,
		ExpectedRecipientDID: "did:key:z6Mkj7EbzZQqoCnU8vHRDdsuEBPcPudd21mJAyjw2Ej7KrfS",
	})
	fmt.Println("misaddressed envelope refused:", errors.Is(err, dayward.ErrRecipientMismatch))

	// Output:
	// both sides derived the same pair secret: true
	// both sides derived the same mailbox: true
	// every connect link fits 1536 bytes: true
	// Blake received "Coffee" from Alex
	// misaddressed envelope refused: true
}
