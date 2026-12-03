package relay_test

import (
	"context"
	"crypto/rand"
	"fmt"
	"log"

	dayward "github.com/idttm/dayward/ports/go"
	"github.com/idttm/dayward/ports/go/relay"
)

// Two peers that already paired: one message from Alice to Bob through a relay
// mailbox. It is compiled but not run, because there is no public relay.
func Example() {
	ctx := context.Background()

	// Each side ran the connect handshake (dayward.MakeConnectAck on Alice's
	// side, dayward.CompleteConnectAsResponder on Bob's) and persisted the
	// resulting pair: pairId, PairSecret, mailbox and the peer's pinned keys.
	var alice *dayward.PairIdentity
	var alicePair, bobPair *dayward.ConnectEstablishedPair
	var bob *dayward.PairIdentity

	// Alice seals under the PairSecret and signs with her composite key.
	sealed, err := dayward.Seal([]byte("hello"), dayward.SealOptions{
		PairID:       alicePair.PairID,
		SenderDID:    alice.DID,
		RecipientDID: alicePair.PeerDID,
		PairSecret:   &alicePair.PairSecret,
	})
	if err != nil {
		log.Fatal(err)
	}
	signed, err := dayward.SignEnvelope(sealed, alice.CompositeSigningKey())
	if err != nil {
		log.Fatal(err)
	}
	body, err := signed.MarshalJSON() // {"jws":"…"}
	if err != nil {
		log.Fatal(err)
	}

	// The mailbox is derived from the PairSecret, never the bare pairId.
	mailbox := alicePair.MailboxAddress
	client, err := relay.NewClient("https://relay.example.com")
	if err != nil {
		log.Fatal(err)
	}
	// Keep the message id and reuse it when the same send is retried.
	if _, err := client.Append(ctx, mailbox, rand.Text(), string(body)); err != nil {
		log.Fatal(err)
	}

	// Bob derived the same mailbox from the same PairSecret, and reads it.
	page, err := client.List(ctx, bobPair.MailboxAddress, 0, 0)
	if err != nil {
		log.Fatal(err)
	}
	for _, message := range page.Messages {
		var received dayward.SignedEnvelope
		if err := received.UnmarshalJSON([]byte(message.Body)); err != nil {
			continue // anyone holding the mailbox id can write to it
		}
		// Alice's DID and pinned ML-DSA-65 key come from Bob's own record.
		peerKey, err := bobPair.PeerVerifyingKey()
		if err != nil {
			log.Fatal(err)
		}
		_, plaintext, err := dayward.OpenSigned(&received, peerKey, dayward.OpenOptions{
			PairID:               bobPair.PairID,
			PairSecret:           &bobPair.PairSecret,
			ExpectedRecipientDID: bob.DID,
		})
		if err != nil {
			continue
		}
		fmt.Println(string(plaintext))
	}
}
