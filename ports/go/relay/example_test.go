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

	// Each side generates a fresh identity for this one relationship and learns
	// the other's public half from the connect handshake.
	alice, err := dayward.NewPairIdentity()
	if err != nil {
		log.Fatal(err)
	}
	bob, err := dayward.NewPairIdentity()
	if err != nil {
		log.Fatal(err)
	}
	pairID, err := dayward.DerivePairIDChecked(alice.DID, bob.DID)
	if err != nil {
		log.Fatal(err)
	}

	// Alice seals and signs.
	sealed, err := dayward.Seal([]byte("hello"), dayward.SealOptions{
		PairID:                 pairID,
		SenderDID:              alice.DID,
		RecipientDID:           bob.DID,
		MyAgreementPrivateKey:  alice.AgreementPrivateKey,
		PeerAgreementPublicKey: bob.AgreementPublicKey,
	})
	if err != nil {
		log.Fatal(err)
	}
	signed, err := dayward.SignEnvelope(sealed, alice.SigningPrivateKey)
	if err != nil {
		log.Fatal(err)
	}
	body, err := signed.MarshalJSON() // {"jws":"…"}
	if err != nil {
		log.Fatal(err)
	}

	// The mailbox is the derived address, never the bare pairId.
	mailbox, err := dayward.MailboxAddress(alice.AgreementPrivateKey, bob.AgreementPublicKey, pairID)
	if err != nil {
		log.Fatal(err)
	}
	client, err := relay.NewClient("https://relay.example.com")
	if err != nil {
		log.Fatal(err)
	}
	// Keep the message id and reuse it when the same send is retried.
	if _, err := client.Append(ctx, mailbox, rand.Text(), string(body)); err != nil {
		log.Fatal(err)
	}

	// Bob derives the same mailbox from his own private key, and reads it.
	page, err := client.List(ctx, mailbox, 0, 0)
	if err != nil {
		log.Fatal(err)
	}
	for _, message := range page.Messages {
		var received dayward.SignedEnvelope
		if err := received.UnmarshalJSON([]byte(message.Body)); err != nil {
			continue // anyone holding the mailbox id can write to it
		}
		// Both of Alice's keys come from Bob's own record of the pair.
		_, plaintext, err := dayward.OpenSigned(&received, alice.SigningPublicKey(), dayward.OpenOptions{
			PairID:                 pairID,
			MyAgreementPrivateKey:  bob.AgreementPrivateKey,
			PeerAgreementPublicKey: alice.AgreementPublicKey,
			ExpectedRecipientDID:   bob.DID,
		})
		if err != nil {
			continue
		}
		fmt.Println(string(plaintext))
	}
}
