# Dayward for Go

A Go implementation of the Dayward protocol, version 0.1: identities, sealed envelopes, the
three-leg connect handshake, one-scan pairing, messages, link carriage and the relay client. It
runs all twelve shared vector sets (286 cases).

This is a library, not an application. Passing the vectors does not certify application state,
human consent, a user interface or a deployed relay. It has had no independent security audit.

## Requirements and install

Go **1.25+**. The module lives in a subdirectory of the repository, so its version tags carry the
`ports/go/` prefix (`ports/go/v0.6.0`). You write the version without it:

```sh
go get github.com/idttm/dayward/ports/go@v0.6.0
```

To use a checkout instead:

```sh
go mod edit -replace github.com/idttm/dayward/ports/go=../path/to/dayward/ports/go
```

| Import | Contents |
|---|---|
| `github.com/idttm/dayward/ports/go` (package `dayward`) | everything signed, hashed or encrypted, plus link carriage |
| `github.com/idttm/dayward/ports/go/relay` | the mailbox HTTP client, its preflight, its error mapping and its cursor rule |

They are separate on purpose. The relay API is camelCase with integer timestamps and nothing
signed; the protocol wire is snake_case, sorted, canonical bytes.

The only dependency outside the standard library is `golang.org/x/crypto`, for ChaCha20-Poly1305
and X25519 (`golang.org/x/sys` comes with it).

## Example

Seal a message, carry it through a relay, open it. The relay mailbox of an active pair is the
derived **mailbox address**
([TRANSPORT.md §13.11](../../Spec/TRANSPORT.md#1311-the-long-term-mailbox-address--derived-from-the-shared-secret-not-from-the-pairid)),
never the bare `pairId`, which anyone who saw both DIDs can compute. There is no public relay;
`relay.example.com` stands for yours.

```go
package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"log"

	dayward "github.com/idttm/dayward/ports/go"
	"github.com/idttm/dayward/ports/go/relay"
)

func main() {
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
```

The same code is compiled by `go test` as [`relay/example_test.go`](relay/example_test.go). The
whole connect handshake, with key confirmation, is the runnable example in
[`example_test.go`](example_test.go).

## API map

| Area | Entry points |
|---|---|
| Identity | `NewPairIdentity`, `EncodeDIDKey`, `DecodeDIDKey`, `DerivePairIDChecked`, `MailboxAddress` |
| Signatures | `SignJWS`, `VerifyJWS`, `Purpose*`, `JWSDigest` |
| Envelopes | `Seal`, `SignEnvelope`, `OpenSigned` |
| Connect | `SignConnectLeg`, `VerifyConnect*JWS`, `LinkConfig.VerifyConnect*Link`, `Transcript.Tag`, `Transcript.VerifyTag`, `CheckFreshness` |
| One-scan | `EncodeOneScanQR`, `DecodeOneScanQR`, `DecodeOneScan*`, `SealOneScanFirstContact`, `OneScanFirstContactMessage.Open`, `OneScanMailbox`, `OneScanCheckCode` |
| Messages | `DecodeProtocolMessage`, `ProtocolMessage.CanonicalJSON` |
| Links | `LinkConfig` (set `Host` to your own link host), `BuildInviteLink`, `ParseInviteLink`, `BuildConnectLink` |
| Relay | `relay.NewClient`, `Client.Append`, `Client.List`, `relay.NextCursor`, `relay.GapAhead`, `relay.Classify` |

Every refusal is a `*dayward.Error` with a stable machine `Reason`, or a `*relay.Error` with a
`Code`:

```go
if errors.Is(err, dayward.ErrSmallOrderKey) { … }
switch dayward.ReasonOf(err) { case "tag_mismatch": … }
if errors.Is(err, relay.ErrRateLimited) { … }
```

Hostile input is refused with an error, never a panic.

Four rules to know:

* **Verify connect legs with the `Verify…Link` methods.** `ParseConnectLink` alone checks neither
  the signature nor that the signed `session_id` equals the link's path segment.
* **In one-scan, take the peer's agreement key from the signed deposit inside**, never from
  `SenderAgreementPublicKey` beside the envelope. That field is unsigned.
* **`List` asks again with fewer rows** when a page is over its 8 MiB ceiling. A larger response
  than that, even for one row, is `relay.ErrResponseTooLarge`; a cut-off body is never parsed. The
  timeout (`relay.WithTimeout`, 30 seconds by default) is per HTTP exchange, so one `List` call can
  take several times as long. Put a deadline on the context you pass to bound the whole call.
* **A link's scheme and host are case-sensitive**, and whitespace is refused. Your application trims
  pasted text before it parses a link.

`encoding/json` is not used to write protocol bytes: it does not sort struct fields, it
HTML-escapes `<`, `>` and `&`, and it leaves `/` unescaped. Incoming JSON goes through
`UnmarshalStrictJSON`, which refuses duplicate members, malformed UTF-8, unpaired surrogate escapes
and deep nesting, and matches member names exactly.

## Conformance

From this directory:

```sh
DAYWARD_REQUIRE_FULL=1 go test -count=1 ./...
go vet ./...
go test -race ./...
```

The gate runs every case of every set in `Spec/vectors`, compares the counts and the digest with
`Spec/vector_manifest.json`, and fails on a missing set or a skipped case. Set
`DAYWARD_VECTORS=/path/to/vectors` to use another directory. One reason string differs from a
vector by design; the run prints it, and
[`conformance/deviations_test.go`](conformance/deviations_test.go) explains it. See
[docs/CONFORMANCE.md](../../docs/CONFORMANCE.md) for what the gates do and do not prove.

## What is not implemented

* **Consent and delegation.** No `Mandate`, `ConsentGrant` or revocation type. The `mandate` JWS
  purpose exists, so you can sign and verify one, but nothing here models it.
  [MESSAGES.md §12](../../Spec/MESSAGES.md) gives it no wire carriage in version 0.1.
* **The negotiation state machine and the task lifecycle** (MESSAGES.md §10.6, §11).
* **Everything a receiver must enforce with storage.** Each of these is a MUST for your code:
  * dedupe on `(pair_id, header.message_id)` before any side effect;
  * the per-`context_id` round record, rejecting a counter whose `round` is not exactly
    `recorded + 1`;
  * the finalize-to-recorded-proposal binding and the finalize nonce seen-set;
  * resolving the peer's keys from your own record, never from the message;
  * an affirmative human action before any irreversible effect.
* **Connect and one-scan persistence and state transitions.**
* **Relay orchestration.** `Append` and `List` are one call each: no retry scheduler, no polling
  loop. Pass the current `since` to `NextCursor`; it advances only over a self-consistent page.
* **Forward secrecy, key rotation, group messaging.** The protocol does not have them.

## Licence

Apache-2.0 — see [`../../LICENSE`](../../LICENSE). Because this directory is its own Go module, a
copy is kept at [`LICENSE`](LICENSE) as well.
