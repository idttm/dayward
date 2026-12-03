# Dayward for Go

A Go implementation of the Dayward protocol, **wire 0.2** (Dayward 0.7, hybrid post-quantum):
identities, composite ML-DSA-65 + Ed25519 signatures, the X-Wing PairSecret, sealed envelopes,
the three-leg connect handshake with its PQ carriers, one-scan pairing with the QR commitment,
messages, link carriage and the relay client. It runs all fifteen shared vector sets (343 cases).
A Dayward 0.6 (wire 0.1) JWS or QR is refused with `legacy_protocol`, never served.

This is a library, not an application. Passing the vectors does not certify application state,
human consent, a user interface or a deployed relay. It has had no independent security audit.

## Requirements and install

Go **1.27+**: ML-DSA-65 is the standard library's `crypto/mldsa`, which first ships in Go 1.27.
The module lives in a subdirectory of the repository, so its version tags carry the `ports/go/`
prefix (`ports/go/v0.7.0`). You write the version without it:

```sh
go get github.com/idttm/dayward/ports/go@v0.7.0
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

The post-quantum primitives are the standard library: `crypto/mldsa` (ML-DSA-65, with the
`dayward-composite-v1` context), `crypto/mlkem` (ML-KEM-768), `crypto/ecdh` (X25519),
`crypto/sha3` and `crypto/hkdf`. X-Wing (draft-connolly-cfrg-xwing-kem-09) is the draft's combiner
written out in [`pq.go`](pq.go) over those, because the standard library keeps its own X-Wing
inside `crypto/hpke`; the tests check it against `crypto/hpke`'s X-Wing vectors and keys. The only
dependency outside the standard library is `golang.org/x/crypto`, for ChaCha20-Poly1305
(`golang.org/x/sys` comes with it).

## Example

Seal a message to a connected peer, carry it through a relay, open it. The pair comes from the
connect handshake: `MakeConnectAck` on the initiator's side and `CompleteConnectAsResponder` on
the responder's each return a `ConnectEstablishedPair` holding the `pairId`, the **PairSecret**
(X25519 and X-Wing combined, PROTOCOL.md §8.9), the derived **mailbox address**
([TRANSPORT.md §13.11](../../Spec/TRANSPORT.md#1311-the-long-term-mailbox-address--derived-from-the-shared-secret-not-from-the-pairid)),
and the peer's pinned keys. The mailbox is never the bare `pairId`, which anyone who saw both
DIDs can compute. There is no public relay; `relay.example.com` stands for yours.

```go
// alice, bob: *dayward.PairIdentity; alicePair, bobPair: *dayward.ConnectEstablishedPair,
// persisted by each side at the end of the connect handshake.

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
client, err := relay.NewClient("https://relay.example.com")
if err != nil {
	log.Fatal(err)
}
// Keep the message id and reuse it when the same send is retried.
if _, err := client.Append(ctx, alicePair.MailboxAddress, rand.Text(), string(body)); err != nil {
	log.Fatal(err)
}

// Bob derived the same mailbox from the same PairSecret, and reads it.
page, err := client.List(ctx, bobPair.MailboxAddress, 0, 0)
if err != nil {
	log.Fatal(err)
}
peerKey, _ := bobPair.PeerVerifyingKey() // Alice's DID + her PINNED ML-DSA-65 key
for _, message := range page.Messages {
	var received dayward.SignedEnvelope
	if err := received.UnmarshalJSON([]byte(message.Body)); err != nil {
		continue // anyone holding the mailbox id can write to it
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
```

The same code is compiled by `go test` as [`relay/example_test.go`](relay/example_test.go). The
whole connect handshake, with both PQ carriers on an in-memory relay, is the runnable example in
[`example_test.go`](example_test.go).

The connect flow, in the order the spec runs it (each function is pure; your code does the relay
IO, the persistence and the human confirmation between them):

| Step | Who | Call | Then |
|---|---|---|---|
| leg 1 | initiator | `MakeConnectRequest` | share `BuildConnectLink(ConnectLegRequest, …)` |
| leg 2 | responder | `MakeConnectAccept` | POST `CarrierBytes` to `CarrierMailbox` with `CarrierMessageID`, then share the link |
| leg 3 | initiator | `MakeConnectAck(sentRequest, receivedAccept, carrierMailboxBodies, …)` | POST the ack carrier, persist `Pair`, then share the link |
| done | responder | `CompleteConnectAsResponder(…, ackCarrierMailboxBodies, …)` | persist the returned pair |

## API map

| Area | Entry points |
|---|---|
| Identity | `NewPairIdentity`, `RestorePairIdentity`, `PairIdentity.CompositeSigningKey`, `EncodeDIDKey`, `DecodeDIDKey`, `DerivePairIDChecked` |
| Post-quantum | `NewMLDSA65PrivateKey`, `PQSigningKeyCommitment`, `NewXWingPrivateKey`, `XWingEncapsulate`, `XWingPrivateKey.Decapsulate`, `ValidateKEMPublicKey`, `XWingPublicKeyPassesModulusCheck`, `XWingCiphertextHasLowOrderX25519Part`, `CompositeMessage` |
| PairSecret | `PairSecretParties.Transcript`, `DeriveAsInitiator`, `DeriveAsResponder`, `DerivePairSecret`, `PairSecret.MailboxAddress`, `MailboxAddressFromPairSecret` |
| Signatures | `SignJWS`, `VerifyJWS`, `Purpose*`, `JWSDigest` (composite for envelope, mandate and both carriers; EdDSA `-v2` for the three connect legs) |
| Envelopes | `Seal`, `SignEnvelope`, `OpenSigned` (`PairSecret` for a pair, X25519 bootstrap only for one-scan first contact) |
| Connect | `TruncateDisplayName`, `MakeConnectRequest`, `MakeConnectAccept`, `MakeConnectAck`, `CompleteConnectAsResponder`, `PQCarrierMailbox`, `SelectPQCarrier`, `VerifyAcceptCarrier`, `VerifyAckCarrier`, `VerifyConnect*JWS`, `LinkConfig.VerifyConnect*Link`, `CheckFreshness` |
| One-scan | `EncodeOneScanQR`, `DecodeOneScanQR`, `DecodeOneScan*`, `SealOneScanFirstContact`, `OpenOneScanDeposit`, `OneScanFirstContactMessage.OpenCommitted` / `OpenPinned`, `OneScan*.CheckBinding`, `CheckOneScanFreshness`, `OneScanPairSecretParties`, `Transcript.TagWithPairSecret`, `OneScanMailbox`, `OneScanCheckCode` |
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

Rules to know:

* **Verify connect legs with the `Verify…Link` methods.** `ParseConnectLink` alone checks neither
  the signature nor that the signed `session_id` equals the link's path segment.
* **In one-scan, take the peer's agreement key from the signed deposit inside**, never from
  `SenderAgreementPublicKey` beside the envelope. That field is unsigned and is cross-checked
  (`sender_agreement_key_mismatch`): against the QR's key by `OpenCommitted`, against the pinned key
  by `OpenPinned`, against the signed deposit by `OpenOneScanDeposit` (then `responder_did_mismatch`,
  `pinned_pq_signing_key_mismatch`). The scanner opens the shower's first message with
  `OpenCommitted` (the ML-DSA-65 key must hash to the QR's commitment) and pins the key it returns;
  every later message goes through `OpenPinned`. After decoding, call the message's `CheckBinding`
  (`session_mismatch`, then `qr_payload_hash_mismatch` / `deposit_hash_mismatch`) BEFORE the tag. A
  wrong receipt tag is `key_confirmation_mismatch`; every other wrong tag is `tag_mismatch`.
* **Display names are capped at 256 UTF-8 bytes.** Receivers refuse a longer one as
  `invalid_display_name`. `MakeConnectRequest`, `MakeConnectAccept` and the one-scan invite and
  deposit encoders truncate to the cap at an extended grapheme cluster boundary
  (`TruncateDisplayName`). The segmenter is written from package `unicode` and is conservative: where
  a Unicode property is missing it joins, so it may cut earlier than a full UAX #29 segmenter, never
  inside a cluster.
* **Post the carrier before you share the link.** A leg-2 or leg-3 link whose carrier is not on
  the relay strands the other side with `carrier_missing`.
* **`List` asks again with fewer rows** when a page is over its 8 MiB ceiling. A larger response
  than that, even for one row, is `relay.ErrResponseTooLarge`; a cut-off body is never parsed. The
  timeout (`relay.WithTimeout`, 30 seconds by default) is per HTTP exchange, so one `List` call can
  take several times as long. Put a deadline on the context you pass to bound the whole call.
* **A link's scheme and host are case-sensitive**, and whitespace is refused. Your application trims
  pasted text before it parses a link. A connect link is parsed in the twelve steps of TRANSPORT.md
  §14.3: a 0.6 `#p=` fragment is `legacy_protocol`, a link over 1 536 UTF-8 bytes is
  `link_too_long` (builder and parser), and every JWS failure of a link leg is
  `proof_of_possession_failed` except a 0.6 header, which stays `legacy_protocol`
  (`VerifyConnect*JWS` below it keep the JWS layer's own names).
* **X-Wing.** A ciphertext whose X25519 part is one of the seven low-order points is refused
  (`decapsulation_failed`) by an explicit check before decapsulating; `crypto/ecdh` would refuse it
  too ("low order point"). A public key with an ML-KEM coefficient ≥ 3329 is refused
  (`invalid_kem_public_key`) by an explicit check at decode and before encapsulating; `crypto/mlkem`
  refuses it too ("invalid polynomial encoding").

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
`DAYWARD_VECTORS=/path/to/vectors` to use another directory. No reason string differs from a
vector ([`conformance/deviations_test.go`](conformance/deviations_test.go) is empty). See
[docs/CONFORMANCE.md](../../docs/CONFORMANCE.md) for what the gates do and do not prove.

## What is not implemented

* **Consent and delegation.** No `Mandate`, `ConsentGrant` or revocation type. The `mandate` JWS
  purpose exists, so you can sign and verify one, but nothing here models it.
  [MESSAGES.md §12](../../Spec/MESSAGES.md) gives it no wire carriage in version 0.2.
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
