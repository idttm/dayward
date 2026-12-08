# dayward-kotlin

The Dayward protocol for Kotlin and the JVM. **Status: wire 0.2 (Dayward 0.7, hybrid
post-quantum), port version 0.7.1.** It covers:

* identities and `pair_id`;
* compact JWS with the composite `DW-MLDSA65-Ed25519-v1` signature;
* the X-Wing PairSecret;
* sealed and signed envelopes;
* the three-leg connect handshake with its PQ carriers;
* one-scan pairing;
* the mailbox address, links, and the relay data types.

There is no HTTP client in this port. It gives you the relay DTOs, input checks, cursor rule, error
mapping and a `CarrierRelay` interface; your application sends the requests.

A 0.6 peer cannot talk to this version. Its five pinned headers are refused as `legacy_protocol`,
and so is a one-scan QR without `initiator_pq_signing_key_commitment`.

## Requirements

* JDK 17.
* Gradle 9.9.3 (CI uses 8.12.1 or later). Kotlin 2.1.21 comes from the build file.
* One dependency: `org.bouncycastle:bcprov-jdk18on` 1.85. It supplies:
  * ML-DSA-65 (FIPS 204, pure, with context);
  * X-Wing (draft-connolly-cfrg-xwing-kem-09, `org.bouncycastle.pqc.crypto.xwing`);
  * Ed25519, X25519, HKDF-SHA-256 and ChaCha20-Poly1305.

## Install

The library is not published to a registry. Use a checkout of this repository in one of two ways:

* as a Gradle composite build: add `includeBuild("path/to/dayward/ports/kotlin")` to your `settings.gradle.kts`;
* or run `gradle publishToMavenLocal` in `ports/kotlin`, with `mavenLocal()` in your build's repositories.

In both cases, depend on `implementation("dayward:dayward-kotlin:0.7.1")`.

## Identities

One `PairIdentity` per relationship. Never reuse its keys for another peer.

```kotlin
import dayward.*
import dayward.internal.Instant

val alice = PairIdentity.generate() // Ed25519, X25519, ML-DSA-65 seed, X-Wing seed (32 bytes each)
alice.did                           // did:key of the Ed25519 key
alice.pqSigningPublicKey            // 1952 bytes
alice.kemPublicKey                  // 1216 bytes
alice.pqSigningKeyCommitment        // SHA-256 of the ML-DSA-65 key, sent on leg 1 and in the QR
```

Persist the four 32-byte seeds and rebuild the identity with
`PairIdentity(signing, agreement, pqSigningSeed, kemSeed)`.

## Connect two peers

There are three Ed25519-signed legs, each carried by a person: a link pasted into a chat, or a
scanned code. The post-quantum material rides two composite-signed carriers through the relay
(`Spec/TRANSPORT.md` §13.12).

`ConnectFlow` runs every check of `Spec/PROTOCOL.md` §8.6 and §8.10 and returns nothing unless all
of them, key confirmation included, passed.

```kotlin
val relay: CarrierRelay = InMemoryCarrierRelay()   // your relay client in production
val host = "share.example.com"                     // your own link host, pinned in your app

// Leg 1 (Alice).
val request = ConnectFlow.makeRequest(alice, "Alice", Instant.now(), sessionId)
val link1 = request.link(host)                     // persist `request` until leg 2

// Leg 2 (Bob), after his user agreed. POST the carrier BEFORE sharing the link.
val leg1 = parseLink(link1, host, LinkKind.CONNECT_REQUEST).decodePayload() as SignedConnectLeg
val accept = ConnectFlow.makeAccept(leg1.jws, bob, "Bob", Instant.now(), pathSessionId = sessionId, now = Instant.now())
accept.carrier.post(relay)
val link2 = accept.link(host)                      // persist `accept` until leg 3

// Leg 3 (Alice). POST the carrier and persist the link BEFORE activating ack.pair.
val leg2 = parseLink(link2, host, LinkKind.CONNECT_ACCEPT).decodePayload() as SignedConnectLeg
val ack = ConnectFlow.makeAck(request, leg2.jws, relay.list(accept.accept.pqCarrierMailboxAddress), alice, sessionId, Instant.now())
ack.carrier.post(relay)
val alicePair = ack.pair

// Bob completes.
val leg3 = parseLink(ack.link(host), host, LinkKind.CONNECT_ACK).decodePayload() as SignedConnectLeg
val bobPair = ConnectFlow.completeAsResponder(accept, leg3.jws, relay.list(ack.ack.pqCarrierMailboxAddress), bob, sessionId)
```

The legs stay at or under 1536 UTF-8 bytes; `buildConnectLink` refuses a longer one with
`link_too_long`, and `parseLink` refuses one too, before decoding. A `#p=` fragment on a connect
path is a Dayward 0.6 link: `legacy_protocol`. `decodePayload()` returns an **unverified** leg. Use
only what `ConnectFlow` or a `verifyConnect...` function returns; the `verifyConnect*Possession`
functions report every JWS failure of a link leg as `proof_of_possession_failed`, except a 0.6
header, which is `legacy_protocol`. `ConnectFlow` and
`OneScanFlow` truncate a typed `display_name` to 256 UTF-8 bytes at an extended grapheme cluster
boundary; a received one over 256 bytes is `invalid_display_name`. Freshness refusals are `expired`
and `sent_in_future`.

## One-scan pairing

The shower is the initiator and the scanner the responder. Locking, the lock receipt, the
CheckCode, declines and expiry stay with the application (`Spec/SECURITY.md` §15.4).

```kotlin
val shown = OneScanFlow.makeInvite(alice, "Alice", sessionId, expiresAt)     // shown.qrText is the QR
val scanned = OneScanFlow.scan(shown.qrText)
val deposit = OneScanFlow.makeDeposit(scanned, bob, "Bob")                     // relay body: deposit.toCanonicalBytes()
val opened = OneScanFlow.openDeposit(shown, alice, depositBody)
val (confirm, alicePair) = OneScanFlow.makeConfirm(shown, alice, opened)
val bobPair = OneScanFlow.openConfirm(scanned, bob, deposit.depositBindingHash(), confirmBody)
```

The scanner checks the shower's ML-DSA-65 key against the QR commitment before anything else
(`pq_signing_key_commitment_mismatch`). Every later message goes through
`OneScanFirstContact.openPinned` (`pinned_pq_signing_key_mismatch`).

## Send a message

An `EstablishedPair` holds the peer's pinned keys, the PairSecret, the `pairId` and the relay
`mailboxAddress`.

```kotlin
val signed = sealSignedEnvelope("hello".toByteArray(), alice, alicePair.pairSecret, bob.did, alicePair.pairId)
val (_, plaintext) = openSignedEnvelope(signed, bobPair.peer.verifyingKey, bobPair.pairSecret, bobPair.pairId, expectedRecipientDid = bob.did)
```

Rules that are easy to drop:

* Use `mailboxAddress` as the relay mailbox id, never the bare `pairId` (`Spec/TRANSPORT.md` §13.11).
* The peer's keys come from your own stored pair, never from the message you are opening. Pass
  `expectedRecipientDid`.
* Persist the PairSecret like a private key. It is the only envelope key of wire 0.2.
* Deduplicate on `(pair_id, header.message_id)` before any side effect. The envelope layer has no
  replay protection.

## API map

```
src/main/kotlin/dayward/
  Pq.kt              ML-DSA-65, X-Wing, the composite signature and its verifying key
  Identity.kt        PairIdentity, PairPublicIdentity
  PairSecret.kt      PairSecret derivation, the one-scan and connect transcripts
  Jws.kt             compact JWS, seven pinned headers, legacy refusal
  Connect.kt         connect legs and carriers: sign and verify
  Carrier.kt         carrier mailbox, selection by hash, carrier checks, CarrierRelay
  ConnectFlow.kt     the connect handshake end to end
  OneScan.kt         one-scan messages, QR, OneScanFlow, first-contact envelope
  Envelope.kt        envelope key, ChaCha20-Poly1305, seal and open
  KeyConfirmation.kt key-confirmation tags (X25519 legs and PairSecret legs), role slots
  MailboxAddress.kt  the secret long-term mailbox address
  DidKey.kt, PairId.kt, Wire.kt, Links.kt, Relay.kt, internal/, conformance/, interop/
```

Protocol failures are thrown as `DaywardError`, whose `code` is the reason string of the vectors.

## Tests and conformance

```sh
gradle --no-daemon test installDist
java -cp "build/install/dayward-kotlin/lib/*" dayward.conformance.MainKt   # defaults to ../../Spec/vectors; DAYWARD_VECTORS overrides
```

The unit tests in `src/test/kotlin` cover:

* the composite signature, which needs both halves;
* legacy refusal;
* the PairSecret known answer;
* the connect flow through an in-memory relay, with its failure gates;
* one-scan with the QR commitment;
* link sizes;
* the X-Wing input checks (all seven low-order X25519 points; the FIPS 203 modulus check);
* the link parse order and reasons, freshness names, self-connect and self-ack, `display_name`
  byte cap and truncation, and the one-scan wrapper cross-checks and deposit reasons.

The gate runs the security regressions, then all fifteen shared vector sets (343 cases). It then
checks the case counts and the vectors digest against `Spec/vector_manifest.json`.

## Choices the specification leaves open

* A key-confirmation failure inside the connect flow is `tag_mismatch`. On the one-scan receipt leg
  it is `key_confirmation_mismatch`.
* X-Wing input checks are explicit in `Pq.kt`, whatever BouncyCastle does (PROTOCOL.md §3.6, §8.9):
  a ciphertext whose X25519 part is one of the seven low-order u-coordinates is refused before
  decapsulating (`decapsulation_failed`; BouncyCastle 1.85 would raise for it too), and every X-Wing
  public key passes the FIPS 203 modulus check (`invalid_kem_public_key`; BouncyCastle 1.85's
  `XWingPublicKeyParameters` would throw "Modulus check failed").
* A proposal title refused for its text is `invalid_title`. A `sent_at` naming a day that does not
  exist is `invalid_timestamp`. Both are advisory reasons, and the verdict is the same.

## License

Apache-2.0, see [LICENSE](LICENSE).
