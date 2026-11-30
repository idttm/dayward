# dayward-kotlin

The Dayward protocol (version 0.1) for Kotlin and the JVM: identities, `pair_id`, compact JWS,
canonical wire encoding, sealed and signed envelopes, the three-leg connect handshake, one-scan
pairing, the mailbox address, links, and the relay data types.

There is no HTTP client in this port. It gives you the relay DTOs, input checks, cursor rule and
error mapping; your application sends the requests.

## Requirements

* JDK 17
* Gradle (CI uses 8.12.1); Kotlin 2.1.21 comes from the build file
* One dependency: `org.bouncycastle:bcprov-jdk18on`

## Install

The library is not published to a registry. Use a checkout of this repository in one of two ways.

As a Gradle composite build, in your `settings.gradle.kts`:

```kotlin
includeBuild("path/to/dayward/ports/kotlin")
```

Or from your local Maven repository, after running this in `ports/kotlin` (your build needs
`mavenLocal()` in its repositories):

```sh
gradle publishToMavenLocal
```

In both cases, in your `build.gradle.kts`:

```kotlin
dependencies {
    implementation("dayward:dayward-kotlin:0.6.0")
    implementation("org.bouncycastle:bcprov-jdk18on:1.85") // only if you generate keys with it, as below
}
```

## Send a message

Both devices are in one process here for brevity.

```kotlin
import dayward.*
import java.security.SecureRandom
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters

// One identity per relationship: never reuse these keys for another peer.
val rng = SecureRandom()
val aliceSign = Ed25519PrivateKeyParameters(rng)
val aliceAgree = X25519PrivateKeyParameters(rng)
val bobSign = Ed25519PrivateKeyParameters(rng)
val bobAgree = X25519PrivateKeyParameters(rng)

val aliceSignPub = aliceSign.generatePublicKey().encoded
val aliceAgreePub = aliceAgree.generatePublicKey().encoded
val bobAgreePub = bobAgree.generatePublicKey().encoded
val aliceDid = encodeDidKey(aliceSignPub)
val bobDid = encodeDidKey(bobSign.generatePublicKey().encoded)

// Both sides derive the same pairId and the same mailbox address.
val pairId = derivePairId(aliceDid, bobDid)
val mailbox = deriveMailboxAddress(aliceAgree.encoded, bobAgreePub, pairId)

// Alice seals and signs. The relay body is the JSON object {"jws":"..."}.
val signed = sealSignedEnvelope(
    "hello".toByteArray(), aliceSign.encoded, aliceAgree.encoded, bobAgreePub,
    aliceDid, bobDid, pairId,
)
val body = signed.toCanonicalBytes().toString(Charsets.UTF_8)

// Bob opens, with the keys from his own record of the pair.
val received = SignedEnvelope.fromCanonicalBytes(body.toByteArray())
val (_, plaintext) = openSignedEnvelope(
    received, aliceSignPub, bobAgree.encoded, aliceAgreePub, pairId, expectedRecipientDid = bobDid,
)
```

Use `mailbox` as the mailbox id of an active pair's relay calls, for example
`https://relay.example.com/pair/<mailbox>/messages`; there is no public relay. Never use the bare
`pairId` there: anyone who saw both DIDs can compute it (`Spec/TRANSPORT.md` §13.11). The `pairId`
stays the envelope's `pair_id` and the dedupe key, and the one-scan deposit mailbox keeps its own id.

Four rules that are easy to drop:

* `peerSigningPublicKey` and `senderAgreementPublicKey` for `openSignedEnvelope` come from your own
  stored record of the pair, never from the message you are opening.
* Pass `expectedRecipientDid`.
* `RoleSlots` is keyed by initiator and responder, not by who sent the leg.
* Deduplicate on `(pair_id, header.message_id)` before any side effect. The envelope layer has no
  replay protection: the same envelope delivered twice verifies twice.

## Connect two peers

Three signed legs, each carried by a person: a link pasted into a chat, or a scanned code. With the
keys above:

```kotlin
import dayward.internal.Instant

val host = "share.example.com" // your own link host, pinned in your app
val sessionId = java.util.UUID.randomUUID().toString()

// Leg 1: Alice makes a request and sends the link by hand.
val request = ConnectRequest("Alice", aliceDid, aliceAgreePub, Instant.now(), sessionId)
val signedRequest = signConnectRequest(request, aliceSign.encoded)
val link1 = buildConnectLink(LinkKind.CONNECT_REQUEST, sessionId, signedRequest.toCanonicalBytes(), host)

// Bob verifies it, then asks his user. Nothing is stored before the user agrees.
val leg1 = parseLink(link1, host, LinkKind.CONNECT_REQUEST).decodePayload() as SignedConnectLeg
val peer = verifyConnectRequestPossession(leg1.jws)
checkFreshness(peer.sentAt, Instant.now())

// Leg 2: Bob accepts, bound to leg 1 and proving his agreement key.
val requestHash = compactJwsHash(leg1.jws)
val slots = RoleSlots(peer.signingDid, peer.agreementPublicKey, bobDid, bobAgreePub)
val tag = confirmationTag(
    ConfirmationLeg.ACCEPT, peer.sessionId, requestHash, slots, bobAgree.encoded, peer.agreementPublicKey,
)
val accept = ConnectAccept("Bob", bobDid, bobAgreePub, Instant.now(), peer.sessionId, requestHash, tag)
val link2 = buildConnectLink(
    LinkKind.CONNECT_ACCEPT, peer.sessionId, signConnectAccept(accept, bobSign.encoded).toCanonicalBytes(), host,
)
```

Alice answers with leg 3 (`verifyConnectAcceptPossession`, `verifyConfirmationTag`, then
`ConnectAck` and `signConnectAck`), and Bob checks it with `verifyConnectAck` against the DID he
recorded at leg 1. `runConnectFlowRegression` in
`src/main/kotlin/dayward/conformance/SecurityRegressions.kt` runs all three legs. The order of the
checks, the stored state and what each failure means are in `Spec/PROTOCOL.md` §8.6.

`decodePayload()` returns an **unverified** leg: the purpose header and the `session_id` binding are
checked, the signature is not. Use only the value that one of the `verifyConnect...` functions
returns. A verified leg proves control of the DID it advertises, not that the DID belongs to the
person you meant.

For one-scan pairing see `OneScan.kt` and [the ports overview](../README.md). Two values there are not
proven by `OneScanFirstContact.open`: `senderAgreementPublicKey` is unsigned, so take the peer's key
from `responder_agreement_public_key` in the opened deposit and reject the deposit when the two
differ, or when its `responder_did` is not the DID that `open` returned.

## API map

```
src/main/kotlin/dayward/
  DidKey.kt          did:key encode and decode, Ed25519 canonicality and small-order checks
  PairId.kt          pairId derivation
  MailboxAddress.kt  the secret long-term mailbox address of an active pair
  Jws.kt             compact JWS, five pinned headers, Ed25519
  Wire.kt            ProtocolMessage, header, the nine body types, SealedEnvelope, SignedEnvelope
  Connect.kt         connect request, accept and ack: sign and verify
  Envelope.kt        X25519, HKDF, ChaCha20-Poly1305: seal and open
  KeyConfirmation.kt rdv-kc-v1 transcript, key and tag, role slots
  OneScan.kt         one-scan messages, QR code, check code, first-contact envelope
  Links.kt           /i/ and /connect links, fragment caps, freshness
  Relay.kt           relay DTOs, preflight, cursor, error mapping (no HTTP client)
  internal/          base58btc, base64, canonical JSON, timestamps, text checks
  conformance/       the conformance gate and the security regressions
  interop/           a line-based adapter for the cross-language tests
```

Protocol failures are thrown as `DaywardError`, whose `code` is the reason string of the vectors.
Errors on your own arguments may be ordinary JVM exceptions.

`LINK_HOST` is the host the conformance vectors use. Pass your own host to `parseLink`,
`buildInviteLink` and `buildConnectLink`. The scheme and the host are case-sensitive, and whitespace
is refused: your application trims pasted text before it calls `parseLink`.

A mailbox row is untrusted: skip a row whose body does not decode and go on with the next one.

Not implemented, and left to the application: connect state and its storage, the dedupe store,
negotiation rounds and finalize binding, mandates, consent screens, and relay retries and paging.

## Conformance

```sh
gradle --no-daemon installDist
java -cp "build/install/dayward-kotlin/lib/*" dayward.conformance.MainKt ../../Spec/vectors
```

The gate first runs the security regressions, then every case of the twelve shared vector sets
(286 cases), and compares each set's case count and the vectors digest with
`Spec/vector_manifest.json`. A failed, missing, duplicate or skipped case fails the gate. CI runs
these commands. A passing gate covers this library, not an application built on it. See
[docs/CONFORMANCE.md](../../docs/CONFORMANCE.md).

## Choices the specification leaves open

Some reject vectors carry an advisory reason. On those this port may answer with its own code: a
proposal title refused for its text is `invalid_title`, and a `sent_at` that names a day which does
not exist is `invalid_timestamp`. The verdict, reject, is the same everywhere.

## License

Apache-2.0, see [LICENSE](LICENSE).
