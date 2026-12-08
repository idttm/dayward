// PostQuantumTests.swift
// DaywardKitTests
//
// The 0.7 hybrid post-quantum layer: the PairSecret key schedule (X25519 +
// X-Wing), the composite ML-DSA-65 + Ed25519 JWS, the pinned ML-DSA key, the
// wire-version refusal, the HKDF known answers and the sizes. The one-scan
// flow end to end lives in OneScanPairingTests ("full one-scan flow").

import Foundation
import Testing
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
@testable import DaywardKit

private func identity(_ byte: UInt8) throws -> PairIdentity {
    try PairIdentity(
        signing: Curve25519.Signing.PrivateKey(rawRepresentation: Data(repeating: byte, count: 32)),
        agreement: Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data(repeating: byte &+ 1, count: 32))
    )
}

private func hex(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined() }

private func hexData(_ hex: String) -> Data {
    var data = Data()
    var index = hex.startIndex
    while index < hex.endIndex {
        let next = hex.index(index, offsetBy: 2)
        data.append(UInt8(hex[index..<next], radix: 16)!)
        index = next
    }
    return data
}

private func roundTrip<T: Codable>(_ value: T) throws -> T {
    try DaywardWireCoding.decoder().decode(T.self, from: try DaywardWireCoding.encoder().encode(value))
}

private let sessionId = "6c1f7e2a-8b3d-4e5f-9a1b-2c3d4e5f6a7b"
private let sentAt = Date(timeIntervalSince1970: 1_785_000_000)

/// Everything both sides hold after the three-leg connect handshake, each
/// side computed only from what crossed the wire (links round-tripped
/// through the wire coding, carriers through an in-memory relay).
private struct Handshake {
    let alice: ConnectEstablishedPair
    let bob: ConnectEstablishedPair
    let request: SignedConnectRequest
    let accept: ConnectOutgoingAccept
    let ack: ConnectOutgoingAck
    var pairId: String { alice.pairId }
}

private func connectHandshake(
    alice: PairIdentity, bob: PairIdentity,
    aliceName: String = "Alice", bobName: String = "Bob", relay: InMemoryRelay = InMemoryRelay()
) throws -> Handshake {
    var rng = SystemRandomNumberGenerator()
    // Leg 1 — the link: DID, X25519 key, session id, ML-DSA-65 commitment.
    let request = try roundTrip(
        try ConnectFlow.makeRequest(initiator: alice, displayName: aliceName, sentAt: sentAt, sessionId: sessionId)
    )
    // Leg 2 — Bob posts his carrier, then shares the small link.
    let accept = try ConnectFlow.makeAccept(
        answering: request, responder: bob, displayName: bobName, sentAt: sentAt, using: &rng
    )
    relay.post(mailbox: accept.carrierMailboxAddress, messageId: accept.carrierMessageId, body: accept.carrierBody)
    let acceptLink = try roundTrip(accept.link)
    // Leg 3 — Alice fetches by the capability in the link, then posts hers.
    let acceptMailbox = try acceptLink.verifyAndExtract().pqCarrierMailboxAddress
    let ack = try ConnectFlow.makeAck(
        sentRequest: request, receivedAccept: acceptLink,
        acceptCarrierCandidates: relay.bodies(mailbox: acceptMailbox), initiator: alice, using: &rng
    )
    relay.post(mailbox: ack.carrierMailboxAddress, messageId: ack.carrierMessageId, body: ack.carrierBody)
    let ackLink = try roundTrip(ack.link)
    let ackMailbox = try ackLink.verifyAndExtract().pqCarrierMailboxAddress
    let bobPair = try ConnectFlow.completeAsResponder(
        receivedRequest: request, sentAccept: accept.link, receivedAck: ackLink,
        ackCarrierCandidates: relay.bodies(mailbox: ackMailbox), responder: bob
    )
    return Handshake(alice: ack.established, bob: bobPair, request: request, accept: accept, ack: ack)
}

/// The link a person taps for each leg: the shape `Spec/vectors/links.json`
/// pins since wire 0.2 round 2 — the compact JWS itself in the fragment
/// (`#j=`), not base64url of `{"jws":…}` (TRANSPORT.md §14.2).
private func linkURL(jws: String, prefix: String) -> String {
    "https://share.example.com/\(prefix)/\(sessionId)#j=\(jws)"
}

/// The initiator's leg 3 rebuilt by hand from the package's internal steps,
/// with hooks a forger (or a broken peer) would use. Each hook leaves every
/// OTHER step honest, so a test isolates one refusal. The link is always
/// validly Ed25519-signed by `linkSigner` over the hash of the carrier it
/// ends up with.
private struct ForgedAck {
    let link: SignedConnectAck
    let carrier: Data
}

private func forgeAck(
    request: SignedConnectRequest, accept: ConnectOutgoingAccept, alice: PairIdentity,
    carrierSigner: CompositeSigningKey? = nil,
    carrierSessionId: String? = nil,
    carrierCapability: Data? = nil,
    tamperCiphertext: ((Data) -> Data)? = nil,
    tamperCarrier: ((Data) throws -> Data)? = nil
) throws -> ForgedAck {
    var rng = SystemRandomNumberGenerator()
    let receivedAccept = try accept.link.verifyAndExtract()
    let carrierPayload = try ConnectAcceptCarrier.verify(accept.carrier, for: receivedAccept)
    let parties = try PairSecretParties(
        initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
        initiatorPQSigningPublicKey: alice.pqSigningPublicKey,
        responderDID: receivedAccept.signingDID, responderAgreementPublicKey: receivedAccept.agreementPublicKey,
        responderPQSigningPublicKey: carrierPayload.pqSigningPublicKey, responderKEMPublicKey: carrierPayload.kemPublicKey
    )
    let (ciphertext, ss) = try PairSecret.encapsulateKEM(to: carrierPayload.kemPublicKey)
    let capability = ConnectPQCarrier.makeCapability(using: &rng)
    let signer = carrierSigner ?? alice.signer
    var carrier = try ConnectAckCarrier.sign(
        try ConnectAckCarrier(
            sessionId: carrierSessionId ?? sessionId, signingDID: signer.did, acceptHash: accept.link.acceptHash,
            pqCarrierCapability: carrierCapability ?? capability, pqSigningPublicKey: signer.publicKey.mlDSA65PublicKeyData,
            kemCiphertext: tamperCiphertext?(ciphertext) ?? ciphertext
        ),
        with: signer
    )
    carrier = try tamperCarrier?(carrier) ?? carrier
    let binding = try ConnectCarrierBinding(
        acceptCarrierCapability: receivedAccept.pqCarrierCapability, acceptCarrierHash: receivedAccept.pqCarrierHash,
        ackCarrierCapability: capability, ackCarrierHash: ConnectPQCarrier.hash(of: carrier)
    )
    let secret = try PairSecret.deriveConnect(
        parties: parties, myAgreementKey: alice.agreement, xwingSharedSecret: ss, kemCiphertext: ciphertext, carriers: binding
    )
    let transcript = try ConnectConfirmationTranscript(
        leg: .ack, sessionId: sessionId, bindingHash: accept.link.acceptHash,
        initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
        responderDID: receivedAccept.signingDID, responderAgreementPublicKey: receivedAccept.agreementPublicKey
    )
    let ack = try ConnectAck(
        sessionId: sessionId, signingDID: alice.did, acceptHash: accept.link.acceptHash,
        keyConfirmation: try ConnectKeyConfirmation.tag(for: transcript, pairSecret: secret),
        pqCarrierCapability: capability, pqCarrierHash: binding.ackCarrierHash
    )
    return ForgedAck(link: try SignedConnectAck.sign(ack, with: alice.signer), carrier: carrier)
}

/// Changes one byte of the KEM ciphertext inside a signed carrier, AFTER
/// signing, and leaves everything else as it was. The carrier's payload is
/// decoded and encoded with the wire coding itself, so the result is always
/// text the receiver can decode — whatever bytes the random ciphertext has
/// (standard base64 is written with `\/` escapes, so overwriting a fixed
/// position of the JSON text can land in the middle of an escape pair and
/// make the payload undecodable). A verifier therefore reaches the signature
/// check and must refuse it there. The original header and signature are put
/// back unchanged.
private func carrierWithChangedCiphertext(_ carrier: Data) throws -> Data {
    let parts = String(decoding: carrier, as: UTF8.self).split(separator: ".", omittingEmptySubsequences: false).map(String.init)
    try #require(parts.count == 3)
    let original = try #require(Base64URL.decode(parts[1]))
    let claimed = try DaywardWireCoding.decoder().decode(ConnectAckCarrier.self, from: original)
    // Guard: an untouched decode and encode gives the original bytes back,
    // so any difference below comes from the one changed byte.
    try #require(try DaywardWireCoding.encoder().encode(claimed) == original)
    var ciphertext = Data(claimed.kemCiphertext)
    ciphertext[ciphertext.count / 2] ^= 0x01
    let changed = try DaywardWireCoding.encoder().encode(
        try ConnectAckCarrier(
            sessionId: claimed.sessionId, signingDID: claimed.signingDID, acceptHash: claimed.acceptHash,
            pqCarrierCapability: claimed.pqCarrierCapability, pqSigningPublicKey: claimed.pqSigningPublicKey,
            kemCiphertext: ciphertext
        )
    )
    // Guard: the payload really changed.
    try #require(changed != original)
    return Data("\(parts[0]).\(Base64URL.encode(changed)).\(parts[2])".utf8)
}

/// Bob's side of leg 3 for a forged ack: everything up to the ack is honest.
private func completeBob(
    _ forged: ForgedAck, request: SignedConnectRequest, accept: ConnectOutgoingAccept, bob: PairIdentity,
    candidates: [Data]? = nil
) throws -> ConnectEstablishedPair {
    try ConnectFlow.completeAsResponder(
        receivedRequest: request, sentAccept: accept.link, receivedAck: forged.link,
        ackCarrierCandidates: candidates ?? [forged.carrier], responder: bob
    )
}

/// Leg 1 and leg 2 run honestly; returns what Alice holds before leg 3.
private func legsOneAndTwo(alice: PairIdentity, bob: PairIdentity) throws -> (SignedConnectRequest, ConnectOutgoingAccept) {
    var rng = SystemRandomNumberGenerator()
    let request = try ConnectFlow.makeRequest(initiator: alice, displayName: "Alice", sentAt: sentAt, sessionId: sessionId)
    let accept = try ConnectFlow.makeAccept(answering: request, responder: bob, displayName: "Bob", sentAt: sentAt, using: &rng)
    return (request, accept)
}

// MARK: - The connect handshake, end to end

@Suite("PQ hybrid — the three-leg connect handshake end to end")
struct PQConnectHandshakeTests {
    @Test("both sides derive the same PairSecret and mailbox address, pin each other's keys, envelopes flow both ways")
    func fullHandshake() throws {
        let alice = try identity(0x11), bob = try identity(0x21)
        let handshake = try connectHandshake(alice: alice, bob: bob)
        let aliceSecret = handshake.alice.pairSecret, bobSecret = handshake.bob.pairSecret

        #expect(aliceSecret == bobSecret)
        #expect(handshake.alice.pairId == handshake.bob.pairId)
        #expect(handshake.alice.pairId == PairID.derive(alice.did, bob.did))
        #expect(handshake.alice.mailboxAddress == handshake.bob.mailboxAddress)
        #expect(handshake.alice.mailboxAddress == (try MailboxAddress.derive(pairSecret: bobSecret, pairId: handshake.pairId)))
        #expect(handshake.bob.peer == alice.publicIdentity)
        #expect(handshake.alice.peer == bob.publicIdentity)
        #expect(handshake.bob.peerDisplayName == "Alice")
        #expect(handshake.alice.peerDisplayName == "Bob")

        // Alice -> Bob, then Bob -> Alice, each verified against the pinned peer.
        let toBob = try SignedEnvelope.sign(
            try Envelope.seal(
                plaintext: Data("hi bob".utf8), from: alice, to: handshake.alice.peer,
                pairSecret: aliceSecret, pairId: handshake.pairId
            ),
            with: alice.signer
        )
        let openedByBob = try Envelope.open(
            try roundTrip(toBob).verifyAndExtract(with: handshake.bob.peer.verifier),
            pairSecret: bobSecret, pairId: handshake.pairId, expectedRecipientDID: bob.did
        )
        #expect(openedByBob == Data("hi bob".utf8))
        let toAlice = try SignedEnvelope.sign(
            try Envelope.seal(
                plaintext: Data("hi alice".utf8), from: bob, to: handshake.bob.peer,
                pairSecret: bobSecret, pairId: handshake.pairId
            ),
            with: bob.signer
        )
        let openedByAlice = try Envelope.open(
            try toAlice.verifyAndExtract(with: handshake.alice.peer.verifier),
            pairSecret: aliceSecret, pairId: handshake.pairId, expectedRecipientDID: alice.did
        )
        #expect(openedByAlice == Data("hi alice".utf8))
    }

    @Test("two handshakes between the same identities give different PairSecrets (fresh KEM randomness)")
    func freshSecretPerHandshake() throws {
        let alice = try identity(0x11), bob = try identity(0x21)
        let first = try connectHandshake(alice: alice, bob: bob)
        let second = try connectHandshake(alice: alice, bob: bob)
        #expect(first.alice.pairSecret != second.alice.pairSecret)
        #expect(first.alice.mailboxAddress != second.alice.mailboxAddress)
    }

    @Test("all three connect links are at most 1.5 KB, even with 256-character display names; everyday ones under 1 KB")
    func connectLinkSize() throws {
        let alice = try identity(0x11), bob = try identity(0x21)
        for name in ["Alice", String(repeating: "A", count: 256)] {
            let handshake = try connectHandshake(alice: alice, bob: bob, aliceName: name, bobName: name)
            let urls = [
                linkURL(jws: handshake.request.jws, prefix: "connect"),
                linkURL(jws: handshake.accept.link.jws, prefix: "connect-accept"),
                linkURL(jws: handshake.ack.link.jws, prefix: "connect-ack")
            ]
            print("connect link sizes, \(name.count)-character names: \(urls.map { $0.utf8.count }) bytes; carriers \([handshake.accept.carrier.count, handshake.ack.carrier.count]) bytes")
            for url in urls {
                #expect(url.utf8.count <= 1536, "measured \(url.utf8.count) bytes for a \(name.count)-character name")
                if name == "Alice" {
                    #expect(url.utf8.count <= 1024, "measured \(url.utf8.count) bytes")
                }
            }
            // The carriers ride the relay: under the receiver's cap and far
            // under the relay's 64 KiB body cap.
            for carrier in [handshake.accept.carrier, handshake.ack.carrier] {
                #expect(carrier.count <= ConnectPQCarrier.maxCarrierBytes, "carrier measured \(carrier.count) bytes")
                #expect(carrier.count > 8000)
            }
        }
    }

    @Test("leg 1 is Ed25519 only, under its own pinned EdDSA header")
    func requestIsClassical() throws {
        let alice = try identity(0x11)
        let request = try ConnectRequest(
            displayName: "Alice", signingDID: alice.did,
            agreementPublicKey: alice.agreement.publicKey.rawRepresentation, sentAt: sentAt,
            sessionId: sessionId, initiatorPQSigningKeyCommitment: alice.pqSigningKeyCommitment
        )
        let parts = try SignedConnectRequest.sign(request, with: alice.signer).jws.split(separator: ".").map(String.init)
        #expect(Base64URL.decode(parts[0]) == Data(#"{"alg":"EdDSA","typ":"rdv-connect-req-v2+jws"}"#.utf8))
        #expect(Base64URL.decode(parts[2])?.count == PostQuantumSizes.ed25519Signature)
        // No composite path exists for this purpose, and no classical path
        // exists for any other.
        #expect(throws: JWSError.algorithmNotAllowedForPurpose) {
            _ = try JWS.sign(payload: Data("{}".utf8), with: alice.signer, purpose: .connectRequest)
        }
        #expect(throws: JWSError.algorithmNotAllowedForPurpose) {
            _ = try JWS.signClassical(payload: Data("{}".utf8), with: alice.signing, purpose: .envelope)
        }
        // A composite signature placed under the request header is refused.
        let composite = try JWS.signComposite(
            payload: Data("{}".utf8), with: alice.signer, headerJSON: JWSPurpose.connectRequest.headerJSON
        )
        #expect(throws: JWSError.invalidSignatureLength(PostQuantumSizes.compositeSignature)) {
            _ = try JWS.verifyClassical(composite, with: alice.signing.publicKey, purpose: .connectRequest)
        }
    }

    @Test("legs 2 and 3 are Ed25519-only links; their PQ carriers are composite under their own headers")
    func acceptAndAckAreClassicalCarriersComposite() throws {
        let alice = try identity(0x11), bob = try identity(0x21)
        let handshake = try connectHandshake(alice: alice, bob: bob)
        func parts(_ compact: String) -> [String] { compact.split(separator: ".").map(String.init) }
        let accept = parts(handshake.accept.link.jws), ack = parts(handshake.ack.link.jws)
        #expect(Base64URL.decode(accept[0]) == Data(#"{"alg":"EdDSA","typ":"rdv-connect-acc-v2+jws"}"#.utf8))
        #expect(Base64URL.decode(ack[0]) == Data(#"{"alg":"EdDSA","typ":"rdv-connect-ack-v2+jws"}"#.utf8))
        #expect(Base64URL.decode(accept[2])?.count == PostQuantumSizes.ed25519Signature)
        #expect(Base64URL.decode(ack[2])?.count == PostQuantumSizes.ed25519Signature)
        let acceptCarrier = parts(String(decoding: handshake.accept.carrier, as: UTF8.self))
        let ackCarrier = parts(String(decoding: handshake.ack.carrier, as: UTF8.self))
        #expect(Base64URL.decode(acceptCarrier[0]) == Data(#"{"alg":"DW-MLDSA65-Ed25519-v1","typ":"rdv-connect-acc-pq+jws"}"#.utf8))
        #expect(Base64URL.decode(ackCarrier[0]) == Data(#"{"alg":"DW-MLDSA65-Ed25519-v1","typ":"rdv-connect-ack-pq+jws"}"#.utf8))
        #expect(Base64URL.decode(acceptCarrier[2])?.count == PostQuantumSizes.compositeSignature)
        #expect(Base64URL.decode(ackCarrier[2])?.count == PostQuantumSizes.compositeSignature)
        // An accept carrier is never an ack carrier, nor a link.
        #expect(throws: JWSError.invalidHeader) {
            try JWS.requirePurposeHeader(String(decoding: handshake.accept.carrier, as: UTF8.self), purpose: .connectAckCarrier)
        }
        #expect(throws: JWSError.algorithmNotAllowedForPurpose) {
            _ = try JWS.sign(payload: Data("{}".utf8), with: alice.signer, purpose: .connectAccept)
        }
        #expect(throws: JWSError.algorithmNotAllowedForPurpose) {
            _ = try JWS.signClassical(payload: Data("{}".utf8), with: alice.signing, purpose: .connectAckCarrier)
        }
    }
}

// MARK: - The PQ carriers

@Suite("PQ hybrid — the connect PQ carriers: missing, tampered, swapped, mis-signed or oversize is each a specific refusal")
struct PQCarrierTests {
    @Test("the carrier mailbox is lowercase-hex SHA-256(\"rdv-pq-carrier-v1\" || capability) — hand-computed")
    func mailboxDerivationKAT() throws {
        // Python: hashlib.sha256(b"rdv-pq-carrier-v1" + bytes(range(16))).hexdigest()
        let capability = Data((0..<16).map { UInt8($0) })
        #expect(
            try ConnectPQCarrier.mailboxAddress(capability: capability)
                == "40c76ac05d5a936822009a1f832381dd674643d2340b3a12559b97dfd37b2b30"
        )
        // Never a one-scan mailbox for the same 16 bytes (rdv-mbox-v1 gives 38926b26…).
        #expect(
            OneScanMailbox.derive(capability: try OneScanCapability(bytes: [UInt8](capability)))
                == "38926b26b9dffa412fe8e5e266908283b85e3b1e4bfee452b1e4b1d0a757827c"
        )
        for count in [0, 15, 17, 32] {
            #expect(throws: ConnectError.invalidPQCarrierCapability(count)) {
                _ = try ConnectPQCarrier.mailboxAddress(capability: Data(repeating: 1, count: count))
            }
        }
    }

    @Test("the link's pq_carrier_hash is SHA-256 of the exact carrier bytes, and the link names the carrier's mailbox")
    func hashBinding() throws {
        let alice = try identity(0x11), bob = try identity(0x21)
        let handshake = try connectHandshake(alice: alice, bob: bob)
        let accept = try handshake.accept.link.verifyAndExtract()
        #expect(accept.pqCarrierHash == Data(SHA256.hash(data: handshake.accept.carrier)))
        #expect(accept.pqCarrierMailboxAddress == handshake.accept.carrierMailboxAddress)
        #expect(handshake.accept.carrierMessageId == hex(accept.pqCarrierHash))
        let ack = try handshake.ack.link.verifyAndExtract()
        #expect(ack.pqCarrierHash == Data(SHA256.hash(data: handshake.ack.carrier)))
        #expect(ack.pqCarrierMailboxAddress == handshake.ack.carrierMailboxAddress)
        #expect(handshake.accept.carrierMailboxAddress != handshake.ack.carrierMailboxAddress)
        // The carrier capability is fresh per link and drawn from the caller's generator.
        var first = SplitMix64(seed: 7), second = SplitMix64(seed: 7)
        #expect(ConnectPQCarrier.makeCapability(using: &first) == ConnectPQCarrier.makeCapability(using: &second))
        #expect(ConnectPQCarrier.makeCapability(using: &first).count == 16)
    }

    @Test("an empty carrier mailbox is carrierMissing on both legs — not a forgery")
    func missingCarrier() throws {
        let alice = try identity(0x11), bob = try identity(0x21)
        var rng = SystemRandomNumberGenerator()
        let (request, accept) = try legsOneAndTwo(alice: alice, bob: bob)
        #expect(throws: ConnectFlowError.carrierMissing) {
            _ = try ConnectFlow.makeAck(
                sentRequest: request, receivedAccept: accept.link, acceptCarrierCandidates: [], initiator: alice, using: &rng
            )
        }
        let ack = try ConnectFlow.makeAck(
            sentRequest: request, receivedAccept: accept.link, acceptCarrierCandidates: [accept.carrier],
            initiator: alice, using: &rng
        )
        #expect(throws: ConnectFlowError.carrierMissing) {
            _ = try ConnectFlow.completeAsResponder(
                receivedRequest: request, sentAccept: accept.link, receivedAck: ack.link,
                ackCarrierCandidates: [], responder: bob
            )
        }
    }

    @Test("a carrier changed by one byte is carrierHashMismatch, before it is decoded")
    func tamperedCarrier() throws {
        let alice = try identity(0x11), bob = try identity(0x21)
        var rng = SystemRandomNumberGenerator()
        let (request, accept) = try legsOneAndTwo(alice: alice, bob: bob)
        var bytes = [UInt8](accept.carrier)
        bytes[bytes.count / 2] ^= 0x01
        #expect(throws: ConnectFlowError.carrierHashMismatch) {
            _ = try ConnectFlow.makeAck(
                sentRequest: request, receivedAccept: accept.link, acceptCarrierCandidates: [Data(bytes)],
                initiator: alice, using: &rng
            )
        }
        // Non-UTF-8 garbage of the right size is refused the same way: the
        // hash check runs first.
        #expect(throws: ConnectFlowError.carrierHashMismatch) {
            _ = try ConnectFlow.makeAck(
                sentRequest: request, receivedAccept: accept.link, acceptCarrierCandidates: [Data(repeating: 0xFF, count: 100)],
                initiator: alice, using: &rng
            )
        }
    }

    @Test("a valid carrier from ANOTHER session is carrierHashMismatch; junk before the real carrier is skipped")
    func swappedCarrierFromAnotherSession() throws {
        let alice = try identity(0x11), bob = try identity(0x21)
        var rng = SystemRandomNumberGenerator()
        let (request, accept) = try legsOneAndTwo(alice: alice, bob: bob)
        let (_, otherAccept) = try legsOneAndTwo(alice: alice, bob: bob)
        #expect(throws: ConnectFlowError.carrierHashMismatch) {
            _ = try ConnectFlow.makeAck(
                sentRequest: request, receivedAccept: accept.link, acceptCarrierCandidates: [otherAccept.carrier],
                initiator: alice, using: &rng
            )
        }
        // Anyone holding the link can append to the mailbox: the receiver
        // picks the body by hash, not by position.
        let established = try ConnectFlow.makeAck(
            sentRequest: request, receivedAccept: accept.link,
            acceptCarrierCandidates: [otherAccept.carrier, Data("junk".utf8), accept.carrier],
            initiator: alice, using: &rng
        )
        #expect(established.established.peer == bob.publicIdentity)
        // Leg 3: Bob refuses an ack carrier from another session.
        let otherAck = try forgeAck(request: request, accept: accept, alice: alice)
        let forged = try forgeAck(request: request, accept: accept, alice: alice)
        #expect(throws: ConnectFlowError.carrierHashMismatch) {
            _ = try completeBob(forged, request: request, accept: accept, bob: bob, candidates: [otherAck.carrier])
        }
    }

    @Test("a carrier signed by another DID than its link is carrierSignerMismatch (leg 2 and leg 3)")
    func wrongSigner() throws {
        let alice = try identity(0x11), bob = try identity(0x21), mallory = try identity(0x31)
        var rng = SystemRandomNumberGenerator()
        let (request, honest) = try legsOneAndTwo(alice: alice, bob: bob)
        // Leg 2: Bob's validly signed link names, by hash, a carrier Mallory signed.
        let received = try honest.link.verifyAndExtract()
        let malloryCarrier = try ConnectAcceptCarrier.sign(
            try ConnectAcceptCarrier(
                sessionId: sessionId, signingDID: mallory.did, requestHash: request.requestHash,
                pqCarrierCapability: received.pqCarrierCapability, pqSigningPublicKey: mallory.pqSigningPublicKey,
                kemPublicKey: mallory.kemPublicKey
            ),
            with: mallory.signer
        )
        let relinked = try SignedConnectAccept.sign(
            try ConnectAccept(
                displayName: "Bob", signingDID: bob.did, agreementPublicKey: received.agreementPublicKey,
                sentAt: sentAt, sessionId: sessionId, requestHash: received.requestHash,
                keyConfirmation: received.keyConfirmation, pqCarrierCapability: received.pqCarrierCapability,
                pqCarrierHash: ConnectPQCarrier.hash(of: malloryCarrier)
            ),
            with: bob.signer
        )
        #expect(throws: ConnectFlowError.carrierSignerMismatch) {
            _ = try ConnectFlow.makeAck(
                sentRequest: request, receivedAccept: relinked, acceptCarrierCandidates: [malloryCarrier],
                initiator: alice, using: &rng
            )
        }
        // Leg 3: Alice's validly signed ack link names a carrier Mallory signed.
        let forged = try forgeAck(request: request, accept: honest, alice: alice, carrierSigner: mallory.signer)
        #expect(throws: ConnectFlowError.carrierSignerMismatch) {
            _ = try completeBob(forged, request: request, accept: honest, bob: bob)
        }
    }

    @Test("a carrier naming another session or capability than its link is carrierBindingMismatch")
    func bindingMismatch() throws {
        let alice = try identity(0x11), bob = try identity(0x21)
        let (request, accept) = try legsOneAndTwo(alice: alice, bob: bob)
        let otherSession = try forgeAck(
            request: request, accept: accept, alice: alice, carrierSessionId: "another-session"
        )
        #expect(throws: ConnectFlowError.carrierBindingMismatch) {
            _ = try completeBob(otherSession, request: request, accept: accept, bob: bob)
        }
        let otherCapability = try forgeAck(
            request: request, accept: accept, alice: alice, carrierCapability: Data(repeating: 9, count: 16)
        )
        #expect(throws: ConnectFlowError.carrierBindingMismatch) {
            _ = try completeBob(otherCapability, request: request, accept: accept, bob: bob)
        }
    }

    @Test("an ack carrier whose ML-DSA-65 key is not the one leg 1 committed to is refused before its signature")
    func mlDSAKeyNotMatchingCommitment() throws {
        let alice = try identity(0x11), bob = try identity(0x21), mallory = try identity(0x31)
        let (request, accept) = try legsOneAndTwo(alice: alice, bob: bob)
        // The attacker of the hybrid design: holds Alice's Ed25519 key (say,
        // recovered with a quantum computer) but not her ML-DSA key. Every
        // signature it makes verifies under the keys it carries.
        let forger = CompositeSigningKey(ed25519: alice.signing, mlDSA65: mallory.pqSigning)
        let forged = try forgeAck(request: request, accept: accept, alice: alice, carrierSigner: forger)
        #expect(throws: SignedConnectError.pqSigningKeyCommitmentMismatch) {
            _ = try completeBob(forged, request: request, accept: accept, bob: bob)
        }
    }

    @Test("a carrier whose composite signature is broken is refused even though the link names its hash")
    func brokenCompositeSignature() throws {
        let alice = try identity(0x11), bob = try identity(0x21)
        let (request, accept) = try legsOneAndTwo(alice: alice, bob: bob)
        let forged = try forgeAck(request: request, accept: accept, alice: alice, tamperCarrier: { carrier in
            // Flip one byte inside the ML-DSA half of the signature segment.
            var compact = String(decoding: carrier, as: UTF8.self)
            let signatureStart = compact.lastIndex(of: ".")!
            let target = compact.index(signatureStart, offsetBy: 10)
            compact.replaceSubrange(target...target, with: compact[target] == "A" ? "B" : "A")
            return Data(compact.utf8)
        })
        #expect(throws: JWSError.signatureVerificationFailed) {
            _ = try completeBob(forged, request: request, accept: accept, bob: bob)
        }
    }

    @Test("an oversize carrier is carrierTooLarge, unhashed")
    func oversizeCarrier() throws {
        let alice = try identity(0x11), bob = try identity(0x21)
        var rng = SystemRandomNumberGenerator()
        let (request, accept) = try legsOneAndTwo(alice: alice, bob: bob)
        let oversize = Data(repeating: 0x41, count: ConnectPQCarrier.maxCarrierBytes + 1)
        #expect(throws: ConnectFlowError.carrierTooLarge(ConnectPQCarrier.maxCarrierBytes + 1)) {
            _ = try ConnectFlow.makeAck(
                sentRequest: request, receivedAccept: accept.link, acceptCarrierCandidates: [oversize],
                initiator: alice, using: &rng
            )
        }
        // A link that names the hash of an oversize carrier is refused on size too.
        let padded = try forgeAck(request: request, accept: accept, alice: alice, tamperCarrier: { $0 + Data(repeating: 0x20, count: 8000) })
        #expect(padded.carrier.count > ConnectPQCarrier.maxCarrierBytes)
        #expect(throws: ConnectFlowError.carrierTooLarge(padded.carrier.count)) {
            _ = try completeBob(padded, request: request, accept: accept, bob: bob)
        }
        // The maximum honest carrier leaves room under the cap.
        #expect(accept.carrier.count < ConnectPQCarrier.maxCarrierBytes)
    }

    @Test("a swapped or garbled X-Wing ciphertext yields another secret, and the ack tag refuses it")
    func ciphertextTamper() throws {
        let alice = try identity(0x11), bob = try identity(0x21)
        let (request, accept) = try legsOneAndTwo(alice: alice, bob: bob)
        let other = try PairSecret.encapsulateKEM(to: bob.kemPublicKey).kemCiphertext
        let swapped = try forgeAck(request: request, accept: accept, alice: alice, tamperCiphertext: { _ in other })
        #expect(throws: ConnectFlowError.keyConfirmationFailed) {
            _ = try completeBob(swapped, request: request, accept: accept, bob: bob)
        }
        // Implicit rejection: a garbled ciphertext of the right length
        // decapsulates to an unrelated secret rather than throwing.
        let garbled = try forgeAck(request: request, accept: accept, alice: alice, tamperCiphertext: { ciphertext in
            var bytes = [UInt8](ciphertext)
            bytes[500] ^= 0x01
            return Data(bytes)
        })
        #expect(throws: ConnectFlowError.keyConfirmationFailed) {
            _ = try completeBob(garbled, request: request, accept: accept, bob: bob)
        }
        // The honest forgeAck path itself completes — the hooks are what fail.
        let honest = try forgeAck(request: request, accept: accept, alice: alice)
        #expect(try completeBob(honest, request: request, accept: accept, bob: bob).peer == alice.publicIdentity)
    }

    @Test("an accept answering another request, an ack answering another accept, or an ack from another DID is refused")
    func crossLegBinding() throws {
        let alice = try identity(0x11), bob = try identity(0x21), mallory = try identity(0x31)
        var rng = SystemRandomNumberGenerator()
        let (request, accept) = try legsOneAndTwo(alice: alice, bob: bob)
        // The other request must differ in its PAYLOAD: link legs are Ed25519
        // only, and swift-crypto's Ed25519 on Linux is deterministic, so a
        // second request with the same payload is byte-identical there (same
        // hash) and an accept to it genuinely answers `request`. Same session id,
        // so the check under test (the request hash) is the one that refuses.
        let otherRequest = try ConnectFlow.makeRequest(initiator: alice, displayName: "Alice 2", sentAt: sentAt, sessionId: sessionId)
        let otherAccept = try ConnectFlow.makeAccept(answering: otherRequest, responder: bob, displayName: "Bob", sentAt: sentAt, using: &rng)
        #expect(otherRequest.requestHash != request.requestHash)
        #expect(throws: ConnectFlowError.requestHashMismatch) {
            _ = try ConnectFlow.makeAck(
                sentRequest: request, receivedAccept: otherAccept.link, acceptCarrierCandidates: [otherAccept.carrier],
                initiator: alice, using: &rng
            )
        }
        let ack = try ConnectFlow.makeAck(
            sentRequest: otherRequest, receivedAccept: otherAccept.link, acceptCarrierCandidates: [otherAccept.carrier],
            initiator: alice, using: &rng
        )
        #expect(throws: ConnectFlowError.acceptHashMismatch) {
            _ = try ConnectFlow.completeAsResponder(
                receivedRequest: request, sentAccept: accept.link, receivedAck: ack.link,
                ackCarrierCandidates: [ack.carrier], responder: bob
            )
        }
        let malloryAck = try SignedConnectAck.sign(
            try ConnectAck(
                sessionId: sessionId, signingDID: mallory.did, acceptHash: accept.link.acceptHash,
                keyConfirmation: Data(repeating: 1, count: 32),
                pqCarrierCapability: PQFixture.carrierCapability, pqCarrierHash: PQFixture.carrierHash
            ),
            with: mallory.signer
        )
        #expect(throws: ConnectFlowError.peerMismatch) {
            _ = try ConnectFlow.completeAsResponder(
                receivedRequest: request, sentAccept: accept.link, receivedAck: malloryAck,
                ackCarrierCandidates: [ack.carrier], responder: bob
            )
        }
        // The flow refuses a "sent" message the given identity did not make.
        #expect(throws: ConnectFlowError.notOwnMessage) {
            _ = try ConnectFlow.makeAck(
                sentRequest: request, receivedAccept: accept.link, acceptCarrierCandidates: [accept.carrier],
                initiator: mallory, using: &rng
            )
        }
    }

    @Test("the accept's X25519 key-confirmation tag is checked before the carrier is fetched")
    func acceptTagChecked() throws {
        let alice = try identity(0x11), bob = try identity(0x21)
        var rng = SystemRandomNumberGenerator()
        let (request, accept) = try legsOneAndTwo(alice: alice, bob: bob)
        let received = try accept.link.verifyAndExtract()
        let badTag = try SignedConnectAccept.sign(
            try ConnectAccept(
                displayName: "Bob", signingDID: bob.did, agreementPublicKey: received.agreementPublicKey,
                sentAt: sentAt, sessionId: sessionId, requestHash: received.requestHash,
                keyConfirmation: Data(repeating: 0, count: 32), pqCarrierCapability: received.pqCarrierCapability,
                pqCarrierHash: received.pqCarrierHash
            ),
            with: bob.signer
        )
        #expect(throws: ConnectFlowError.keyConfirmationFailed) {
            _ = try ConnectFlow.makeAck(
                sentRequest: request, receivedAccept: badTag, acceptCarrierCandidates: [],
                initiator: alice, using: &rng
            )
        }
    }
}

// MARK: - The ML-DSA-65 key commitment

@Suite("PQ hybrid — the initiator's ML-DSA-65 key must match the leg-1 commitment")
struct PQCommitmentTests {
    @Test("a request cannot commit to a key its signer does not hold")
    func requestCommitmentMustBeTheSigners() throws {
        let alice = try identity(0x11), mallory = try identity(0x31)
        let request = try ConnectRequest(
            displayName: "Alice", signingDID: alice.did, agreementPublicKey: alice.agreement.publicKey.rawRepresentation,
            sentAt: sentAt, sessionId: sessionId, initiatorPQSigningKeyCommitment: mallory.pqSigningKeyCommitment
        )
        #expect(throws: SignedConnectError.signerNotAdvertisedPQKey) {
            _ = try SignedConnectRequest.sign(request, with: alice.signer)
        }
    }

    @Test("a carrier advertising an ML-DSA key its signer does not hold cannot be signed")
    func carrierKeyMustBeTheSigners() throws {
        let alice = try identity(0x11), bob = try identity(0x21), mallory = try identity(0x31)
        let ackCarrier = try ConnectAckCarrier(
            sessionId: sessionId, signingDID: alice.did, acceptHash: String(repeating: "7", count: 64),
            pqCarrierCapability: PQFixture.carrierCapability, pqSigningPublicKey: mallory.pqSigningPublicKey,
            kemCiphertext: PQFixture.kemCiphertext
        )
        #expect(throws: SignedConnectError.signerNotAdvertisedPQKey) {
            _ = try ConnectAckCarrier.sign(ackCarrier, with: alice.signer)
        }
        let acceptCarrier = try ConnectAcceptCarrier(
            sessionId: sessionId, signingDID: bob.did, requestHash: String(repeating: "a", count: 64),
            pqCarrierCapability: PQFixture.carrierCapability, pqSigningPublicKey: mallory.pqSigningPublicKey,
            kemPublicKey: bob.kemPublicKey
        )
        #expect(throws: SignedConnectError.signerNotAdvertisedPQKey) {
            _ = try ConnectAcceptCarrier.sign(acceptCarrier, with: bob.signer)
        }
        #expect(throws: SignedConnectError.signerNotAdvertisedDID) {
            _ = try ConnectAcceptCarrier.sign(acceptCarrier, with: mallory.signer)
        }
    }

    @Test("a commitment swapped after signing breaks the Ed25519 proof of possession")
    func swappedCommitment() throws {
        let alice = try identity(0x11), mallory = try identity(0x31)
        let request = try ConnectRequest(
            displayName: "Alice", signingDID: alice.did, agreementPublicKey: alice.agreement.publicKey.rawRepresentation,
            sentAt: sentAt, sessionId: sessionId, initiatorPQSigningKeyCommitment: alice.pqSigningKeyCommitment
        )
        let parts = try SignedConnectRequest.sign(request, with: alice.signer).jws.split(separator: ".").map(String.init)
        let payload = try #require(Base64URL.decode(parts[1]))
        func escaped(_ data: Data) -> String { data.base64EncodedString().replacingOccurrences(of: "/", with: "\\/") }
        let swapped = String(decoding: payload, as: UTF8.self).replacingOccurrences(
            of: escaped(alice.pqSigningKeyCommitment), with: escaped(mallory.pqSigningKeyCommitment)
        )
        #expect(swapped != String(decoding: payload, as: UTF8.self))
        let forged = "\(parts[0]).\(Base64URL.encode(Data(swapped.utf8))).\(parts[2])"
        #expect(throws: JWSError.signatureVerificationFailed) {
            _ = try SignedConnectRequest(jws: forged).verifyAndExtract()
        }
    }

    @Test("a commitment that is not 32 bytes is refused at construction", arguments: [0, 31, 33, 64])
    func wrongLengthCommitment(byteCount: Int) throws {
        let alice = try identity(0x11)
        #expect(throws: ConnectError.invalidPQSigningKeyCommitment(byteCount)) {
            _ = try ConnectRequest(
                displayName: "Alice", signingDID: alice.did, agreementPublicKey: alice.agreement.publicKey.rawRepresentation,
                sentAt: sentAt, sessionId: sessionId, initiatorPQSigningKeyCommitment: Data(repeating: 1, count: byteCount)
            )
        }
    }

    @Test("the commitment is SHA-256 of the raw ML-DSA-65 key")
    func commitmentIsSHA256() throws {
        let alice = try identity(0x11)
        #expect(alice.pqSigningKeyCommitment == Data(SHA256.hash(data: alice.pqSigningPublicKey)))
        #expect(PQSigningKeyCommitment.matches(alice.pqSigningPublicKey, commitment: alice.pqSigningKeyCommitment))
        #expect(!PQSigningKeyCommitment.matches(alice.pqSigningPublicKey, commitment: Data(repeating: 0, count: 32)))
    }
}

// MARK: - KEM ciphertext tampering

@Suite("PQ hybrid — a swapped or garbled KEM ciphertext is refused")
struct PQCiphertextTamperTests {
    @Test("a ciphertext changed after the carrier was signed breaks the carrier's composite signature")
    func ciphertextChangedAfterSigning() throws {
        let alice = try identity(0x11), bob = try identity(0x21)
        let (request, accept) = try legsOneAndTwo(alice: alice, bob: bob)
        // The forger re-hashes the carrier into a validly signed link, but
        // cannot re-sign the carrier's composite signature.
        let forged = try forgeAck(request: request, accept: accept, alice: alice, tamperCarrier: carrierWithChangedCiphertext)
        #expect(throws: JWSError.signatureVerificationFailed) {
            _ = try completeBob(forged, request: request, accept: accept, bob: bob)
        }
    }

    @Test("a ciphertext whose base64 is full of escaped slashes, changed after signing, still reaches the signature check")
    func escapedSlashesChangedAfterSigning() throws {
        let alice = try identity(0x11), bob = try identity(0x21)
        let (request, accept) = try legsOneAndTwo(alice: alice, bob: bob)
        // 78 bytes of 0xFF are 104 base64 characters of `/`, each written as
        // the two bytes `\/`: any fixed text position in that run lies in
        // an escape pair. The change must not depend on where it lands.
        let forged = try forgeAck(
            request: request, accept: accept, alice: alice,
            tamperCiphertext: { ciphertext in Data(repeating: 0xFF, count: 78) + ciphertext.dropFirst(78) },
            tamperCarrier: carrierWithChangedCiphertext
        )
        let payload = try #require(Base64URL.decode(
            String(decoding: forged.carrier, as: UTF8.self).split(separator: ".")[1].description
        ))
        let slashRun = Data(String(repeating: "\\/", count: 104).utf8)
        #expect(payload.range(of: slashRun) != nil)
        #expect(throws: JWSError.signatureVerificationFailed) {
            _ = try completeBob(forged, request: request, accept: accept, bob: bob)
        }
    }

    @Test("a wrong-length ciphertext is refused at construction and at decapsulation")
    func wrongLengthCiphertext() throws {
        let alice = try identity(0x11), bob = try identity(0x21)
        let short = Data(repeating: 0x42, count: PostQuantumSizes.kemCiphertext - 1)
        #expect(throws: ConnectError.invalidKEMCiphertext(PostQuantumSizes.kemCiphertext - 1)) {
            _ = try ConnectAckCarrier(
                sessionId: sessionId, signingDID: alice.did, acceptHash: String(repeating: "a", count: 64),
                pqCarrierCapability: PQFixture.carrierCapability, pqSigningPublicKey: alice.pqSigningPublicKey,
                kemCiphertext: short
            )
        }
        #expect(throws: PairSecretError.invalidKEMCiphertext(PostQuantumSizes.kemCiphertext - 1)) {
            _ = try PairSecret.decapsulate(short, for: try PairFixture.parties(initiator: alice, responder: bob), myIdentity: bob)
        }
    }

    @Test("decapsulating with an identity whose X-Wing key is not the advertised one is refused")
    func kemKeyMismatch() throws {
        let alice = try identity(0x11), bob = try identity(0x21), mallory = try identity(0x31)
        let parties = try PairFixture.parties(initiator: alice, responder: bob)
        let (_, ciphertext) = try PairSecret.encapsulate(for: parties, myAgreementKey: alice.agreement)
        #expect(throws: PairSecretError.kemKeyMismatch) {
            _ = try PairSecret.decapsulate(ciphertext, for: parties, myIdentity: mallory)
        }
    }

    @Test("a third party cannot run either side of the key schedule")
    func notAParty() throws {
        let alice = try identity(0x11), bob = try identity(0x21), mallory = try identity(0x31)
        #expect(throws: PairSecretError.notAParty) {
            _ = try PairSecret.encapsulate(
                for: try PairFixture.parties(initiator: alice, responder: bob), myAgreementKey: mallory.agreement
            )
        }
    }

    @Test("a malformed X-Wing public key, carrier hash or capability is refused at construction")
    func wrongLengthKEMPublicKey() throws {
        let bob = try identity(0x21)
        #expect(throws: ConnectError.invalidKEMPublicKey(1215)) {
            _ = try ConnectAcceptCarrier(
                sessionId: sessionId, signingDID: bob.did, requestHash: String(repeating: "a", count: 64),
                pqCarrierCapability: PQFixture.carrierCapability, pqSigningPublicKey: bob.pqSigningPublicKey,
                kemPublicKey: Data(bob.kemPublicKey.dropLast())
            )
        }
        #expect(throws: ConnectError.invalidPQCarrierHash(31)) {
            _ = try ConnectAccept(
                displayName: "Bob", signingDID: bob.did, agreementPublicKey: bob.agreement.publicKey.rawRepresentation,
                sentAt: sentAt, sessionId: sessionId, requestHash: String(repeating: "a", count: 64),
                keyConfirmation: Data(repeating: 0, count: 32),
                pqCarrierCapability: PQFixture.carrierCapability, pqCarrierHash: Data(repeating: 0, count: 31)
            )
        }
        #expect(throws: ConnectError.invalidPQCarrierCapability(17)) {
            _ = try ConnectAck(
                sessionId: sessionId, signingDID: bob.did, acceptHash: String(repeating: "a", count: 64),
                keyConfirmation: Data(repeating: 0, count: 32),
                pqCarrierCapability: Data(repeating: 0, count: 17), pqCarrierHash: PQFixture.carrierHash
            )
        }
    }
}

// MARK: - Low-order X25519 keys through the real pairing path

@Suite("PQ hybrid — a low-order X25519 key never becomes a PairSecret")
struct PQLowOrderPairingTests {
    @Test("every low-order initiator agreement key is refused on both sides of the key schedule",
          arguments: EnvelopeDegenerateSharedSecretTests.lowOrderPoints)
    func lowOrderInitiatorKey(pointHex: String) throws {
        let bob = try identity(0x21), alice = try identity(0x11)
        let point = hexData(pointHex)
        func parties() throws -> PairSecretParties {
            try PairSecretParties(
                initiatorDID: alice.did, initiatorAgreementPublicKey: point,
                initiatorPQSigningPublicKey: alice.pqSigningPublicKey,
                responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation,
                responderPQSigningPublicKey: bob.pqSigningPublicKey, responderKEMPublicKey: bob.kemPublicKey
            )
        }
        if EnvelopeDegenerateSharedSecretTests.nonCanonicalPoints.contains(pointHex) {
            // `p` and `p+1` never reach key agreement: the wire shape check
            // refuses them, here and in the ConnectRequest that carried them.
            #expect(throws: ConnectError.nonCanonicalAgreementKey) { _ = try parties() }
            #expect(throws: ConnectError.nonCanonicalAgreementKey) {
                _ = try ConnectRequest(
                    displayName: "Alice", signingDID: alice.did, agreementPublicKey: point, sentAt: sentAt,
                    sessionId: sessionId, initiatorPQSigningKeyCommitment: alice.pqSigningKeyCommitment
                )
            }
            return
        }
        // The other five pass the shape check — as they do in a real
        // ConnectRequest — and the key schedule itself must refuse them.
        _ = try ConnectRequest(
            displayName: "Alice", signingDID: alice.did, agreementPublicKey: point, sentAt: sentAt,
            sessionId: sessionId, initiatorPQSigningKeyCommitment: alice.pqSigningKeyCommitment
        )
        let schedule = try parties()
        // The responder's accept tag (X25519-keyed) cannot be made...
        let acceptTranscript = try ConnectConfirmationTranscript(
            leg: .accept, sessionId: sessionId, bindingHash: String(repeating: "a", count: 64),
            initiatorDID: alice.did, initiatorAgreementPublicKey: point,
            responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
        )
        #expect(throws: ConnectKeyConfirmationError.degenerateAgreementKey) {
            _ = try ConnectKeyConfirmation.tag(
                for: acceptTranscript, myAgreementPrivateKey: bob.agreement, peerAgreementPublicKey: point
            )
        }
        // ...and the responder's decapsulation refuses before any KEM work,
        // whatever ciphertext arrives.
        #expect(throws: PairSecretError.degenerateAgreementKey) {
            _ = try PairSecret.decapsulate(PQFixture.kemCiphertext, for: schedule, myIdentity: bob)
        }
    }

    @Test("an all-zero X25519 secret is refused by the derivation itself (the swift-crypto path)")
    func allZeroSharedSecret() throws {
        #expect(throws: PairSecretError.degenerateAgreementKey) {
            _ = try PairSecret.derive(
                x25519SharedSecret: Data(count: 32), xwingSharedSecret: Data(repeating: 1, count: 32),
                pairId: "p", transcript: Data()
            )
        }
        #expect(throws: PairSecretError.degenerateAgreementKey) {
            _ = try PairSecret.derive(
                x25519SharedSecret: Data(), xwingSharedSecret: Data(repeating: 1, count: 32),
                pairId: "p", transcript: Data()
            )
        }
        #expect(throws: PairSecretError.decapsulationFailed) {
            _ = try PairSecret.derive(
                x25519SharedSecret: Data(repeating: 1, count: 32), xwingSharedSecret: Data(count: 31),
                pairId: "p", transcript: Data()
            )
        }
    }
}

// MARK: - Composite signatures

@Suite("PQ hybrid — composite ML-DSA-65 + Ed25519 JWS refuses every partial or downgraded signature")
struct PQCompositeSignatureTests {
    private static let payload = Data(#"{"pinned":"composite"}"#.utf8)

    /// A token whose protected header is the real envelope header and whose
    /// signature segment is `signature`.
    private static func token(signature: Data) -> String {
        let header = JWSPurpose.envelope.headerJSON
        return "\(Base64URL.encode(header)).\(Base64URL.encode(payload)).\(Base64URL.encode(signature))"
    }

    /// The composite message M' both halves sign for `token`'s header/payload.
    private static func message(for key: CompositeVerifyingKey) -> Data {
        let header = JWSPurpose.envelope.headerJSON
        let signingInput = Data("\(Base64URL.encode(header)).\(Base64URL.encode(payload))".utf8)
        return JWS.compositeMessage(signingInput: signingInput, key: key)
    }

    private static let context = Data("dayward-composite-v1".utf8)

    @Test("an honest composite token verifies; mldsa(3309, context = label) || ed25519(64)")
    func honestToken() throws {
        let alice = try identity(0x11)
        let jws = try JWS.sign(payload: Self.payload, with: alice.signer, purpose: .envelope)
        #expect(try JWS.verify(jws, with: alice.publicIdentity.verifier, purpose: .envelope) == Self.payload)
        let signature = try #require(Base64URL.decode(String(jws.split(separator: ".")[2])))
        #expect(signature.count == PostQuantumSizes.compositeSignature)
        let message = Self.message(for: alice.publicIdentity.verifier)
        #expect(alice.publicIdentity.pqSigning.isValidSignature(signature.prefix(3309), for: message, context: Self.context))
        // The context is load-bearing: the same bytes do not verify without it.
        #expect(!alice.publicIdentity.pqSigning.isValidSignature(signature.prefix(3309), for: message))
        #expect(alice.publicIdentity.signing.isValidSignature(signature.suffix(64), for: message))
    }

    @Test("an ML-DSA half made without the context is refused")
    func mlDSAWithoutContext() throws {
        let alice = try identity(0x11)
        let message = Self.message(for: alice.publicIdentity.verifier)
        let noContext = try alice.pqSigning.signature(for: message) + (try alice.signing.signature(for: message))
        #expect(throws: JWSError.signatureVerificationFailed) {
            _ = try JWS.verify(Self.token(signature: noContext), with: alice.publicIdentity.verifier, purpose: .envelope)
        }
    }

    @Test("every composite header names Dayward's own alg, never the IETF draft's")
    func algName() throws {
        #expect(JWS.compositeAlgorithm == "DW-MLDSA65-Ed25519-v1")
        for purpose in [JWSPurpose.envelope, .mandate, .connectAcceptCarrier, .connectAckCarrier] {
            let header = String(decoding: purpose.headerJSON, as: UTF8.self)
            #expect(header.hasPrefix(#"{"alg":"DW-MLDSA65-Ed25519-v1","typ":"#), "\(header)")
            #expect(purpose.isComposite)
        }
        for purpose in [JWSPurpose.connectRequest, .connectAccept, .connectAck] {
            let header = String(decoding: purpose.headerJSON, as: UTF8.self)
            #expect(header.hasPrefix(#"{"alg":"EdDSA","typ":"rdv-connect-"#) && header.hasSuffix(#"-v2+jws"}"#), "\(header)")
            #expect(!purpose.isComposite)
        }
    }

    @Test("an Ed25519-only signature is refused")
    func ed25519Only() throws {
        let alice = try identity(0x11)
        let edOnly = try alice.signing.signature(for: Self.message(for: alice.publicIdentity.verifier))
        #expect(throws: JWSError.invalidSignatureLength(64)) {
            _ = try JWS.verify(Self.token(signature: edOnly), with: alice.publicIdentity.verifier, purpose: .envelope)
        }
        // Padded to full length with a zero ML-DSA half: still refused.
        #expect(throws: JWSError.signatureVerificationFailed) {
            _ = try JWS.verify(
                Self.token(signature: Data(count: PostQuantumSizes.mlDSA65Signature) + edOnly),
                with: alice.publicIdentity.verifier, purpose: .envelope
            )
        }
    }

    @Test("an ML-DSA-only signature is refused")
    func mlDSAOnly() throws {
        let alice = try identity(0x11)
        let mlOnly = try alice.pqSigning.signature(for: Self.message(for: alice.publicIdentity.verifier), context: Self.context)
        #expect(mlOnly.count == PostQuantumSizes.mlDSA65Signature)
        #expect(throws: JWSError.invalidSignatureLength(PostQuantumSizes.mlDSA65Signature)) {
            _ = try JWS.verify(Self.token(signature: mlOnly), with: alice.publicIdentity.verifier, purpose: .envelope)
        }
        #expect(throws: JWSError.signatureVerificationFailed) {
            _ = try JWS.verify(
                Self.token(signature: mlOnly + Data(count: PostQuantumSizes.ed25519Signature)),
                with: alice.publicIdentity.verifier, purpose: .envelope
            )
        }
    }

    @Test("an honest 0.6 alg EdDSA token is refused as legacyProtocol — no downgrade path")
    func legacyEdDSAHeader() throws {
        let alice = try identity(0x11)
        let legacy = try JWS.signRaw(
            payload: Self.payload, with: alice.signing,
            headerJSON: Data(#"{"alg":"EdDSA","typ":"rdv-env+jws"}"#.utf8)
        )
        #expect(throws: JWSError.legacyProtocol) {
            _ = try JWS.verify(legacy, with: alice.publicIdentity.verifier, purpose: .envelope)
        }
        #expect(throws: JWSError.legacyProtocol) {
            _ = try SignedEnvelope(jws: legacy).verifyAndExtract(with: alice.publicIdentity.verifier)
        }
    }

    @Test("every 0.6 header literal is recognised as legacyProtocol before the purpose check, under every purpose")
    func everyLegacyHeader() throws {
        let alice = try identity(0x11)
        let typs = ["rdv-env+jws", "rdv-mnd+jws", "rdv-connect-req+jws", "rdv-connect-acc+jws", "rdv-connect-ack+jws"]
        #expect(JWSPurpose.legacyHeaders.count == 5)
        for typ in typs {
            let header = Data("{\"alg\":\"EdDSA\",\"typ\":\"\(typ)\"}".utf8)
            #expect(JWSPurpose.legacyHeaders.contains(header))
            let legacy = try JWS.signRaw(payload: Self.payload, with: alice.signing, headerJSON: header)
            for purpose in [
                JWSPurpose.envelope, .mandate, .connectRequest, .connectAccept, .connectAck,
                .connectAcceptCarrier, .connectAckCarrier
            ] {
                #expect(throws: JWSError.legacyProtocol, "\(typ) under \(purpose)") {
                    try JWS.requirePurposeHeader(legacy, purpose: purpose)
                }
            }
        }
        // Not every EdDSA header is legacy: the three 0.7 link headers are not, and
        // a bare RFC 8037 header is simply the wrong header.
        for purpose in [JWSPurpose.connectRequest, .connectAccept, .connectAck] {
            #expect(!JWSPurpose.legacyHeaders.contains(purpose.headerJSON))
        }
        let bare = try JWS.signRaw(payload: Self.payload, with: alice.signing, headerJSON: JWS.rfc8037BareHeaderJSON)
        #expect(throws: JWSError.invalidHeader) {
            try JWS.requirePurposeHeader(bare, purpose: .envelope)
        }
    }

    @Test("a 0.6 SignedConnectRequest is refused as legacyProtocol, not as a forgery or a shape error")
    func legacyConnectRequest() throws {
        let alice = try identity(0x11)
        let legacyPayload = Data("""
            {"agreement_public_key":"\(alice.agreement.publicKey.rawRepresentation.base64EncodedString())",\
            "display_name":"Alice","sent_at":"2026-08-02T12:34:56Z","session_id":"\(sessionId)","signing_did":"\(alice.did)"}
            """.utf8)
        let legacy = try JWS.signRaw(
            payload: legacyPayload, with: alice.signing,
            headerJSON: Data(#"{"alg":"EdDSA","typ":"rdv-connect-req+jws"}"#.utf8)
        )
        #expect(throws: JWSError.legacyProtocol) {
            _ = try SignedConnectRequest(jws: legacy).verifyAndExtract()
        }
    }

    @Test("a signature checked against the wrong ML-DSA-65 key is refused")
    func wrongMLDSAKey() throws {
        let alice = try identity(0x11), bob = try identity(0x21), mallory = try identity(0x31)
        let signed = try SignedEnvelope.sign(
            try Envelope.sealBootstrap(plaintext: Data("x".utf8), from: alice, to: bob.publicIdentity, pairId: "p"),
            with: alice.signer
        )
        let wrongPin = try CompositeVerifyingKey(did: alice.did, mlDSA65PublicKey: mallory.pqSigningPublicKey)
        #expect(throws: JWSError.signatureVerificationFailed) {
            _ = try signed.verifyAndExtract(with: wrongPin)
        }
        #expect(throws: CompositeKeyError.invalidPostQuantumKey(31)) {
            _ = try CompositeVerifyingKey(did: alice.did, mlDSA65PublicKey: Data(repeating: 1, count: 31))
        }
    }

    @Test("an advertised ML-DSA key swapped after signing breaks the accept carrier's composite proof of possession")
    func swappedAdvertisedPQKey() throws {
        let alice = try identity(0x11), bob = try identity(0x21), mallory = try identity(0x31)
        let (_, accept) = try legsOneAndTwo(alice: alice, bob: bob)
        let received = try accept.link.verifyAndExtract()
        let parts = String(decoding: accept.carrier, as: UTF8.self).split(separator: ".").map(String.init)
        let payload = String(decoding: try #require(Base64URL.decode(parts[1])), as: UTF8.self)
        let swapped = payload.replacingOccurrences(
            of: bob.pqSigningPublicKey.base64EncodedString().replacingOccurrences(of: "/", with: "\\/"),
            with: mallory.pqSigningPublicKey.base64EncodedString().replacingOccurrences(of: "/", with: "\\/")
        )
        #expect(swapped != payload)
        let forged = Data("\(parts[0]).\(Base64URL.encode(Data(swapped.utf8))).\(parts[2])".utf8)
        // A link that names the forged carrier's hash (a forger holding Bob's
        // Ed25519 key could sign one) still fails on the composite signature.
        let relinked = try ConnectAccept(
            displayName: received.displayName, signingDID: received.signingDID,
            agreementPublicKey: received.agreementPublicKey, sentAt: received.sentAt, sessionId: received.sessionId,
            requestHash: received.requestHash, keyConfirmation: received.keyConfirmation,
            pqCarrierCapability: received.pqCarrierCapability, pqCarrierHash: ConnectPQCarrier.hash(of: forged)
        )
        #expect(throws: JWSError.signatureVerificationFailed) {
            _ = try ConnectAcceptCarrier.verify(forged, for: relinked)
        }
        // The honest carrier verifies against its own link.
        #expect(try ConnectAcceptCarrier.verify(accept.carrier, for: received).pqSigningPublicKey == bob.pqSigningPublicKey)
    }

    @Test("the one-scan wrapper: pinned and committed entry points refuse an ML-DSA key that differs")
    func wrapperPinnedAndCommitted() throws {
        let alice = try identity(0x11), bob = try identity(0x21), mallory = try identity(0x31)
        let message = try OneScanFirstContactMessage.seal(
            plaintext: Data("x".utf8), from: bob, to: alice.publicIdentity, pairId: "mailbox"
        )
        let bobAgreement = bob.agreement.publicKey.rawRepresentation
        #expect(throws: OneScanFirstContactError.senderPQSigningKeyMismatch) {
            _ = try message.openPinned(
                with: alice.agreement, pairId: "mailbox", expectedRecipientDID: alice.did,
                senderAgreementPublicKey: bobAgreement, senderPQSigningPublicKey: mallory.pqSigningPublicKey
            )
        }
        #expect(throws: OneScanFirstContactError.senderPQSigningKeyCommitmentMismatch) {
            _ = try message.openFirstContact(
                with: alice.agreement, pairId: "mailbox", expectedRecipientDID: alice.did,
                senderAgreementPublicKey: bobAgreement, senderPQSigningKeyCommitment: mallory.pqSigningKeyCommitment
            )
        }
        #expect(throws: OneScanFirstContactError.senderAgreementKeyMismatch) {
            _ = try message.openPinned(
                with: alice.agreement, pairId: "mailbox", expectedRecipientDID: alice.did,
                senderAgreementPublicKey: mallory.agreement.publicKey.rawRepresentation,
                senderPQSigningPublicKey: bob.pqSigningPublicKey
            )
        }
        // The honest pinned and committed opens succeed.
        let pinned = try message.openPinned(
            with: alice.agreement, pairId: "mailbox", expectedRecipientDID: alice.did,
            senderAgreementPublicKey: bobAgreement, senderPQSigningPublicKey: bob.pqSigningPublicKey
        )
        #expect(pinned.plaintext == Data("x".utf8))
        let committed = try message.openFirstContact(
            with: alice.agreement, pairId: "mailbox", expectedRecipientDID: alice.did,
            senderAgreementPublicKey: bobAgreement, senderPQSigningKeyCommitment: bob.pqSigningKeyCommitment
        )
        #expect(committed.senderPQSigningPublicKey == bob.pqSigningPublicKey)
        // A relabelled key breaks the signature even on the first-contact path.
        let relabelled = try OneScanFirstContactMessage(
            senderAgreementPublicKey: message.senderAgreementPublicKey,
            senderPQSigningPublicKey: mallory.pqSigningPublicKey, envelope: message.envelope
        )
        #expect(throws: JWSError.signatureVerificationFailed) {
            _ = try relabelled.openFirstContact(with: alice.agreement, pairId: "mailbox", expectedRecipientDID: alice.did)
        }
    }
}

// MARK: - Wire version

@Suite("PQ hybrid — wire version 0.2")
struct PQWireVersionTests {
    @Test("a 0.1 (Dayward 0.6) protocol message is refused with the version error, even inside a valid envelope")
    func oldVersionMessageRefused() throws {
        #expect(DaywardProtocolMessage.protocolVersion == "0.2")
        let alice = try identity(0x11), bob = try identity(0x21)
        let secret = PairFixture.fixed
        let pairId = PairID.derive(alice.did, bob.did)
        let old = DaywardProtocolMessage(
            header: DaywardMessageHeader(protocolVersion: "0.1", contextId: "c", messageId: "m", sentAt: sentAt),
            intent: .threadMessage, body: .ask(try Ask(text: "hi"))
        )
        let sealed = try Envelope.seal(
            plaintext: try DaywardWireCoding.encoder().encode(old), from: alice, to: bob.publicIdentity,
            pairSecret: secret, pairId: pairId
        )
        #expect(throws: ProtocolVersionError.unsupportedProtocolVersion) {
            _ = try Envelope.openMessage(sealed, pairSecret: secret, pairId: pairId, expectedRecipientDID: bob.did)
        }
    }
}

// MARK: - Known answers

/// Expected values computed independently with Python's hmac/hashlib
/// (RFC 5869 HKDF written out by hand), not by this package.
@Suite("PQ hybrid — HKDF known answers")
struct PQKnownAnswerTests {
    private static let pairId = String(repeating: "0123456789abcdef", count: 4)
    private static let counting = Data((0..<32).map { UInt8($0) })

    @Test("PairSecret = HKDF(Z_x25519 || ss_xwing, \"dayward-v2\", LP([label, pairId, SHA256(transcript)]))")
    func pairSecretKAT() throws {
        // Z: the RFC 7748 section 6.1 shared secret; ss: bytes 0x20..0x3f.
        let z = hexData("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
        let ss = Data((32..<64).map { UInt8($0) })
        let secret = try PairSecret.derive(
            x25519SharedSecret: z, xwingSharedSecret: ss, pairId: Self.pairId,
            transcript: Data("dayward-test-transcript".utf8)
        )
        #expect(hex(secret.rawRepresentation) == "fd86a87dfdd41ea56e23380d9d6e65520a9902b77e38cb51a49067cb0864cfee")
        #expect(throws: PairSecretError.degenerateAgreementKey) {
            _ = try PairSecret.derive(
                x25519SharedSecret: Data(count: 32), xwingSharedSecret: ss, pairId: Self.pairId, transcript: Data()
            )
        }
    }

    @Test("the envelope key = HKDF(PairSecret, \"dayward-v2\", LP([\"dayward/envelope/v2\", pairId]))")
    func envelopeKeyKAT() throws {
        let key = Envelope.derivedKey(pairSecret: try PairSecret(rawRepresentation: Self.counting), pairId: Self.pairId)
        #expect(key.withUnsafeBytes { hex(Data($0)) } == "f29b44bd11fc479340f8100c2874ae94b48fa9140cb0ce4b3257c586dea718ee")
    }

    @Test("K_conf = HKDF(PairSecret, \"dayward-v2\", LP([\"dayward/kc/v2\", sessionId]))")
    func confirmationKeyKAT() throws {
        let key = ConnectKeyConfirmation.confirmationKey(
            pairSecret: try PairSecret(rawRepresentation: Self.counting), sessionId: "session-1"
        )
        #expect(key.withUnsafeBytes { hex(Data($0)) } == "be12b91e40d2b90525364c778beb47b87b030b3fc50a6ec9c71d09785dd0a8cc")
    }

    @Test("the transcript is the ten role-ordered fields, each with a hand-written 4-byte big-endian length")
    func transcriptLayout() throws {
        let alice = try identity(0x11), bob = try identity(0x21)
        let parties = try PairFixture.parties(initiator: alice, responder: bob)
        let ciphertext = Data(repeating: 0x42, count: PostQuantumSizes.kemCiphertext)
        // Written out by hand — NOT through `lengthPrefixed` — so a wrong
        // prefix width, endianness or field order fails here.
        // len("dayward/pair-secret-transcript/v2") = 33 = 0x21; a did:key for
        // Ed25519 is 56 bytes = 0x38; X25519 32 = 0x20; ML-DSA-65 1952 =
        // 0x07a0; the commitment 32 = 0x20; X-Wing pk 1216 = 0x04c0; X-Wing
        // ct 1120 = 0x0460.
        #expect(alice.did.utf8.count == 56 && bob.did.utf8.count == 56)
        var expected = Data()
        expected += hexData("00000021") + hexData("646179776172642f706169722d7365637265742d7472616e7363726970742f7632")
        expected += hexData("00000038") + Data(alice.did.utf8)
        expected += hexData("00000020") + alice.agreement.publicKey.rawRepresentation
        expected += hexData("000007a0") + alice.pqSigningPublicKey
        expected += hexData("00000020") + Data(SHA256.hash(data: alice.pqSigningPublicKey))
        expected += hexData("00000038") + Data(bob.did.utf8)
        expected += hexData("00000020") + bob.agreement.publicKey.rawRepresentation
        expected += hexData("000007a0") + bob.pqSigningPublicKey
        expected += hexData("000004c0") + bob.kemPublicKey
        expected += hexData("00000460") + ciphertext
        let transcript = parties.transcript(kemCiphertext: ciphertext)
        #expect(transcript == expected)
        #expect(transcript.count == 10 * 4 + 33 + 56 + 32 + 1952 + 32 + 56 + 32 + 1952 + 1216 + 1120)
        #expect(parties.pairId == PairID.derive(bob.did, alice.did))
        #expect(parties.initiatorPQSigningKeyCommitment == alice.pqSigningKeyCommitment)
    }

    @Test("the connect transcript is the ten fields under its own label plus both carriers' capability and hash, by hand")
    func connectTranscriptLayout() throws {
        let alice = try identity(0x11), bob = try identity(0x21)
        let parties = try PairFixture.parties(initiator: alice, responder: bob)
        let ciphertext = Data(repeating: 0x42, count: PostQuantumSizes.kemCiphertext)
        let binding = try ConnectCarrierBinding(
            acceptCarrierCapability: Data(repeating: 0xA1, count: 16), acceptCarrierHash: Data(repeating: 0xA2, count: 32),
            ackCarrierCapability: Data(repeating: 0xB1, count: 16), ackCarrierHash: Data(repeating: 0xB2, count: 32)
        )
        // len("dayward/pair-secret-transcript/connect/v2") = 41 = 0x29;
        // capability 16 = 0x10; hash 32 = 0x20.
        var expected = Data()
        expected += hexData("00000029")
            + hexData("646179776172642f706169722d7365637265742d7472616e7363726970742f636f6e6e6563742f7632")
        expected += hexData("00000038") + Data(alice.did.utf8)
        expected += hexData("00000020") + alice.agreement.publicKey.rawRepresentation
        expected += hexData("000007a0") + alice.pqSigningPublicKey
        expected += hexData("00000020") + Data(SHA256.hash(data: alice.pqSigningPublicKey))
        expected += hexData("00000038") + Data(bob.did.utf8)
        expected += hexData("00000020") + bob.agreement.publicKey.rawRepresentation
        expected += hexData("000007a0") + bob.pqSigningPublicKey
        expected += hexData("000004c0") + bob.kemPublicKey
        expected += hexData("00000460") + ciphertext
        expected += hexData("00000010") + hexData(String(repeating: "a1", count: 16))
        expected += hexData("00000020") + hexData(String(repeating: "a2", count: 32))
        expected += hexData("00000010") + hexData(String(repeating: "b1", count: 16))
        expected += hexData("00000020") + hexData(String(repeating: "b2", count: 32))
        let transcript = parties.transcript(kemCiphertext: ciphertext, connectCarriers: binding)
        #expect(transcript == expected)
        #expect(transcript != parties.transcript(kemCiphertext: ciphertext))
    }
}

// MARK: - Sizes and the PairSecret type

@Suite("PQ hybrid — sizes, persistence and PairSecret hygiene")
struct PQSizeTests {
    @Test("X-Wing pk 1216, ct 1120; ML-DSA-65 pk 1952, sig 3309; composite 3373")
    func primitiveSizes() throws {
        let alice = try identity(0x11), bob = try identity(0x21)
        #expect(alice.kemPublicKey.count == 1216)
        #expect(alice.pqSigningPublicKey.count == 1952)
        let (_, ciphertext) = try PairSecret.encapsulate(
            for: try PairFixture.parties(initiator: alice, responder: bob), myAgreementKey: bob.agreement
        )
        #expect(ciphertext.count == 1120)
        #expect(try alice.pqSigning.signature(for: Data("m".utf8)).count == 3309)
        #expect(PostQuantumSizes.compositeSignature == 3373)
    }

    @Test("a signed envelope with a 4 KB body stays well under the relay's 64 KiB body cap")
    func signedEnvelopeSize() throws {
        let alice = try identity(0x11), bob = try identity(0x21)
        let signed = try SignedEnvelope.sign(
            try Envelope.seal(
                plaintext: Data(repeating: 0x61, count: 4096), from: alice, to: bob.publicIdentity,
                pairSecret: PairFixture.fixed, pairId: PairID.derive(alice.did, bob.did)
            ),
            with: alice.signer
        )
        let wire = try DaywardWireCoding.encoder().encode(signed)
        #expect(wire.count < 16_384, "measured \(wire.count) bytes")
        #expect(wire.count < 65_536)
    }

    @Test("both PQ carriers, with 256-character names on the links, stay well under the relay's 64 KiB body cap")
    func carrierSizes() throws {
        let alice = try identity(0x11), bob = try identity(0x21)
        let handshake = try connectHandshake(
            alice: alice, bob: bob, aliceName: String(repeating: "A", count: 256), bobName: String(repeating: "B", count: 256)
        )
        for carrier in [handshake.accept.carrier, handshake.ack.carrier] {
            #expect(carrier.count <= ConnectPQCarrier.maxCarrierBytes, "measured \(carrier.count) bytes")
            #expect(carrier.count < 65_536)
            // The relay body is the carrier as a string: pure ASCII, same length.
            #expect(String(decoding: carrier, as: UTF8.self).utf8.count == carrier.count)
        }
    }

    @Test("the one-scan QR grows by the 32-byte ML-DSA key commitment only")
    func qrGrowsByCommitmentOnly() throws {
        let alice = try identity(0x11)
        let invite = try OneScanInvite(
            initiatorDisplayName: "Alice", capability: try OneScanCapability(bytes: [UInt8](repeating: 0xF0, count: OneScanCapability.byteCount)),
            initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
            initiatorPQSigningKeyCommitment: alice.pqSigningKeyCommitment,
            sessionId: sessionId, expiresAt: sentAt.addingTimeInterval(300)
        )
        let canonical = try DaywardWireCoding.encoder().encode(invite)
        let json = try JSONSerialization.jsonObject(with: canonical) as? [String: Any]
        #expect(Set((json ?? [:]).keys) == [
            "capability", "expires_at", "initiator_agreement_public_key", "initiator_did",
            "initiator_display_name", "initiator_pq_signing_key_commitment", "session_id"
        ])
        // The 0.6 field set, re-encoded canonically from the same values,
        // differs by exactly the commitment member:
        // `"initiator_pq_signing_key_commitment":"<44 base64 chars>",` = 85 bytes.
        var legacy = json ?? [:]
        legacy.removeValue(forKey: "initiator_pq_signing_key_commitment")
        let legacyBytes = try JSONSerialization.data(withJSONObject: legacy, options: [.sortedKeys, .withoutEscapingSlashes])
        let currentBytes = try JSONSerialization.data(withJSONObject: json ?? [:], options: [.sortedKeys, .withoutEscapingSlashes])
        #expect(currentBytes.count - legacyBytes.count == 85)
        // The QR text for these fixed inputs: pinned exactly.
        let text = try OneScanQRCode.encode(invite)
        #expect(text.utf8.count == "rdv1p:".count + (canonical.count * 4 + 2) / 3)
        #expect(text.utf8.count == Self.pinnedQRTextLength, "measured \(text.utf8.count) characters")
    }

    /// `OneScanQRCode.encode` of `qrGrowsByCommitmentOnly`'s invite (measured
    /// 2026-12-03). The same invite without the commitment is 85 canonical
    /// bytes, so about 113 base64url characters, shorter.
    static let pinnedQRTextLength = 556

    @Test("PairSecret: 32 raw bytes, redacted description, not Codable")
    func pairSecretHygiene() throws {
        let secret = try PairSecret(rawRepresentation: Data(repeating: 0xAB, count: 32))
        #expect(secret.rawRepresentation == Data(repeating: 0xAB, count: 32))
        #expect(secret.description == "PairSecret(<redacted>)")
        #expect(String(describing: secret) == "PairSecret(<redacted>)")
        #expect(!String(reflecting: secret).lowercased().contains("abab"))
        #expect(!((PairSecret.self as Any) is any Encodable.Type))
        #expect(!((PairSecret.self as Any) is any Decodable.Type))
        #expect(throws: PairSecretError.invalidLength(31)) {
            _ = try PairSecret(rawRepresentation: Data(count: 31))
        }
        #expect(throws: PairSecretError.degenerateSecret) {
            _ = try PairSecret(rawRepresentation: Data(count: 32))
        }
        // Mirror and dump show nothing of the key either.
        #expect(Mirror(reflecting: secret).children.isEmpty)
        var dumped = ""
        dump(secret, to: &dumped)
        #expect(!dumped.lowercased().contains("abab"), "\(dumped)")
    }

    @Test("a persisted identity restores the same DID, ML-DSA-65 key and X-Wing key")
    func persistedRoundTrip() throws {
        let original = try PairIdentity()
        let restored = try PairIdentity(persistedRepresentation: original.persistedRepresentation)
        #expect(restored.did == original.did)
        #expect(restored.pqSigningPublicKey == original.pqSigningPublicKey)
        #expect(restored.kemPublicKey == original.kemPublicKey)
        let persisted = original.persistedRepresentation
        #expect(persisted.pqSigningSeedRepresentation.count == 32)
        #expect(persisted.kemSeedRepresentation.count == 32)
        let truncated = PairIdentity.PersistedRepresentation(
            signingRawRepresentation: persisted.signingRawRepresentation,
            agreementRawRepresentation: persisted.agreementRawRepresentation,
            pqSigningSeedRepresentation: Data(persisted.pqSigningSeedRepresentation.dropLast()),
            kemSeedRepresentation: persisted.kemSeedRepresentation
        )
        #expect(throws: (any Error).self) { _ = try PairIdentity(persistedRepresentation: truncated) }
    }
}

// MARK: - Spec pass 2026-12-03: X-Wing input checks, self-connect, display-name bytes

@Suite("PQ hybrid — X-Wing input checks the spec makes normative (PROTOCOL.md §3.6, §8.9)")
struct XWingInputCheckTests {
    /// Bob's ciphertext from an honest encapsulation, with its X25519 part
    /// (last 32 bytes) replaced.
    private func ciphertext(withX25519Part point: [UInt8], to key: XWingMLKEM768X25519.PrivateKey) throws -> Data {
        let honest = try key.publicKey.encapsulate().encapsulated
        return Data(honest.prefix(PostQuantumSizes.kemCiphertext - 32)) + Data(point)
    }

    @Test("a ciphertext whose X25519 part is any of the seven low-order points (either top bit) is refused as decapsulationFailed")
    func lowOrderX25519PartIsRefused() throws {
        let bob = try identity(0x21)
        #expect(XWingInputChecks.lowOrderX25519Points.count == 7)
        for point in XWingInputChecks.lowOrderX25519Points {
            for topBit in [UInt8(0x00), 0x80] {
                var encoded = point
                encoded[31] |= topBit
                let ct = try ciphertext(withX25519Part: encoded, to: bob.kem)
                #expect(XWingInputChecks.hasLowOrderX25519Part(ct))
                #expect(throws: PairSecretError.decapsulationFailed) {
                    _ = try XWingInputChecks.decapsulate(ct, with: bob.kem)
                }
            }
        }
    }

    @Test("an honest ciphertext passes the low-order check and decapsulates to the encapsulated secret")
    func honestCiphertextPasses() throws {
        let bob = try identity(0x21)
        let encapsulated = try bob.kem.publicKey.encapsulate()
        #expect(!XWingInputChecks.hasLowOrderX25519Part(encapsulated.encapsulated))
        let ss = try XWingInputChecks.decapsulate(encapsulated.encapsulated, with: bob.kem)
        #expect(ss == encapsulated.sharedSecret)
    }

    @Test("the one-scan decapsulation path refuses a low-order X25519 part before deriving anything")
    func pairSecretDecapsulateRefusesLowOrder() throws {
        let alice = try identity(0x11), bob = try identity(0x21)
        let parties = try PairFixture.parties(initiator: alice, responder: bob)
        let ct = try ciphertext(withX25519Part: XWingInputChecks.lowOrderX25519Points[0], to: bob.kem)
        #expect(throws: PairSecretError.decapsulationFailed) {
            _ = try PairSecret.decapsulate(ct, for: parties, myIdentity: bob)
        }
    }

    /// Bob's X-Wing public key with its first ML-KEM coefficient set to `value`.
    private func kemKey(firstCoefficient value: Int) throws -> Data {
        var bytes = [UInt8](try identity(0x21).kemPublicKey)
        bytes[0] = UInt8(value & 0xFF)
        bytes[1] = (bytes[1] & 0xF0) | UInt8((value >> 8) & 0x0F)
        return Data(bytes)
    }

    @Test("FIPS 203 modulus check: a coefficient of q = 3329 or more is invalid_kem_public_key; q - 1 is fine")
    func modulusCheck() throws {
        #expect(XWingInputChecks.mlKEMEncapsulationKeyPassesModulusCheck(try identity(0x21).kemPublicKey))
        #expect(XWingInputChecks.mlKEMEncapsulationKeyPassesModulusCheck(try kemKey(firstCoefficient: 3328)))
        for bad in [3329, 4095] {
            let key = try kemKey(firstCoefficient: bad)
            #expect(!XWingInputChecks.mlKEMEncapsulationKeyPassesModulusCheck(key))
            #expect(throws: ConnectError.invalidKEMPublicKey(1216)) {
                try ConnectValidation.validateKEMPublicKey(key)
            }
            #expect(throws: PairSecretError.invalidKEMPublicKey(1216)) {
                _ = try PairSecret.encapsulateKEM(to: key)
            }
        }
        // The second coefficient of a byte triple is checked too.
        var bytes = [UInt8](try identity(0x21).kemPublicKey)
        bytes[1] = (bytes[1] & 0x0F) | 0xF0
        bytes[2] = 0xFF
        #expect(!XWingInputChecks.mlKEMEncapsulationKeyPassesModulusCheck(Data(bytes)))
    }
}

@Suite("Connect flow — self-connect is peer_mismatch (PROTOCOL.md §8.6)")
struct ConnectSelfConnectTests {
    @Test("an accept signed by the initiator's own DID is refused as peerMismatch before any key confirmation")
    func selfAcceptIsRefused() throws {
        var rng = SystemRandomNumberGenerator()
        let alice = try identity(0x11)
        let request = try ConnectFlow.makeRequest(initiator: alice, displayName: "Alice", sentAt: sentAt, sessionId: sessionId)
        let selfAccept = try ConnectFlow.makeAccept(
            answering: request, responder: alice, displayName: "Alice", sentAt: sentAt, using: &rng
        )
        #expect(throws: ConnectFlowError.peerMismatch) {
            _ = try ConnectFlow.makeAck(
                sentRequest: request, receivedAccept: selfAccept.link,
                acceptCarrierCandidates: [selfAccept.carrier], initiator: alice, using: &rng
            )
        }
    }
}

@Suite("display_name — at most 256 UTF-8 bytes; senders truncate at a grapheme boundary (PROTOCOL.md §8.2)")
struct DisplayNameByteCapTests {
    private func request(_ name: String) throws -> ConnectRequest {
        let alice = try identity(0x11)
        return try ConnectRequest(
            displayName: name, signingDID: alice.did,
            agreementPublicKey: alice.agreement.publicKey.rawRepresentation,
            sentAt: sentAt, sessionId: sessionId,
            initiatorPQSigningKeyCommitment: alice.pqSigningKeyCommitment
        )
    }

    @Test("exactly 256 bytes of multi-byte characters is accepted; 257 bytes is refused even at 86 scalars")
    func byteCap() throws {
        let at = String(repeating: "€", count: 85) + "a"          // 255 + 1 = 256 bytes, 86 scalars
        let over = String(repeating: "€", count: 85) + "é"        // 255 + 2 = 257 bytes, 86 scalars
        #expect(at.utf8.count == 256 && over.utf8.count == 257)
        #expect(try request(at).displayName == at)
        #expect(throws: ConnectError.invalidDisplayName) { _ = try request(over) }
        // The old 256-SCALAR cap no longer applies: 129 two-byte scalars are 258 bytes.
        #expect(throws: ConnectError.invalidDisplayName) { _ = try request(String(repeating: "é", count: 129)) }
    }

    @Test("truncated keeps whole grapheme clusters, returns a byte prefix of at most 256 bytes, and leaves a short name alone")
    func truncation() throws {
        #expect(ConnectDisplayName.truncated("Alice") == "Alice")
        let family = "👩\u{200D}👩\u{200D}👧"                     // 18 bytes, one grapheme
        let name = String(repeating: "€", count: 80) + "abcdef" + family + "z"   // 240 + 6 + 18 + 1 = 265 bytes
        let cut = ConnectDisplayName.truncated(name)
        #expect(cut == String(repeating: "€", count: 80) + "abcdef")   // the family would end at byte 264
        #expect(cut.utf8.count <= 256)
        #expect(name.utf8.starts(with: cut.utf8))
        let split = String(repeating: "a", count: 250) + family        // 268 bytes: the ZWJ sequence must go whole
        #expect(ConnectDisplayName.truncated(split) == String(repeating: "a", count: 250))
        let exact = String(repeating: "a", count: 256)
        #expect(ConnectDisplayName.truncated(exact) == exact)
    }

    @Test("ConnectFlow.makeRequest truncates an over-long name instead of refusing it")
    func flowTruncates() throws {
        let alice = try identity(0x11)
        let long = String(repeating: "Ж", count: 200)                 // 400 bytes
        let signed = try ConnectFlow.makeRequest(initiator: alice, displayName: long, sentAt: sentAt, sessionId: sessionId)
        let request = try signed.verifyAndExtract()
        #expect(request.displayName == String(repeating: "Ж", count: 128))
    }
}
