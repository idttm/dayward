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
/// side computed only from what crossed the wire.
private struct Handshake {
    let aliceSecret: PairSecret
    let bobSecret: PairSecret
    /// What Bob pinned for Alice (DID and agreement key from the request,
    /// ML-DSA key from the ack) and what Alice pinned for Bob.
    let aliceAsSeenByBob: PairPublicIdentity
    let bobAsSeenByAlice: PairPublicIdentity
    let acceptTagVerifiedByAlice: Bool
    let ackTagVerifiedByBob: Bool
    let pairId: String
}

private func connectHandshake(
    alice: PairIdentity, bob: PairIdentity,
    tamperCiphertext: ((Data) -> Data)? = nil
) throws -> Handshake {
    // Leg 1 — the link: Alice's DID, X25519 key, session id and a 32-byte
    // commitment to her ML-DSA-65 key, signed with Ed25519 alone.
    let request = try ConnectRequest(
        displayName: "Alice", signingDID: alice.did,
        agreementPublicKey: alice.agreement.publicKey.rawRepresentation,
        sentAt: sentAt, sessionId: sessionId,
        initiatorPQSigningKeyCommitment: alice.pqSigningKeyCommitment
    )
    let signedRequest = try roundTrip(try SignedConnectRequest.sign(request, with: alice.signer))

    // Bob verifies the classical PoP, pins the commitment, and answers with
    // both of his post-quantum keys; his tag is keyed from X25519.
    let receivedRequest = try signedRequest.verifyAndExtract()
    let acceptTranscript = try ConnectConfirmationTranscript(
        leg: .accept, sessionId: sessionId, bindingHash: signedRequest.requestHash,
        initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
        responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
    )
    let accept = try ConnectAccept(
        displayName: "Bob", signingDID: bob.did,
        agreementPublicKey: bob.agreement.publicKey.rawRepresentation,
        sentAt: sentAt, sessionId: sessionId, requestHash: signedRequest.requestHash,
        keyConfirmation: try ConnectKeyConfirmation.tag(
            for: acceptTranscript, myAgreementPrivateKey: bob.agreement,
            peerAgreementPublicKey: receivedRequest.agreementPublicKey
        ),
        pqSigningPublicKey: bob.pqSigningPublicKey, kemPublicKey: bob.kemPublicKey
    )
    let signedAccept = try roundTrip(try SignedConnectAccept.sign(accept, with: bob.signer))

    // Alice verifies the composite accept and Bob's tag, then encapsulates.
    let receivedAccept = try signedAccept.verifyAndExtract()
    let acceptVerified = try ConnectKeyConfirmation.verify(
        receivedAccept.keyConfirmation, for: acceptTranscript, myAgreementPrivateKey: alice.agreement,
        peerAgreementPublicKey: receivedAccept.agreementPublicKey
    )
    let aliceParties = try PairSecretParties(
        initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
        initiatorPQSigningPublicKey: alice.pqSigningPublicKey,
        responderDID: receivedAccept.signingDID, responderAgreementPublicKey: receivedAccept.agreementPublicKey,
        responderPQSigningPublicKey: receivedAccept.pqSigningPublicKey, responderKEMPublicKey: receivedAccept.kemPublicKey
    )
    let (aliceSecret, ciphertext) = try PairSecret.encapsulate(for: aliceParties, myAgreementKey: alice.agreement)

    // Leg 3 — Alice's ML-DSA key and the ciphertext, composite-signed; her
    // tag is keyed from the PairSecret.
    let ackTranscript = try ConnectConfirmationTranscript(
        leg: .ack, sessionId: sessionId, bindingHash: signedAccept.acceptHash,
        initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
        responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
    )
    let ack = try ConnectAck(
        sessionId: sessionId, signingDID: alice.did, acceptHash: signedAccept.acceptHash,
        keyConfirmation: try ConnectKeyConfirmation.tag(for: ackTranscript, pairSecret: aliceSecret),
        pqSigningPublicKey: alice.pqSigningPublicKey,
        kemCiphertext: tamperCiphertext?(ciphertext) ?? ciphertext
    )
    let signedAck = try roundTrip(try SignedConnectAck.sign(ack, with: alice.signer))

    // Bob: commitment, composite signature, decapsulation, tag.
    let receivedAck = try signedAck.verifyAndExtract(
        initiatorPQSigningKeyCommitment: receivedRequest.initiatorPQSigningKeyCommitment
    )
    let bobParties = try PairSecretParties(
        initiatorDID: receivedRequest.signingDID, initiatorAgreementPublicKey: receivedRequest.agreementPublicKey,
        initiatorPQSigningPublicKey: receivedAck.pqSigningPublicKey,
        responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation,
        responderPQSigningPublicKey: bob.pqSigningPublicKey, responderKEMPublicKey: bob.kemPublicKey
    )
    let bobSecret = try PairSecret.decapsulate(receivedAck.kemCiphertext, for: bobParties, myIdentity: bob)
    let ackVerified = try ConnectKeyConfirmation.verify(receivedAck.keyConfirmation, for: ackTranscript, pairSecret: bobSecret)

    return Handshake(
        aliceSecret: aliceSecret, bobSecret: bobSecret,
        aliceAsSeenByBob: try PairPublicIdentity(
            did: receivedRequest.signingDID, agreementPublicKey: receivedRequest.agreementPublicKey,
            pqSigningPublicKey: receivedAck.pqSigningPublicKey
        ),
        bobAsSeenByAlice: try PairPublicIdentity(
            did: receivedAccept.signingDID, agreementPublicKey: receivedAccept.agreementPublicKey,
            pqSigningPublicKey: receivedAccept.pqSigningPublicKey
        ),
        acceptTagVerifiedByAlice: acceptVerified, ackTagVerifiedByBob: ackVerified,
        pairId: PairID.derive(alice.did, bob.did)
    )
}

/// The connect link a person taps: the shape `Spec/vectors/links.json` pins.
private func connectLinkURL(_ signed: SignedConnectRequest, sessionId: String) throws -> String {
    let fragment = Base64URL.encode(try DaywardWireCoding.encoder().encode(signed))
    return "https://share.example.com/connect/\(sessionId)#p=\(fragment)"
}

// MARK: - The connect handshake, end to end

@Suite("PQ hybrid — the three-leg connect handshake end to end")
struct PQConnectHandshakeTests {
    @Test("both sides derive the same PairSecret and mailbox address, both tags verify, envelopes flow both ways")
    func fullHandshake() throws {
        let alice = try identity(0x11), bob = try identity(0x21)
        let handshake = try connectHandshake(alice: alice, bob: bob)

        #expect(handshake.aliceSecret == handshake.bobSecret)
        #expect(handshake.acceptTagVerifiedByAlice)
        #expect(handshake.ackTagVerifiedByBob)
        #expect(handshake.aliceAsSeenByBob == alice.publicIdentity)
        #expect(handshake.bobAsSeenByAlice == bob.publicIdentity)
        let aliceMailbox = try MailboxAddress.derive(pairSecret: handshake.aliceSecret, pairId: handshake.pairId)
        let bobMailbox = try MailboxAddress.derive(pairSecret: handshake.bobSecret, pairId: handshake.pairId)
        #expect(aliceMailbox == bobMailbox)

        // Alice -> Bob, then Bob -> Alice, each verified against the pinned peer.
        let toBob = try SignedEnvelope.sign(
            try Envelope.seal(
                plaintext: Data("hi bob".utf8), from: alice, to: handshake.bobAsSeenByAlice,
                pairSecret: handshake.aliceSecret, pairId: handshake.pairId
            ),
            with: alice.signer
        )
        let openedByBob = try Envelope.open(
            try roundTrip(toBob).verifyAndExtract(with: handshake.aliceAsSeenByBob.verifier),
            pairSecret: handshake.bobSecret, pairId: handshake.pairId, expectedRecipientDID: bob.did
        )
        #expect(openedByBob == Data("hi bob".utf8))
        let toAlice = try SignedEnvelope.sign(
            try Envelope.seal(
                plaintext: Data("hi alice".utf8), from: bob, to: handshake.aliceAsSeenByBob,
                pairSecret: handshake.bobSecret, pairId: handshake.pairId
            ),
            with: bob.signer
        )
        let openedByAlice = try Envelope.open(
            try toAlice.verifyAndExtract(with: handshake.bobAsSeenByAlice.verifier),
            pairSecret: handshake.aliceSecret, pairId: handshake.pairId, expectedRecipientDID: alice.did
        )
        #expect(openedByAlice == Data("hi alice".utf8))
    }

    @Test("two handshakes between the same identities give different PairSecrets (fresh KEM randomness)")
    func freshSecretPerHandshake() throws {
        let alice = try identity(0x11), bob = try identity(0x21)
        let first = try connectHandshake(alice: alice, bob: bob)
        let second = try connectHandshake(alice: alice, bob: bob)
        #expect(first.aliceSecret != second.aliceSecret)
    }

    @Test("a connect link is at most 1.5 KB, even with a 256-character display name")
    func connectLinkSize() throws {
        let alice = try identity(0x11)
        for name in ["Alice", String(repeating: "A", count: 256)] {
            let request = try ConnectRequest(
                displayName: name, signingDID: alice.did,
                agreementPublicKey: alice.agreement.publicKey.rawRepresentation, sentAt: sentAt,
                sessionId: sessionId, initiatorPQSigningKeyCommitment: alice.pqSigningKeyCommitment
            )
            let url = try connectLinkURL(try SignedConnectRequest.sign(request, with: alice.signer), sessionId: sessionId)
            #expect(url.utf8.count <= 1536, "measured \(url.utf8.count) bytes for a \(name.count)-character name")
        }
        // The everyday case stays near 1 KB.
        let everyday = try ConnectRequest(
            displayName: "Alice", signingDID: alice.did,
            agreementPublicKey: alice.agreement.publicKey.rawRepresentation, sentAt: sentAt,
            sessionId: sessionId, initiatorPQSigningKeyCommitment: alice.pqSigningKeyCommitment
        )
        let url = try connectLinkURL(try SignedConnectRequest.sign(everyday, with: alice.signer), sessionId: sessionId)
        #expect(url.utf8.count <= 1024, "measured \(url.utf8.count) bytes")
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
}

// MARK: - The ML-DSA-65 key commitment

@Suite("PQ hybrid — the initiator's ML-DSA-65 key must match the leg-1 commitment")
struct PQCommitmentTests {
    @Test("an ack whose ML-DSA key differs from the committed one is refused before its signature is checked")
    func ackKeyMustMatchCommitment() throws {
        let alice = try identity(0x11), mallory = try identity(0x31)
        // The attacker of the hybrid design: holds Alice's Ed25519 key (say,
        // recovered with a quantum computer) but not her ML-DSA key.
        let forger = CompositeSigningKey(ed25519: alice.signing, mlDSA65: mallory.pqSigning)
        let ack = try ConnectAck(
            sessionId: sessionId, signingDID: alice.did, acceptHash: String(repeating: "7", count: 64),
            keyConfirmation: Data(repeating: 1, count: 32),
            pqSigningPublicKey: mallory.pqSigningPublicKey, kemCiphertext: PQFixture.kemCiphertext
        )
        let forged = try SignedConnectAck.sign(ack, with: forger)
        // Every signature in it verifies under the key it carries...
        #expect(throws: Never.self) {
            _ = try JWS.verify(forged.jws, with: forger.publicKey, purpose: .connectAck)
        }
        // ...but that key is not the one Alice's link committed to.
        #expect(throws: SignedConnectError.pqSigningKeyCommitmentMismatch) {
            _ = try forged.verifyAndExtract(initiatorPQSigningKeyCommitment: alice.pqSigningKeyCommitment)
        }
    }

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

    @Test("an ack carrying a key its signer does not hold cannot be signed")
    func ackKeyMustBeTheSigners() throws {
        let alice = try identity(0x11), mallory = try identity(0x31)
        let ack = try ConnectAck(
            sessionId: sessionId, signingDID: alice.did, acceptHash: String(repeating: "7", count: 64),
            keyConfirmation: Data(repeating: 1, count: 32),
            pqSigningPublicKey: mallory.pqSigningPublicKey, kemCiphertext: PQFixture.kemCiphertext
        )
        #expect(throws: SignedConnectError.signerNotAdvertisedPQKey) {
            _ = try SignedConnectAck.sign(ack, with: alice.signer)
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
    @Test("a ciphertext from another encapsulation yields another secret, and the ack tag refuses it")
    func swappedCiphertext() throws {
        let alice = try identity(0x11), bob = try identity(0x21)
        let other = try PairSecret.encapsulate(
            for: try PairFixture.parties(initiator: alice, responder: bob), myAgreementKey: alice.agreement
        ).kemCiphertext
        let handshake = try connectHandshake(alice: alice, bob: bob, tamperCiphertext: { _ in other })
        #expect(handshake.aliceSecret != handshake.bobSecret)
        #expect(!handshake.ackTagVerifiedByBob)
    }

    @Test("a garbled ciphertext of the right length decapsulates (implicit rejection) but the ack tag refuses it")
    func garbledCiphertext() throws {
        let alice = try identity(0x11), bob = try identity(0x21)
        let handshake = try connectHandshake(alice: alice, bob: bob, tamperCiphertext: { ciphertext in
            var bytes = [UInt8](ciphertext)
            bytes[500] ^= 0x01
            return Data(bytes)
        })
        #expect(handshake.aliceSecret != handshake.bobSecret)
        #expect(!handshake.ackTagVerifiedByBob)
    }

    @Test("a ciphertext changed in transit breaks the ack's composite signature")
    func ciphertextChangedInTransit() throws {
        let alice = try identity(0x11)
        let ack = try ConnectAck(
            sessionId: sessionId, signingDID: alice.did, acceptHash: String(repeating: "7", count: 64),
            keyConfirmation: Data(repeating: 1, count: 32),
            pqSigningPublicKey: alice.pqSigningPublicKey, kemCiphertext: PQFixture.kemCiphertext
        )
        let parts = try SignedConnectAck.sign(ack, with: alice.signer).jws.split(separator: ".").map(String.init)
        let payload = String(decoding: try #require(Base64URL.decode(parts[1])), as: UTF8.self)
        let original = PQFixture.kemCiphertext.base64EncodedString().replacingOccurrences(of: "/", with: "\\/")
        let replacement = Data(repeating: 0x43, count: PostQuantumSizes.kemCiphertext).base64EncodedString()
        let swapped = payload.replacingOccurrences(of: original, with: replacement)
        #expect(swapped != payload)
        let forged = SignedConnectAck(jws: "\(parts[0]).\(Base64URL.encode(Data(swapped.utf8))).\(parts[2])")
        #expect(throws: JWSError.signatureVerificationFailed) {
            _ = try forged.verifyAndExtract(initiatorPQSigningKeyCommitment: alice.pqSigningKeyCommitment)
        }
    }

    @Test("a wrong-length ciphertext is refused at construction and at decapsulation")
    func wrongLengthCiphertext() throws {
        let alice = try identity(0x11), bob = try identity(0x21)
        let short = Data(repeating: 0x42, count: PostQuantumSizes.kemCiphertext - 1)
        #expect(throws: ConnectError.invalidKEMCiphertext(PostQuantumSizes.kemCiphertext - 1)) {
            _ = try ConnectAck(
                sessionId: sessionId, signingDID: alice.did, acceptHash: String(repeating: "a", count: 64),
                keyConfirmation: Data(repeating: 0, count: 32),
                pqSigningPublicKey: alice.pqSigningPublicKey, kemCiphertext: short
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

    @Test("a malformed X-Wing public key is refused at construction")
    func wrongLengthKEMPublicKey() throws {
        let bob = try identity(0x21)
        #expect(throws: ConnectError.invalidKEMPublicKey(1215)) {
            _ = try ConnectAccept(
                displayName: "Bob", signingDID: bob.did, agreementPublicKey: bob.agreement.publicKey.rawRepresentation,
                sentAt: sentAt, sessionId: sessionId, requestHash: String(repeating: "a", count: 64),
                keyConfirmation: Data(repeating: 0, count: 32),
                pqSigningPublicKey: bob.pqSigningPublicKey, kemPublicKey: Data(bob.kemPublicKey.dropLast())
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
        for purpose in [JWSPurpose.envelope, .mandate, .connectAccept, .connectAck] {
            let header = String(decoding: purpose.headerJSON, as: UTF8.self)
            #expect(header.hasPrefix(#"{"alg":"DW-MLDSA65-Ed25519-v1","typ":"#), "\(header)")
            #expect(purpose.isComposite)
        }
        #expect(!JWSPurpose.connectRequest.isComposite)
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
            for purpose in [JWSPurpose.envelope, .mandate, .connectRequest, .connectAccept, .connectAck] {
                #expect(throws: JWSError.legacyProtocol, "\(typ) under \(purpose)") {
                    try JWS.requirePurposeHeader(legacy, purpose: purpose)
                }
            }
        }
        // Not every EdDSA header is legacy: the 0.7 request header is not, and
        // a bare RFC 8037 header is simply the wrong header.
        #expect(!JWSPurpose.legacyHeaders.contains(JWSPurpose.connectRequest.headerJSON))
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

    @Test("an accept advertising an ML-DSA key its signer does not hold cannot be signed")
    func advertisedPQKeyMustBeTheSigners() throws {
        let bob = try identity(0x21), mallory = try identity(0x31)
        let accept = try ConnectAccept(
            displayName: "Bob", signingDID: bob.did, agreementPublicKey: bob.agreement.publicKey.rawRepresentation,
            sentAt: sentAt, sessionId: sessionId, requestHash: String(repeating: "a", count: 64),
            keyConfirmation: Data(repeating: 0, count: 32),
            pqSigningPublicKey: mallory.pqSigningPublicKey, kemPublicKey: bob.kemPublicKey
        )
        #expect(throws: SignedConnectError.signerNotAdvertisedPQKey) {
            _ = try SignedConnectAccept.sign(accept, with: bob.signer)
        }
    }

    @Test("an advertised ML-DSA key swapped after signing breaks the accept's composite proof of possession")
    func swappedAdvertisedPQKey() throws {
        let bob = try identity(0x21), mallory = try identity(0x31)
        let accept = try ConnectAccept(
            displayName: "Bob", signingDID: bob.did, agreementPublicKey: bob.agreement.publicKey.rawRepresentation,
            sentAt: sentAt, sessionId: sessionId, requestHash: String(repeating: "a", count: 64),
            keyConfirmation: Data(repeating: 0, count: 32),
            pqSigningPublicKey: bob.pqSigningPublicKey, kemPublicKey: bob.kemPublicKey
        )
        let parts = try SignedConnectAccept.sign(accept, with: bob.signer).jws.split(separator: ".").map(String.init)
        let payload = try #require(Base64URL.decode(parts[1]))
        let swapped = String(decoding: payload, as: UTF8.self).replacingOccurrences(
            of: bob.pqSigningPublicKey.base64EncodedString().replacingOccurrences(of: "/", with: "\\/"),
            with: mallory.pqSigningPublicKey.base64EncodedString().replacingOccurrences(of: "/", with: "\\/")
        )
        #expect(swapped != String(decoding: payload, as: UTF8.self))
        let forged = "\(parts[0]).\(Base64URL.encode(Data(swapped.utf8))).\(parts[2])"
        #expect(throws: JWSError.signatureVerificationFailed) {
            _ = try SignedConnectAccept(jws: forged).verifyAndExtract()
        }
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

    @Test("the relay-carried connect legs (accept, ack) stay well under the relay's 64 KiB body cap")
    func connectLegSizes() throws {
        let alice = try identity(0x11), bob = try identity(0x21)
        let accept = try ConnectAccept(
            displayName: String(repeating: "B", count: 256), signingDID: bob.did,
            agreementPublicKey: bob.agreement.publicKey.rawRepresentation, sentAt: sentAt, sessionId: sessionId,
            requestHash: String(repeating: "a", count: 64), keyConfirmation: Data(repeating: 0, count: 32),
            pqSigningPublicKey: bob.pqSigningPublicKey, kemPublicKey: bob.kemPublicKey
        )
        let acceptWire = try DaywardWireCoding.encoder().encode(try SignedConnectAccept.sign(accept, with: bob.signer))
        #expect(acceptWire.count < 24_576, "measured \(acceptWire.count) bytes")
        let ack = try ConnectAck(
            sessionId: sessionId, signingDID: alice.did, acceptHash: String(repeating: "a", count: 64),
            keyConfirmation: Data(repeating: 0, count: 32),
            pqSigningPublicKey: alice.pqSigningPublicKey, kemCiphertext: PQFixture.kemCiphertext
        )
        let ackWire = try DaywardWireCoding.encoder().encode(try SignedConnectAck.sign(ack, with: alice.signer))
        #expect(ackWire.count < 24_576, "measured \(ackWire.count) bytes")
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
