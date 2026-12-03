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
    /// What Bob pinned for Alice (from the verified request) and Alice for Bob.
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
    // Leg 1 — Alice advertises her ML-DSA-65 key and her X-Wing key.
    let request = try ConnectRequest(
        displayName: "Alice", signingDID: alice.did,
        agreementPublicKey: alice.agreement.publicKey.rawRepresentation,
        sentAt: sentAt, sessionId: sessionId,
        pqSigningPublicKey: alice.pqSigningPublicKey, kemPublicKey: alice.kemPublicKey
    )
    let signedRequest = try roundTrip(try SignedConnectRequest.sign(request, with: alice.signer))

    // Bob verifies the composite PoP, encapsulates, keys his tag from the secret.
    let receivedRequest = try signedRequest.verifyAndExtract()
    let bobParties = try PairSecretParties(
        initiatorDID: receivedRequest.signingDID,
        initiatorAgreementPublicKey: receivedRequest.agreementPublicKey,
        initiatorPQSigningPublicKey: receivedRequest.pqSigningPublicKey,
        responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation,
        responderPQSigningPublicKey: bob.pqSigningPublicKey, kemPublicKey: receivedRequest.kemPublicKey
    )
    let (bobSecret, ciphertext) = try PairSecret.encapsulate(for: bobParties, myAgreementKey: bob.agreement)
    let acceptTranscript = try ConnectConfirmationTranscript(
        leg: .accept, sessionId: sessionId, bindingHash: signedRequest.requestHash,
        initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
        responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
    )
    let accept = try ConnectAccept(
        displayName: "Bob", signingDID: bob.did,
        agreementPublicKey: bob.agreement.publicKey.rawRepresentation,
        sentAt: sentAt, sessionId: sessionId, requestHash: signedRequest.requestHash,
        keyConfirmation: try ConnectKeyConfirmation.tag(for: acceptTranscript, pairSecret: bobSecret),
        pqSigningPublicKey: bob.pqSigningPublicKey,
        kemCiphertext: tamperCiphertext?(ciphertext) ?? ciphertext
    )
    let signedAccept = try roundTrip(try SignedConnectAccept.sign(accept, with: bob.signer))

    // Alice verifies, decapsulates, checks Bob's tag.
    let receivedAccept = try signedAccept.verifyAndExtract()
    let aliceParties = try PairSecretParties(
        initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
        initiatorPQSigningPublicKey: alice.pqSigningPublicKey,
        responderDID: receivedAccept.signingDID, responderAgreementPublicKey: receivedAccept.agreementPublicKey,
        responderPQSigningPublicKey: receivedAccept.pqSigningPublicKey, kemPublicKey: alice.kemPublicKey
    )
    let aliceSecret = try PairSecret.decapsulate(receivedAccept.kemCiphertext, for: aliceParties, myIdentity: alice)
    let acceptVerified = try ConnectKeyConfirmation.verify(
        receivedAccept.keyConfirmation, for: acceptTranscript, pairSecret: aliceSecret
    )

    // Leg 3 — Alice confirms back; Bob verifies against Alice's PINNED ML-DSA key.
    let ackTranscript = try ConnectConfirmationTranscript(
        leg: .ack, sessionId: sessionId, bindingHash: signedAccept.acceptHash,
        initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
        responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
    )
    let ack = try ConnectAck(
        sessionId: sessionId, signingDID: alice.did, acceptHash: signedAccept.acceptHash,
        keyConfirmation: try ConnectKeyConfirmation.tag(for: ackTranscript, pairSecret: aliceSecret)
    )
    let signedAck = try roundTrip(try SignedConnectAck.sign(ack, with: alice.signer))
    let receivedAck = try signedAck.verifyAndExtract(initiatorPQSigningPublicKey: receivedRequest.pqSigningPublicKey)
    let ackVerified = try ConnectKeyConfirmation.verify(receivedAck.keyConfirmation, for: ackTranscript, pairSecret: bobSecret)

    return Handshake(
        aliceSecret: aliceSecret, bobSecret: bobSecret,
        aliceAsSeenByBob: try PairPublicIdentity(
            did: receivedRequest.signingDID, agreementPublicKey: receivedRequest.agreementPublicKey,
            pqSigningPublicKey: receivedRequest.pqSigningPublicKey
        ),
        bobAsSeenByAlice: try PairPublicIdentity(
            did: receivedAccept.signingDID, agreementPublicKey: receivedAccept.agreementPublicKey,
            pqSigningPublicKey: receivedAccept.pqSigningPublicKey
        ),
        acceptTagVerifiedByAlice: acceptVerified, ackTagVerifiedByBob: ackVerified,
        pairId: PairID.derive(alice.did, bob.did)
    )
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
}

// MARK: - KEM ciphertext tampering

@Suite("PQ hybrid — a swapped or garbled KEM ciphertext is refused")
struct PQCiphertextTamperTests {
    @Test("a ciphertext from another encapsulation yields another secret, and the accept tag refuses it")
    func swappedCiphertext() throws {
        let alice = try identity(0x11), bob = try identity(0x21)
        let other = try PairSecret.encapsulate(
            for: try PairFixture.parties(initiator: alice, responder: bob), myAgreementKey: bob.agreement
        ).kemCiphertext
        let handshake = try connectHandshake(alice: alice, bob: bob, tamperCiphertext: { _ in other })
        #expect(handshake.aliceSecret != handshake.bobSecret)
        #expect(!handshake.acceptTagVerifiedByAlice)
    }

    @Test("a garbled ciphertext of the right length decapsulates (implicit rejection) but the accept tag refuses it")
    func garbledCiphertext() throws {
        let alice = try identity(0x11), bob = try identity(0x21)
        let handshake = try connectHandshake(alice: alice, bob: bob, tamperCiphertext: { ciphertext in
            var bytes = [UInt8](ciphertext)
            bytes[500] ^= 0x01
            return Data(bytes)
        })
        #expect(handshake.aliceSecret != handshake.bobSecret)
        #expect(!handshake.acceptTagVerifiedByAlice)
    }

    @Test("a wrong-length ciphertext is refused at construction and at decapsulation")
    func wrongLengthCiphertext() throws {
        let alice = try identity(0x11), bob = try identity(0x21)
        let short = Data(repeating: 0x42, count: PostQuantumSizes.kemCiphertext - 1)
        #expect(throws: ConnectError.invalidKEMCiphertext(PostQuantumSizes.kemCiphertext - 1)) {
            _ = try ConnectAccept(
                displayName: "Bob", signingDID: bob.did, agreementPublicKey: bob.agreement.publicKey.rawRepresentation,
                sentAt: sentAt, sessionId: sessionId, requestHash: String(repeating: "a", count: 64),
                keyConfirmation: Data(repeating: 0, count: 32),
                pqSigningPublicKey: bob.pqSigningPublicKey, kemCiphertext: short
            )
        }
        #expect(throws: PairSecretError.invalidKEMCiphertext(PostQuantumSizes.kemCiphertext - 1)) {
            _ = try PairSecret.decapsulate(short, for: try PairFixture.parties(initiator: alice, responder: bob), myIdentity: alice)
        }
    }

    @Test("decapsulating with an identity whose X-Wing key is not the advertised one is refused")
    func kemKeyMismatch() throws {
        let alice = try identity(0x11), bob = try identity(0x21), mallory = try identity(0x31)
        let parties = try PairFixture.parties(initiator: alice, responder: bob)
        let (_, ciphertext) = try PairSecret.encapsulate(for: parties, myAgreementKey: bob.agreement)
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
        let alice = try identity(0x11)
        #expect(throws: ConnectError.invalidKEMPublicKey(1215)) {
            _ = try ConnectRequest(
                displayName: "Alice", signingDID: alice.did, agreementPublicKey: alice.agreement.publicKey.rawRepresentation,
                sentAt: sentAt, sessionId: sessionId,
                pqSigningPublicKey: alice.pqSigningPublicKey, kemPublicKey: Data(alice.kemPublicKey.dropLast())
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

    @Test("an honest composite token verifies, and its signature is mldsa(3309) || ed25519(64)")
    func honestToken() throws {
        let alice = try identity(0x11)
        let jws = try JWS.sign(payload: Self.payload, with: alice.signer, purpose: .envelope)
        #expect(try JWS.verify(jws, with: alice.publicIdentity.verifier, purpose: .envelope) == Self.payload)
        let signature = try #require(Base64URL.decode(String(jws.split(separator: ".")[2])))
        #expect(signature.count == PostQuantumSizes.compositeSignature)
        let message = Self.message(for: alice.publicIdentity.verifier)
        #expect(alice.publicIdentity.pqSigning.isValidSignature(signature.prefix(3309), for: message))
        #expect(alice.publicIdentity.signing.isValidSignature(signature.suffix(64), for: message))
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
        let mlOnly = try alice.pqSigning.signature(for: Self.message(for: alice.publicIdentity.verifier))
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

    @Test("an honest 0.6 alg EdDSA token is refused at the header — no downgrade path")
    func legacyEdDSAHeader() throws {
        let alice = try identity(0x11)
        let legacy = try JWS.signRaw(
            payload: Self.payload, with: alice.signing,
            headerJSON: Data(#"{"alg":"EdDSA","typ":"rdv-env+jws"}"#.utf8)
        )
        #expect(throws: JWSError.invalidHeader) {
            _ = try JWS.verify(legacy, with: alice.publicIdentity.verifier, purpose: .envelope)
        }
        #expect(throws: JWSError.invalidHeader) {
            _ = try SignedEnvelope(jws: legacy).verifyAndExtract(with: alice.publicIdentity.verifier)
        }
    }

    @Test("a 0.6 SignedConnectRequest (alg EdDSA, no PQ fields) is refused")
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
        #expect(throws: JWSError.invalidHeader) {
            _ = try SignedConnectRequest(jws: legacy).verifyAndExtract()
        }
    }

    @Test("a signature checked against the wrong ML-DSA-65 key is refused, for envelopes and for the ack")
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
        let ack = try ConnectAck(
            sessionId: sessionId, signingDID: alice.did, acceptHash: String(repeating: "7", count: 64),
            keyConfirmation: Data(repeating: 1, count: 32)
        )
        let signedAck = try SignedConnectAck.sign(ack, with: alice.signer)
        #expect(throws: JWSError.signatureVerificationFailed) {
            _ = try signedAck.verifyAndExtract(initiatorPQSigningPublicKey: mallory.pqSigningPublicKey)
        }
        #expect(throws: CompositeKeyError.invalidPostQuantumKey(31)) {
            _ = try CompositeVerifyingKey(did: alice.did, mlDSA65PublicKey: Data(repeating: 1, count: 31))
        }
    }

    @Test("a request advertising an ML-DSA key its signer does not hold cannot be signed")
    func advertisedPQKeyMustBeTheSigners() throws {
        let alice = try identity(0x11), mallory = try identity(0x31)
        let request = try ConnectRequest(
            displayName: "Alice", signingDID: alice.did, agreementPublicKey: alice.agreement.publicKey.rawRepresentation,
            sentAt: sentAt, sessionId: sessionId,
            pqSigningPublicKey: mallory.pqSigningPublicKey, kemPublicKey: alice.kemPublicKey
        )
        #expect(throws: SignedConnectError.signerNotAdvertisedPQKey) {
            _ = try SignedConnectRequest.sign(request, with: alice.signer)
        }
    }

    @Test("an advertised ML-DSA key swapped after signing breaks the composite proof of possession")
    func swappedAdvertisedPQKey() throws {
        let alice = try identity(0x11), mallory = try identity(0x31)
        let request = try ConnectRequest(
            displayName: "Alice", signingDID: alice.did, agreementPublicKey: alice.agreement.publicKey.rawRepresentation,
            sentAt: sentAt, sessionId: sessionId,
            pqSigningPublicKey: alice.pqSigningPublicKey, kemPublicKey: alice.kemPublicKey
        )
        let parts = try SignedConnectRequest.sign(request, with: alice.signer).jws.split(separator: ".").map(String.init)
        let payload = try #require(Base64URL.decode(parts[1]))
        let swapped = String(decoding: payload, as: UTF8.self).replacingOccurrences(
            of: alice.pqSigningPublicKey.base64EncodedString().replacingOccurrences(of: "/", with: "\\/"),
            with: mallory.pqSigningPublicKey.base64EncodedString().replacingOccurrences(of: "/", with: "\\/")
        )
        #expect(swapped != String(decoding: payload, as: UTF8.self))
        let forged = "\(parts[0]).\(Base64URL.encode(Data(swapped.utf8))).\(parts[2])"
        #expect(throws: JWSError.signatureVerificationFailed) {
            _ = try SignedConnectRequest(jws: forged).verifyAndExtract()
        }
    }

    @Test("the one-scan wrapper refuses an ML-DSA key that differs from the one already pinned")
    func wrapperCrossCheck() throws {
        let alice = try identity(0x11), bob = try identity(0x21), mallory = try identity(0x31)
        let message = try OneScanFirstContactMessage.seal(
            plaintext: Data("x".utf8), from: bob, to: alice.publicIdentity, pairId: "mailbox"
        )
        #expect(throws: OneScanFirstContactError.senderPQSigningKeyMismatch) {
            _ = try message.open(
                with: alice.agreement, pairId: "mailbox", expectedRecipientDID: alice.did,
                crossCheckPQSigningKey: mallory.pqSigningPublicKey
            )
        }
        let relabelled = try OneScanFirstContactMessage(
            senderAgreementPublicKey: message.senderAgreementPublicKey,
            senderPQSigningPublicKey: mallory.pqSigningPublicKey, envelope: message.envelope
        )
        #expect(throws: JWSError.signatureVerificationFailed) {
            _ = try relabelled.open(with: alice.agreement, pairId: "mailbox", expectedRecipientDID: alice.did)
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

    @Test("the transcript is LP of the label and all eight bound values, in role order")
    func transcriptLayout() throws {
        let alice = try identity(0x11), bob = try identity(0x21)
        let parties = try PairFixture.parties(initiator: alice, responder: bob)
        let ciphertext = Data(repeating: 0x42, count: PostQuantumSizes.kemCiphertext)
        let expected = ConnectKeyConfirmation.lengthPrefixed([
            Data("dayward/pair-secret-transcript/v2".utf8),
            Data(alice.did.utf8), alice.agreement.publicKey.rawRepresentation, alice.pqSigningPublicKey,
            Data(bob.did.utf8), bob.agreement.publicKey.rawRepresentation, bob.pqSigningPublicKey,
            alice.kemPublicKey, ciphertext
        ])
        #expect(parties.transcript(kemCiphertext: ciphertext) == expected)
        #expect(parties.pairId == PairID.derive(bob.did, alice.did))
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

    @Test("signed connect legs fit the 24 576-byte link payload cap")
    func connectLinkSizes() throws {
        let alice = try identity(0x11), bob = try identity(0x21)
        let request = try ConnectRequest(
            displayName: String(repeating: "A", count: 256), signingDID: alice.did,
            agreementPublicKey: alice.agreement.publicKey.rawRepresentation, sentAt: sentAt,
            sessionId: sessionId, pqSigningPublicKey: alice.pqSigningPublicKey, kemPublicKey: alice.kemPublicKey
        )
        let requestWire = try DaywardWireCoding.encoder().encode(try SignedConnectRequest.sign(request, with: alice.signer))
        #expect(requestWire.count < 24_576, "measured \(requestWire.count) bytes")
        let accept = try ConnectAccept(
            displayName: String(repeating: "B", count: 256), signingDID: bob.did,
            agreementPublicKey: bob.agreement.publicKey.rawRepresentation, sentAt: sentAt, sessionId: sessionId,
            requestHash: String(repeating: "a", count: 64), keyConfirmation: Data(repeating: 0, count: 32),
            pqSigningPublicKey: bob.pqSigningPublicKey,
            kemCiphertext: Data(repeating: 0x42, count: PostQuantumSizes.kemCiphertext)
        )
        let acceptWire = try DaywardWireCoding.encoder().encode(try SignedConnectAccept.sign(accept, with: bob.signer))
        #expect(acceptWire.count < 24_576, "measured \(acceptWire.count) bytes")
    }

    @Test("the one-scan QR carries no post-quantum material: its fields are exactly the 0.6 ones")
    func qrDoesNotGrow() throws {
        let alice = try identity(0x11)
        let invite = try OneScanInvite(
            initiatorDisplayName: "Alice", capability: try OneScanCapability(bytes: [UInt8](repeating: 0xF0, count: OneScanCapability.byteCount)),
            initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
            sessionId: sessionId, expiresAt: sentAt.addingTimeInterval(300)
        )
        let json = try JSONSerialization.jsonObject(with: try DaywardWireCoding.encoder().encode(invite)) as? [String: Any]
        #expect(Set((json ?? [:]).keys) == [
            "capability", "expires_at", "initiator_agreement_public_key", "initiator_did",
            "initiator_display_name", "session_id"
        ])
        #expect(try OneScanQRCode.encode(invite).utf8.count < 600)
    }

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
