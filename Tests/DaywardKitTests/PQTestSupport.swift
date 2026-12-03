// PQTestSupport.swift
// DaywardKitTests
//
// Test-only helpers for the 0.7 hybrid post-quantum keys. Nothing here is
// reachable from the library.

import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
@testable import DaywardKit

extension PairIdentity {
    /// TEST-ONLY: a deterministic identity from classical keys. The ML-DSA-65
    /// and X-Wing seeds are SHA-256 of a fixed label and the Ed25519 seed, so
    /// the same classical keys always give the same post-quantum keys.
    init(signing: Curve25519.Signing.PrivateKey, agreement: Curve25519.KeyAgreement.PrivateKey) throws {
        let base = signing.rawRepresentation
        func seed(_ label: String) -> Data { Data(SHA256.hash(data: Data(label.utf8) + base)) }
        self.init(
            signing: signing,
            agreement: agreement,
            pqSigning: try MLDSA65.PrivateKey(seedRepresentation: seed("dayward-test-mldsa65"), publicKey: nil),
            kem: try XWingMLKEM768X25519.PrivateKey(seedRepresentation: seed("dayward-test-xwing"), publicKey: nil)
        )
    }
}

/// TEST-ONLY: the pairing key schedule between two identities, run through
/// the real `PairSecret.encapsulate`/`decapsulate` (the responder advertises
/// its X-Wing key and the initiator encapsulates, as in both pairing flows).
enum PairFixture {
    static func parties(initiator: PairIdentity, responder: PairIdentity) throws -> PairSecretParties {
        try PairSecretParties(
            initiatorDID: initiator.did,
            initiatorAgreementPublicKey: initiator.agreement.publicKey.rawRepresentation,
            initiatorPQSigningPublicKey: initiator.pqSigningPublicKey,
            responderDID: responder.did,
            responderAgreementPublicKey: responder.agreement.publicKey.rawRepresentation,
            responderPQSigningPublicKey: responder.pqSigningPublicKey,
            responderKEMPublicKey: responder.kemPublicKey
        )
    }

    /// Both sides' derivation; fails the calling test if they disagree.
    static func pairSecret(initiator: PairIdentity, responder: PairIdentity) throws -> PairSecret {
        let parties = try parties(initiator: initiator, responder: responder)
        let (initiatorSecret, ciphertext) = try PairSecret.encapsulate(for: parties, myAgreementKey: initiator.agreement)
        let responderSecret = try PairSecret.decapsulate(ciphertext, for: parties, myIdentity: responder)
        guard initiatorSecret == responderSecret else { throw PairFixtureError.secretsDisagree }
        return initiatorSecret
    }

    enum PairFixtureError: Error { case secretsDisagree }

    /// A fixed secret (bytes 0x00..0x1f) for tests that need the SAME
    /// secret on both sides without running a pairing: a fresh
    /// `pairSecret(initiator:responder:)` differs on every call (X-Wing
    /// encapsulation is randomized).
    static let fixed = try! PairSecret(rawRepresentation: Data((0..<32).map { UInt8($0) }))
}

/// TEST-ONLY: well-formed post-quantum field values for tests that exercise
/// a message's OTHER fields and never sign or derive with these.
enum PQFixture {
    static let identity: PairIdentity = {
        // A fixed, valid identity; force-try is acceptable in a test fixture.
        try! PairIdentity(
            signing: Curve25519.Signing.PrivateKey(rawRepresentation: Data(repeating: 0x5A, count: 32)),
            agreement: Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data(repeating: 0x5B, count: 32))
        )
    }()
    static var pqSigningPublicKey: Data { identity.pqSigningPublicKey }
    static var kemPublicKey: Data { identity.kemPublicKey }
    static var pqSigningKeyCommitment: Data { identity.pqSigningKeyCommitment }
    /// Right length, arbitrary bytes: decapsulates to an unrelated secret.
    static let kemCiphertext = Data(repeating: 0x42, count: PostQuantumSizes.kemCiphertext)
    /// A fixed 16-byte carrier capability (bytes 0xC0..0xCF).
    static let carrierCapability = Data((0..<16).map { UInt8(0xC0 + $0) })
    /// A fixed 32-byte carrier hash (bytes 0xD0..0xEF) — names no real carrier.
    static let carrierHash = Data((0..<32).map { UInt8(0xD0 + $0) })
}

/// TEST-ONLY: a deterministic `RandomNumberGenerator` (SplitMix64) so a test
/// can pin the carrier capabilities the flow draws.
struct SplitMix64: RandomNumberGenerator {
    var state: UInt64
    init(seed: UInt64) { state = seed }
    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}

/// TEST-ONLY: an in-memory relay double — `POST`/`GET /pair/{id}/messages`
/// reduced to a dictionary of bodies, with the relay's message-id
/// deduplication.
final class InMemoryRelay: @unchecked Sendable {
    private var mailboxes: [String: [(id: String, body: String)]] = [:]

    func post(mailbox: String, messageId: String, body: String) {
        var messages = mailboxes[mailbox, default: []]
        guard !messages.contains(where: { $0.id == messageId }) else { return }
        messages.append((messageId, body))
        mailboxes[mailbox] = messages
    }

    func bodies(mailbox: String) -> [Data] {
        (mailboxes[mailbox] ?? []).map { Data($0.body.utf8) }
    }

    func clear(mailbox: String) { mailboxes[mailbox] = nil }
}

/// TEST-ONLY: a deterministic composite (ML-DSA-65 + Ed25519) signing key
/// whose Ed25519 half is `byte` repeated, for JWS tests that used to sign
/// with a bare Ed25519 key.
enum CompositeFixture {
    static func signingKey(byte: UInt8) throws -> CompositeSigningKey {
        try PairIdentity(
            signing: Curve25519.Signing.PrivateKey(rawRepresentation: Data(repeating: byte, count: 32)),
            agreement: Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data(repeating: byte ^ 0xFF, count: 32))
        ).signer
    }
}
