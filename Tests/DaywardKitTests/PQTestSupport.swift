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
