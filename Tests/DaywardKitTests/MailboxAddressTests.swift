// MailboxAddressTests.swift
// DaywardKitTests
//
// `MailboxAddress` — the secret long-term mailbox address of an active
// pair (Spec/TRANSPORT.md §13.11). The vector file
// `Spec/vectors/mailbox_address.json` is emitted and replayed by
// `ConformanceVectorsTests`; the known answer below is pinned here
// independently of that file, so a wrong derivation cannot confirm
// itself by regenerating its own vectors.

import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import Testing
@testable import DaywardKit

@Suite("MailboxAddress — the secret long-term mailbox address")
struct MailboxAddressTests {
    // RFC 7748 §6.1 test keys.
    static let rfcAlicePrivate = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
    static let rfcBobPrivate = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"
    static let rfcSharedSecret = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
    static let pairId = String(repeating: "0123456789abcdef", count: 4)
    static let expectedAddress = "f9210a2fb18315868350c6f8ee555e30e8253908b368ed472b36a12a49dda7f7"

    static func bytes(_ hex: String) -> Data {
        var out = Data()
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            out.append(UInt8(hex[index..<next], radix: 16)!)
            index = next
        }
        return out
    }

    static func hex(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }

    static func rfcKeys() throws -> (alice: Curve25519.KeyAgreement.PrivateKey, bob: Curve25519.KeyAgreement.PrivateKey) {
        (try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: bytes(rfcAlicePrivate)),
         try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: bytes(rfcBobPrivate)))
    }

    static func expectError(
        _ expected: MailboxAddressError,
        _ note: String = "",
        _ body: () throws -> String
    ) {
        do {
            _ = try body()
            Issue.record("expected \(expected), but an address was derived. \(note)")
        } catch let error as MailboxAddressError {
            #expect(error == expected, "\(note)")
        } catch {
            Issue.record("expected \(expected), got \(error). \(note)")
        }
    }

    @Test("RFC 7748 §6.1 keys give the pinned address from both sides")
    func rfc7748KnownAnswer() throws {
        let (alice, bob) = try Self.rfcKeys()
        let aliceSide = try MailboxAddress.derive(
            myAgreementKey: alice, peerAgreementKey: bob.publicKey, pairId: Self.pairId
        )
        let bobSide = try MailboxAddress.derive(
            myAgreementKey: bob, peerAgreementKey: alice.publicKey, pairId: Self.pairId
        )
        #expect(aliceSide == Self.expectedAddress)
        #expect(bobSide == Self.expectedAddress)
        // The X25519 step itself is RFC 7748's, so a mismatch above is in HKDF.
        let shared = try alice.sharedSecretFromKeyAgreement(with: bob.publicKey)
        #expect(Self.hex(shared.withUnsafeBytes { Data($0) }) == Self.rfcSharedSecret)
    }

    @Test("the raw-secret entry point equals the key-agreement entry point")
    func rawSharedSecretMatchesKeyAgreement() throws {
        #expect(try MailboxAddress.derive(rawSharedSecret: Self.bytes(Self.rfcSharedSecret), pairId: Self.pairId)
                == Self.expectedAddress)
        for _ in 0..<8 {
            let mine = Curve25519.KeyAgreement.PrivateKey()
            let peer = Curve25519.KeyAgreement.PrivateKey()
            let shared = try mine.sharedSecretFromKeyAgreement(with: peer.publicKey).withUnsafeBytes { Data($0) }
            #expect(try MailboxAddress.derive(rawSharedSecret: shared, pairId: Self.pairId)
                    == MailboxAddress.derive(myAgreementKey: mine, peerAgreementKey: peer.publicKey, pairId: Self.pairId))
        }
    }

    @Test("both peers derive the same address for freshly generated keys")
    func symmetric() throws {
        for _ in 0..<16 {
            let a = PairIdentity()
            let b = PairIdentity()
            let pairId = PairID.derive(a.did, b.did)
            let fromA = try MailboxAddress.derive(myAgreementKey: a.agreement, peerAgreementKey: b.agreement.publicKey, pairId: pairId)
            let fromB = try MailboxAddress.derive(myAgreementKey: b.agreement, peerAgreementKey: a.agreement.publicKey, pairId: pairId)
            #expect(fromA == fromB)
            #expect(fromA != pairId, "the address must never be the pairId itself")
            try RelayPreflight.validate(pairId: fromA)
        }
    }

    @Test("a different key on either side gives a different address")
    func keySensitivity() throws {
        let (alice, bob) = try Self.rfcKeys()
        let other = Curve25519.KeyAgreement.PrivateKey()
        let base = try MailboxAddress.derive(myAgreementKey: alice, peerAgreementKey: bob.publicKey, pairId: Self.pairId)
        let otherPeer = try MailboxAddress.derive(myAgreementKey: alice, peerAgreementKey: other.publicKey, pairId: Self.pairId)
        let otherMine = try MailboxAddress.derive(myAgreementKey: other, peerAgreementKey: bob.publicKey, pairId: Self.pairId)
        #expect(base != otherPeer)
        #expect(base != otherMine)
        #expect(otherPeer != otherMine)
    }

    @Test("the pairId is bound in, and the address is never the envelope key")
    func pairIdBindingAndDomainSeparation() throws {
        let secret = Self.bytes(Self.rfcSharedSecret)
        let otherPairId = String(repeating: "fedcba9876543210", count: 4)
        let base = try MailboxAddress.derive(rawSharedSecret: secret, pairId: Self.pairId)
        #expect(try MailboxAddress.derive(rawSharedSecret: secret, pairId: otherPairId) != base)
        // Same IKM and salt as the envelope key; only the info differs.
        let envelopeKey = try Envelope.derivedKey(rawSharedSecret: secret, pairId: Self.pairId)
        #expect(Self.hex(envelopeKey.withUnsafeBytes { Data($0) }) != base)
        #expect(MailboxAddress.info(pairId: Self.pairId) == Data("dayward/mailbox-address/v1|\(Self.pairId)".utf8))
    }

    @Test("a pairId that is not 64 lowercase hex characters is refused before key agreement")
    func pairIdValidation() throws {
        let (alice, bob) = try Self.rfcKeys()
        let bad = [
            "",
            Self.pairId.uppercased(),
            String(Self.pairId.dropLast()),
            Self.pairId + "0",
            Self.pairId + "\n",
            String(Self.pairId.dropLast()) + "g",
            String(Self.pairId.dropLast()) + "\u{0661}",
            "dayward/mailbox-address/v1|" + Self.pairId,
        ]
        for value in bad {
            Self.expectError(.invalidPairId, "pairId \(value.debugDescription)") {
                try MailboxAddress.derive(myAgreementKey: alice, peerAgreementKey: bob.publicKey, pairId: value)
            }
            Self.expectError(.invalidPairId, "raw, pairId \(value.debugDescription)") {
                try MailboxAddress.derive(rawSharedSecret: Self.bytes(Self.rfcSharedSecret), pairId: value)
            }
        }
        // Order: the pairId is checked first, even when the key is also degenerate.
        let zeroPoint = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: Data(count: 32))
        Self.expectError(.invalidPairId) {
            try MailboxAddress.derive(myAgreementKey: alice, peerAgreementKey: zeroPoint, pairId: "")
        }
        Self.expectError(.invalidPairId) {
            try MailboxAddress.derive(rawSharedSecret: Data(count: 32), pairId: "")
        }
    }

    @Test("an all-zero or empty shared secret is refused, never turned into an address")
    func zeroSharedSecretIsRefused() {
        Self.expectError(.degenerateAgreementKey) {
            try MailboxAddress.derive(rawSharedSecret: Data(count: 32), pairId: Self.pairId)
        }
        Self.expectError(.degenerateAgreementKey) {
            try MailboxAddress.derive(rawSharedSecret: Data(), pairId: Self.pairId)
        }
    }

    @Test("a low-order peer agreement key is refused")
    func lowOrderPeerKeyIsRefused() throws {
        let (alice, _) = try Self.rfcKeys()
        var one = Data(count: 32)
        one[0] = 1
        for point in [Data(count: 32), one] {
            let peer = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: point)
            Self.expectError(.degenerateAgreementKey, "u = \(Self.hex(point))") {
                try MailboxAddress.derive(myAgreementKey: alice, peerAgreementKey: peer, pairId: Self.pairId)
            }
        }
    }
}
