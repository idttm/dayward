// MailboxAddressTests.swift
// DaywardKitTests
//
// `MailboxAddress` — the secret long-term mailbox address of an active
// pair (Spec/TRANSPORT.md §13.11). The vector file
// `Spec/vectors/mailbox_address.json` is emitted and replayed by
// `ConformanceVectorsTests`; the known answer below is pinned here
// independently of that file (computed with Python's hmac/hashlib, not
// with this package), so a wrong derivation cannot confirm itself by
// regenerating its own vectors. Since 0.7 the address derives from the
// pair's `PairSecret`, not from the raw X25519 secret.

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
    /// PairSecret = 0x00 0x01 … 0x1f.
    static let fixedSecret = try! PairSecret(rawRepresentation: Data((0..<32).map { UInt8($0) }))
    static let pairId = String(repeating: "0123456789abcdef", count: 4)
    /// HEX(HKDF-SHA256(IKM = fixedSecret, salt = "dayward-v2",
    /// info = "dayward/mailbox-address/v2|" ‖ pairId)), computed outside Swift.
    static let expectedAddress = "b6f966c210c6fbce1e8694b6828efea7bc19ad3ca9a0129f3c2f07050c7a0cfd"

    static func hex(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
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

    @Test("a fixed PairSecret gives the independently computed address")
    func knownAnswer() throws {
        #expect(try MailboxAddress.derive(pairSecret: Self.fixedSecret, pairId: Self.pairId) == Self.expectedAddress)
        #expect(MailboxAddress.info(pairId: Self.pairId) == Data("dayward/mailbox-address/v2|\(Self.pairId)".utf8))
    }

    @Test("both peers of a real pairing derive the same address")
    func bothSidesAgree() throws {
        let alice = try PairIdentity()
        let bob = try PairIdentity()
        let parties = try PairFixture.parties(initiator: alice, responder: bob)
        let (bobSecret, ciphertext) = try PairSecret.encapsulate(for: parties, myAgreementKey: bob.agreement)
        let aliceSecret = try PairSecret.decapsulate(ciphertext, for: parties, myIdentity: alice)
        let pairId = PairID.derive(alice.did, bob.did)
        let fromAlice = try MailboxAddress.derive(pairSecret: aliceSecret, pairId: pairId)
        let fromBob = try MailboxAddress.derive(pairSecret: bobSecret, pairId: pairId)
        #expect(fromAlice == fromBob)
        #expect(fromAlice.count == 64)
        // The address is not the pairId: knowing both DIDs is not enough.
        #expect(fromAlice != pairId)
    }

    @Test("a different PairSecret gives a different address")
    func secretIsBoundIn() throws {
        let other = try PairSecret(rawRepresentation: Data(repeating: 0x07, count: 32))
        #expect(try MailboxAddress.derive(pairSecret: other, pairId: Self.pairId) != Self.expectedAddress)
    }

    @Test("the pairId is bound in, and the address is never the envelope key")
    func pairIdBindingAndDomainSeparation() throws {
        let otherPairId = String(repeating: "fedcba9876543210", count: 4)
        let base = try MailboxAddress.derive(pairSecret: Self.fixedSecret, pairId: Self.pairId)
        #expect(try MailboxAddress.derive(pairSecret: Self.fixedSecret, pairId: otherPairId) != base)
        // Same IKM and salt as the envelope key; only the info differs.
        let envelopeKey = Envelope.derivedKey(pairSecret: Self.fixedSecret, pairId: Self.pairId)
        #expect(Self.hex(envelopeKey.withUnsafeBytes { Data($0) }) != base)
    }

    @Test("a pairId that is not 64 lowercase hex characters is refused")
    func pairIdValidation() throws {
        let bad = [
            "",
            Self.pairId.uppercased(),
            String(Self.pairId.dropLast()),
            Self.pairId + "0",
            Self.pairId + "\n",
            String(Self.pairId.dropLast()) + "g",
            String(Self.pairId.dropLast()) + "\u{0661}",
            "dayward/mailbox-address/v2|" + Self.pairId,
        ]
        for value in bad {
            Self.expectError(.invalidPairId, "pairId \(value.debugDescription)") {
                try MailboxAddress.derive(pairSecret: Self.fixedSecret, pairId: value)
            }
        }
    }
}
