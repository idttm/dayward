// OneScanPairingTests.swift
// DaywardKitTests
//
// Swift Testing suite for the one-scan pairing protocol
// (`Sources/DaywardKit/Identity/OneScanPairing.swift`): capability
// generation, mailbox derivation, the QR payload's shape validation and
// scannable-string encoding, the deposit/confirm messages, the two new
// `ConnectConfirmationLeg` cases, and a full end-to-end simulation of the
// whole crypto chain (QR mint -> scan -> seal/sign deposit -> open/verify
// -> confirm -> open/verify) using ONLY this package's own primitives —
// no network, no application-layer state machine. Fixed key material and dates
// throughout, mirroring `IdentityTests.swift`'s fixture style.

import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import Testing
@testable import DaywardKit

private func fixedNow() -> Date {
    var components = DateComponents()
    components.year = 2026
    components.month = 8
    components.day = 10
    components.hour = 9
    components.minute = 0
    components.second = 0
    var calendar = Calendar(identifier: .gregorian)
    calendar.timeZone = TimeZone(identifier: "UTC")!
    return calendar.date(from: components)!
}

private func aliceIdentity() throws -> PairIdentity {
    try PairIdentity(
        signing: Curve25519.Signing.PrivateKey(rawRepresentation: Data(repeating: 0xA1, count: 32)),
        agreement: Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data(repeating: 0xA2, count: 32))
    )
}

private func bobIdentity() throws -> PairIdentity {
    try PairIdentity(
        signing: Curve25519.Signing.PrivateKey(rawRepresentation: Data(repeating: 0xB1, count: 32)),
        agreement: Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data(repeating: 0xB2, count: 32))
    )
}

private func malloryIdentity() throws -> PairIdentity {
    try PairIdentity(
        signing: Curve25519.Signing.PrivateKey(rawRepresentation: Data(repeating: 0xC1, count: 32)),
        agreement: Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data(repeating: 0xC2, count: 32))
    )
}

private func fixedCapability(byte: UInt8 = 0xF0) throws -> OneScanCapability {
    try OneScanCapability(bytes: [UInt8](repeating: byte, count: OneScanCapability.byteCount))
}

private func makeInvite(
    displayName: String = "Alice's iPhone",
    capability: OneScanCapability? = nil,
    identity: PairIdentity? = nil,
    sessionId: String = "8f14e45f-ceea-467e-b0e0-000000000001",
    expiresAt: Date = fixedNow().addingTimeInterval(300)
) throws -> OneScanInvite {
    let cap = try capability ?? fixedCapability()
    let id = try identity ?? aliceIdentity()
    return try OneScanInvite(
        initiatorDisplayName: displayName,
        capability: cap,
        initiatorDID: id.did,
        initiatorAgreementPublicKey: id.agreement.publicKey.rawRepresentation,
        initiatorPQSigningKeyCommitment: id.pqSigningKeyCommitment,
        sessionId: sessionId,
        expiresAt: expiresAt
    )
}

@Suite("OneScanCapability")
struct OneScanCapabilityTests {
    @Test("round trips through Codable's hex form")
    func hexRoundTrip() throws {
        let cap = try OneScanCapability(bytes: Array(0..<16))
        #expect(cap.hexString == "000102030405060708090a0b0c0d0e0f")
        let encoded = try DaywardWireCoding.encoder().encode(cap)
        let decoded = try DaywardWireCoding.decoder().decode(OneScanCapability.self, from: encoded)
        #expect(decoded == cap)
    }

    @Test("wrong byte count is rejected")
    func wrongLength() {
        #expect(throws: OneScanCapabilityError.invalidLength(15)) {
            _ = try OneScanCapability(bytes: [UInt8](repeating: 0, count: 15))
        }
    }

    @Test("wrong hex string length is rejected on decode")
    func wrongHexLength() {
        let json = Data(#""00""#.utf8)
        #expect(throws: OneScanCapabilityError.self) {
            _ = try DaywardWireCoding.decoder().decode(OneScanCapability.self, from: json)
        }
    }

    @Test("non-hex characters are rejected on decode")
    func nonHexCharacters() {
        let json = Data(#""zz00000000000000000000000000000000""#.utf8)
        #expect(throws: OneScanCapabilityError.self) {
            _ = try DaywardWireCoding.decoder().decode(OneScanCapability.self, from: json)
        }
    }

    @Test("a rejected capability string is never copied into the error")
    func rejectedCapabilityIsRedacted() {
        // Uppercase hex: one case-fold away from the real capability, and
        // enough to derive its mailbox if it reached a log.
        let near = "0123456789ABCDEF0123456789ABCDEF"
        do {
            _ = try DaywardWireCoding.decoder().decode(OneScanCapability.self, from: Data("\"\(near)\"".utf8))
            Issue.record("uppercase hex must be rejected")
        } catch let error as OneScanCapabilityError {
            #expect(error == .invalidHexString("<redacted capability, 32 UTF-8 bytes>"))
            let text = String(describing: error) + String(reflecting: error)
            #expect(!text.contains("0123"))
            #expect(!text.lowercased().contains(near.lowercased()))
        } catch {
            Issue.record("unexpected error type: \(error)")
        }
    }

    @Test("generator-based init produces a 16-byte capability, deterministically for a fixed seed")
    func generatorInit() {
        var generatorA = SeededGenerator(seed: 42)
        var generatorB = SeededGenerator(seed: 42)
        let capA = OneScanCapability(generator: &generatorA)
        let capB = OneScanCapability(generator: &generatorB)
        #expect(capA.bytes.count == OneScanCapability.byteCount)
        #expect(capA == capB, "the same seeded generator must produce the same capability")

        var generatorC = SeededGenerator(seed: 43)
        let capC = OneScanCapability(generator: &generatorC)
        #expect(capA != capC)
    }
}

@Suite("OneScanMailbox")
struct OneScanMailboxTests {
    @Test("derivation is deterministic and matches SHA256(\"rdv-mbox-v1\" || cap) by hand")
    func knownAnswer() throws {
        let cap = try OneScanCapability(bytes: [UInt8](repeating: 0x11, count: 16))
        let mid = OneScanMailbox.derive(capability: cap)

        var preimage = Data("rdv-mbox-v1".utf8)
        preimage.append(contentsOf: cap.bytes)
        let digest = SHA256.hash(data: preimage)
        let expected = digest.map { String(format: "%02x", $0) }.joined()

        #expect(mid == expected)
        #expect(mid.count == 64)
    }

    @Test("different capabilities derive different mailboxes")
    func differentCapabilitiesDifferentMailboxes() throws {
        let capA = try OneScanCapability(bytes: [UInt8](repeating: 0x01, count: 16))
        let capB = try OneScanCapability(bytes: [UInt8](repeating: 0x02, count: 16))
        #expect(OneScanMailbox.derive(capability: capA) != OneScanMailbox.derive(capability: capB))
    }

    @Test("derived mailbox id satisfies RelayPreflight.validate(pairId:) — the relay needs no changes")
    func satisfiesRelayPreflight() throws {
        let cap = try fixedCapability()
        let mid = OneScanMailbox.derive(capability: cap)
        #expect(throws: Never.self) {
            try RelayPreflight.validate(pairId: mid)
        }
    }

    @Test("mid cannot be reversed to cap by observing only the mailbox id — SHA-256 preimage resistance is what the capability pattern relies on; this test at least pins that mid alone is not cap's hex form")
    func midIsNotCapabilityHex() throws {
        let cap = try fixedCapability()
        let mid = OneScanMailbox.derive(capability: cap)
        #expect(mid != cap.hexString)
    }
}

@Suite("OneScanInvite")
struct OneScanInviteTests {
    @Test("valid invite constructs and round-trips through canonical wire JSON")
    func validRoundTrip() throws {
        let invite = try makeInvite()
        let bytes = try invite.canonicalEncoded()
        let decoded = try DaywardWireCoding.decoder().decode(OneScanInvite.self, from: bytes)
        #expect(decoded == invite)
    }

    @Test("wire keys are snake_case, matching every other connect-surface type")
    func snakeCaseKeys() throws {
        let invite = try makeInvite()
        let bytes = try invite.canonicalEncoded()
        let text = String(decoding: bytes, as: UTF8.self)
        for key in ["initiator_display_name", "capability", "initiator_did", "initiator_agreement_public_key", "session_id", "expires_at"] {
            #expect(text.contains("\"\(key)\""), "missing wire key \(key) in \(text)")
        }
    }

    @Test("mailboxId matches OneScanMailbox.derive(capability:)")
    func mailboxIdConvenience() throws {
        let cap = try fixedCapability(byte: 0x77)
        let invite = try makeInvite(capability: cap)
        #expect(invite.mailboxId == OneScanMailbox.derive(capability: cap))
    }

    @Test("empty display name is rejected")
    func emptyDisplayName() {
        #expect(throws: ConnectError.invalidDisplayName) {
            _ = try makeInvite(displayName: "   ")
        }
    }

    // MARK: - SECURITY.md §15.4

    /// `ConnectValidation.validateDisplayName` runs FIRST in
    /// `OneScanInvite.init`, so the one-scan flow reports
    /// `ConnectError.invalidDisplayName`, the same reason string as the
    /// three-leg flow.
    /// `oneScanValidationThrowsItsOwnError` below pins that the
    /// older type's own behaviour is unchanged when it is called
    /// directly.
    @Test("a display name containing U+202E RIGHT-TO-LEFT OVERRIDE is rejected")
    func displayNameWithRLOIsRejected() {
        #expect(throws: ConnectError.invalidDisplayName) {
            _ = try makeInvite(displayName: "Alice\u{202E}ecilA")
        }
    }

    @Test("a display name containing directional isolate/embedding/mark control characters is rejected")
    func displayNameWithOtherBidiControlsIsRejected() {
        for scalar: UnicodeScalar in ["\u{061C}", "\u{200E}", "\u{200F}", "\u{202A}", "\u{2066}", "\u{2069}"] {
            #expect(throws: ConnectError.invalidDisplayName) {
                _ = try makeInvite(displayName: "Alice\(Character(scalar))")
            }
        }
    }

    /// `OneScanDisplayNameValidation`, called directly, throws its own
    /// error over the shared twelve scalars. If the shared set ever
    /// narrows, this fails here.
    @Test("OneScanDisplayNameValidation itself throws its own error, over the shared set")
    func oneScanValidationThrowsItsOwnError() {
        for value: UInt32 in [
            0x061C, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
            0x2066, 0x2067, 0x2068, 0x2069
        ] {
            #expect(
                throws: OneScanDisplayNameError.containsBidiControl,
                "U+\(String(format: "%04X", value)) must be refused"
            ) { try OneScanDisplayNameValidation.validate("Alice\(Unicode.Scalar(value)!)") }
        }
        // The two exclusions, restated at the type that owns them.
        #expect(throws: Never.self) { try OneScanDisplayNameValidation.validate("Alice\u{2028}Bob") }
        #expect(throws: Never.self) { try OneScanDisplayNameValidation.validate("\u{1F469}\u{200D}\u{1F467}") }
    }

    @Test("a display name containing U+2028/U+2029 line/paragraph separators is ACCEPTED — this package's own conformance vector pins that the reference accepts them")
    func displayNameWithLineSeparatorsIsAccepted() throws {
        // SECURITY.md §15.4 / `Spec/vectors/wire_encoding.json`'s
        // `accept_title_line_separator_not_escaped`: the reference accepts
        // Zl/Zp in human-visible text even though the SHOULD text bundles
        // them with the bidi controls — see `OneScanDisplayNameValidation`'s
        // own doc for why this type deliberately does not reject them.
        _ = try makeInvite(displayName: "Alice\u{2028}Bob")
    }

    @Test("a display name with no bidi/format controls at all round-trips normally, including non-ASCII scripts and emoji ZWJ sequences")
    func ordinaryNonASCIIDisplayNameIsAccepted() throws {
        _ = try makeInvite(displayName: "Алиса")
        _ = try makeInvite(displayName: "👩‍👩‍👧") // ZWJ (U+200D) is Cf but NOT a bidi control
    }

    @Test("malformed signing DID is rejected")
    func malformedDID() throws {
        let cap = try fixedCapability()
        #expect(throws: ConnectError.invalidSigningDID) {
            _ = try OneScanInvite(
                initiatorDisplayName: "A",
                capability: cap,
                initiatorDID: "did:key:not-real",
                initiatorAgreementPublicKey: Data(repeating: 1, count: 32),
                initiatorPQSigningKeyCommitment: PQFixture.pqSigningKeyCommitment,
                sessionId: "s",
                expiresAt: fixedNow()
            )
        }
    }

    @Test("wrong-length agreement key is rejected")
    func wrongLengthAgreementKey() throws {
        let cap = try fixedCapability()
        let alice = try aliceIdentity()
        #expect(throws: ConnectError.invalidAgreementKey(31)) {
            _ = try OneScanInvite(
                initiatorDisplayName: "A",
                capability: cap,
                initiatorDID: alice.did,
                initiatorAgreementPublicKey: Data(repeating: 1, count: 31),
                initiatorPQSigningKeyCommitment: PQFixture.pqSigningKeyCommitment,
                sessionId: "s",
                expiresAt: fixedNow()
            )
        }
    }

    @Test("empty session id is rejected")
    func emptySessionId() {
        #expect(throws: ConnectError.invalidSessionId) {
            _ = try makeInvite(sessionId: "")
        }
    }

    @Test("expiresAt is floored to the whole second, at construction and at decode")
    func expiresAtFlooring() throws {
        let fractional = fixedNow().addingTimeInterval(0.75)
        let invite = try makeInvite(expiresAt: fractional)
        #expect(invite.expiresAt.timeIntervalSince1970 == fractional.timeIntervalSince1970.rounded(.down))

        let bytes = try invite.canonicalEncoded()
        let decoded = try DaywardWireCoding.decoder().decode(OneScanInvite.self, from: bytes)
        #expect(decoded.expiresAt == invite.expiresAt)
    }
}

@Suite("OneScanInviteFreshness")
struct OneScanInviteFreshnessTests {
    @Test("exactly at the deadline is NOT expired")
    func exactlyAtDeadline() throws {
        let deadline = fixedNow()
        try OneScanInviteFreshness.validate(expiresAt: deadline, now: deadline)
    }

    @Test("one second past the deadline is expired")
    func pastDeadline() {
        let deadline = fixedNow()
        let now = deadline.addingTimeInterval(1)
        #expect(throws: OneScanInviteFreshnessError.expired(age: 1)) {
            try OneScanInviteFreshness.validate(expiresAt: deadline, now: now)
        }
    }

    @Test("well before the deadline is fine")
    func wellBeforeDeadline() throws {
        let deadline = fixedNow().addingTimeInterval(300)
        try OneScanInviteFreshness.validate(expiresAt: deadline, now: fixedNow())
    }
}

@Suite("OneScanQRCode")
struct OneScanQRCodeTests {
    @Test("encode/decode round-trips the invite, and canonicalBytes equals the invite's own canonical encoding")
    func roundTrip() throws {
        let invite = try makeInvite()
        let text = try OneScanQRCode.encode(invite)
        #expect(text.hasPrefix(OneScanQRCode.scheme))

        let scanned = try OneScanQRCode.decode(text)
        #expect(scanned.invite == invite)
        #expect(scanned.canonicalBytes == (try invite.canonicalEncoded()))
    }

    @Test("wrong scheme is rejected")
    func wrongScheme() throws {
        let invite = try makeInvite()
        let text = try OneScanQRCode.encode(invite)
        let tampered = "rdv2p:" + text.dropFirst(OneScanQRCode.scheme.count)
        #expect(throws: OneScanQRCodeError.invalidScheme) {
            _ = try OneScanQRCode.decode(tampered)
        }
    }

    @Test("oversized payload is rejected before any base64/JSON work")
    func oversized() {
        let huge = OneScanQRCode.scheme + String(repeating: "A", count: OneScanQRCode.maxEncodedCharacters + 1)
        #expect(throws: OneScanQRCodeError.payloadTooLarge) {
            _ = try OneScanQRCode.decode(huge)
        }
    }

    @Test("malformed base64url is rejected")
    func malformedBase64() {
        #expect(throws: OneScanQRCodeError.malformedBase64) {
            _ = try OneScanQRCode.decode(OneScanQRCode.scheme + "not+valid/base64url=")
        }
    }

    @Test("valid base64url that isn't a valid OneScanInvite JSON payload is reported as malformedPayload, not a raw DecodingError")
    func malformedPayload() {
        let garbage = Base64URL.encode(Data("not json".utf8))
        #expect(throws: OneScanQRCodeError.malformedPayload) {
            _ = try OneScanQRCode.decode(OneScanQRCode.scheme + garbage)
        }
    }

    @Test("a decodable-but-shape-invalid payload surfaces the specific ConnectError, not malformedPayload")
    func shapeInvalidPayloadSurfacesSpecificError() throws {
        // Hand-construct JSON with an empty session_id — decodable
        // structurally, but OneScanInvite.init(from:) rejects it via
        // ConnectValidation.validateSessionId.
        let alice = try aliceIdentity()
        let json = """
        {"capability":"\(try fixedCapability().hexString)","expires_at":"2026-08-10T09:05:00Z",\
        "initiator_agreement_public_key":"\(alice.agreement.publicKey.rawRepresentation.base64EncodedString())",\
        "initiator_did":"\(alice.did)","initiator_display_name":"A",\
        "initiator_pq_signing_key_commitment":"\(alice.pqSigningKeyCommitment.base64EncodedString())","session_id":""}
        """
        let text = OneScanQRCode.scheme + Base64URL.encode(Data(json.utf8))
        #expect(throws: ConnectError.invalidSessionId) {
            _ = try OneScanQRCode.decode(text)
        }
    }

    /// A Dayward 0.6 QR (no commitment) is refused as `.legacyProtocol`,
    /// distinct from a malformed payload, so the app can say "update".
    @Test("a 0.6 QR without the ML-DSA key commitment is refused as legacyProtocol")
    func legacyQRIsLegacyProtocol() throws {
        let alice = try aliceIdentity()
        let json = """
        {"capability":"\(try fixedCapability().hexString)","expires_at":"2026-08-10T09:05:00Z",\
        "initiator_agreement_public_key":"\(alice.agreement.publicKey.rawRepresentation.base64EncodedString())",\
        "initiator_did":"\(alice.did)","initiator_display_name":"A","session_id":"s1"}
        """
        #expect(throws: OneScanQRCodeError.legacyProtocol) {
            _ = try OneScanQRCode.decode(OneScanQRCode.scheme + Base64URL.encode(Data(json.utf8)))
        }
    }
}

@Suite("OneScanDeposit and OneScanConfirm shape validation")
struct OneScanMessageShapeTests {
    private func validKeyConfirmation() -> Data {
        Data(repeating: 0x5A, count: ConnectKeyConfirmation.tagByteCount)
    }

    @Test("valid OneScanDeposit constructs and round-trips")
    func validDeposit() throws {
        let bob = try bobIdentity()
        let deposit = try OneScanDeposit(
            responderDisplayName: "Bob's iPad",
            sessionId: "8f14e45f-ceea-467e-b0e0-000000000001",
            qrPayloadHash: String(repeating: "a", count: 64),
            responderDID: bob.did,
            responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation,
            keyConfirmation: validKeyConfirmation(),
            responderPQSigningPublicKey: bob.pqSigningPublicKey, responderKEMPublicKey: bob.kemPublicKey
        )
        let bytes = try DaywardWireCoding.encoder().encode(deposit)
        let decoded = try DaywardWireCoding.decoder().decode(OneScanDeposit.self, from: bytes)
        #expect(decoded == deposit)
    }

    @Test("OneScanDeposit rejects a responderDisplayName containing a bidi control character")
    func depositRejectsBidiDisplayName() throws {
        let bob = try bobIdentity()
        // Same reason as `displayNameWithRLOIsRejected` above:
        // `ConnectValidation.validateDisplayName` runs first in
        // `OneScanDeposit.init` and screens the twelve itself.
        #expect(throws: ConnectError.invalidDisplayName) {
            _ = try OneScanDeposit(
                responderDisplayName: "Bob\u{202E}",
                sessionId: "8f14e45f-ceea-467e-b0e0-000000000001",
                qrPayloadHash: String(repeating: "a", count: 64),
                responderDID: bob.did,
                responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation,
                keyConfirmation: validKeyConfirmation(),
                responderPQSigningPublicKey: bob.pqSigningPublicKey, responderKEMPublicKey: bob.kemPublicKey
            )
        }
    }

    @Test("OneScanDeposit rejects a wrong-length qrPayloadHash")
    func depositRejectsWrongLengthHash() throws {
        let bob = try bobIdentity()
        #expect(throws: ConnectError.invalidQrPayloadHash) {
            _ = try OneScanDeposit(
                responderDisplayName: "Bob",
                sessionId: "s",
                qrPayloadHash: "not-a-hash",
                responderDID: bob.did,
                responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation,
                keyConfirmation: validKeyConfirmation(),
                responderPQSigningPublicKey: bob.pqSigningPublicKey, responderKEMPublicKey: bob.kemPublicKey
            )
        }
    }

    @Test("OneScanDeposit rejects a wrong-length key confirmation")
    func depositRejectsWrongLengthTag() throws {
        let bob = try bobIdentity()
        #expect(throws: ConnectError.invalidKeyConfirmation(31)) {
            _ = try OneScanDeposit(
                responderDisplayName: "Bob",
                sessionId: "s",
                qrPayloadHash: String(repeating: "a", count: 64),
                responderDID: bob.did,
                responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation,
                keyConfirmation: Data(repeating: 0, count: 31),
                responderPQSigningPublicKey: bob.pqSigningPublicKey, responderKEMPublicKey: bob.kemPublicKey
            )
        }
    }

    @Test("missing key_confirmation fails at decode, before any verification could run")
    func depositMissingKeyConfirmationFailsAtDecode() throws {
        let bob = try bobIdentity()
        let json = """
        {"qr_payload_hash":"\(String(repeating: "a", count: 64))",\
        "responder_agreement_public_key":"\(bob.agreement.publicKey.rawRepresentation.base64EncodedString())",\
        "responder_did":"\(bob.did)","responder_display_name":"Bob","session_id":"s"}
        """
        #expect(throws: DecodingError.self) {
            _ = try DaywardWireCoding.decoder().decode(OneScanDeposit.self, from: Data(json.utf8))
        }
    }

    @Test("valid OneScanConfirm constructs and round-trips")
    func validConfirm() throws {
        let confirm = try OneScanConfirm(
            sessionId: "8f14e45f-ceea-467e-b0e0-000000000001",
            depositHash: String(repeating: "b", count: 64),
            keyConfirmation: validKeyConfirmation(),
            kemCiphertext: PQFixture.kemCiphertext
        )
        let bytes = try DaywardWireCoding.encoder().encode(confirm)
        let decoded = try DaywardWireCoding.decoder().decode(OneScanConfirm.self, from: bytes)
        #expect(decoded == confirm)
    }

    @Test("OneScanConfirm rejects a wrong-length depositHash")
    func confirmRejectsWrongLengthHash() {
        #expect(throws: ConnectError.invalidDepositHash) {
            _ = try OneScanConfirm(sessionId: "s", depositHash: "short", keyConfirmation: validKeyConfirmation(), kemCiphertext: PQFixture.kemCiphertext)
        }
    }
}

// MARK: - Key confirmation over the two one-scan legs

@Suite("ConnectConfirmationLeg.oneScanDeposit / .oneScanClaim")
struct OneScanKeyConfirmationTests {
    @Test("labels are pairwise distinct in both content and length from every other leg")
    func labelsAreDistinct() {
        let labels: [String] = [
            ConnectConfirmationLeg.accept.label,
            ConnectConfirmationLeg.ack.label,
            ConnectConfirmationLeg.oneScanDeposit.label,
            ConnectConfirmationLeg.oneScanClaim.label
        ]
        #expect(Set(labels).count == labels.count, "labels must be pairwise distinct")
        #expect(Set(labels.map(\.count)).count == labels.count, "lengths must also be pairwise distinct")
    }

    // MARK: - .checkCode

    @Test("all six leg labels — including .checkCode and .oneScanDecline — are pairwise distinct in CONTENT; .checkCode shares .accept's byte length by design (see .checkCode's own doc), so length is checked separately below")
    func checkCodeLabelIsContentDistinctFromEveryOtherLeg() {
        let labels: [String] = [
            ConnectConfirmationLeg.accept.label,
            ConnectConfirmationLeg.ack.label,
            ConnectConfirmationLeg.oneScanDeposit.label,
            ConnectConfirmationLeg.oneScanClaim.label,
            ConnectConfirmationLeg.checkCode.label,
            ConnectConfirmationLeg.oneScanDecline.label
        ]
        #expect(Set(labels).count == labels.count, "all six labels must be pairwise distinct in content")
        #expect(ConnectConfirmationLeg.checkCode.label == "rdv-checkcode-v1")
        #expect(
            ConnectConfirmationLeg.checkCode.label.utf8.count == ConnectConfirmationLeg.accept.label.utf8.count,
            "documents the ONE known length collision (both 16 bytes) — content distinctness above is what actually matters"
        )
    }

    @Test("a .checkCode tag does not verify as a .accept tag, or vice versa, despite sharing the same label byte-length — reflection is closed by content, not merely length")
    func checkCodeTagDoesNotVerifyAsAcceptTagDespiteLengthCollision() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let qrHash = OneScanHashing.sha256Hex(Data("qr-bytes".utf8))

        let checkCodeTranscript = try ConnectConfirmationTranscript(
            leg: .checkCode, sessionId: "s1", bindingHash: qrHash,
            initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
            responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
        )
        let checkCodeTag = try ConnectKeyConfirmation.tag(
            for: checkCodeTranscript, myAgreementPrivateKey: bob.agreement,
            peerAgreementPublicKey: alice.agreement.publicKey.rawRepresentation
        )

        // An .accept transcript built over the SAME sessionId/bindingHash/
        // DIDs/keys — the closest an .accept transcript can get to
        // colliding with the .checkCode one above.
        let acceptTranscript = try ConnectConfirmationTranscript(
            leg: .accept, sessionId: "s1", bindingHash: qrHash,
            initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
            responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
        )
        // Both legs are X25519-keyed (rdv-kc-v1), under the SAME key: only
        // the label content separates them.
        let checkCodeAsAccept = try ConnectKeyConfirmation.verify(
            checkCodeTag, for: acceptTranscript, myAgreementPrivateKey: alice.agreement,
            peerAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
        )
        #expect(!checkCodeAsAccept)
        let acceptTag = try ConnectKeyConfirmation.tag(
            for: acceptTranscript, myAgreementPrivateKey: bob.agreement,
            peerAgreementPublicKey: alice.agreement.publicKey.rawRepresentation
        )
        let acceptAsCheckCode = try ConnectKeyConfirmation.verify(
            acceptTag, for: checkCodeTranscript, myAgreementPrivateKey: alice.agreement,
            peerAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
        )
        #expect(!acceptAsCheckCode)
    }

    @Test("a genuine deposit tag verifies under .oneScanDeposit")
    func genuineDepositTagVerifies() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let qrHash = OneScanHashing.sha256Hex(Data("qr-bytes".utf8))

        let transcript = try ConnectConfirmationTranscript(
            leg: .oneScanDeposit,
            sessionId: "s1",
            bindingHash: qrHash,
            initiatorDID: alice.did,
            initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
            responderDID: bob.did,
            responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
        )
        let tag = try ConnectKeyConfirmation.tag(
            for: transcript, myAgreementPrivateKey: bob.agreement,
            peerAgreementPublicKey: alice.agreement.publicKey.rawRepresentation
        )
        let verified = try ConnectKeyConfirmation.verify(
            tag, for: transcript, myAgreementPrivateKey: alice.agreement,
            peerAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
        )
        #expect(verified)
    }

    @Test("a deposit tag does not verify as a claim tag, or vice versa — reflection between the two one-scan legs is closed")
    func depositTagDoesNotVerifyAsClaimTag() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let qrHash = OneScanHashing.sha256Hex(Data("qr-bytes".utf8))

        let depositTranscript = try ConnectConfirmationTranscript(
            leg: .oneScanDeposit, sessionId: "s1", bindingHash: qrHash,
            initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
            responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
        )
        let depositTag = try ConnectKeyConfirmation.tag(
            for: depositTranscript, myAgreementPrivateKey: bob.agreement,
            peerAgreementPublicKey: alice.agreement.publicKey.rawRepresentation
        )

        let depositHash = String(repeating: "d", count: 64)
        let claimTranscript = try ConnectConfirmationTranscript(
            leg: .oneScanClaim, sessionId: "s1", bindingHash: depositHash,
            initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
            responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
        )
        // 0.7: the claim leg is keyed from the PairSecret, so the X25519
        // key path refuses it outright, and under the pair's real secret the
        // reflected deposit tag still does not verify.
        #expect(throws: ConnectKeyConfirmationError.legRequiresPairSecret) {
            _ = try ConnectKeyConfirmation.verify(
                depositTag, for: claimTranscript, myAgreementPrivateKey: alice.agreement,
                peerAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
            )
        }
        let pairSecret = try PairFixture.pairSecret(initiator: alice, responder: bob)
        let stillVerifies = try ConnectKeyConfirmation.verify(depositTag, for: claimTranscript, pairSecret: pairSecret)
        #expect(!stillVerifies)
    }

    @Test("a three-leg .accept tag does not verify as a .oneScanDeposit tag — reflection across the two flows is closed")
    func acceptTagDoesNotVerifyAsOneScanDepositTag() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let requestHash = String(repeating: "1", count: 64)

        let acceptTranscript = try ConnectConfirmationTranscript(
            leg: .accept, sessionId: "s1", bindingHash: requestHash,
            initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
            responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
        )
        let acceptTag = try ConnectKeyConfirmation.tag(
            for: acceptTranscript, myAgreementPrivateKey: bob.agreement,
            peerAgreementPublicKey: alice.agreement.publicKey.rawRepresentation
        )

        let qrHash = String(repeating: "2", count: 64)
        let depositTranscript = try ConnectConfirmationTranscript(
            leg: .oneScanDeposit, sessionId: "s1", bindingHash: qrHash,
            initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
            responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
        )
        let stillVerifies = try ConnectKeyConfirmation.verify(
            acceptTag, for: depositTranscript, myAgreementPrivateKey: alice.agreement,
            peerAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
        )
        #expect(!stillVerifies)
        #expect(throws: ConnectKeyConfirmationError.legRequiresAgreementKeys) {
            _ = try ConnectKeyConfirmation.verify(acceptTag, for: depositTranscript, pairSecret: PairFixture.fixed)
        }
    }

    @Test("substituting the peer's agreement key (unknown key share) makes verification fail")
    func substitutedAgreementKeyFailsVerification() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let mallory = try malloryIdentity()
        let qrHash = OneScanHashing.sha256Hex(Data("qr-bytes".utf8))

        // Bob computes his own tag honestly, against Alice's REAL key.
        let honestTranscript = try ConnectConfirmationTranscript(
            leg: .oneScanDeposit, sessionId: "s1", bindingHash: qrHash,
            initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
            responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
        )
        let bobTag = try ConnectKeyConfirmation.tag(
            for: honestTranscript, myAgreementPrivateKey: bob.agreement,
            peerAgreementPublicKey: alice.agreement.publicKey.rawRepresentation
        )

        // Alice verifies against MALLORY's key instead of Bob's real one
        // (simulating a substituted/relayed agreement key) — must fail.
        let tamperedTranscript = try ConnectConfirmationTranscript(
            leg: .oneScanDeposit, sessionId: "s1", bindingHash: qrHash,
            initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
            responderDID: bob.did, responderAgreementPublicKey: mallory.agreement.publicKey.rawRepresentation
        )
        let verifiedAgainstWrongKey = try ConnectKeyConfirmation.verify(
            bobTag, for: tamperedTranscript, myAgreementPrivateKey: alice.agreement,
            peerAgreementPublicKey: mallory.agreement.publicKey.rawRepresentation
        )
        #expect(!verifiedAgainstWrongKey)
    }
}

// MARK: - OneScanCheckCode

@Suite("OneScanCheckCode")
struct OneScanCheckCodeTests {
    @Test("render() reduces a known 32-byte pattern mod 1_000_000 and zero-pads to 6 digits")
    func renderKnownPatterns() {
        #expect(OneScanCheckCode.render(Data(repeating: 0x00, count: 32)) == "000000")
        // (2^256 - 1) % 1_000_000, computed independently in Python.
        #expect(OneScanCheckCode.render(Data(repeating: 0xFF, count: 32)) == "639935")
    }

    @Test("render() always produces exactly 6 ASCII decimal digits, even for a tiny remainder")
    func renderAlwaysSixDigits() {
        // 32 zero bytes except the last, which forces a small remainder.
        var bytes = [UInt8](repeating: 0, count: 32)
        bytes[31] = 7
        let code = OneScanCheckCode.render(Data(bytes))
        #expect(code == "000007")
        #expect(code.count == 6)
    }

    @Test("compute() is DETERMINISTIC — the same inputs always produce the same code")
    func computeIsDeterministic() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let qrHash = OneScanHashing.sha256Hex(Data("qr-bytes".utf8))

        func computeOnce() throws -> String {
            try OneScanCheckCode.compute(
                sessionId: "s1", qrPayloadHash: qrHash,
                initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
                responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation,
                myAgreementPrivateKey: bob.agreement, peerAgreementPublicKey: alice.agreement.publicKey.rawRepresentation
            )
        }
        #expect(try computeOnce() == (try computeOnce()))
    }

    @Test("compute() is SYMMETRIC — both sides derive the IDENTICAL CheckCode from their own keys plus the peer's")
    func computeIsSymmetricBetweenBothSides() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let qrHash = OneScanHashing.sha256Hex(Data("qr-bytes".utf8))

        // Alice plays the initiator role (she showed the QR); Bob plays
        // the responder role (he scanned it) — same role-slot rule as
        // every other leg.
        let aliceSide = try OneScanCheckCode.compute(
            sessionId: "s1", qrPayloadHash: qrHash,
            initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
            responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation,
            myAgreementPrivateKey: alice.agreement, peerAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
        )
        let bobSide = try OneScanCheckCode.compute(
            sessionId: "s1", qrPayloadHash: qrHash,
            initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
            responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation,
            myAgreementPrivateKey: bob.agreement, peerAgreementPublicKey: alice.agreement.publicKey.rawRepresentation
        )
        #expect(aliceSide == bobSide, "both devices must render the SAME six digits for a human to compare")
    }

    @Test("a different qrPayloadHash (a different QR entirely) produces a different CheckCode")
    func differentQrPayloadHashProducesDifferentCode() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let hashA = OneScanHashing.sha256Hex(Data("qr-a".utf8))
        let hashB = OneScanHashing.sha256Hex(Data("qr-b".utf8))

        func code(_ hash: String) throws -> String {
            try OneScanCheckCode.compute(
                sessionId: "s1", qrPayloadHash: hash,
                initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
                responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation,
                myAgreementPrivateKey: bob.agreement, peerAgreementPublicKey: alice.agreement.publicKey.rawRepresentation
            )
        }
        // Not a mathematical guarantee for arbitrary inputs, but a
        // collision here would indicate the transcript isn't actually
        // binding `qrPayloadHash` — worth catching if it ever regresses.
        #expect(try code(hashA) != code(hashB))
    }

    @Test("substituting the peer's agreement key changes the CheckCode — a Specter-style attacker who deposits a different key cannot reproduce the victim's code")
    func substitutedPeerKeyProducesDifferentCode() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let mallory = try malloryIdentity()
        let qrHash = OneScanHashing.sha256Hex(Data("qr-bytes".utf8))

        let honestCode = try OneScanCheckCode.compute(
            sessionId: "s1", qrPayloadHash: qrHash,
            initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
            responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation,
            myAgreementPrivateKey: alice.agreement, peerAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
        )
        let malloryCode = try OneScanCheckCode.compute(
            sessionId: "s1", qrPayloadHash: qrHash,
            initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
            responderDID: mallory.did, responderAgreementPublicKey: mallory.agreement.publicKey.rawRepresentation,
            myAgreementPrivateKey: alice.agreement, peerAgreementPublicKey: mallory.agreement.publicKey.rawRepresentation
        )
        #expect(honestCode != malloryCode)
    }
}

// MARK: - Full end-to-end simulation (no network, no app state machine)

@Suite("One-scan pairing — full crypto chain, in-process simulation")
struct OneScanEndToEndTests {
    /// Alice mints an invite; Bob scans it, seals+signs a deposit via
    /// `OneScanFirstContactMessage.seal` (the bootstrapping wrapper —
    /// Alice does not know Bob's agreement key before this message);
    /// Alice opens+verifies it via `.open`, then seals+signs a confirm
    /// the ORDINARY way (`Envelope.seal`/`SignedEnvelope.sign` — Bob has
    /// known Alice's full identity since the QR scan, so the confirm
    /// direction needs no wrapper); Bob opens+verifies the confirm. Every
    /// step uses ONLY this package's own primitives, proving the whole
    /// chain composes, independent of any relay or application-layer store.
    @Test("happy path: mint, scan, deposit, confirm, both sides verify")
    func happyPath() throws {
        let sessionId = "8f14e45f-ceea-467e-b0e0-000000000001"
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let cap = try fixedCapability(byte: 0x42)
        let mid = OneScanMailbox.derive(capability: cap)

        // --- A mints, "shows" the QR ---
        let invite = try makeInvite(displayName: "Alice's iPhone", capability: cap, identity: alice, sessionId: sessionId)
        let qrText = try OneScanQRCode.encode(invite)

        // --- B scans ---
        let scanned = try OneScanQRCode.decode(qrText)
        #expect(scanned.invite.mailboxId == mid)
        let qrHash = OneScanHashing.sha256Hex(scanned.canonicalBytes)

        // --- B confirms locally, THEN builds+seals+signs the deposit ---
        let depositTranscript = try ConnectConfirmationTranscript(
            leg: .oneScanDeposit, sessionId: sessionId, bindingHash: qrHash,
            initiatorDID: scanned.invite.initiatorDID,
            initiatorAgreementPublicKey: scanned.invite.initiatorAgreementPublicKey,
            responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
        )
        let depositTag = try ConnectKeyConfirmation.tag(
            for: depositTranscript, myAgreementPrivateKey: bob.agreement,
            peerAgreementPublicKey: scanned.invite.initiatorAgreementPublicKey
        )
        let deposit = try OneScanDeposit(
            responderDisplayName: "Bob's iPad", sessionId: sessionId, qrPayloadHash: qrHash,
            responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation,
            keyConfirmation: depositTag,
            responderPQSigningPublicKey: bob.pqSigningPublicKey, responderKEMPublicKey: bob.kemPublicKey
        )
        // B knows only A's DID and X25519 key (the QR carries no PQ key, so
        // the QR does not grow): the deposit is sealed to exactly those.
        let depositMessage = try OneScanFirstContactMessage.seal(
            plaintext: try DaywardWireCoding.encoder().encode(deposit),
            from: bob, toDID: scanned.invite.initiatorDID,
            recipientAgreementKey: try Curve25519.KeyAgreement.PublicKey(rawRepresentation: scanned.invite.initiatorAgreementPublicKey),
            pairId: mid
        )
        let depositWireBytes = try DaywardWireCoding.encoder().encode(depositMessage)

        // --- A "polls" (receives depositWireBytes over the mailbox), opens, and verifies the deposit ---
        let receivedDepositMessage = try DaywardWireCoding.decoder().decode(OneScanFirstContactMessage.self, from: depositWireBytes)
        let (openedDepositPlaintext, depositSenderDID, depositSenderAgreementKey, depositSenderPQKey) = try receivedDepositMessage.openFirstContact(
            with: alice.agreement, pairId: mid, expectedRecipientDID: alice.did
        )
        #expect(depositSenderDID == bob.did)
        #expect(depositSenderAgreementKey == bob.agreement.publicKey.rawRepresentation)
        #expect(depositSenderPQKey == bob.pqSigningPublicKey)
        let openedDeposit = try DaywardWireCoding.decoder().decode(OneScanDeposit.self, from: openedDepositPlaintext)
        #expect(openedDeposit == deposit)
        #expect(openedDeposit.qrPayloadHash == qrHash, "A's stored qrPayloadHash must match what B echoed")
        // The outer plaintext bootstrapping keys and the inner signed keys must
        // agree.
        #expect(depositSenderAgreementKey == openedDeposit.responderAgreementPublicKey)
        #expect(depositSenderPQKey == openedDeposit.responderPQSigningPublicKey)

        let aliceSideDepositTranscript = try ConnectConfirmationTranscript(
            leg: .oneScanDeposit, sessionId: sessionId, bindingHash: openedDeposit.qrPayloadHash,
            initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
            responderDID: openedDeposit.responderDID, responderAgreementPublicKey: openedDeposit.responderAgreementPublicKey
        )
        let depositTagVerifies = try ConnectKeyConfirmation.verify(
            openedDeposit.keyConfirmation, for: aliceSideDepositTranscript,
            myAgreementPrivateKey: alice.agreement, peerAgreementPublicKey: openedDeposit.responderAgreementPublicKey
        )
        #expect(depositTagVerifies)

        // --- A confirms locally (human tap already happened): encapsulates to
        // B's X-Wing key, derives the PairSecret, keys the claim tag from it ---
        let aliceParties = try PairSecretParties(
            initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
            initiatorPQSigningPublicKey: alice.pqSigningPublicKey,
            responderDID: openedDeposit.responderDID, responderAgreementPublicKey: openedDeposit.responderAgreementPublicKey,
            responderPQSigningPublicKey: openedDeposit.responderPQSigningPublicKey,
            responderKEMPublicKey: openedDeposit.responderKEMPublicKey
        )
        let (alicePairSecret, kemCiphertext) = try PairSecret.encapsulate(for: aliceParties, myAgreementKey: alice.agreement)
        #expect(kemCiphertext.count == PostQuantumSizes.kemCiphertext)
        let depositHash = receivedDepositMessage.depositBindingHash()
        let claimTranscript = try ConnectConfirmationTranscript(
            leg: .oneScanClaim, sessionId: sessionId, bindingHash: depositHash,
            initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
            responderDID: openedDeposit.responderDID, responderAgreementPublicKey: openedDeposit.responderAgreementPublicKey
        )
        let claimTag = try ConnectKeyConfirmation.tag(for: claimTranscript, pairSecret: alicePairSecret)
        let confirm = try OneScanConfirm(sessionId: sessionId, depositHash: depositHash, keyConfirmation: claimTag, kemCiphertext: kemCiphertext)
        // The confirm rides the same first-contact wrapper: B learns A's
        // ML-DSA-65 key from it (the QR never carried one).
        let confirmMessage = try OneScanFirstContactMessage.seal(
            plaintext: try DaywardWireCoding.encoder().encode(confirm),
            from: alice, to: bob.publicIdentity, pairId: mid
        )
        let confirmWireBytes = try DaywardWireCoding.encoder().encode(confirmMessage)

        // --- B "polls", opens, verifies the confirm, decapsulates ---
        let receivedConfirm = try DaywardWireCoding.decoder().decode(OneScanFirstContactMessage.self, from: confirmWireBytes)
        // The scanner's first message from the shower: the ML-DSA key must
        // match the commitment the scanned QR carried, and the agreement key
        // the QR's — only then is the key pinned.
        let openedConfirmResult = try receivedConfirm.openFirstContact(
            with: bob.agreement, pairId: mid, expectedRecipientDID: bob.did,
            senderAgreementPublicKey: scanned.invite.initiatorAgreementPublicKey,
            senderPQSigningKeyCommitment: scanned.invite.initiatorPQSigningKeyCommitment
        )
        #expect(openedConfirmResult.senderDID == scanned.invite.initiatorDID)
        let openedConfirm = try DaywardWireCoding.decoder().decode(OneScanConfirm.self, from: openedConfirmResult.plaintext)
        #expect(openedConfirm == confirm)
        #expect(openedConfirm.depositHash == depositMessage.depositBindingHash())

        let bobParties = try PairSecretParties(
            initiatorDID: scanned.invite.initiatorDID,
            initiatorAgreementPublicKey: scanned.invite.initiatorAgreementPublicKey,
            initiatorPQSigningPublicKey: openedConfirmResult.senderPQSigningPublicKey,
            responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation,
            responderPQSigningPublicKey: bob.pqSigningPublicKey, responderKEMPublicKey: bob.kemPublicKey
        )
        let bobPairSecret = try PairSecret.decapsulate(openedConfirm.kemCiphertext, for: bobParties, myIdentity: bob)
        #expect(bobPairSecret == alicePairSecret, "both sides hold the same hybrid pair secret")

        let bobSideClaimTranscript = try ConnectConfirmationTranscript(
            leg: .oneScanClaim, sessionId: sessionId, bindingHash: openedConfirm.depositHash,
            initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
            responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
        )
        let confirmTagVerifies = try ConnectKeyConfirmation.verify(
            openedConfirm.keyConfirmation, for: bobSideClaimTranscript, pairSecret: bobPairSecret
        )
        #expect(confirmTagVerifies, "both sides now hold a mutually key-confirmed pair — this is the whole point")

        let pairId = PairID.derive(alice.did, bob.did)
        let aliceMailbox = try MailboxAddress.derive(pairSecret: alicePairSecret, pairId: pairId)
        let bobMailbox = try MailboxAddress.derive(pairSecret: bobPairSecret, pairId: pairId)
        #expect(aliceMailbox == bobMailbox)

        // Both sides independently derive the SAME permanent pairId for the ongoing relationship.
        #expect(PairID.derive(alice.did, bob.did) == PairID.derive(bob.did, alice.did))
    }

    @Test("a tampered sealed deposit fails to open")
    func tamperedSealedDepositFailsToOpen() throws {
        let sessionId = "8f14e45f-ceea-467e-b0e0-000000000001"
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let cap = try fixedCapability(byte: 0x99)
        let mid = OneScanMailbox.derive(capability: cap)
        let invite = try makeInvite(capability: cap, identity: alice, sessionId: sessionId)
        let scanned = try OneScanQRCode.decode(try OneScanQRCode.encode(invite))
        let qrHash = OneScanHashing.sha256Hex(scanned.canonicalBytes)

        let transcript = try ConnectConfirmationTranscript(
            leg: .oneScanDeposit, sessionId: sessionId, bindingHash: qrHash,
            initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
            responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
        )
        let tag = try ConnectKeyConfirmation.tag(
            for: transcript, myAgreementPrivateKey: bob.agreement,
            peerAgreementPublicKey: alice.agreement.publicKey.rawRepresentation
        )
        let deposit = try OneScanDeposit(
            responderDisplayName: "Bob", sessionId: sessionId, qrPayloadHash: qrHash,
            responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation,
            keyConfirmation: tag,
            responderPQSigningPublicKey: bob.pqSigningPublicKey, responderKEMPublicKey: bob.kemPublicKey
        )
        let alicePublicIdentity = alice.publicIdentity
        let depositMessage = try OneScanFirstContactMessage.seal(
            plaintext: try DaywardWireCoding.encoder().encode(deposit), from: bob, to: alicePublicIdentity, pairId: mid
        )
        // Flip one bit of the embedded ciphertext — the ChaCha20-Poly1305
        // tag must fail to authenticate.
        let sealed = try depositMessage.envelope.verifyAndExtract(with: bob.publicIdentity.verifier)
        var tamperedBytes = [UInt8](sealed.sealed)
        tamperedBytes[tamperedBytes.count / 2] ^= 0x01
        let tamperedSealed = try SealedEnvelope(
            sealed: Data(tamperedBytes), senderDID: sealed.senderDID, recipientDID: sealed.recipientDID, pairId: sealed.pairId
        )
        let tamperedSigned = try SignedEnvelope.sign(tamperedSealed, with: bob.signer)
        let tamperedMessage = try OneScanFirstContactMessage(
            senderAgreementPublicKey: depositMessage.senderAgreementPublicKey,
            senderPQSigningPublicKey: depositMessage.senderPQSigningPublicKey, envelope: tamperedSigned
        )

        #expect(throws: (any Error).self) {
            _ = try tamperedMessage.openFirstContact(with: alice.agreement, pairId: mid, expectedRecipientDID: alice.did)
        }
    }

    @Test("an unrelated substituted outer sender-agreement key fails to decrypt")
    func substitutedOuterAgreementKeyFailsToDecrypt() throws {
        let sessionId = "8f14e45f-ceea-467e-b0e0-000000000001"
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let mallory = try malloryIdentity()
        let cap = try fixedCapability(byte: 0xAB)
        let mid = OneScanMailbox.derive(capability: cap)
        let invite = try makeInvite(capability: cap, identity: alice, sessionId: sessionId)
        let scanned = try OneScanQRCode.decode(try OneScanQRCode.encode(invite))
        let qrHash = OneScanHashing.sha256Hex(scanned.canonicalBytes)

        let deposit = try OneScanDeposit(
            responderDisplayName: "Bob", sessionId: sessionId, qrPayloadHash: qrHash,
            responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation,
            keyConfirmation: Data(repeating: 0x5A, count: ConnectKeyConfirmation.tagByteCount),
            responderPQSigningPublicKey: bob.pqSigningPublicKey, responderKEMPublicKey: bob.kemPublicKey
        )
        let alicePublicIdentity = alice.publicIdentity
        let honest = try OneScanFirstContactMessage.seal(
            plaintext: try DaywardWireCoding.encoder().encode(deposit), from: bob, to: alicePublicIdentity, pairId: mid
        )
        // Swap the OUTER plaintext key for Mallory's — the envelope's JWS
        // (and therefore its senderDID binding) is untouched, but the
        // ECDH derivation A performs uses the wrong key entirely.
        let tampered = try OneScanFirstContactMessage(
            senderAgreementPublicKey: mallory.agreement.publicKey.rawRepresentation,
            senderPQSigningPublicKey: honest.senderPQSigningPublicKey, envelope: honest.envelope
        )

        #expect(throws: (any Error).self) {
            _ = try tampered.openFirstContact(with: alice.agreement, pairId: mid, expectedRecipientDID: alice.did)
        }
    }

    @Test("open's cross-check rejects an inner/outer agreement-key mismatch even when both keys individually decrypt something")
    func crossCheckCatchesInnerOuterMismatch() throws {
        // `crossCheckAgreementKey` is compared AFTER decryption succeeds. The
        // AEAD does not authenticate the outer key's bytes
        // (`FirstContactOuterKeyTests`), so this check, or `openDeposit`, is
        // what refuses an inner/outer mismatch. This test feeds a deliberately
        // wrong `crossCheckAgreementKey`.
        let sessionId = "8f14e45f-ceea-467e-b0e0-000000000001"
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let mallory = try malloryIdentity()
        let cap = try fixedCapability(byte: 0xCD)
        let mid = OneScanMailbox.derive(capability: cap)
        let invite = try makeInvite(capability: cap, identity: alice, sessionId: sessionId)
        let scanned = try OneScanQRCode.decode(try OneScanQRCode.encode(invite))
        let qrHash = OneScanHashing.sha256Hex(scanned.canonicalBytes)

        let deposit = try OneScanDeposit(
            responderDisplayName: "Bob", sessionId: sessionId, qrPayloadHash: qrHash,
            responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation,
            keyConfirmation: Data(repeating: 0x5A, count: ConnectKeyConfirmation.tagByteCount),
            responderPQSigningPublicKey: bob.pqSigningPublicKey, responderKEMPublicKey: bob.kemPublicKey
        )
        let alicePublicIdentity = alice.publicIdentity
        let honest = try OneScanFirstContactMessage.seal(
            plaintext: try DaywardWireCoding.encoder().encode(deposit), from: bob, to: alicePublicIdentity, pairId: mid
        )

        #expect(throws: OneScanFirstContactError.senderAgreementKeyMismatch) {
            _ = try honest.openFirstContact(
                with: alice.agreement, pairId: mid, expectedRecipientDID: alice.did,
                crossCheckAgreementKey: mallory.agreement.publicKey.rawRepresentation
            )
        }
    }

    @Test("an expired invite is rejected by B before any deposit work begins")
    func expiredInviteRejected() throws {
        let alice = try aliceIdentity()
        let cap = try fixedCapability(byte: 0x33)
        let expiry = fixedNow().addingTimeInterval(60)
        let invite = try makeInvite(capability: cap, identity: alice, expiresAt: expiry)
        let scanned = try OneScanQRCode.decode(try OneScanQRCode.encode(invite))

        let scanTime = expiry.addingTimeInterval(1)
        #expect(throws: OneScanInviteFreshnessError.expired(age: 1)) {
            try OneScanInviteFreshness.validate(expiresAt: scanned.invite.expiresAt, now: scanTime)
        }
    }
}

// MARK: - The deposit binding hash

@Suite("the deposit binding hash")
struct OneScanDepositBindingHashTests {

    @Test("the hash covers the SIGNED envelope.jws, so re-encoding the unsigned wrapper cannot fork it")
    func hashSurvivesWrapperReserialization() throws {
        let bob = try bobIdentity()
        let jws = "aGVhZGVy.cGF5bG9hZA.c2lnbmF0dXJl"
        let message = try OneScanFirstContactMessage(
            senderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation,
            senderPQSigningPublicKey: bob.pqSigningPublicKey,
            envelope: try SignedEnvelope(jws: jws)
        )
        let canonical = try DaywardWireCoding.encoder().encode(message)
        // What an intermediary that parses and re-emits JSON produces:
        // same content, different bytes.
        let reserialized = Data("""
            { "envelope" : { "jws" : "\(jws)" } ,
              "sender_agreement_public_key" : "\(bob.agreement.publicKey.rawRepresentation.base64EncodedString())" ,
              "sender_pq_signing_public_key" : "\(bob.pqSigningPublicKey.base64EncodedString())" }
            """.utf8)
        #expect(canonical != reserialized, "the fixture must actually differ, or this test proves nothing")

        let decoder = DaywardWireCoding.decoder()
        let fromCanonical = try decoder.decode(OneScanFirstContactMessage.self, from: canonical)
        let fromReserialized = try decoder.decode(OneScanFirstContactMessage.self, from: reserialized)
        #expect(fromCanonical.depositBindingHash() == fromReserialized.depositBindingHash())
        #expect(fromCanonical.depositBindingHash() == OneScanHashing.sha256Hex(Data(jws.utf8)))
        // Never the digest of the unsigned wrapper, which a relay can re-encode.
        #expect(fromCanonical.depositBindingHash() != OneScanHashing.sha256Hex(canonical))
    }

    // MARK: - Signature segment spelling

    /// A separate test from the one above, because
    /// `deposit_hash_survives_wrapper_reserialization` passes with a lenient
    /// decoder too: it only ever varies the UNSIGNED JSON wrapper, and the malleability
    /// lives in the compact JWS STRING inside it.
    ///
    /// A 64-byte Ed25519 signature occupies 86 base64url characters; the
    /// last one carries 2 significant bits and 4 that must be zero. The
    /// signature segment is not part of the signing input, so under a
    /// lenient decoder all sixteen spellings of that final character verify
    /// identically — and produce sixteen different `depositBindingHash()`
    /// values. A relay rewriting one character would fork the hash between
    /// the two devices with nothing failing anywhere: the shower locks and
    /// activates on `H'`, the scanner never recognises a receipt or a
    /// confirm naming anything but its own `H`, and the result is a durable
    /// one-sided pair in which every cryptographic check passed.
    ///
    /// The property asserted is REFUSAL, not agreement: a hash the two
    /// sides merely happened to compute the same way would still be
    /// malleable. Exactly one spelling — the canonical one the sender
    /// emitted — may open at all.
    @Test("a non-canonical spelling of the signature segment is REFUSED, so it can never fork the deposit hash")
    func nonCanonicalSignatureSpellingIsRefusedRatherThanForkingTheDepositHash() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let cap = try fixedCapability(byte: 0x4C)
        let mid = OneScanMailbox.derive(capability: cap)
        let alicePublic = alice.publicIdentity

        let honest = try OneScanFirstContactMessage.seal(
            plaintext: Data(#"{"hello":"deposit"}"#.utf8), from: bob, to: alicePublic, pairId: mid
        )
        // Sanity: the honest message opens, and its hash is the digest of
        // the compact string. Both halves of the attack need this to hold.
        _ = try honest.openFirstContact(with: alice.agreement, pairId: mid, expectedRecipientDID: alice.did)
        let honestHash = honest.depositBindingHash()

        let segments = honest.envelope.jws.split(separator: ".", omittingEmptySubsequences: false)
        #expect(segments.count == 3)
        let signature = String(segments[2])
        #expect(signature.count == 4498, "a composite ML-DSA-65 + Ed25519 signature is 3373 bytes — 4498 base64url characters")

        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
        let finalCharacter = try #require(signature.last)
        let index = try #require(alphabet.firstIndex(of: finalCharacter))
        #expect(index % 16 == 0, "our own encoder must emit a CANONICAL final character (trailing bits zero)")

        // The sixteen characters that share this one's two significant
        // bits. Fifteen of them are the tamperings; the sixteenth IS the
        // original.
        var accepted = 0
        var distinctHashes = Set<String>()
        for offset in 0..<16 {
            let candidate = alphabet[(index & 0b11_0000) + offset]
            let tamperedJWS = signature.dropLast() + String(candidate)
            let tampered = try OneScanFirstContactMessage(
                senderAgreementPublicKey: honest.senderAgreementPublicKey,
                senderPQSigningPublicKey: honest.senderPQSigningPublicKey,
                envelope: try SignedEnvelope(jws: "\(segments[0]).\(segments[1]).\(tamperedJWS)")
            )
            distinctHashes.insert(tampered.depositBindingHash())
            do {
                _ = try tampered.openFirstContact(with: alice.agreement, pairId: mid, expectedRecipientDID: alice.did)
                accepted += 1
                #expect(
                    tampered.depositBindingHash() == honestHash,
                    "a spelling that OPENS must be the one the sender emitted — any other is a forked hash"
                )
            } catch {
                #expect(error as? JWSError == .malformedBase64, "expected a decoder refusal, got \(error)")
            }
        }
        #expect(accepted == 1, "exactly one spelling may verify")
        #expect(
            distinctHashes.count == 16,
            "the sixteen spellings really do produce sixteen digests — that is the fork, and refusal is what closes it"
        )
    }
}

// MARK: - base64url canonicality at the decoder

@Suite("Base64URL rejects non-canonical input")
struct Base64URLCanonicalityTests {

    /// `PROTOCOL.md` §5.4's MUST: re-encode and compare.
    @Test("trailing bits that are not zero are refused rather than silently ignored")
    func nonCanonicalTrailingBitsRefused() throws {
        // One byte -> two characters; the second carries 2 significant
        // bits and 4 that must be zero. `Data([0xFF])` is `_w`.
        #expect(Base64URL.encode(Data([0xFF])) == "_w")
        #expect(Base64URL.decode("_w") == Data([0xFF]))
        for suffix in "xyz012" {
            #expect(
                Base64URL.decode("_\(suffix)") == nil,
                "‘_\(suffix)’ decodes to the same byte under a permissive decoder — that is the malleability"
            )
        }
    }

    @Test("already-padded input is refused, which is §5.4's first MUST")
    func paddedInputRefused() {
        #expect(Base64URL.decode("_w==") == nil)
        #expect(Base64URL.decode("aGVsbG8=") == nil)
    }

    @Test("everything this package emits still round-trips")
    func canonicalRoundTripUnaffected() {
        for length in 0...96 {
            let data = Data((0..<length).map { UInt8(truncatingIfNeeded: $0 * 7 + 3) })
            #expect(Base64URL.decode(Base64URL.encode(data)) == data, "length \(length)")
        }
    }
}

@Suite("OneScanDecline")
struct OneScanDeclineTests {

    private func declineTag(alice: PairIdentity, bob: PairIdentity, depositHash: String) throws -> Data {
        let transcript = try ConnectConfirmationTranscript(
            leg: .oneScanDecline, sessionId: "s1", bindingHash: depositHash,
            initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
            responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
        )
        return try ConnectKeyConfirmation.tag(
            for: transcript, myAgreementPrivateKey: bob.agreement,
            peerAgreementPublicKey: alice.agreement.publicKey.rawRepresentation
        )
    }

    @Test("a decline's bytes cannot decode as a confirm, and a confirm's cannot decode as a decline")
    func declineAndConfirmAreDecodeDisjoint() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let depositHash = OneScanHashing.sha256Hex(Data("jws-bytes".utf8))
        let tag = try declineTag(alice: alice, bob: bob, depositHash: depositHash)

        let decline = try OneScanDecline(sessionId: "s1", declinedDepositHash: depositHash, keyConfirmation: tag)
        let confirm = try OneScanConfirm(sessionId: "s1", depositHash: depositHash, keyConfirmation: tag, kemCiphertext: PQFixture.kemCiphertext)
        let declineJSON = try DaywardWireCoding.encoder().encode(decline)
        let confirmJSON = try DaywardWireCoding.encoder().encode(confirm)
        let decoder = DaywardWireCoding.decoder()

        // THE POINT: a recipient decides what a sealed body IS by decoding
        // it, so "they said yes" must never be readable as "they said no".
        #expect(throws: (any Error).self) {
            _ = try decoder.decode(OneScanConfirm.self, from: declineJSON)
        }
        #expect(throws: (any Error).self) {
            _ = try decoder.decode(OneScanDecline.self, from: confirmJSON)
        }
    }

    @Test("a decline tag does not verify as the confirm tag for the same handshake — only the leg label separates yes from no")
    func declineTagDoesNotVerifyAsClaimTag() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let depositHash = OneScanHashing.sha256Hex(Data("jws-bytes".utf8))
        let tag = try declineTag(alice: alice, bob: bob, depositHash: depositHash)

        let claimTranscript = try ConnectConfirmationTranscript(
            leg: .oneScanClaim, sessionId: "s1", bindingHash: depositHash,
            initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
            responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
        )
        #expect(throws: ConnectKeyConfirmationError.legRequiresPairSecret) {
            _ = try ConnectKeyConfirmation.verify(
                tag, for: claimTranscript, myAgreementPrivateKey: bob.agreement,
                peerAgreementPublicKey: alice.agreement.publicKey.rawRepresentation
            )
        }
        let pairSecret = try PairFixture.pairSecret(initiator: alice, responder: bob)
        let verified = try ConnectKeyConfirmation.verify(tag, for: claimTranscript, pairSecret: pairSecret)
        #expect(!verified, "a decline replayed as a confirm would turn a refusal into an activation")
    }

    @Test("both roles derive the identical decline tag — the enclosing signature, not the tag, says who declined")
    func declineTagIsSymmetric() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let depositHash = OneScanHashing.sha256Hex(Data("jws-bytes".utf8))
        let transcript = try ConnectConfirmationTranscript(
            leg: .oneScanDecline, sessionId: "s1", bindingHash: depositHash,
            initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
            responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
        )
        let fromBob = try ConnectKeyConfirmation.tag(
            for: transcript, myAgreementPrivateKey: bob.agreement,
            peerAgreementPublicKey: alice.agreement.publicKey.rawRepresentation
        )
        let fromAlice = try ConnectKeyConfirmation.tag(
            for: transcript, myAgreementPrivateKey: alice.agreement,
            peerAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
        )
        #expect(fromBob == fromAlice)
    }

    @Test("a decline bound to a different deposit does not verify against the one being held")
    func declineIsBoundToItsDeposit() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let held = OneScanHashing.sha256Hex(Data("the-deposit-being-held".utf8))
        let other = OneScanHashing.sha256Hex(Data("some-other-deposit".utf8))
        let tag = try declineTag(alice: alice, bob: bob, depositHash: other)

        let heldTranscript = try ConnectConfirmationTranscript(
            leg: .oneScanDecline, sessionId: "s1", bindingHash: held,
            initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
            responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
        )
        let verified = try ConnectKeyConfirmation.verify(
            tag, for: heldTranscript, myAgreementPrivateKey: alice.agreement,
            peerAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
        )
        #expect(!verified)
    }
}

@Suite("Local bounds on peer-supplied values")
struct OneScanLocalBoundsTests {

    @Test("a QR claiming a deadline beyond this device's own TTL is clamped to local policy")
    func effectiveDeadlineClampsAnOverlongClaim() {
        let now = fixedNow()
        let greedy = now.addingTimeInterval(60 * 60 * 24 * 365)
        let clamped = OneScanInviteFreshness.effectiveDeadline(expiresAt: greedy, now: now, maxLifetime: 300)
        #expect(clamped == now.addingTimeInterval(300))
    }

    @Test("a QR claiming a shorter deadline than local policy is honored as-is")
    func effectiveDeadlineHonorsAShorterClaim() {
        let now = fixedNow()
        let modest = now.addingTimeInterval(30)
        let deadline = OneScanInviteFreshness.effectiveDeadline(expiresAt: modest, now: now, maxLifetime: 300)
        #expect(deadline == modest)
    }

    @Test("uppercase capability hex is rejected — one capability must have exactly one textual form")
    func uppercaseCapabilityHexIsRejected() throws {
        let capability = try fixedCapability(byte: 0xAB)
        let lower = capability.hexString
        #expect(lower == lower.lowercased())
        let decoder = DaywardWireCoding.decoder()
        let roundTripped = try decoder.decode(OneScanCapability.self, from: Data("\"\(lower)\"".utf8))
        #expect(roundTripped == capability)
        // The SAME 16 bytes written in uppercase would produce a different
        // QR payload and therefore a different qr_payload_hash — and so a
        // different six-digit CheckCode on the two phones.
        #expect(throws: (any Error).self) {
            _ = try decoder.decode(OneScanCapability.self, from: Data("\"\(lower.uppercased())\"".utf8))
        }
    }
}

/// Decodes a `did:key` string back to its raw 32 signing-key bytes, for
/// building a `Curve25519.Signing.PublicKey` from an `OneScanInvite
/// .initiatorDID` the way an application would.
private func hexOrDIDDecode(_ did: String) throws -> Data {
    try DIDKey.decode(did).rawRepresentation
}

/// A tiny deterministic `RandomNumberGenerator` for the ONE test above
/// that needs to prove `OneScanCapability.init(generator:)` is faithful to
/// whatever generator it is given, without touching the system CSPRNG —
/// mirrors this package's "no ambient entropy in a test unless the test's
/// own subject is randomness itself" posture.
private struct SeededGenerator: RandomNumberGenerator {
    private var state: UInt64
    init(seed: UInt64) { state = seed &+ 0x9E3779B97F4A7C15 }
    mutating func next() -> UInt64 {
        state ^= state << 13
        state ^= state >> 7
        state ^= state << 17
        return state
    }
}

// MARK: - OneScanLockReceipt
//
// The rule these pin is one of ORDERING: a scanner that renders its six
// digits before the shower has committed to any deposit hands an attacker
// who could withhold that deposit a target to grind responder identities
// against (~10^6 work, seconds). `OneScanLockReceipt`'s own doc carries the
// full attack. These tests cover the wire type and its leg; the ordering
// itself is the application layer's duty.

@Suite("OneScanLockReceipt")
struct OneScanLockReceiptTests {

    private func receiptTag(alice: PairIdentity, bob: PairIdentity, depositHash: String) throws -> Data {
        let transcript = try ConnectConfirmationTranscript(
            leg: .oneScanReceipt, sessionId: "s1", bindingHash: depositHash,
            initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
            responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
        )
        // A (the shower) is the ONLY side that emits this leg.
        return try ConnectKeyConfirmation.tag(
            for: transcript, myAgreementPrivateKey: alice.agreement,
            peerAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
        )
    }

    @Test("the seventh leg label is content-distinct from all six others, and keeps a distinct byte length too")
    func receiptLabelIsDistinct() {
        let labels: [String] = [
            ConnectConfirmationLeg.accept.label,
            ConnectConfirmationLeg.ack.label,
            ConnectConfirmationLeg.oneScanDeposit.label,
            ConnectConfirmationLeg.oneScanClaim.label,
            ConnectConfirmationLeg.checkCode.label,
            ConnectConfirmationLeg.oneScanDecline.label,
            ConnectConfirmationLeg.oneScanReceipt.label
        ]
        #expect(Set(labels).count == labels.count, "all seven labels must be pairwise distinct in content")
        #expect(ConnectConfirmationLeg.oneScanReceipt.label == "rdv-kc-oslockreceipt-v1")
        // Unlike `.checkCode`, this leg gates a state transition (the
        // scanner refuses to render digits without it) over a transcript
        // otherwise byte-identical to `.oneScanClaim`'s and
        // `.oneScanDecline`'s — so it keeps the length belt as well.
        let others = labels.dropLast().map(\.utf8.count)
        #expect(!others.contains(ConnectConfirmationLeg.oneScanReceipt.label.utf8.count))
    }

    @Test("a receipt's bytes cannot decode as a confirm or a decline, and neither can decode as a receipt")
    func receiptIsDecodeDisjointFromItsSiblings() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let depositHash = OneScanHashing.sha256Hex(Data("jws-bytes".utf8))
        let tag = try receiptTag(alice: alice, bob: bob, depositHash: depositHash)

        let receipt = try OneScanLockReceipt(sessionId: "s1", acceptedDepositHash: depositHash, keyConfirmation: tag)
        let confirm = try OneScanConfirm(sessionId: "s1", depositHash: depositHash, keyConfirmation: tag, kemCiphertext: PQFixture.kemCiphertext)
        let decline = try OneScanDecline(sessionId: "s1", declinedDepositHash: depositHash, keyConfirmation: tag)
        let encoder = DaywardWireCoding.encoder()
        let receiptJSON = try encoder.encode(receipt)
        let confirmJSON = try encoder.encode(confirm)
        let declineJSON = try encoder.encode(decline)
        let decoder = DaywardWireCoding.decoder()

        // THE POINT: this flow has no message-type field, so "I locked
        // you" must never be readable as "I confirm you" or "I refuse
        // you". Each type's required field is absent from the other two.
        #expect(throws: (any Error).self) { _ = try decoder.decode(OneScanConfirm.self, from: receiptJSON) }
        #expect(throws: (any Error).self) { _ = try decoder.decode(OneScanDecline.self, from: receiptJSON) }
        #expect(throws: (any Error).self) { _ = try decoder.decode(OneScanLockReceipt.self, from: confirmJSON) }
        #expect(throws: (any Error).self) { _ = try decoder.decode(OneScanLockReceipt.self, from: declineJSON) }
    }

    @Test("the wire form uses accepted_deposit_hash — never deposit_hash or declined_deposit_hash")
    func receiptWireKeysArePinned() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let depositHash = OneScanHashing.sha256Hex(Data("jws-bytes".utf8))
        let tag = try receiptTag(alice: alice, bob: bob, depositHash: depositHash)
        let receipt = try OneScanLockReceipt(sessionId: "s1", acceptedDepositHash: depositHash, keyConfirmation: tag)
        let json = String(decoding: try DaywardWireCoding.encoder().encode(receipt), as: UTF8.self)
        #expect(json.contains("\"accepted_deposit_hash\""))
        #expect(!json.contains("\"declined_deposit_hash\""))
        #expect(json.range(of: "\"deposit_hash\"") == nil)
        #expect(json.contains("\"session_id\""))
        #expect(json.contains("\"key_confirmation\""))
    }

    @Test("a receipt tag does not verify as a confirm or a decline tag for the same handshake — only the leg label separates 'locked' from 'confirmed' from 'refused'")
    func receiptTagDoesNotVerifyAsItsSiblings() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let depositHash = OneScanHashing.sha256Hex(Data("jws-bytes".utf8))
        let tag = try receiptTag(alice: alice, bob: bob, depositHash: depositHash)

        for sibling in [ConnectConfirmationLeg.oneScanClaim, .oneScanDecline] {
            let transcript = try ConnectConfirmationTranscript(
                leg: sibling, sessionId: "s1", bindingHash: depositHash,
                initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
                responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
            )
            let verified: Bool
            if sibling.usesPairSecret {
                // 0.7: the claim leg is PairSecret-keyed; the X25519 path refuses it outright.
                #expect(throws: ConnectKeyConfirmationError.legRequiresPairSecret) {
                    _ = try ConnectKeyConfirmation.verify(
                        tag, for: transcript, myAgreementPrivateKey: bob.agreement,
                        peerAgreementPublicKey: alice.agreement.publicKey.rawRepresentation
                    )
                }
                verified = try ConnectKeyConfirmation.verify(tag, for: transcript, pairSecret: PairFixture.fixed)
            } else {
                verified = try ConnectKeyConfirmation.verify(
                    tag, for: transcript, myAgreementPrivateKey: bob.agreement,
                    peerAgreementPublicKey: alice.agreement.publicKey.rawRepresentation
                )
            }
            #expect(!verified, "a lock receipt replayed as \(sibling) would turn 'I have you' into a state change")
        }
    }

    @Test("A RECEIPT OVER THE WRONG DEPOSIT HASH IS REJECTED — the scanner checks the receipt against the deposit it actually sent")
    func receiptOverAnotherDepositDoesNotVerify() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        // What honest B actually deposited…
        let mine = OneScanHashing.sha256Hex(Data("the-deposit-bob-actually-sent".utf8))
        // …and what A locked instead (an attacker's, in the attack this closes).
        let someoneElses = OneScanHashing.sha256Hex(Data("a-different-deposit".utf8))
        let tag = try receiptTag(alice: alice, bob: bob, depositHash: someoneElses)

        // B verifies against ITS OWN sent hash, which is the only value it
        // may ever render digits for.
        let mineTranscript = try ConnectConfirmationTranscript(
            leg: .oneScanReceipt, sessionId: "s1", bindingHash: mine,
            initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
            responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
        )
        let verified = try ConnectKeyConfirmation.verify(
            tag, for: mineTranscript, myAgreementPrivateKey: bob.agreement,
            peerAgreementPublicKey: alice.agreement.publicKey.rawRepresentation
        )
        #expect(!verified, "a receipt naming someone else's deposit must never unlock this device's digits")

        // And the field-level check catches it before any crypto runs, so
        // a caller has a diagnosable reason rather than a generic failure.
        let receipt = try OneScanLockReceipt(sessionId: "s1", acceptedDepositHash: someoneElses, keyConfirmation: tag)
        #expect(receipt.acceptedDepositHash != mine)
    }

    @Test("both roles derive the identical receipt tag — the enclosing signature, not the tag, is what says only A could have written it")
    func receiptTagIsVerifiableByTheScanner() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let depositHash = OneScanHashing.sha256Hex(Data("jws-bytes".utf8))
        let fromAlice = try receiptTag(alice: alice, bob: bob, depositHash: depositHash)
        let transcript = try ConnectConfirmationTranscript(
            leg: .oneScanReceipt, sessionId: "s1", bindingHash: depositHash,
            initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
            responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
        )
        let verified = try ConnectKeyConfirmation.verify(
            fromAlice, for: transcript, myAgreementPrivateKey: bob.agreement,
            peerAgreementPublicKey: alice.agreement.publicKey.rawRepresentation
        )
        #expect(verified)
    }

    @Test("a receipt is bound to its session — one minted for another session id does not verify here")
    func receiptIsBoundToItsSession() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let depositHash = OneScanHashing.sha256Hex(Data("jws-bytes".utf8))
        let tag = try receiptTag(alice: alice, bob: bob, depositHash: depositHash)
        let otherSession = try ConnectConfirmationTranscript(
            leg: .oneScanReceipt, sessionId: "s2", bindingHash: depositHash,
            initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
            responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
        )
        let verified = try ConnectKeyConfirmation.verify(
            tag, for: otherSession, myAgreementPrivateKey: bob.agreement,
            peerAgreementPublicKey: alice.agreement.publicKey.rawRepresentation
        )
        #expect(!verified)
    }

    @Test("a malformed accepted_deposit_hash is refused at construction AND at decode, like every other hash on this wire")
    func receiptValidatesItsHashShape() throws {
        let tag = Data(repeating: 0x11, count: 32)
        #expect(throws: ConnectError.invalidDepositHash) {
            _ = try OneScanLockReceipt(sessionId: "s1", acceptedDepositHash: "not-a-hash", keyConfirmation: tag)
        }
        // Uppercase hex is a DIFFERENT string for the same bytes — refused
        // for the same reason `OneScanCapability`'s parser refuses it.
        let upper = String(OneScanHashing.sha256Hex(Data("x".utf8)).uppercased())
        #expect(throws: ConnectError.invalidDepositHash) {
            _ = try OneScanLockReceipt(sessionId: "s1", acceptedDepositHash: upper, keyConfirmation: tag)
        }
        let json = Data("""
            {"session_id":"s1","accepted_deposit_hash":"nope","key_confirmation":"\(tag.base64EncodedString())"}
            """.utf8)
        #expect(throws: (any Error).self) {
            _ = try DaywardWireCoding.decoder().decode(OneScanLockReceipt.self, from: json)
        }
    }

    @Test("key_confirmation is REQUIRED — an absent tag fails at decode, before any verification runs")
    func receiptRequiresItsTag() throws {
        let depositHash = OneScanHashing.sha256Hex(Data("jws-bytes".utf8))
        let json = Data("""
            {"session_id":"s1","accepted_deposit_hash":"\(depositHash)"}
            """.utf8)
        #expect(throws: (any Error).self) {
            _ = try DaywardWireCoding.decoder().decode(OneScanLockReceipt.self, from: json)
        }
    }
}
