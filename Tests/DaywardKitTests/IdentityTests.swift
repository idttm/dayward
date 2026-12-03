// IdentityTests.swift
// DaywardKitTests
//
// Swift Testing suite for the identity & E2E envelope types: JWS
// (JWSError), DIDKey (DIDKeyError), Envelope/SealedEnvelope/
// SignedEnvelope, ConnectRequest/ConnectAccept (ConnectError), and
// MandateSigner (MandateSignerError). All fixtures use fixed,
// hand-constructed key material and dates (no key generation, no
// `Date()`/`UUID()`, except where `PairIdentity.init()` generation is
// itself under test), mirroring LifecycleWireTests.swift's golden-JSON
// idiom and NegotiationTests.swift's do/catch pattern for asserting an
// exact enum case with associated values.

import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import Testing
@testable import DaywardKit

/// 2026-08-02T12:34:56Z — same fixed instant the rest of the suite uses,
/// built from components rather than `Date()`.
private func fixedSentAt() -> Date {
    var components = DateComponents()
    components.year = 2026
    components.month = 8
    components.day = 2
    components.hour = 12
    components.minute = 34
    components.second = 56
    var calendar = Calendar(identifier: .gregorian)
    calendar.timeZone = TimeZone(identifier: "UTC")!
    return calendar.date(from: components)!
}

/// Decodes a lowercase hex string (no separators) into `Data`, for
/// constructing keys from published known-answer test vectors.
private func hexData(_ hex: String) -> Data {
    var data = Data(capacity: hex.count / 2)
    var index = hex.startIndex
    while index < hex.endIndex {
        let next = hex.index(index, offsetBy: 2)
        guard let byte = UInt8(hex[index..<next], radix: 16) else {
            preconditionFailure("invalid hex fixture: \(hex)")
        }
        data.append(byte)
        index = next
    }
    return data
}

/// Three fixed, distinct pair identities built from repeating-byte raw
/// key material (never generated) — Alice, Bob, and a third party used
/// only as a "wrong key" negative fixture.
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

private func charlieIdentity() throws -> PairIdentity {
    try PairIdentity(
        signing: Curve25519.Signing.PrivateKey(rawRepresentation: Data(repeating: 0xC1, count: 32)),
        agreement: Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data(repeating: 0xC2, count: 32))
    )
}

/// `rdv-kc-v1`: a syntactically valid 32-byte `key_confirmation` value for
/// the many fixtures whose SUBJECT is some other field's validation (a
/// malformed DID, an over-long display name, an uppercase hex digest).
/// Deliberately a fixed filler rather than a real tag, because this package
/// DOES NOT VERIFY TAGS — verification needs the pending pairing's local
/// identity and peer material, which only the application layer has
/// (`ConnectValidation.validateKeyConfirmation`'s doc states the split).
/// What `ConnectAccept`/`ConnectAck` enforce is PRESENCE and LENGTH, and
/// that is what these fixtures exercise. `ConnectKeyConfirmationTests`,
/// below, is where real tags over real transcripts are computed and
/// checked.
private let fixtureKeyConfirmation = Data(repeating: 0x4B, count: 32)

/// A minimal, valid `Mandate` naming the given issuer/subject DIDs.
private func mandateFixture(issuerDID: String, subjectDID: String) throws -> Mandate {
    let grant = try ConsentGrant(
        pairId: "pair-ab",
        read: [.freeBusy],
        disclose: [.slotsOnly],
        tier: .friend,
        dial: .prepareDrafts
    )
    return try Mandate(
        id: "mandate-1",
        issuerDID: issuerDID,
        subjectDID: subjectDID,
        grant: grant,
        issuedAt: fixedSentAt(),
        revocationId: "revocation-1"
    )
}

// MARK: - JWS

@Suite("JWS — RFC 7515 compact serialization / RFC 8037 EdDSA")
struct JWSTests {
    /// RFC 8037 Appendix A.4's example key and message — this is
    /// literally RFC 8032 §7.1 Test 1's keypair (confirmed by decoding
    /// the JWK "d"/"x" members RFC 8037 publishes: they base64url-decode
    /// to RFC 8032's Test 1 SECRET KEY / PUBLIC KEY hex exactly).
    private static let rfc8037SeedHex = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
    private static let rfc8037Payload = "Example of Ed25519 signing"
    private static let rfc8037Compact =
        "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc." +
        "hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg"

    /// `verify` is the byte-for-byte half of this known-answer test:
    /// verification is deterministic (no randomness to vary), so this
    /// checks RFC 8037's OWN published signature bytes decode and
    /// authenticate exactly as the RFC says they must. Goes through
    /// `verifyRaw` with the RFC's own bare header: the public
    /// `verify(_:with:purpose:)` API always expects a domain-separated
    /// header, and no `JWSPurpose` produces the RFC's exact bare
    /// `{"alg":"EdDSA"}` bytes — see `JWS.verifyRaw`'s doc for why this KAT
    /// specifically needs the low-level entry point.
    @Test("RFC 8037 Appendix A.4 known-answer: verifyRaw accepts the RFC's own published signature byte-for-byte")
    func rfc8037VerifyAcceptsKnownAnswerSignature() throws {
        let privateKey = try Curve25519.Signing.PrivateKey(rawRepresentation: hexData(Self.rfc8037SeedHex))
        let payload = try JWS.verifyRaw(
            Self.rfc8037Compact, with: privateKey.publicKey, headerJSON: JWS.rfc8037BareHeaderJSON
        )
        #expect(payload == Data(Self.rfc8037Payload.utf8))
    }

    /// `signRaw` cannot be checked for full-string byte equality against
    /// the RFC's example: CryptoKit's Ed25519 is deliberately
    /// non-deterministic ("hedged" nonce, mixing in fresh entropy per
    /// call) — see `JWS.sign`'s doc, and
    /// `hedgedSigningProducesFiveIndependentlyVerifiableSignatures` below
    /// for a test that actually exercises this property (signs 5 times,
    /// asserts every signature verifies — it does NOT assert the 5
    /// signatures differ, since hedging makes divergence likely, not
    /// contractual). What IS deterministic and pinned here: the
    /// header/payload base64url segments (pure functions of fixed
    /// inputs, no key material), and that whatever signature `signRaw`
    /// produces round-trips through `verifyRaw` back to the original
    /// payload. Goes through `signRaw`/`verifyRaw` with the RFC's bare
    /// header for the same reason the KAT above does.
    @Test("RFC 8037 Appendix A.4: signRaw produces the exact deterministic header/payload segments, and a signature that verifies")
    func rfc8037SignProducesVerifiableSignature() throws {
        let privateKey = try Curve25519.Signing.PrivateKey(rawRepresentation: hexData(Self.rfc8037SeedHex))
        let jws = try JWS.signRaw(
            payload: Data(Self.rfc8037Payload.utf8), with: privateKey, headerJSON: JWS.rfc8037BareHeaderJSON
        )
        let parts = jws.split(separator: ".", omittingEmptySubsequences: false)
        #expect(parts.count == 3)
        #expect(parts[0] == "eyJhbGciOiJFZERTQSJ9")
        #expect(parts[1] == "RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc")
        let recovered = try JWS.verifyRaw(jws, with: privateKey.publicKey, headerJSON: JWS.rfc8037BareHeaderJSON)
        #expect(recovered == Data(Self.rfc8037Payload.utf8))
    }

    /// Signs the SAME payload 5 times with the SAME key and asserts every
    /// one of the 5 signatures independently verifies. It deliberately does
    /// NOT assert the 5 signatures differ from each other — CryptoKit's
    /// hedged nonce makes divergence LIKELY, but this package treats that
    /// as an implementation property, not a contract it can test for.
    @Test("hedged signing: signing the same payload 5 times produces 5 independently verifiable signatures")
    func hedgedSigningProducesFiveIndependentlyVerifiableSignatures() throws {
        let privateKey = try CompositeFixture.signingKey(byte: 0x33)
        let payload = Data("hedged signing fixture".utf8)
        for _ in 0..<5 {
            let jws = try JWS.sign(payload: payload, with: privateKey, purpose: .envelope)
            let recovered = try JWS.verify(jws, with: privateKey.publicKey, purpose: .envelope)
            #expect(recovered == payload)
        }
    }

    /// A valid compact JWS, independent of the RFC vector, for the
    /// tamper matrix below. Uses `JWSPurpose.envelope` — the tamper
    /// matrix itself is purpose-agnostic (part count/padding/signature/
    /// payload/header tampering apply identically under any purpose), so
    /// one fixed purpose is enough; domain-separation-SPECIFIC behavior
    /// gets its own suite below.
    private func tamperFixture() throws -> (publicKey: CompositeVerifyingKey, compact: String) {
        let privateKey = try CompositeFixture.signingKey(byte: 0x07)
        let compact = try JWS.sign(payload: Data("tamper-matrix-fixture".utf8), with: privateKey, purpose: .envelope)
        return (privateKey.publicKey, compact)
    }

    @Test("verify rejects a 2-part string")
    func verifyRejectsTwoParts() throws {
        let (publicKey, compact) = try tamperFixture()
        let parts = compact.split(separator: ".")
        let twoParts = "\(parts[0]).\(parts[1])"
        do {
            _ = try JWS.verify(twoParts, with: publicKey, purpose: .envelope)
            Issue.record("expected JWSError.wrongPartCount(2)")
        } catch let error as JWSError {
            #expect(error == .wrongPartCount(2))
        } catch {
            Issue.record("expected JWSError, got \(error)")
        }
    }

    @Test("verify rejects a 4-part string")
    func verifyRejectsFourParts() throws {
        let (publicKey, compact) = try tamperFixture()
        let fourParts = compact + ".extra"
        do {
            _ = try JWS.verify(fourParts, with: publicKey, purpose: .envelope)
            Issue.record("expected JWSError.wrongPartCount(4)")
        } catch let error as JWSError {
            #expect(error == .wrongPartCount(4))
        } catch {
            Issue.record("expected JWSError, got \(error)")
        }
    }

    @Test("verify rejects a part with an added padding character")
    func verifyRejectsAddedPadding() throws {
        let (publicKey, compact) = try tamperFixture()
        #expect(throws: JWSError.unexpectedPadding) {
            try JWS.verify(compact + "=", with: publicKey, purpose: .envelope)
        }
    }

    @Test("verify rejects a flipped signature byte")
    func verifyRejectsFlippedSignatureByte() throws {
        let (publicKey, compact) = try tamperFixture()
        let parts = compact.split(separator: ".")
        var signatureBytes = [UInt8](Base64URL.decode(String(parts[2]))!)
        signatureBytes[0] ^= 0xFF
        let tampered = "\(parts[0]).\(parts[1]).\(Base64URL.encode(Data(signatureBytes)))"
        do {
            _ = try JWS.verify(tampered, with: publicKey, purpose: .envelope)
            Issue.record("expected JWSError.signatureVerificationFailed")
        } catch let error as JWSError {
            #expect(error == .signatureVerificationFailed)
        } catch {
            Issue.record("expected JWSError, got \(error)")
        }
    }

    @Test("verify rejects a flipped payload byte")
    func verifyRejectsFlippedPayloadByte() throws {
        let (publicKey, compact) = try tamperFixture()
        let parts = compact.split(separator: ".")
        var payloadBytes = [UInt8](Base64URL.decode(String(parts[1]))!)
        payloadBytes[0] ^= 0xFF
        let tampered = "\(parts[0]).\(Base64URL.encode(Data(payloadBytes))).\(parts[2])"
        do {
            _ = try JWS.verify(tampered, with: publicKey, purpose: .envelope)
            Issue.record("expected JWSError.signatureVerificationFailed")
        } catch let error as JWSError {
            #expect(error == .signatureVerificationFailed)
        } catch {
            Issue.record("expected JWSError, got \(error)")
        }
    }

    @Test("verify rejects a non-EdDSA protected header")
    func verifyRejectsWrongAlgHeader() throws {
        let (publicKey, compact) = try tamperFixture()
        let parts = compact.split(separator: ".")
        let wrongHeader = Base64URL.encode(Data(#"{"alg":"ES256"}"#.utf8))
        let tampered = "\(wrongHeader).\(parts[1]).\(parts[2])"
        #expect(throws: JWSError.invalidHeader) {
            try JWS.verify(tampered, with: publicKey, purpose: .envelope)
        }
    }
}

// MARK: - JWSPurpose domain separation

/// Covers the union-payload attack `JWS.swift`'s file doc describes: under
/// one shared `{"alg":"EdDSA"}` header, a JWS signed for one object type
/// could be fed to a DIFFERENT type's verifier and accepted, as long as the
/// payload bytes happened to decode successfully as both shapes (Swift's
/// lenient `Decodable` ignores unrecognized extra keys). Purpose-specific
/// headers close this: a token's header must match the EXACT purpose the
/// verifier expects, not just "some `{"alg":"EdDSA"}`-shaped header."
@Suite("JWSPurpose domain separation")
struct JWSPurposeDomainSeparationTests {
    /// `.connectRequest`/`.connectAccept` are included here too — this
    /// matrix therefore ALSO proves request/accept purpose separation
    /// generically, across every pairing, not just the two directions
    /// `SignedConnectRequestTests`/`SignedConnectAcceptTests` call out by
    /// name below. `.connectAck` (the third leg) joins the matrix the same
    /// way: with THREE connect purposes in this list, the generated
    /// matrix covers all SIX pairwise directions among request/accept/ack
    /// generically (each is also called out by a dedicated, by-name test in
    /// `SignedConnectRequestTests`/
    /// `SignedConnectAcceptTests`/`SignedConnectAckTests` below, for
    /// readability).
    private static let allPurposes: [JWSPurpose] = [
        .envelope, .mandate, .connectRequest, .connectAccept, .connectAck,
    ]

    /// The full cross-purpose matrix: sign under `signPurpose`, verify
    /// under `verifyPurpose`. Succeeds only on the diagonal
    /// (`signPurpose == verifyPurpose`); every off-diagonal cell throws
    /// `JWSError.invalidHeader`.
    @Test(
        "cross-purpose matrix: verify succeeds only when purposes match",
        // Two collections preserve the Cartesian product without a nested
        // closure in the macro argument (which crashes Swift 6.0.3 on Linux).
        arguments: JWSPurposeDomainSeparationTests.allPurposes,
        JWSPurposeDomainSeparationTests.allPurposes
    )
    func crossPurposeMatrix(signPurpose: JWSPurpose, verifyPurpose: JWSPurpose) throws {
        let privateKey = try CompositeFixture.signingKey(byte: 0x44)
        let payload = Data("cross-purpose fixture".utf8)
        let jws = try Self.sign(payload, with: privateKey, purpose: signPurpose)

        if signPurpose == verifyPurpose {
            let recovered = try Self.verify(jws, with: privateKey.publicKey, purpose: verifyPurpose)
            #expect(recovered == payload)
        } else {
            #expect(throws: JWSError.invalidHeader) {
                try Self.verify(jws, with: privateKey.publicKey, purpose: verifyPurpose)
            }
        }
    }

    /// Composite for every purpose but `.connectRequest`, which since the
    /// 0.7 fix round is the one classical (EdDSA) purpose.
    static func sign(_ payload: Data, with key: CompositeSigningKey, purpose: JWSPurpose) throws -> String {
        purpose.isComposite
            ? try JWS.sign(payload: payload, with: key, purpose: purpose)
            : try JWS.signClassical(payload: payload, with: key.ed25519, purpose: purpose)
    }

    static func verify(_ jws: String, with key: CompositeVerifyingKey, purpose: JWSPurpose) throws -> Data {
        purpose.isComposite
            ? try JWS.verify(jws, with: key, purpose: purpose)
            : try JWS.verifyClassical(jws, with: key.ed25519, purpose: purpose)
    }

    @Test("the composite API refuses the classical connect-request purpose, and the classical API every composite one")
    func compositeAndClassicalAPIsDoNotCross() throws {
        let privateKey = try CompositeFixture.signingKey(byte: 0x46)
        let payload = Data("api fixture".utf8)
        #expect(throws: JWSError.algorithmNotAllowedForPurpose) {
            try JWS.sign(payload: payload, with: privateKey, purpose: .connectRequest)
        }
        for purpose in Self.allPurposes where purpose.isComposite {
            #expect(throws: JWSError.algorithmNotAllowedForPurpose) {
                try JWS.signClassical(payload: payload, with: privateKey.ed25519, purpose: purpose)
            }
        }
    }

    @Test("the bare {\"alg\":\"EdDSA\"} header (no typ) is rejected by every purpose-based verify")
    func bareHeaderRejectedByEveryPurpose() throws {
        let privateKey = try CompositeFixture.signingKey(byte: 0x55)
        let payload = Data("bare header fixture".utf8)
        let bareJWS = try JWS.signRaw(payload: payload, with: privateKey.ed25519, headerJSON: JWS.rfc8037BareHeaderJSON)
        for purpose in Self.allPurposes {
            #expect(throws: JWSError.invalidHeader) {
                try Self.verify(bareJWS, with: privateKey.publicKey, purpose: purpose)
            }
        }
    }

    /// THE UNION ATTACK, closed: a `Mandate`, signed via
    /// `MandateSigner.sign` (which signs under `JWSPurpose.mandate`),
    /// wrapped as if it were a `SignedEnvelope` and handed to
    /// `SignedEnvelope.verifyAndExtract` (which verifies under
    /// `JWSPurpose.envelope`). Swift's lenient decode ignores unrecognized
    /// extra keys, so a payload carrying both shapes' fields is
    /// constructible; without purpose headers it would wrongly verify. It
    /// fails at the header check, before signature verification is even
    /// reached, regardless of what the payload bytes could decode as.
    @Test("a mandate-purpose JWS fed to SignedEnvelope.verifyAndExtract throws (union attack dies)")
    func mandatePurposeTokenRejectedBySignedEnvelope() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let mandate = try mandateFixture(issuerDID: alice.did, subjectDID: bob.did)
        let mandateJWS = try MandateSigner.sign(mandate, with: alice.signer)

        let disguisedAsEnvelope = try SignedEnvelope(jws: mandateJWS)
        #expect(throws: JWSError.invalidHeader) {
            _ = try disguisedAsEnvelope.verifyAndExtract(with: alice.publicIdentity.verifier)
        }
    }

    /// The mirror-image direction: an envelope-purpose JWS fed to
    /// `MandateSigner.verify`.
    @Test("an envelope-purpose JWS fed to MandateSigner.verify throws (union attack dies, mirror direction)")
    func envelopePurposeTokenRejectedByMandateSigner() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let sealed = try Envelope.sealBootstrap(plaintext: Data("hi".utf8), from: alice, to: bob.publicIdentity, pairId: "pair-ab")
        let envelopeSigned = try SignedEnvelope.sign(sealed, with: alice.signer)

        #expect(throws: JWSError.invalidHeader) {
            _ = try MandateSigner.verify(envelopeSigned.jws, expectedIssuerDID: alice.did, issuerPQSigningPublicKey: alice.pqSigningPublicKey)
        }
    }
}

// MARK: - Base64URL

@Suite("Base64URL — strict url-safe alphabet")
struct Base64URLTests {
    @Test("decode rejects a string containing a literal '+' (standard, not url-safe, alphabet)")
    func decodeRejectsLiteralPlus() {
        // "Zm9v" is valid base64url for "foo"; appending a literal '+'
        // must be rejected outright, not silently accepted as if it
        // were produced by translating a '-'.
        #expect(Base64URL.decode("Zm9v+") == nil)
    }

    @Test("decode rejects a string containing a literal '/' (standard, not url-safe, alphabet)")
    func decodeRejectsLiteralSlash() {
        #expect(Base64URL.decode("Zm9v/") == nil)
    }

    @Test("encode/decode round-trips bytes that would contain '-'/'_' in url-safe form")
    func roundTripsUrlSafeBytes() {
        // Byte value 0xFB / 0xFF pushes the base64 alphabet into the
        // '+'/'/' range in STANDARD base64, so a correct implementation
        // must emit '-'/'_' and decode them back, never '+'/'/'.
        let bytes = Data([0xFB, 0xFF, 0xBF, 0xEF])
        let encoded = Base64URL.encode(bytes)
        #expect(!encoded.contains("+"))
        #expect(!encoded.contains("/"))
        #expect(Base64URL.decode(encoded) == bytes)
    }
}

// MARK: - Base58

@Suite("Base58 — base58btc encode/decode")
struct Base58Tests {
    @Test("a payload with leading 0x00 bytes round-trips, each leading zero byte becoming one leading '1'")
    func leadingZeroBytesRoundTrip() {
        let bytes: [UInt8] = [0, 0, 1]
        let encoded = Base58.encode(bytes)
        #expect(encoded.hasPrefix("11"))
        #expect(Base58.decode(encoded) == bytes)
    }

    @Test("all-zero payload encodes to all '1' characters and round-trips")
    func allZeroBytesRoundTrip() {
        let bytes: [UInt8] = [0, 0, 0]
        let encoded = Base58.encode(bytes)
        #expect(encoded == "111")
        #expect(Base58.decode(encoded) == bytes)
    }

    @Test("decode rejects each base58btc look-alike character excluded from the alphabet", arguments: ["0", "O", "I", "l"])
    func decodeRejectsExcludedLookAlikeCharacters(excludedCharacter: String) {
        #expect(Base58.decode("abc" + excludedCharacter + "def") == nil)
    }
}

// MARK: - DIDKey

@Suite("DIDKey — did:key encode/decode")
struct DIDKeyTests {
    /// Known-answer vector — see `DIDKey.encode`'s doc for how this
    /// pubkey hex was pinned (derived from decoding the DID string with
    /// an independently base58-verified implementation).
    private static let knownPublicKeyHex = "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29"
    private static let knownDID = "did:key:z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp"

    @Test("W3C known-answer vector encodes exactly")
    func encodesKnownAnswerVector() throws {
        let publicKey = try Curve25519.Signing.PublicKey(rawRepresentation: hexData(Self.knownPublicKeyHex))
        #expect(DIDKey.encode(publicKey: publicKey) == Self.knownDID)
    }

    @Test("W3C known-answer vector round-trips through decode")
    func roundTripsKnownAnswerVector() throws {
        let publicKey = try Curve25519.Signing.PublicKey(rawRepresentation: hexData(Self.knownPublicKeyHex))
        let decoded = try DIDKey.decode(Self.knownDID)
        #expect(decoded.rawRepresentation == publicKey.rawRepresentation)
    }

    @Test("decode rejects a string missing the did:key: prefix")
    func decodeRejectsMissingPrefix() {
        #expect(throws: DIDKeyError.missingPrefix) {
            try DIDKey.decode(String(Self.knownDID.dropFirst("did:key:".count)))
        }
    }

    @Test("decode rejects a string missing the z multibase prefix")
    func decodeRejectsMissingMultibase() {
        #expect(throws: DIDKeyError.invalidMultibase) {
            try DIDKey.decode("did:key:" + String(Self.knownDID.dropFirst("did:key:z".count)))
        }
    }

    @Test("decode rejects the wrong multicodec prefix")
    func decodeRejectsWrongMulticodec() {
        let wrongPrefixed: [UInt8] = [0x00, 0x01] + [UInt8](repeating: 0x42, count: 32)
        let did = "did:key:z" + Base58.encode(wrongPrefixed)
        #expect(throws: DIDKeyError.invalidMulticodec) {
            try DIDKey.decode(did)
        }
    }

    @Test("decode rejects 31 key bytes")
    func decodeRejects31Bytes() {
        let short: [UInt8] = [0xED, 0x01] + [UInt8](repeating: 0x42, count: 31)
        let did = "did:key:z" + Base58.encode(short)
        do {
            _ = try DIDKey.decode(did)
            Issue.record("expected DIDKeyError.invalidKeyLength(31)")
        } catch let error as DIDKeyError {
            #expect(error == .invalidKeyLength(31))
        } catch {
            Issue.record("expected DIDKeyError, got \(error)")
        }
    }

    /// A 35-byte payload (2-byte multicodec + 33 key bytes) base58-encodes
    /// to 48 characters — one PAST the `maxMethodSpecificIdBase58Length`
    /// cap of 47 (see that constant's doc) — so it is refused on the
    /// ENCODED STRING's length, before `Base58.decode` runs.
    @Test("decode rejects 33 key bytes — caught by the length cap before Base58.decode even runs")
    func decodeRejects33Bytes() {
        let long: [UInt8] = [0xED, 0x01] + [UInt8](repeating: 0x42, count: 33)
        let encoded = Base58.encode(long)
        let did = "did:key:z" + encoded
        do {
            _ = try DIDKey.decode(did)
            Issue.record("expected DIDKeyError.oversizedBase58Payload(\(encoded.count))")
        } catch let error as DIDKeyError {
            #expect(error == .oversizedBase58Payload(encoded.count))
        } catch {
            Issue.record("expected DIDKeyError, got \(error)")
        }
    }

    /// The derivation doc (`DIDKey.maxMethodSpecificIdBase58Length`,
    /// `PairIdentity.swift`) claims something stronger than "safe": that
    /// EVERY valid ed25519 did:key's method-specific id encodes to EXACTLY
    /// 47 base58 characters, never fewer — because the fixed nonzero
    /// leading byte (`0xED`) keeps the represented integer inside a range
    /// too narrow to ever cross a base58-digit-count boundary. This test is
    /// the exhaustive-random proof of that claim: 2,000
    /// independently-generated Ed25519 keypairs (real CryptoKit keys, not
    /// hand-picked byte patterns), every single `did:key` they encode to
    /// has an identical method-specific-id length. If this ever failed, the
    /// cap in `DIDKey.decode` would be REJECTING genuine, valid did:keys.
    @Test("every valid ed25519 did:key's method-specific id is exactly 47 base58 characters, across 2000 independently generated keys")
    func everyValidDIDKeyMethodSpecificIdIsExactly47Base58Characters() {
        for _ in 0..<2000 {
            let did = DIDKey.encode(publicKey: Curve25519.Signing.PrivateKey().publicKey)
            // "did:key:z" is a fixed 9-character prefix; everything after
            // it is the base58 method-specific id under test.
            let methodSpecificId = did.dropFirst("did:key:z".count)
            #expect(methodSpecificId.utf8.count == 47)
        }
    }
}

// MARK: - DIDKey length cap

/// Base58 decoding runs before signature verification, so `DIDKey.decode`
/// rejects an oversized method-specific id on UTF-8 byte count alone,
/// before `Base58.decode`'s quadratic accumulator runs — see
/// `DIDKey.maxMethodSpecificIdBase58Length`'s doc (`PairIdentity.swift`)
/// for the full derivation.
@Suite("DIDKey length cap — oversized base58 payload rejected before decode")
struct DIDKeyOversizedBase58PayloadTests {
    /// The known-answer vector's method-specific id — 47 characters,
    /// same as EVERY genuine ed25519 did:key (see the derivation doc).
    private static let knownGoodPayloadLength = 47

    @Test("a method-specific id of exactly the derived cap length (47 characters) is NOT rejected by the length gate")
    func exactlyAtCapLengthIsAccepted() throws {
        // Reuses the W3C known-answer vector from DIDKeyTests — proves
        // the cap doesn't reject the boundary case it exists to permit.
        let did = "did:key:z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp"
        let publicKey = try DIDKey.decode(did)
        #expect(publicKey.rawRepresentation.count == 32)
    }

    @Test("a method-specific id one character PAST the derived cap (48 characters) is rejected immediately, without a valid multicodec/key inside it")
    func oneCharacterPastCapIsRejectedBeforeDecode() {
        // Deliberately GARBAGE base58 content (not a real multicodec+key
        // payload at all) — proves rejection happens on LENGTH ALONE,
        // before Base58.decode or the multicodec check ever run: if the
        // length gate weren't first, this would fail with
        // .invalidMulticodec or .invalidBase58 instead, not
        // .oversizedBase58Payload.
        let oversized = String(repeating: "9", count: Self.knownGoodPayloadLength + 1)
        let did = "did:key:z" + oversized
        #expect(throws: DIDKeyError.oversizedBase58Payload(oversized.utf8.count)) {
            try DIDKey.decode(did)
        }
    }

    @Test("a grossly oversized method-specific id (24 KB) is rejected on length, still without ever reaching Base58.decode")
    func grosslyOversizedPayloadRejectedOnLength() {
        // The concrete threat: "a near-cap (24 KB)
        // valid-alphabet signing_did."
        let huge = String(repeating: "z", count: 24_576)
        let did = "did:key:z" + huge
        #expect(throws: DIDKeyError.oversizedBase58Payload(huge.utf8.count)) {
            try DIDKey.decode(did)
        }
    }

    @Test("the cap is derived from, and moves with, the multicodec payload size — not a hardcoded round number")
    func capIsExactlyTheProvenTightBound() {
        // 47 is not asserted as a magic literal in isolation here — it's
        // cross-checked against the SAME derivation DIDKey.decode itself
        // uses (Base58.encode of the 34-byte worst-case payload), so
        // this test would fail loudly if the two ever drifted apart
        // (e.g. a future change to ed25519KeyByteCount without a
        // matching change to the cap).
        let worstCase = [UInt8](repeating: 0xFF, count: 34)
        let derivedCapFromFirstPrinciples = Base58.encode(worstCase).count
        #expect(derivedCapFromFirstPrinciples == Self.knownGoodPayloadLength)
    }
}

// MARK: - Envelope

@Suite("Envelope — X25519 + HKDF-SHA256 + ChaCha20-Poly1305")
struct EnvelopeTests {
    @Test("A→B round trip: Bob decrypts exactly what Alice sealed")
    func aliceToBobRoundTrip() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let plaintext = Data("hello bob".utf8)
        let sealed = try Envelope.sealBootstrap(plaintext: plaintext, from: alice, to: bob.publicIdentity, pairId: "pair-ab")
        #expect(sealed.senderDID == alice.did)
        #expect(sealed.recipientDID == bob.did)
        let opened = try Envelope.openBootstrap(
            sealed, with: bob.agreement, senderAgreementKey: alice.publicIdentity.agreement, pairId: "pair-ab"
        )
        #expect(opened == plaintext)
    }

    @Test("B→A round trip: Alice decrypts exactly what Bob sealed (same derived key both directions)")
    func bobToAliceRoundTrip() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let plaintext = Data("hello alice".utf8)
        let sealed = try Envelope.sealBootstrap(plaintext: plaintext, from: bob, to: alice.publicIdentity, pairId: "pair-ab")
        let opened = try Envelope.openBootstrap(
            sealed, with: alice.agreement, senderAgreementKey: bob.publicIdentity.agreement, pairId: "pair-ab"
        )
        #expect(opened == plaintext)
    }

    @Test("open with an agreement key that isn't the intended recipient's throws")
    func openWithWrongRecipientKeyThrows() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let charlie = try charlieIdentity()
        let sealed = try Envelope.sealBootstrap(
            plaintext: Data("secret".utf8), from: alice, to: bob.publicIdentity, pairId: "pair-ab"
        )
        #expect(throws: (any Error).self) {
            try Envelope.openBootstrap(
                sealed, with: charlie.agreement, senderAgreementKey: alice.publicIdentity.agreement, pairId: "pair-ab"
            )
        }
    }

    @Test("a tampered combined blob fails the authentication tag check")
    func tamperedBlobThrows() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let sealed = try Envelope.sealBootstrap(
            plaintext: Data("secret".utf8), from: alice, to: bob.publicIdentity, pairId: "pair-ab"
        )
        var tamperedBytes = [UInt8](sealed.sealed)
        tamperedBytes[tamperedBytes.count - 1] ^= 0xFF // flip a byte inside the auth tag
        let tampered = try SealedEnvelope(
            sealed: Data(tamperedBytes),
            senderDID: sealed.senderDID,
            recipientDID: sealed.recipientDID,
            pairId: sealed.pairId
        )
        #expect(throws: (any Error).self) {
            try Envelope.openBootstrap(
                tampered, with: bob.agreement, senderAgreementKey: alice.publicIdentity.agreement, pairId: "pair-ab"
            )
        }
    }

    @Test("opening with a different pairId than seal used throws EnvelopeError.pairIdMismatch")
    func wrongPairIdThrows() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let sealed = try Envelope.sealBootstrap(
            plaintext: Data("secret".utf8), from: alice, to: bob.publicIdentity, pairId: "pair-ab"
        )
        #expect(throws: EnvelopeError.pairIdMismatch) {
            try Envelope.openBootstrap(
                sealed, with: bob.agreement, senderAgreementKey: alice.publicIdentity.agreement, pairId: "pair-xy"
            )
        }
    }

    @Test("a hand-crafted SealedEnvelope whose pairId field agrees with the argument, but whose sealed bytes were derived under a different pairId, fails the auth tag check (not pairIdMismatch)")
    func mismatchedDerivationPairIdFailsAuthTag() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        // seal() derives the key using "pair-real", but the caller
        // relabels the envelope's own pairId field to "pair-claimed"
        // before it reaches open(). The explicit equality check passes
        // (both say "pair-claimed"), so this must fall through to the
        // HKDF-derived-key mismatch, surfaced as an auth-tag failure —
        // proving the pairId check isn't a substitute for the real
        // cryptographic binding, only a cheaper first line of defense.
        let sealed = try Envelope.sealBootstrap(
            plaintext: Data("secret".utf8), from: alice, to: bob.publicIdentity, pairId: "pair-real"
        )
        let relabeled = try SealedEnvelope(
            sealed: sealed.sealed,
            senderDID: sealed.senderDID,
            recipientDID: sealed.recipientDID,
            pairId: "pair-claimed"
        )
        #expect(throws: (any Error).self) {
            try Envelope.openBootstrap(
                relabeled, with: bob.agreement, senderAgreementKey: alice.publicIdentity.agreement,
                pairId: "pair-claimed"
            )
        }
    }
}

// MARK: - Envelope.open expectedRecipientDID

/// `Envelope.open`'s OPT-IN `expectedRecipientDID` parameter: `nil`
/// performs no check, a DID makes the check active.
@Suite("Envelope.open — expectedRecipientDID")
struct EnvelopeRecipientDIDCheckTests {
    @Test("open with a matching expectedRecipientDID succeeds exactly like the default-nil path")
    func matchingExpectedRecipientDIDSucceeds() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let plaintext = Data("hello bob".utf8)
        let sealed = try Envelope.sealBootstrap(plaintext: plaintext, from: alice, to: bob.publicIdentity, pairId: "pair-ab")
        let opened = try Envelope.openBootstrap(
            sealed, with: bob.agreement, senderAgreementKey: alice.publicIdentity.agreement, pairId: "pair-ab",
            expectedRecipientDID: bob.did
        )
        #expect(opened == plaintext)
    }

    @Test("open with a mismatched expectedRecipientDID throws recipientMismatch, BEFORE decryption is attempted")
    func mismatchedExpectedRecipientDIDThrowsBeforeDecryption() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let charlie = try charlieIdentity()
        // Sealed genuinely for Bob — Bob's own agreement key correctly
        // opens it — but the CALLER expected Charlie. If this check ran
        // AFTER decryption (or not at all), the call would either
        // succeed outright or fail with an opaque CryptoKit auth-tag
        // error; it must instead fail with the specific, diagnosable
        // recipientMismatch, proving the check runs first.
        let sealed = try Envelope.sealBootstrap(
            plaintext: Data("secret".utf8), from: alice, to: bob.publicIdentity, pairId: "pair-ab"
        )
        #expect(throws: EnvelopeError.recipientMismatch) {
            try Envelope.openBootstrap(
                sealed, with: bob.agreement, senderAgreementKey: alice.publicIdentity.agreement, pairId: "pair-ab",
                expectedRecipientDID: charlie.did
            )
        }
    }

    @Test("omitting expectedRecipientDID (the default) performs no check")
    func omittedExpectedRecipientDIDSkipsTheCheck() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let plaintext = Data("hello bob, no recipient check".utf8)
        let sealed = try Envelope.sealBootstrap(plaintext: plaintext, from: alice, to: bob.publicIdentity, pairId: "pair-ab")
        // No expectedRecipientDID argument at all — every existing
        // caller's call shape, unchanged.
        let opened = try Envelope.openBootstrap(
            sealed, with: bob.agreement, senderAgreementKey: alice.publicIdentity.agreement, pairId: "pair-ab"
        )
        #expect(opened == plaintext)
    }

    /// THE CLAIM THE RELAY COURIER'S CALL SITE RESTS ON, pinned here
    /// because it is the subtle one and a future reader WILL get it
    /// wrong: a DID-derived `pairId` does NOT subsume the recipient
    /// check.
    ///
    /// A receiver passes `expectedRecipientDID` even though its `pairId` is
    /// `PairID.derive(myDID, peerDID)` and is equality-checked here. The
    /// tempting deletion — "the pairId already commits to my DID, so the
    /// recipient check is dead weight" — is FALSE, and this test is the
    /// counterexample: `pairId` is a HASH, nothing recomputes its preimage,
    /// so an envelope carrying the RIGHT `pairId` and a `recipient_did`
    /// naming a third party sails straight through every other check. The
    /// `pairId` chain refuses an envelope KEYED elsewhere; only this
    /// parameter refuses one LABELLED elsewhere.
    ///
    /// Built through the internal `Envelope.derivedKey(rawSharedSecret:
    /// pairId:)` seam because `seal` can only ever write an honest
    /// `recipientDID` — the seam is the sole way to construct the
    /// dishonest-but-cryptographically-valid envelope a malicious peer
    /// would actually send. (Which also shows the seam is the production
    /// key: the box it builds opens under the real `Envelope.open`.)
    @Test("a correct DID-derived pairId does NOT subsume the recipient check — only expectedRecipientDID catches a third-party recipient_did")
    func correctPairIdDoesNotSubsumeTheRecipientCheck() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let charlie = try charlieIdentity()
        // The ordinary pairId construction.
        let pairId = PairID.derive(alice.did, bob.did)
        let plaintext = Data("sealed for bob, addressed to charlie".utf8)

        // A malicious-but-valid envelope: real key for the alice↔bob
        // pair, real AAD, real pairId — and a lying recipient_did.
        let raw = try alice.agreement
            .sharedSecretFromKeyAgreement(with: bob.agreement.publicKey)
            .withUnsafeBytes { Data($0) }
        let key = try Envelope.derivedKey(rawSharedSecret: raw, pairId: pairId)
        var aad = Data()
        for field in [alice.did, charlie.did] {
            let bytes = Data(field.utf8)
            var length = UInt32(bytes.count).bigEndian
            withUnsafeBytes(of: &length) { aad.append(contentsOf: $0) }
            aad.append(bytes)
        }
        let box = try ChaChaPoly.seal(plaintext, using: key, authenticating: aad)
        let sealed = try SealedEnvelope(
            sealed: box.combined, senderDID: alice.did, recipientDID: charlie.did, pairId: pairId
        )

        // THE GAP, demonstrated: without the parameter, Bob's own key
        // opens it and nothing objects to `recipient_did` naming
        // Charlie. pairIdMismatch does not fire — the pairId is correct.
        let openedUnchecked = try Envelope.openBootstrap(
            sealed, with: bob.agreement, senderAgreementKey: alice.publicIdentity.agreement, pairId: pairId
        )
        #expect(openedUnchecked == plaintext)

        // With `expectedRecipientDID` it is rejected, before decryption.
        #expect(throws: EnvelopeError.recipientMismatch) {
            try Envelope.openBootstrap(
                sealed, with: bob.agreement, senderAgreementKey: alice.publicIdentity.agreement, pairId: pairId,
                expectedRecipientDID: bob.did
            )
        }
    }

    @Test("when BOTH pairId and expectedRecipientDID are wrong, pairIdMismatch wins")
    func pairIdMismatchTakesPriorityOverRecipientMismatch() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let charlie = try charlieIdentity()
        let sealed = try Envelope.sealBootstrap(
            plaintext: Data("secret".utf8), from: alice, to: bob.publicIdentity, pairId: "pair-ab"
        )
        #expect(throws: EnvelopeError.pairIdMismatch) {
            try Envelope.openBootstrap(
                sealed, with: bob.agreement, senderAgreementKey: alice.publicIdentity.agreement, pairId: "pair-xy",
                expectedRecipientDID: charlie.did
            )
        }
    }
}

// MARK: - Envelope AAD binding

/// `senderDID`/`recipientDID` are ChaCha20-Poly1305 additional
/// authenticated data — tampering with either, on an otherwise-untouched
/// `SealedEnvelope`, fails the SAME authentication-tag check a tampered
/// ciphertext fails (mirrors
/// `EnvelopeTests.tamperedBlobThrows`'s pattern exactly, but tampers
/// metadata instead of ciphertext bytes).
@Suite("Envelope AAD binding — senderDID/recipientDID are authenticated")
struct EnvelopeAADBindingTests {
    @Test("a SealedEnvelope with its recipientDID swapped to a different (still well-formed) did:key fails to open")
    func tamperedRecipientDIDFailsAuthentication() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let charlie = try charlieIdentity()
        let sealed = try Envelope.sealBootstrap(
            plaintext: Data("secret".utf8), from: alice, to: bob.publicIdentity, pairId: "pair-ab"
        )
        // Relabel recipientDID to Charlie's — SealedEnvelope's own
        // construction validation only checks DID SHAPE (DIDKey.decode
        // succeeds for any well-formed did:key), so this value
        // constructs fine; the AEAD tag is what must catch it.
        let tampered = try SealedEnvelope(
            sealed: sealed.sealed, senderDID: sealed.senderDID, recipientDID: charlie.did, pairId: sealed.pairId
        )
        #expect(throws: (any Error).self) {
            try Envelope.openBootstrap(
                tampered, with: bob.agreement, senderAgreementKey: alice.publicIdentity.agreement, pairId: "pair-ab"
            )
        }
    }

    @Test("a SealedEnvelope with its senderDID swapped to a different (still well-formed) did:key fails to open")
    func tamperedSenderDIDFailsAuthentication() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let charlie = try charlieIdentity()
        let sealed = try Envelope.sealBootstrap(
            plaintext: Data("secret".utf8), from: alice, to: bob.publicIdentity, pairId: "pair-ab"
        )
        let tampered = try SealedEnvelope(
            sealed: sealed.sealed, senderDID: charlie.did, recipientDID: sealed.recipientDID, pairId: sealed.pairId
        )
        #expect(throws: (any Error).self) {
            try Envelope.openBootstrap(
                tampered, with: bob.agreement, senderAgreementKey: alice.publicIdentity.agreement, pairId: "pair-ab"
            )
        }
    }

    @Test("the honest, untampered path still round-trips (seal and open recompute identical AAD)")
    func honestPathStillRoundTripsWithAAD() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let plaintext = Data("aad is bound but this is the honest path".utf8)
        let sealed = try Envelope.sealBootstrap(plaintext: plaintext, from: alice, to: bob.publicIdentity, pairId: "pair-ab")
        let opened = try Envelope.openBootstrap(
            sealed, with: bob.agreement, senderAgreementKey: alice.publicIdentity.agreement, pairId: "pair-ab"
        )
        #expect(opened == plaintext)
    }
}

// MARK: - Envelope degenerate shared secret (the guard CryptoKit hides)

/// The `Envelope` half of the degenerate-secret guard. Without it,
/// `seal`/`open` in a swift-crypto/BoringSSL build would derive
/// `HKDF(0³²)`, a message key the attacker who supplied the degenerate
/// point also knows. This suite mirrors
/// three-test shape exactly: pin the seam is exact, prove the guard
/// refuses, and document the trap that makes the low-order test look like
/// coverage it isn't.
///
/// `ConnectValidation.validateAgreementPublicKey` is NOT the upstream
/// answer: it rejects only non-canonical encodings (`>= p`), never small
/// order, so five of the seven canonical low-order points below — `0`,
/// `1`, both order-8 u-coordinates, and `p−1` — pass it. (Only `p` and `p+1` are stopped, and
/// only for being non-canonical encodings, which is a different property.)
@Suite("Envelope degenerate shared secret — the all-zero guard (mirrors ConnectKeyConfirmation)")
struct EnvelopeDegenerateSharedSecretTests {
    /// All seven canonical low-order u-coordinates: `0`, `1`, the two
    /// order-8 points, `p−1`, `p`, `p+1`. Same list as
    /// `ConnectKeyConfirmationTests.lowOrderPoints` (which is `private` to
    /// that suite, hence the copy rather than a reference).
    static let lowOrderPoints: [String] = [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
    ]

    /// The two members of `lowOrderPoints` that are ALSO non-canonical
    /// encodings (`>= p`): `p` itself and `p+1`. These are the only two
    /// `ConnectValidation.validateAgreementPublicKey` catches — it
    /// screens encoding, never order. The remaining five reach storage.
    static let nonCanonicalPoints: Set<String> = [
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
    ]

    /// PINS THAT THE TEST SEAM IS EXACT, which is what makes every test
    /// written against it a test of production behaviour — the direct
    /// analogue of `IdentityTests.confirmationKeyMatchesSharedSecretDerivation`.
    /// CryptoKit's `SharedSecret.hkdfDerivedSymmetricKey(using:salt:
    /// sharedInfo:…)` passes `sharedInfo` straight through as HKDF's
    /// `info`, with no extra framing — measured, not assumed. If a future
    /// CryptoKit changed that, this fails loudly instead of the seam
    /// quietly becoming a different function from the one production uses.
    @Test("the raw-IKM seam and SharedSecret.hkdfDerivedSymmetricKey produce byte-identical keys")
    func derivedKeyMatchesSharedSecretDerivation() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let secret = try alice.agreement.sharedSecretFromKeyAgreement(with: bob.agreement.publicKey)
        let viaSharedSecret = secret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: Data("rendezvous-v1".utf8),
            sharedInfo: Data("pair-ab".utf8),
            outputByteCount: 32
        )
        let viaSeam = try Envelope.derivedKey(
            rawSharedSecret: secret.withUnsafeBytes { Data($0) }, pairId: "pair-ab"
        )
        #expect(viaSeam == viaSharedSecret)
    }

    /// AND THE SEAM IS THE KEY `seal` ACTUALLY USED — not merely a
    /// function that agrees with a hand-written HKDF call. Opening a real
    /// sealed box by hand, with the seam's key and the documented AAD,
    /// recovers the plaintext, so the seam is pinned to the production
    /// derivation from BOTH ends. (The conformance harness makes the same
    /// move for its published `derived_key_b64`.)
    @Test("the seam's key opens a box that Envelope.seal actually produced")
    func seamKeyOpensARealSealedBox() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let plaintext = Data("the seam is the production key".utf8)
        let sealed = try Envelope.sealBootstrap(plaintext: plaintext, from: alice, to: bob.publicIdentity, pairId: "pair-ab")
        let raw = try bob.agreement
            .sharedSecretFromKeyAgreement(with: alice.publicIdentity.agreement)
            .withUnsafeBytes { Data($0) }
        let key = try Envelope.derivedKey(rawSharedSecret: raw, pairId: "pair-ab")
        var aad = Data()
        for field in [alice.did, bob.did] {
            let bytes = Data(field.utf8)
            var length = UInt32(bytes.count).bigEndian
            withUnsafeBytes(of: &length) { aad.append(contentsOf: $0) }
            aad.append(bytes)
        }
        let manual = try ChaChaPoly.open(ChaChaPoly.SealedBox(combined: sealed.sealed), using: key, authenticating: aad)
        #expect(manual == plaintext)
    }

    /// THE ONLY TEST THAT REACHES THE GUARD, and the reason the internal
    /// `Envelope.derivedKey(rawSharedSecret:pairId:)` seam exists at all.
    /// CryptoKit throws first for every input that could produce a zero
    /// secret, so a test that goes through `seal`/`open` can never exercise
    /// this branch. The branch is kept because a swift-crypto/BoringSSL
    /// build deliberately does not perform the contributory-behaviour
    /// check.
    ///
    /// DELETE THE GUARD IN `derivedKey` AND THIS TEST GOES RED — it is the
    /// one assertion in the suite that names the behaviour rather than
    /// CryptoKit's.
    @Test("an all-zero shared secret is refused through the internal seam")
    func allZeroSharedSecretIsRefused() throws {
        #expect(throws: EnvelopeError.degenerateAgreementKey) {
            _ = try Envelope.derivedKey(rawSharedSecret: Data(repeating: 0x00, count: 32), pairId: "pair-ab")
        }
        // An empty secret folds into the same case rather than deriving a
        // key from nothing.
        #expect(throws: EnvelopeError.degenerateAgreementKey) {
            _ = try Envelope.derivedKey(rawSharedSecret: Data(), pairId: "pair-ab")
        }
        // Sanity: a single non-zero byte anywhere is enough to pass the
        // guard, so the guard is testing what it claims to.
        var almostZero = Data(repeating: 0x00, count: 32)
        almostZero[31] = 0x01
        #expect(throws: Never.self) {
            _ = try Envelope.derivedKey(rawSharedSecret: almostZero, pairId: "pair-ab")
        }
    }

    /// DOCUMENTED TESTING TRAP: every one of these fails VIA CRYPTOKIT'S
    /// OWN THROW at `sharedSecretFromKeyAgreement`, NOT via the all-zero
    /// guard. All seven construct successfully as a
    /// `Curve25519.KeyAgreement.PublicKey` first — that premise is
    /// asserted, not assumed. So this test proves the FAILURE IS CLOSED on
    /// Apple, and proves nothing whatsoever about the guard. Anyone
    /// deleting the seam because "the low-order test already covers it"
    /// would be deleting the only coverage of the branch a
    /// swift-crypto/BoringSSL build WOULD rely on.
    ///
    /// On Linux, swift-crypto returns all-zero material and the explicit
    /// guard throws `EnvelopeError.degenerateAgreementKey`. Both paths are
    /// tested below. The envelope vector marks this reason advisory;
    /// rejecting before deriving a usable key is the shared invariant.
    @Test("every low-order key fails closed before key derivation on either backend", arguments: EnvelopeDegenerateSharedSecretTests.lowOrderPoints)
    func lowOrderSenderKeyFailsClosed(pointHex: String) throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let point = hexData(pointHex)
        // The premise: CryptoKit ACCEPTS all seven as public keys.
        let degenerate = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: point)
        // And `ConnectValidation` screens ENCODING, NOT ORDER, so it
        // stops only the two encodings that are `>= p` (`p` and `p+1`).
        // The other five — `0`, `1`, both order-8 points, `p−1` — pass
        // validation, which is why the guard cannot be delegated upstream.
        if Self.nonCanonicalPoints.contains(pointHex) {
            #expect(throws: ConnectError.nonCanonicalAgreementKey) {
                try ConnectValidation.validateAgreementPublicKey(point)
            }
        } else {
            #expect(throws: Never.self) {
                try ConnectValidation.validateAgreementPublicKey(point)
            }
        }
        let sealed = try Envelope.sealBootstrap(
            plaintext: Data("secret".utf8), from: alice, to: bob.publicIdentity, pairId: "pair-ab"
        )
        // Apple rejects inside key agreement. swift-crypto returns a zero
        // shared secret which our explicit guard MUST reject before HKDF.
        #if canImport(CryptoKit)
        #expect(throws: CryptoKitError.self) {
            _ = try Envelope.openBootstrap(
                sealed, with: bob.agreement, senderAgreementKey: degenerate, pairId: "pair-ab"
            )
        }
        #else
        #expect(throws: EnvelopeError.degenerateAgreementKey) {
            _ = try Envelope.openBootstrap(
                sealed, with: bob.agreement, senderAgreementKey: degenerate, pairId: "pair-ab"
            )
        }
        #endif
        let degenerateRecipient = PairPublicIdentity(
            signing: bob.publicIdentity.signing, agreement: degenerate, pqSigning: bob.publicIdentity.pqSigning
        )
        #if canImport(CryptoKit)
        #expect(throws: CryptoKitError.self) {
            _ = try Envelope.sealBootstrap(
                plaintext: Data("secret".utf8), from: alice, to: degenerateRecipient, pairId: "pair-ab"
            )
        }
        #else
        #expect(throws: EnvelopeError.degenerateAgreementKey) {
            _ = try Envelope.sealBootstrap(
                plaintext: Data("secret".utf8), from: alice, to: degenerateRecipient, pairId: "pair-ab"
            )
        }
        #endif
    }
}

// MARK: - SealedEnvelope construction/decode validation

/// The `sealed_envelope` JSON Schema pins `^did:key:z` on `sender_did` /
/// `recipient_did`. `SealedEnvelope.init`/`init(from:)` validate both DIDs
/// (via `DIDKey.decode`) and `pairId` (non-empty, control-character-free,
/// mirroring `Mandate.validateIdentityField`'s posture), throwing
/// `SealedEnvelopeError`. `Envelope.seal` always emits real `did:key`s, so
/// the honest path is unaffected — see the round-trip test below.
@Suite("SealedEnvelope construction/decode validation")
struct SealedEnvelopeValidationTests {
    @Test("init throws invalidSenderDID when senderDID doesn't decode as a well-formed did:key")
    func initRejectsGarbageSenderDID() throws {
        let bob = try bobIdentity()
        do {
            _ = try SealedEnvelope(
                sealed: Data("ciphertext".utf8), senderDID: "not-a-did", recipientDID: bob.did, pairId: "pair-ab"
            )
            Issue.record("expected SealedEnvelopeError.invalidSenderDID but init succeeded")
        } catch let error as SealedEnvelopeError {
            #expect(error == .invalidSenderDID)
        } catch {
            Issue.record("expected SealedEnvelopeError, got \(error)")
        }
    }

    @Test("init throws invalidRecipientDID when recipientDID doesn't decode as a well-formed did:key")
    func initRejectsGarbageRecipientDID() throws {
        let alice = try aliceIdentity()
        do {
            _ = try SealedEnvelope(
                sealed: Data("ciphertext".utf8), senderDID: alice.did, recipientDID: "not-a-did", pairId: "pair-ab"
            )
            Issue.record("expected SealedEnvelopeError.invalidRecipientDID but init succeeded")
        } catch let error as SealedEnvelopeError {
            #expect(error == .invalidRecipientDID)
        } catch {
            Issue.record("expected SealedEnvelopeError, got \(error)")
        }
    }

    @Test("init throws invalidPairId when pairId is empty")
    func initRejectsEmptyPairId() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        do {
            _ = try SealedEnvelope(
                sealed: Data("ciphertext".utf8), senderDID: alice.did, recipientDID: bob.did, pairId: ""
            )
            Issue.record("expected SealedEnvelopeError.invalidPairId but init succeeded")
        } catch let error as SealedEnvelopeError {
            #expect(error == .invalidPairId)
        } catch {
            Issue.record("expected SealedEnvelopeError, got \(error)")
        }
    }

    @Test("init throws invalidPairId when pairId contains an ASCII control character")
    func initRejectsControlCharacterPairId() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        do {
            _ = try SealedEnvelope(
                sealed: Data("ciphertext".utf8), senderDID: alice.did, recipientDID: bob.did,
                pairId: "pair\u{0007}ab"
            )
            Issue.record("expected SealedEnvelopeError.invalidPairId but init succeeded")
        } catch let error as SealedEnvelopeError {
            #expect(error == .invalidPairId)
        } catch {
            Issue.record("expected SealedEnvelopeError, got \(error)")
        }
    }

    /// IDENTIFIER — a `pairId` is a derived SHA-256 hex string nothing
    /// renders, so §15.4's reordering attack does not reach it; the rule
    /// applies because a bidi control in one has no legitimate reading,
    /// and closing the class costs nothing. Same reason string,
    /// `invalidPairId`, as the empty and ASCII-control cases: one class
    /// of rejection whose membership widened.
    @Test("init throws invalidPairId when pairId contains a bidi control (§15.4, identifier)")
    func initRejectsBidiControlPairId() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        for value: UInt32 in [0x061C, 0x200E, 0x200F, 0x202E, 0x2066, 0x2069] {
            #expect(
                throws: SealedEnvelopeError.invalidPairId,
                "U+\(String(format: "%04X", value)) must be refused"
            ) {
                _ = try SealedEnvelope(
                    sealed: Data("ciphertext".utf8), senderDID: alice.did, recipientDID: bob.did,
                    pairId: "pair\(Unicode.Scalar(value)!)ab"
                )
            }
        }
    }

    @Test("decode throws invalidSenderDID for a hand-crafted payload with a garbage sender_did")
    func decodeRejectsGarbageSenderDID() throws {
        let bob = try bobIdentity()
        let json = Data("""
        {"sealed":"aGVsbG8=","sender_did":"not-a-did","recipient_did":"\(bob.did)","pair_id":"pair-ab"}
        """.utf8)
        do {
            _ = try DaywardWireCoding.decoder().decode(SealedEnvelope.self, from: json)
            Issue.record("expected SealedEnvelopeError.invalidSenderDID but decode succeeded")
        } catch let error as SealedEnvelopeError {
            #expect(error == .invalidSenderDID)
        } catch {
            Issue.record("expected SealedEnvelopeError, got \(error)")
        }
    }

    @Test("decode throws invalidRecipientDID for a hand-crafted payload with a garbage recipient_did")
    func decodeRejectsGarbageRecipientDID() throws {
        let alice = try aliceIdentity()
        let json = Data("""
        {"sealed":"aGVsbG8=","sender_did":"\(alice.did)","recipient_did":"not-a-did","pair_id":"pair-ab"}
        """.utf8)
        do {
            _ = try DaywardWireCoding.decoder().decode(SealedEnvelope.self, from: json)
            Issue.record("expected SealedEnvelopeError.invalidRecipientDID but decode succeeded")
        } catch let error as SealedEnvelopeError {
            #expect(error == .invalidRecipientDID)
        } catch {
            Issue.record("expected SealedEnvelopeError, got \(error)")
        }
    }

    @Test("decode throws invalidPairId for a hand-crafted payload with an empty pair_id")
    func decodeRejectsEmptyPairId() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let json = Data("""
        {"sealed":"aGVsbG8=","sender_did":"\(alice.did)","recipient_did":"\(bob.did)","pair_id":""}
        """.utf8)
        do {
            _ = try DaywardWireCoding.decoder().decode(SealedEnvelope.self, from: json)
            Issue.record("expected SealedEnvelopeError.invalidPairId but decode succeeded")
        } catch let error as SealedEnvelopeError {
            #expect(error == .invalidPairId)
        } catch {
            Issue.record("expected SealedEnvelopeError, got \(error)")
        }
    }

    @Test("the honest path (Envelope.seal, real did:keys) still round-trips through encode/decode")
    func honestPathRoundTripStillGreen() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let sealed = try Envelope.sealBootstrap(
            plaintext: Data("hello dayward".utf8), from: alice, to: bob.publicIdentity, pairId: "pair-ab"
        )
        let encoder = DaywardWireCoding.encoder()
        let decoder = DaywardWireCoding.decoder()
        let data = try encoder.encode(sealed)
        let decoded = try decoder.decode(SealedEnvelope.self, from: data)
        #expect(decoded == sealed)
    }
}

// MARK: - SignedEnvelope

@Suite("SignedEnvelope — encrypt-then-sign")
struct SignedEnvelopeTests {
    @Test("sign then verifyAndExtract round-trips to an equal SealedEnvelope")
    func signVerifyRoundTrip() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let sealed = try Envelope.sealBootstrap(plaintext: Data("hi".utf8), from: alice, to: bob.publicIdentity, pairId: "pair-ab")
        let signed = try SignedEnvelope.sign(sealed, with: alice.signer)
        let extracted = try signed.verifyAndExtract(with: alice.publicIdentity.verifier)
        #expect(extracted == sealed)
    }

    @Test("verifyAndExtract with the wrong signing key throws")
    func verifyWithWrongKeyThrows() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let sealed = try Envelope.sealBootstrap(plaintext: Data("hi".utf8), from: alice, to: bob.publicIdentity, pairId: "pair-ab")
        let signed = try SignedEnvelope.sign(sealed, with: alice.signer)
        #expect(throws: JWSError.self) {
            _ = try signed.verifyAndExtract(with: bob.publicIdentity.verifier)
        }
    }

    /// The full re-signing/stripping attack sequence: Mallory takes the
    /// (unencrypted-metadata) `SealedEnvelope` Alice addressed to Bob,
    /// re-signs those SAME bytes under HER OWN key, and hands the result
    /// to a relay. The JWS really is a valid signature by Mallory, so
    /// without the binding check `verifyAndExtract(with: mallory's public
    /// key)` would return a `SealedEnvelope` that claims Alice as sender.
    /// The binding check must refuse.
    @Test("re-signing a stolen SealedEnvelope under a different key throws senderBindingMismatch")
    func reSigningAttackThrows() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let mallory = try charlieIdentity()

        let sealed = try Envelope.sealBootstrap(plaintext: Data("hi bob".utf8), from: alice, to: bob.publicIdentity, pairId: "pair-ab")
        #expect(sealed.senderDID == alice.did)

        // Mallory never needs Alice's private key — only the
        // SealedEnvelope value itself (its sender/recipient/pairId
        // fields are plaintext on the wire, only `sealed.sealed` is
        // ciphertext) — and re-signs those same bytes under her own key.
        let mallorySigned = try SignedEnvelope.sign(sealed, with: mallory.signer)

        // Sanity: the underlying JWS really is validly signed by
        // Mallory — proving it's the binding check, not signature
        // validity, that catches this attack.
        _ = try JWS.verify(mallorySigned.jws, with: mallory.publicIdentity.verifier, purpose: .envelope)

        #expect(throws: SignedEnvelopeError.senderBindingMismatch) {
            _ = try mallorySigned.verifyAndExtract(with: mallory.publicIdentity.verifier)
        }
    }

    /// The binding check refuses no honest envelope: one Alice signs
    /// herself, verified under Alice's own key, must succeed.
    @Test("the honest-path sign→verifyAndExtract succeeds under the binding check")
    func honestPathSucceedsUnderTheBindingCheck() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let sealed = try Envelope.sealBootstrap(plaintext: Data("hi bob".utf8), from: alice, to: bob.publicIdentity, pairId: "pair-ab")
        let signed = try SignedEnvelope.sign(sealed, with: alice.signer)
        let extracted = try signed.verifyAndExtract(with: alice.publicIdentity.verifier)
        #expect(extracted == sealed)
    }
}

// MARK: - SignedEnvelope jws shape validation

/// `signed_envelope.schema.json` pins the RFC 7515 compact-serialization
/// `jws` pattern (`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`), and
/// a Swift-accepted value must never fail a peer's schema validation
/// (`Schemas/README.md`, "Known schema-vs-code strictness deltas").
/// `SignedEnvelope.init`/`init(from:)` validate the shape, throwing
/// `SignedEnvelopeError.invalidJWSShape`.
@Suite("SignedEnvelope jws shape validation")
struct SignedEnvelopeJWSShapeTests {
    @Test(
        "init throws invalidJWSShape for a malformed jws string",
        arguments: [
            "",                                  // empty
            "only-one-part",                      // 1 part
            "two.parts",                          // 2 parts
            "a.b.c.d",                             // 4 parts
            "a..c",                                // empty middle segment
            ".b.c",                                // empty first segment
            "a.b.",                                // empty last segment
            "a.b.c=",                              // padding character
            "a.b+.c",                              // '+' (standard, not url-safe, base64)
            "a.b/.c",                              // '/' (standard, not url-safe, base64)
            "a. b.c"                               // embedded space
        ]
    )
    func initRejectsMalformedShape(jws: String) throws {
        #expect(throws: SignedEnvelopeError.invalidJWSShape) {
            _ = try SignedEnvelope(jws: jws)
        }
    }

    @Test("init accepts a well-shaped 3-part base64url string, even one that isn't a real signature")
    func initAcceptsWellShapedNonsenseJWS() throws {
        // Shape validation is SHAPE only, not semantic — a syntactically
        // valid-looking 3-part base64url string that isn't actually a
        // valid signature still constructs; `verifyAndExtract` (via
        // `JWS.verify`) is what catches semantic invalidity.
        let signed = try SignedEnvelope(jws: "aGVsbG8.d29ybGQ.c2lnbmF0dXJl")
        #expect(signed.jws == "aGVsbG8.d29ybGQ.c2lnbmF0dXJl")
    }

    @Test("decode throws invalidJWSShape for a hand-crafted payload with a malformed jws field")
    func decodeRejectsMalformedShape() throws {
        let json = Data(#"{"jws":"not-even-close-to-a-jws"}"#.utf8)
        #expect(throws: SignedEnvelopeError.invalidJWSShape) {
            _ = try DaywardWireCoding.decoder().decode(SignedEnvelope.self, from: json)
        }
    }

    @Test("the honest path (SignedEnvelope.sign) still round-trips through encode/decode")
    func honestPathStillRoundTrips() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let sealed = try Envelope.sealBootstrap(plaintext: Data("hi".utf8), from: alice, to: bob.publicIdentity, pairId: "pair-ab")
        let signed = try SignedEnvelope.sign(sealed, with: alice.signer)
        let data = try DaywardWireCoding.encoder().encode(signed)
        let decoded = try DaywardWireCoding.decoder().decode(SignedEnvelope.self, from: data)
        #expect(decoded == signed)
    }
}

// MARK: - MandateSigner

@Suite("MandateSigner")
struct MandateSignerTests {
    @Test("sign then verify round-trips to an equal Mandate")
    func signVerifyRoundTrip() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let mandate = try mandateFixture(issuerDID: alice.did, subjectDID: bob.did)
        let jws = try MandateSigner.sign(mandate, with: alice.signer)
        let verified = try MandateSigner.verify(jws, expectedIssuerDID: alice.did, issuerPQSigningPublicKey: alice.pqSigningPublicKey)
        #expect(verified == mandate)
    }

    @Test("verify throws issuerMismatch when the mandate's own issuerDID field disagrees with expectedIssuerDID")
    func issuerMismatchThrows() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        // The mandate claims bob as issuer, but is actually signed by alice's
        // key under alice's DID — the signature check against
        // expectedIssuerDID: alice.did succeeds, so issuerMismatch is the only
        // thing left that can catch this. `MandateSigner.sign` itself REFUSES
        // to produce this exact JWS (self-binding: signingKey's did:key must
        // equal mandate.issuerDID) — see signThrowsWhenSignerIsNotIssuer below
        // — so this builds the JWS via the lower-level `JWS.sign` directly,
        // simulating a peer (or forged message) that doesn't self-check at sign
        // time, to confirm `verify` still independently catches the mismatch.
        let mandate = try mandateFixture(issuerDID: bob.did, subjectDID: bob.did)
        let payload = try DaywardWireCoding.encoder().encode(mandate)
        let jws = try JWS.sign(payload: payload, with: alice.signer, purpose: .mandate)
        do {
            _ = try MandateSigner.verify(jws, expectedIssuerDID: alice.did, issuerPQSigningPublicKey: alice.pqSigningPublicKey)
            Issue.record("expected MandateSignerError.issuerMismatch")
        } catch let error as MandateSignerError {
            #expect(error == .issuerMismatch)
        } catch {
            Issue.record("expected MandateSignerError, got \(error)")
        }
    }

    @Test("verify throws when the JWS was actually signed by a key different from the one embedded in issuerDID")
    func signedByWrongKeyThrows() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        // The mandate honestly declares alice as issuer, but is signed with
        // bob's key — the did:key embedded in issuerDID doesn't match the key
        // that actually produced the signature. `MandateSigner.sign` itself
        // refuses this exact pairing, so this builds the JWS via the
        // lower-level `JWS.sign` directly — see signThrowsWhenSignerIsNotIssuer
        // below for the sign-time rejection.
        let mandate = try mandateFixture(issuerDID: alice.did, subjectDID: bob.did)
        let payload = try DaywardWireCoding.encoder().encode(mandate)
        let jws = try JWS.sign(payload: payload, with: bob.signer, purpose: .mandate)
        #expect(throws: JWSError.self) {
            _ = try MandateSigner.verify(jws, expectedIssuerDID: alice.did, issuerPQSigningPublicKey: alice.pqSigningPublicKey)
        }
    }

    // MARK: - MandateSigner.sign self-binding (fail fast, before any JWS is
    // produced)

    @Test("sign throws signerNotIssuer when signingKey's did:key doesn't equal mandate.issuerDID")
    func signThrowsWhenSignerIsNotIssuer() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        // mandate.issuerDID claims bob, but the caller signs with
        // alice's key — self-binding must fail fast, before any
        // `JWS.sign` call happens (i.e. no JWS is ever produced for this
        // mismatched pairing).
        let mandate = try mandateFixture(issuerDID: bob.did, subjectDID: bob.did)
        #expect(throws: MandateSignerError.signerNotIssuer) {
            _ = try MandateSigner.sign(mandate, with: alice.signer)
        }
    }

    @Test("verify throws didMismatch when expectedIssuerDID isn't a well-formed did:key")
    func malformedExpectedIssuerDIDThrows() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let mandate = try mandateFixture(issuerDID: alice.did, subjectDID: bob.did)
        let jws = try MandateSigner.sign(mandate, with: alice.signer)
        #expect(throws: MandateSignerError.didMismatch) {
            _ = try MandateSigner.verify(jws, expectedIssuerDID: "not-a-did", issuerPQSigningPublicKey: alice.pqSigningPublicKey)
        }
    }
}

// MARK: - ConnectRequest / ConnectAccept

@Suite("ConnectRequest — connect handshake wire format")
struct ConnectRequestTests {
    private static let fixtureKeyBytes = Data(repeating: 0x09, count: 32)
    private static let fixtureDID = "did:key:z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp"
    private static let fixtureSessionId = "session-alex-1"

    @Test("encodes to the exact pinned golden JSON")
    func encodesGoldenFixture() throws {
        let request = try ConnectRequest(
            displayName: "Alex",
            signingDID: Self.fixtureDID,
            agreementPublicKey: Self.fixtureKeyBytes,
            sentAt: fixedSentAt(),
            sessionId: Self.fixtureSessionId,
            initiatorPQSigningKeyCommitment: PQFixture.pqSigningKeyCommitment
        )
        let data = try DaywardWireCoding.encoder().encode(request)
        let encoded = String(decoding: data, as: UTF8.self)
        // Key order is `.sortedKeys` alphabetical: `session_id` sorts between
        // `sent_at` and `signing_did`.
        let golden = "{\"agreement_public_key\":\"\(Self.fixtureKeyBytes.base64EncodedString())\"," +
            "\"display_name\":\"Alex\"," +
            // The canonical encoder escapes "/" as "\\/" (Spec/PROTOCOL.md §6).
            "\"initiator_pq_signing_key_commitment\":\"\(PQFixture.pqSigningKeyCommitment.base64EncodedString().replacingOccurrences(of: "/", with: "\\/"))\"," +
            "\"sent_at\":\"2026-08-02T12:34:56Z\"," +
            "\"session_id\":\"\(Self.fixtureSessionId)\"," +
            "\"signing_did\":\"\(Self.fixtureDID)\"}"
        #expect(encoded == golden)
    }

    @Test("decoding the golden fixture round-trips to an equal value")
    func decodesGoldenFixtureBackToEquality() throws {
        let request = try ConnectRequest(
            displayName: "Alex",
            signingDID: Self.fixtureDID,
            agreementPublicKey: Self.fixtureKeyBytes,
            sentAt: fixedSentAt(),
            sessionId: Self.fixtureSessionId,
            initiatorPQSigningKeyCommitment: PQFixture.pqSigningKeyCommitment
        )
        let data = try DaywardWireCoding.encoder().encode(request)
        let decoded = try DaywardWireCoding.decoder().decode(ConnectRequest.self, from: data)
        #expect(decoded == request)
    }

    @Test("a display name containing a control character throws")
    func controlCharacterDisplayNameThrows() {
        #expect(throws: ConnectError.invalidDisplayName) {
            _ = try ConnectRequest(
                displayName: "Alex\r\nSTATUS:CANCELLED",
                signingDID: Self.fixtureDID,
                agreementPublicKey: Self.fixtureKeyBytes,
                sentAt: fixedSentAt(),
                sessionId: Self.fixtureSessionId,
                initiatorPQSigningKeyCommitment: PQFixture.pqSigningKeyCommitment
            )
        }
    }

    @Test("an all-whitespace display name throws")
    func whitespaceOnlyDisplayNameThrows() {
        #expect(throws: ConnectError.invalidDisplayName) {
            _ = try ConnectRequest(
                displayName: "   ",
                signingDID: Self.fixtureDID,
                agreementPublicKey: Self.fixtureKeyBytes,
                sentAt: fixedSentAt(),
                sessionId: Self.fixtureSessionId,
                initiatorPQSigningKeyCommitment: PQFixture.pqSigningKeyCommitment
            )
        }
    }

    // MARK: SECURITY.md §15.4 — bidi controls in peer-supplied display text

    /// THE HEADLINE CASE. `display_name` is the string this protocol's own
    /// consent sentence interpolates — *"«name» wants to connect with
    /// you."* — so a RIGHT-TO-LEFT OVERRIDE inside it reorders the
    /// application's own trusted sentence on the one screen whose entire
    /// job is to state what a human is authorising. Same reason string as
    /// every other `display_name` rejection: the CLASS is "there is an
    /// invisible character in this text", and the set that class covers is
    /// what changed.
    @Test("a display name containing U+202E RIGHT-TO-LEFT OVERRIDE throws (SECURITY.md §15.4)")
    func rightToLeftOverrideDisplayNameThrows() {
        #expect(throws: ConnectError.invalidDisplayName) {
            _ = try ConnectRequest(
                displayName: "Alex\u{202E}gpj.exe",
                signingDID: Self.fixtureDID,
                agreementPublicKey: Self.fixtureKeyBytes,
                sentAt: fixedSentAt(),
                sessionId: Self.fixtureSessionId,
                initiatorPQSigningKeyCommitment: PQFixture.pqSigningKeyCommitment
            )
        }
    }

    @Test(
        "every one of the twelve Bidi_Control=Yes scalars is refused in a display name",
        arguments: [
            0x061C, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
            0x2066, 0x2067, 0x2068, 0x2069
        ] as [UInt32]
    )
    func everyBidiControlScalarIsRefusedInDisplayName(scalar: UInt32) {
        let name = "Alex\(Unicode.Scalar(scalar)!)Smith"
        #expect(throws: ConnectError.invalidDisplayName, "U+\(String(format: "%04X", scalar)) must be refused") {
            _ = try ConnectRequest(
                displayName: name,
                signingDID: Self.fixtureDID,
                agreementPublicKey: Self.fixtureKeyBytes,
                sentAt: fixedSentAt(),
                sessionId: Self.fixtureSessionId,
                initiatorPQSigningKeyCommitment: PQFixture.pqSigningKeyCommitment
            )
        }
    }

    /// The other half of the rule, and the reason it is the twelve and
    /// not the whole `Cf` category: U+200D ZWJ carries every multi-person
    /// emoji sequence and U+200C ZWNJ carries Persian/Arabic/Indic text,
    /// and U+2028/U+2029 are pinned ACCEPTED by
    /// `wire_encoding.json`'s `accept_title_line_separator_not_escaped`.
    @Test("format characters that are NOT bidi controls stay accepted in a display name")
    func nonBidiFormatCharactersStayAcceptedInDisplayName() throws {
        for name in ["👩‍👩‍👧", "بی‌نظیر", "Alex\u{2028}Smith", "Alex\u{2029}Smith", "Оля"] {
            _ = try ConnectRequest(
                displayName: name,
                signingDID: Self.fixtureDID,
                agreementPublicKey: Self.fixtureKeyBytes,
                sentAt: fixedSentAt(),
                sessionId: Self.fixtureSessionId,
                initiatorPQSigningKeyCommitment: PQFixture.pqSigningKeyCommitment
            )
        }
    }

    @Test("fractional-second sentAt is floored to the whole second")
    func fractionalSentAtIsFloored() throws {
        let withFraction = fixedSentAt().addingTimeInterval(0.75)
        let request = try ConnectRequest(
            displayName: "Alex",
            signingDID: Self.fixtureDID,
            agreementPublicKey: Self.fixtureKeyBytes,
            sentAt: withFraction,
            sessionId: Self.fixtureSessionId,
            initiatorPQSigningKeyCommitment: PQFixture.pqSigningKeyCommitment
        )
        #expect(request.sentAt == fixedSentAt())
    }

    // MARK: agreementPublicKey / signingDID / displayName-length validation

    @Test("an agreement public key that isn't exactly 32 bytes throws invalidAgreementKey", arguments: [0, 31, 33])
    func invalidAgreementKeyLengthThrows(byteCount: Int) throws {
        do {
            _ = try ConnectRequest(
                displayName: "Alex",
                signingDID: Self.fixtureDID,
                agreementPublicKey: Data(repeating: 0x09, count: byteCount),
                sentAt: fixedSentAt(),
                sessionId: Self.fixtureSessionId,
                initiatorPQSigningKeyCommitment: PQFixture.pqSigningKeyCommitment
            )
            Issue.record("expected ConnectError.invalidAgreementKey(\(byteCount))")
        } catch let error as ConnectError {
            #expect(error == .invalidAgreementKey(byteCount))
        } catch {
            Issue.record("expected ConnectError, got \(error)")
        }
    }

    @Test("a signingDID that doesn't parse as a well-formed did:key throws invalidSigningDID")
    func malformedSigningDIDThrows() {
        #expect(throws: ConnectError.invalidSigningDID) {
            _ = try ConnectRequest(
                displayName: "Alex",
                signingDID: "not-a-did",
                agreementPublicKey: Self.fixtureKeyBytes,
                sentAt: fixedSentAt(),
                sessionId: Self.fixtureSessionId,
                initiatorPQSigningKeyCommitment: PQFixture.pqSigningKeyCommitment
            )
        }
    }

    @Test("a display name over 256 Unicode scalars throws invalidDisplayName")
    func overlongDisplayNameThrows() {
        let tooLong = String(repeating: "a", count: 257)
        #expect(throws: ConnectError.invalidDisplayName) {
            _ = try ConnectRequest(
                displayName: tooLong,
                signingDID: Self.fixtureDID,
                agreementPublicKey: Self.fixtureKeyBytes,
                sentAt: fixedSentAt(),
                sessionId: Self.fixtureSessionId,
                initiatorPQSigningKeyCommitment: PQFixture.pqSigningKeyCommitment
            )
        }
    }

    @Test("a display name at exactly 256 Unicode scalars is accepted")
    func exactly256CharacterDisplayNameSucceeds() throws {
        let atLimit = String(repeating: "a", count: 256)
        let request = try ConnectRequest(
            displayName: atLimit,
            signingDID: Self.fixtureDID,
            agreementPublicKey: Self.fixtureKeyBytes,
            sentAt: fixedSentAt(),
            sessionId: Self.fixtureSessionId,
            initiatorPQSigningKeyCommitment: PQFixture.pqSigningKeyCommitment
        )
        #expect(request.displayName == atLimit)
    }

    // MARK: SessionId validation (TRANSCRIPT BINDING)

    @Test("a sessionId containing a control character throws invalidSessionId")
    func controlCharacterSessionIdThrows() {
        #expect(throws: ConnectError.invalidSessionId) {
            _ = try ConnectRequest(
                displayName: "Alex", signingDID: Self.fixtureDID, agreementPublicKey: Self.fixtureKeyBytes,
                sentAt: fixedSentAt(), sessionId: "session\r\nSTATUS:CANCELLED",
                initiatorPQSigningKeyCommitment: PQFixture.pqSigningKeyCommitment
            )
        }
    }

    @Test("an all-whitespace sessionId throws invalidSessionId")
    func whitespaceOnlySessionIdThrows() {
        #expect(throws: ConnectError.invalidSessionId) {
            _ = try ConnectRequest(
                displayName: "Alex", signingDID: Self.fixtureDID, agreementPublicKey: Self.fixtureKeyBytes,
                sentAt: fixedSentAt(), sessionId: "   ",
                initiatorPQSigningKeyCommitment: PQFixture.pqSigningKeyCommitment
            )
        }
    }

    @Test("a sessionId over 256 Unicode scalars throws invalidSessionId")
    func overlongSessionIdThrows() {
        let tooLong = String(repeating: "s", count: 257)
        #expect(throws: ConnectError.invalidSessionId) {
            _ = try ConnectRequest(
                displayName: "Alex", signingDID: Self.fixtureDID, agreementPublicKey: Self.fixtureKeyBytes,
                sentAt: fixedSentAt(), sessionId: tooLong,
                initiatorPQSigningKeyCommitment: PQFixture.pqSigningKeyCommitment
            )
        }
    }

    /// `session_id` is an IDENTIFIER, not peer-visible prose — nothing
    /// renders it, so §15.4's reordering attack does not reach it. It
    /// gets the rule anyway: a bidi control in an opaque handle has no
    /// legitimate reading, no vector accepts one, and a rule that holds
    /// at eight of nine sites is the rule that gets forgotten at the
    /// ninth. Reason string unchanged: `invalidSessionId`.
    @Test("a sessionId containing a bidi control throws invalidSessionId (§15.4, identifier)")
    func bidiControlSessionIdThrows() {
        for value: UInt32 in [0x061C, 0x200E, 0x202E, 0x2066, 0x2069] {
            #expect(
                throws: ConnectError.invalidSessionId,
                "U+\(String(format: "%04X", value)) must be refused"
            ) {
                _ = try ConnectRequest(
                    displayName: "Alex", signingDID: Self.fixtureDID,
                    agreementPublicKey: Self.fixtureKeyBytes, sentAt: fixedSentAt(),
                    sessionId: "session\(Unicode.Scalar(value)!)id",
                    initiatorPQSigningKeyCommitment: PQFixture.pqSigningKeyCommitment
                )
            }
        }
    }

    /// Emptiness is checked FIRST, before the §15.4 scan, for the
    /// connect fields (the reverse of `ThreadMessageFieldValidation`'s,
    /// deliberately — no vector pins these reason strings for a
    /// whitespace mixture). A session id that trims to nothing still
    /// reports emptiness even when it also carries a bidi control.
    @Test("emptiness still wins over the bidi scan for sessionId")
    func sessionIdEmptinessStillRunsFirst() {
        #expect(throws: ConnectError.invalidSessionId) {
            _ = try ConnectRequest(
                displayName: "Alex", signingDID: Self.fixtureDID,
                agreementPublicKey: Self.fixtureKeyBytes, sentAt: fixedSentAt(),
                sessionId: " \u{2028} ",
                initiatorPQSigningKeyCommitment: PQFixture.pqSigningKeyCommitment
            )
        }
    }
}

@Suite("ConnectAccept — shares ConnectRequest's validation + its own request_hash field")
struct ConnectAcceptTests {
    private static let fixtureKeyBytes = Data(repeating: 0x09, count: 32)
    private static let fixtureDID = "did:key:z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp"
    private static let fixtureSessionId = "session-bailey-1"
    private static let fixtureRequestHash = String(repeating: "9", count: 64)

    @Test("a valid ConnectAccept constructs successfully")
    func validConstructs() throws {
        let accept = try ConnectAccept(
            displayName: "Bailey",
            signingDID: Self.fixtureDID,
            agreementPublicKey: Self.fixtureKeyBytes,
            sentAt: fixedSentAt(),
            sessionId: Self.fixtureSessionId,
            requestHash: Self.fixtureRequestHash,
            keyConfirmation: fixtureKeyConfirmation,
            pqSigningPublicKey: PQFixture.pqSigningPublicKey, kemPublicKey: PQFixture.kemPublicKey
        )
        #expect(accept.displayName == "Bailey")
    }

    @Test("an agreement public key that isn't exactly 32 bytes throws invalidAgreementKey")
    func invalidAgreementKeyLengthThrows() throws {
        do {
            _ = try ConnectAccept(
                displayName: "Bailey",
                signingDID: Self.fixtureDID,
                agreementPublicKey: Data(repeating: 0x09, count: 31),
                sentAt: fixedSentAt(),
                sessionId: Self.fixtureSessionId,
                requestHash: Self.fixtureRequestHash,
                keyConfirmation: fixtureKeyConfirmation,
                pqSigningPublicKey: PQFixture.pqSigningPublicKey, kemPublicKey: PQFixture.kemPublicKey
            )
            Issue.record("expected ConnectError.invalidAgreementKey(31)")
        } catch let error as ConnectError {
            #expect(error == .invalidAgreementKey(31))
        } catch {
            Issue.record("expected ConnectError, got \(error)")
        }
    }

    @Test("a signingDID that doesn't parse as a well-formed did:key throws invalidSigningDID")
    func malformedSigningDIDThrows() {
        #expect(throws: ConnectError.invalidSigningDID) {
            _ = try ConnectAccept(
                displayName: "Bailey",
                signingDID: "not-a-did",
                agreementPublicKey: Self.fixtureKeyBytes,
                sentAt: fixedSentAt(),
                sessionId: Self.fixtureSessionId,
                requestHash: Self.fixtureRequestHash,
                keyConfirmation: fixtureKeyConfirmation,
                pqSigningPublicKey: PQFixture.pqSigningPublicKey, kemPublicKey: PQFixture.kemPublicKey
            )
        }
    }

    // MARK: RequestHash validation (TRANSCRIPT BINDING)

    @Test("a requestHash that isn't exactly 64 characters throws invalidRequestHash", arguments: [0, 63, 65])
    func invalidRequestHashLengthThrows(length: Int) {
        #expect(throws: ConnectError.invalidRequestHash) {
            _ = try ConnectAccept(
                displayName: "Bailey", signingDID: Self.fixtureDID, agreementPublicKey: Self.fixtureKeyBytes,
                sentAt: fixedSentAt(), sessionId: Self.fixtureSessionId,
                requestHash: String(repeating: "9", count: length),
                keyConfirmation: fixtureKeyConfirmation,
                pqSigningPublicKey: PQFixture.pqSigningPublicKey, kemPublicKey: PQFixture.kemPublicKey
            )
        }
    }

    @Test("a requestHash containing an uppercase hex character throws invalidRequestHash (lowercase-only, mirrors PairID.derive's output shape)")
    func uppercaseRequestHashThrows() {
        let uppercased = String(repeating: "9", count: 63) + "F"
        #expect(throws: ConnectError.invalidRequestHash) {
            _ = try ConnectAccept(
                displayName: "Bailey", signingDID: Self.fixtureDID, agreementPublicKey: Self.fixtureKeyBytes,
                sentAt: fixedSentAt(), sessionId: Self.fixtureSessionId, requestHash: uppercased,
                keyConfirmation: fixtureKeyConfirmation,
                pqSigningPublicKey: PQFixture.pqSigningPublicKey, kemPublicKey: PQFixture.kemPublicKey
            )
        }
    }

    @Test("a requestHash containing a non-hex character throws invalidRequestHash")
    func nonHexRequestHashThrows() {
        let nonHex = String(repeating: "9", count: 63) + "g"
        #expect(throws: ConnectError.invalidRequestHash) {
            _ = try ConnectAccept(
                displayName: "Bailey", signingDID: Self.fixtureDID, agreementPublicKey: Self.fixtureKeyBytes,
                sentAt: fixedSentAt(), sessionId: Self.fixtureSessionId, requestHash: nonHex,
                keyConfirmation: fixtureKeyConfirmation,
                pqSigningPublicKey: PQFixture.pqSigningPublicKey, kemPublicKey: PQFixture.kemPublicKey
            )
        }
    }

    // MARK: keyConfirmation (`rdv-kc-v1`)

    @Test("a keyConfirmation that isn't exactly 32 bytes throws invalidKeyConfirmation", arguments: [0, 31, 33, 64])
    func invalidKeyConfirmationLengthThrows(byteCount: Int) throws {
        do {
            _ = try ConnectAccept(
                displayName: "Bailey", signingDID: Self.fixtureDID, agreementPublicKey: Self.fixtureKeyBytes,
                sentAt: fixedSentAt(), sessionId: Self.fixtureSessionId,
                requestHash: Self.fixtureRequestHash,
                keyConfirmation: Data(repeating: 0x4B, count: byteCount),
                pqSigningPublicKey: PQFixture.pqSigningPublicKey, kemPublicKey: PQFixture.kemPublicKey
            )
            Issue.record("expected ConnectError.invalidKeyConfirmation(\(byteCount))")
        } catch let error as ConnectError {
            #expect(error == .invalidKeyConfirmation(byteCount))
        } catch {
            Issue.record("expected ConnectError, got \(error)")
        }
    }

    /// No code path may treat an absent or nil confirmation as acceptable.
    /// An optional field with a fallback is a DOWNGRADE ORACLE — Mallory
    /// simply omits it — so the field must fail at DECODE, before anything
    /// downstream has a chance to shrug. This hand-crafts the exact payload
    /// an older build emits (every other required key present,
    /// `key_confirmation` absent) and pins that the failure is a
    /// `DecodingError`, not a verification result and not a
    /// successfully-decoded value with a nil tag.
    @Test("a payload with key_confirmation stripped fails at DECODE, not at verify (no downgrade path)")
    func strippedKeyConfirmationFailsAtDecodeNotAtVerify() throws {
        let json = Data("""
        {"agreement_public_key":"\(Self.fixtureKeyBytes.base64EncodedString())",\
        "display_name":"Bailey","kem_public_key":"\(PQFixture.kemPublicKey.base64EncodedString())",\
        "pq_signing_public_key":"\(PQFixture.pqSigningPublicKey.base64EncodedString())",\
        "request_hash":"\(Self.fixtureRequestHash)",\
        "sent_at":"2026-08-02T12:34:56Z","session_id":"\(Self.fixtureSessionId)",\
        "signing_did":"\(Self.fixtureDID)"}
        """.utf8)
        do {
            _ = try DaywardWireCoding.decoder().decode(ConnectAccept.self, from: json)
            Issue.record("expected DecodingError.keyNotFound for the stripped key_confirmation")
        } catch let error as DecodingError {
            guard case .keyNotFound(let key, _) = error else {
                Issue.record("expected .keyNotFound, got \(error)")
                return
            }
            #expect(key.stringValue == "key_confirmation")
        } catch {
            Issue.record("expected DecodingError, got \(error)")
        }
    }

    /// The same payload WITH the field present decodes — so the test
    /// above is proving the field's absence is what failed, not that the
    /// hand-built JSON was malformed in some other way.
    @Test("the same hand-built payload WITH key_confirmation present decodes successfully")
    func handBuiltPayloadWithKeyConfirmationDecodes() throws {
        let json = Data("""
        {"agreement_public_key":"\(Self.fixtureKeyBytes.base64EncodedString())",\
        "display_name":"Bailey","kem_public_key":"\(PQFixture.kemPublicKey.base64EncodedString())",\
        "key_confirmation":"\(fixtureKeyConfirmation.base64EncodedString())",\
        "pq_signing_public_key":"\(PQFixture.pqSigningPublicKey.base64EncodedString())",\
        "request_hash":"\(Self.fixtureRequestHash)",\
        "sent_at":"2026-08-02T12:34:56Z","session_id":"\(Self.fixtureSessionId)",\
        "signing_did":"\(Self.fixtureDID)"}
        """.utf8)
        let decoded = try DaywardWireCoding.decoder().decode(ConnectAccept.self, from: json)
        #expect(decoded.keyConfirmation == fixtureKeyConfirmation)
    }
}

/// The THIRD leg's wire shape. Deliberately a SMALLER field set than
/// `ConnectRequest`/`ConnectAccept` (no `displayName`/ `agreementPublicKey`
/// — see `ConnectAck`'s own doc for why), so this suite mirrors
/// `ConnectAcceptTests`' STRUCTURE (golden JSON, transcript-binding-field
/// validation) without literal parameter-list overlap.
@Suite("ConnectAck — connect handshake wire format (the third leg)")
struct ConnectAckTests {
    private static let fixtureDID = "did:key:z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp"
    private static let fixtureSessionId = "session-alex-1"
    private static let fixtureAcceptHash = String(repeating: "7", count: 64)

    @Test("encodes to the exact pinned golden JSON")
    func encodesGoldenFixture() throws {
        let ack = try ConnectAck(
            sessionId: Self.fixtureSessionId, signingDID: Self.fixtureDID, acceptHash: Self.fixtureAcceptHash,
            keyConfirmation: fixtureKeyConfirmation,
            pqSigningPublicKey: PQFixture.pqSigningPublicKey, kemCiphertext: PQFixture.kemCiphertext
        )
        let data = try DaywardWireCoding.encoder().encode(ack)
        let encoded = String(decoding: data, as: UTF8.self)
        // Key order is `.sortedKeys` alphabetical: `key_confirmation` sorts
        // between `accept_hash` and `session_id`. Its value is the standard
        // (padded) base64 of 32 `0x4B` bytes, which is how `DaywardWireCoding`
        // encodes a `Data` with no explicit `dataEncodingStrategy` — the same
        // encoding `agreement_public_key` already uses.
        let golden = "{\"accept_hash\":\"\(Self.fixtureAcceptHash)\"," +
            "\"kem_ciphertext\":\"\(PQFixture.kemCiphertext.base64EncodedString().replacingOccurrences(of: "/", with: "\\/"))\"," +
            "\"key_confirmation\":\"S0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0s=\"," +
            "\"pq_signing_public_key\":\"\(PQFixture.pqSigningPublicKey.base64EncodedString().replacingOccurrences(of: "/", with: "\\/"))\"," +
            "\"session_id\":\"\(Self.fixtureSessionId)\"," +
            "\"signing_did\":\"\(Self.fixtureDID)\"}"
        #expect(encoded == golden)
    }

    @Test("decoding the golden fixture round-trips to an equal value")
    func decodesGoldenFixtureBackToEquality() throws {
        let ack = try ConnectAck(
            sessionId: Self.fixtureSessionId, signingDID: Self.fixtureDID, acceptHash: Self.fixtureAcceptHash,
            keyConfirmation: fixtureKeyConfirmation,
            pqSigningPublicKey: PQFixture.pqSigningPublicKey, kemCiphertext: PQFixture.kemCiphertext
        )
        let data = try DaywardWireCoding.encoder().encode(ack)
        let decoded = try DaywardWireCoding.decoder().decode(ConnectAck.self, from: data)
        #expect(decoded == ack)
    }

    @Test("a sessionId containing a control character throws invalidSessionId")
    func controlCharacterSessionIdThrows() {
        #expect(throws: ConnectError.invalidSessionId) {
            _ = try ConnectAck(
                sessionId: "session\r\nSTATUS:CANCELLED", signingDID: Self.fixtureDID,
                acceptHash: Self.fixtureAcceptHash,
                keyConfirmation: fixtureKeyConfirmation,
                pqSigningPublicKey: PQFixture.pqSigningPublicKey, kemCiphertext: PQFixture.kemCiphertext
            )
        }
    }

    @Test("an all-whitespace sessionId throws invalidSessionId")
    func whitespaceOnlySessionIdThrows() {
        #expect(throws: ConnectError.invalidSessionId) {
            _ = try ConnectAck(
                sessionId: "   ", signingDID: Self.fixtureDID, acceptHash: Self.fixtureAcceptHash,
                keyConfirmation: fixtureKeyConfirmation,
                pqSigningPublicKey: PQFixture.pqSigningPublicKey, kemCiphertext: PQFixture.kemCiphertext
            )
        }
    }

    @Test("a signingDID that doesn't parse as a well-formed did:key throws invalidSigningDID")
    func malformedSigningDIDThrows() {
        #expect(throws: ConnectError.invalidSigningDID) {
            _ = try ConnectAck(
                sessionId: Self.fixtureSessionId, signingDID: "not-a-did", acceptHash: Self.fixtureAcceptHash,
                keyConfirmation: fixtureKeyConfirmation,
                pqSigningPublicKey: PQFixture.pqSigningPublicKey, kemCiphertext: PQFixture.kemCiphertext
            )
        }
    }

    // MARK: AcceptHash validation (TRANSCRIPT BINDING, mirrors
    // ConnectAccept.requestHash)

    @Test("an acceptHash that isn't exactly 64 characters throws invalidAcceptHash", arguments: [0, 63, 65])
    func invalidAcceptHashLengthThrows(length: Int) {
        #expect(throws: ConnectError.invalidAcceptHash) {
            _ = try ConnectAck(
                sessionId: Self.fixtureSessionId, signingDID: Self.fixtureDID,
                acceptHash: String(repeating: "7", count: length),
                keyConfirmation: fixtureKeyConfirmation,
                pqSigningPublicKey: PQFixture.pqSigningPublicKey, kemCiphertext: PQFixture.kemCiphertext
            )
        }
    }

    @Test("an acceptHash containing an uppercase hex character throws invalidAcceptHash (lowercase-only)")
    func uppercaseAcceptHashThrows() {
        let uppercased = String(repeating: "7", count: 63) + "F"
        #expect(throws: ConnectError.invalidAcceptHash) {
            _ = try ConnectAck(
                sessionId: Self.fixtureSessionId, signingDID: Self.fixtureDID, acceptHash: uppercased,
                keyConfirmation: fixtureKeyConfirmation,
                pqSigningPublicKey: PQFixture.pqSigningPublicKey, kemCiphertext: PQFixture.kemCiphertext
            )
        }
    }

    @Test("an acceptHash containing a non-hex character throws invalidAcceptHash")
    func nonHexAcceptHashThrows() {
        let nonHex = String(repeating: "7", count: 63) + "g"
        #expect(throws: ConnectError.invalidAcceptHash) {
            _ = try ConnectAck(
                sessionId: Self.fixtureSessionId, signingDID: Self.fixtureDID, acceptHash: nonHex,
                keyConfirmation: fixtureKeyConfirmation,
                pqSigningPublicKey: PQFixture.pqSigningPublicKey, kemCiphertext: PQFixture.kemCiphertext
            )
        }
    }

    // MARK: keyConfirmation (`rdv-kc-v1`) (mirrors ConnectAccept's)

    @Test("a keyConfirmation that isn't exactly 32 bytes throws invalidKeyConfirmation", arguments: [0, 31, 33, 64])
    func invalidKeyConfirmationLengthThrows(byteCount: Int) throws {
        do {
            _ = try ConnectAck(
                sessionId: Self.fixtureSessionId, signingDID: Self.fixtureDID,
                acceptHash: Self.fixtureAcceptHash,
                keyConfirmation: Data(repeating: 0x4B, count: byteCount),
                pqSigningPublicKey: PQFixture.pqSigningPublicKey, kemCiphertext: PQFixture.kemCiphertext
            )
            Issue.record("expected ConnectError.invalidKeyConfirmation(\(byteCount))")
        } catch let error as ConnectError {
            #expect(error == .invalidKeyConfirmation(byteCount))
        } catch {
            Issue.record("expected ConnectError, got \(error)")
        }
    }

    /// The leg-3 mirror of
    /// `ConnectAcceptTests.strippedKeyConfirmationFailsAtDecodeNotAtVerify`.
    /// Leg 3 matters MORE here, not less: it is the leg that lets B — which
    /// has been sitting on an unconfirmed peer binding since leg 1 — become
    /// usable at all. A decoder that shrugged at a missing tag here would
    /// reopen the unknown key share.
    @Test("an ack payload with key_confirmation stripped fails at DECODE, not at verify")
    func strippedKeyConfirmationFailsAtDecodeNotAtVerify() throws {
        let json = Data("""
        {"accept_hash":"\(Self.fixtureAcceptHash)","session_id":"\(Self.fixtureSessionId)",\
        "signing_did":"\(Self.fixtureDID)"}
        """.utf8)
        do {
            _ = try DaywardWireCoding.decoder().decode(ConnectAck.self, from: json)
            Issue.record("expected DecodingError.keyNotFound for the stripped key_confirmation")
        } catch let error as DecodingError {
            guard case .keyNotFound(let key, _) = error else {
                Issue.record("expected .keyNotFound, got \(error)")
                return
            }
            #expect(key.stringValue == "key_confirmation")
        } catch {
            Issue.record("expected DecodingError, got \(error)")
        }
    }
}

// MARK: - ConnectFreshness

/// `ConnectFreshness.validate` is a pure, caller-clocked check, exactly
/// mirroring
/// `NegotiationTimeoutPolicyTests`' fixed-instant idiom (no `Date()`
/// anywhere in this suite either).
@Suite("ConnectFreshness.validate")
struct ConnectFreshnessTests {
    /// 2026-08-02T12:00:00Z — an arbitrary fixed instant this whole
    /// suite treats as `sentAt`; every test moves `now` relative to it.
    private func fixedSentAtBase() -> Date {
        var components = DateComponents()
        components.year = 2026
        components.month = 8
        components.day = 2
        components.hour = 12
        components.minute = 0
        components.second = 0
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "UTC")!
        return calendar.date(from: components)!
    }

    @Test("now exactly equal to sentAt (zero age, zero skew) never throws")
    func zeroAgeNeverThrows() throws {
        let sentAt = fixedSentAtBase()
        try ConnectFreshness.validate(sentAt: sentAt, now: sentAt, maxAge: 3600, futureTolerance: 60)
    }

    @Test("now exactly maxAge past sentAt is NOT expired — the boundary is inclusive")
    func exactlyAtMaxAgeBoundaryDoesNotThrow() throws {
        let sentAt = fixedSentAtBase()
        let now = sentAt.addingTimeInterval(3600)
        try ConnectFreshness.validate(sentAt: sentAt, now: now, maxAge: 3600, futureTolerance: 60)
    }

    @Test("now one second past maxAge throws expired, with the exact elapsed age")
    func oneSecondPastMaxAgeThrowsExpired() {
        let sentAt = fixedSentAtBase()
        let now = sentAt.addingTimeInterval(3601)
        #expect(throws: ConnectFreshnessError.expired(age: 3601)) {
            try ConnectFreshness.validate(sentAt: sentAt, now: now, maxAge: 3600, futureTolerance: 60)
        }
    }

    @Test("sentAt exactly futureTolerance ahead of now is NOT rejected — the boundary is inclusive")
    func exactlyAtFutureToleranceBoundaryDoesNotThrow() throws {
        let now = fixedSentAtBase()
        let sentAt = now.addingTimeInterval(60)
        try ConnectFreshness.validate(sentAt: sentAt, now: now, maxAge: 3600, futureTolerance: 60)
    }

    @Test("sentAt one second past futureTolerance ahead of now throws sentInFuture, with the exact skew")
    func oneSecondPastFutureToleranceThrowsSentInFuture() {
        let now = fixedSentAtBase()
        let sentAt = now.addingTimeInterval(61)
        #expect(throws: ConnectFreshnessError.sentInFuture(skew: 61)) {
            try ConnectFreshness.validate(sentAt: sentAt, now: now, maxAge: 3600, futureTolerance: 60)
        }
    }

    @Test("a sentAt far enough in the future to also exceed maxAge (via the negative-age arithmetic) still reports sentInFuture, not expired")
    func farFutureSentAtReportsSentInFutureNotExpired() {
        // age = now - sentAt is NEGATIVE here (sentAt is way ahead of
        // now), so it trivially satisfies `age <= maxAge` — proving the
        // two checks are independent, not "whichever number is bigger."
        let now = fixedSentAtBase()
        let sentAt = now.addingTimeInterval(999_999)
        #expect(throws: ConnectFreshnessError.sentInFuture(skew: 999_999)) {
            try ConnectFreshness.validate(sentAt: sentAt, now: now, maxAge: 3600, futureTolerance: 60)
        }
    }

    @Test("a mundane multi-hour-old sentAt, well inside a generous maxAge, does not throw — the ordinary 'human took a while' case")
    func mundaneOldSentAtWithinGenerousWindowDoesNotThrow() throws {
        let sentAt = fixedSentAtBase()
        let now = sentAt.addingTimeInterval(20 * 3600) // 20 hours later
        try ConnectFreshness.validate(sentAt: sentAt, now: now, maxAge: 72 * 3600, futureTolerance: 5 * 60)
    }
}

// MARK: - SignedConnectRequest / SignedConnectAccept (Proof of Possession;
// domain separation + transcript binding, purpose separation)

@Suite("SignedConnectRequest — Proof of Possession")
struct SignedConnectRequestTests {
    @Test("sign then verifyAndExtract round-trips to an equal ConnectRequest")
    func signVerifyRoundTrip() throws {
        let alice = try aliceIdentity()
        let request = try ConnectRequest(
            displayName: "Alice", signingDID: alice.did,
            agreementPublicKey: Data(alice.agreement.publicKey.rawRepresentation), sentAt: fixedSentAt(),
            sessionId: "session-alice-1",
            initiatorPQSigningKeyCommitment: alice.pqSigningKeyCommitment
        )
        let signed = try SignedConnectRequest.sign(request, with: alice.signer)
        let extracted = try signed.verifyAndExtract()
        #expect(extracted == request)
    }

    /// `requestHash` is a pure function of `jws` (SHA-256 of its exact
    /// UTF-8 bytes) — deterministic and independently recomputable, so
    /// this pins the algorithm rather than just "it returns something."
    @Test("requestHash is the lowercase hex SHA-256 digest of the exact JWS bytes")
    func requestHashMatchesIndependentSHA256() throws {
        let alice = try aliceIdentity()
        let request = try ConnectRequest(
            displayName: "Alice", signingDID: alice.did,
            agreementPublicKey: Data(alice.agreement.publicKey.rawRepresentation), sentAt: fixedSentAt(),
            sessionId: "session-alice-1",
            initiatorPQSigningKeyCommitment: alice.pqSigningKeyCommitment
        )
        let signed = try SignedConnectRequest.sign(request, with: alice.signer)
        let independentDigest = SHA256.hash(data: Data(signed.jws.utf8))
        let independentHex = independentDigest.map { String(format: "%02x", $0) }.joined()
        #expect(signed.requestHash == independentHex)
        #expect(signed.requestHash.count == 64)
    }

    @Test("sign throws signerNotAdvertisedDID when signingKey doesn't match request.signingDID")
    func signThrowsWhenSignerDoesNotMatchAdvertisedDID() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        // The request advertises alice's DID, but bob's key is used to
        // sign it — PoP self-binding must fail fast, before any JWS is
        // produced.
        let request = try ConnectRequest(
            displayName: "Alice", signingDID: alice.did,
            agreementPublicKey: Data(alice.agreement.publicKey.rawRepresentation), sentAt: fixedSentAt(),
            sessionId: "session-alice-1",
            initiatorPQSigningKeyCommitment: alice.pqSigningKeyCommitment
        )
        #expect(throws: SignedConnectError.signerNotAdvertisedDID) {
            _ = try SignedConnectRequest.sign(request, with: bob.signer)
        }
    }

    /// Confirms PoP is enforced at VERIFY time too, not just at `sign`:
    /// bypasses `SignedConnectRequest.sign`'s self-binding guard by
    /// hand-crafting a payload that CLAIMS alice's DID but was actually
    /// signed by bob's key (simulating a forged/relayed message, or a
    /// future library version without the sign-time guard). Since
    /// `verifyAndExtract` re-derives the verifying key FROM the claimed
    /// `signingDID` (alice's), and the JWS was actually signed by bob,
    /// the signature check fails.
    @Test("verifyAndExtract throws when the JWS claims a DID it wasn't actually signed by (PoP enforced at verify too)")
    func verifyThrowsWhenAdvertisedDIDDoesNotMatchActualSigner() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let request = try ConnectRequest(
            displayName: "Alice", signingDID: alice.did,
            agreementPublicKey: Data(alice.agreement.publicKey.rawRepresentation), sentAt: fixedSentAt(),
            sessionId: "session-alice-1",
            initiatorPQSigningKeyCommitment: alice.pqSigningKeyCommitment
        )
        let payload = try DaywardWireCoding.encoder().encode(request)
        // Bypasses SignedConnectRequest.sign's self-binding guard via the
        // lower-level JWS.sign directly.
        let forgedJWS = try JWS.signClassical(payload: payload, with: bob.signer.ed25519, purpose: .connectRequest)
        let forged = SignedConnectRequest(jws: forgedJWS)
        #expect(throws: JWSError.self) {
            _ = try forged.verifyAndExtract()
        }
    }

    @Test("verifyAndExtract throws on a tampered payload")
    func verifyThrowsOnTamperedPayload() throws {
        let alice = try aliceIdentity()
        let request = try ConnectRequest(
            displayName: "Alice", signingDID: alice.did,
            agreementPublicKey: Data(alice.agreement.publicKey.rawRepresentation), sentAt: fixedSentAt(),
            sessionId: "session-alice-1",
            initiatorPQSigningKeyCommitment: alice.pqSigningKeyCommitment
        )
        let signed = try SignedConnectRequest.sign(request, with: alice.signer)
        let parts = signed.jws.split(separator: ".")
        var payloadBytes = [UInt8](Base64URL.decode(String(parts[1]))!)
        payloadBytes[0] ^= 0xFF
        let tampered = SignedConnectRequest(jws: "\(parts[0]).\(Base64URL.encode(Data(payloadBytes))).\(parts[2])")
        #expect(throws: (any Error).self) {
            _ = try tampered.verifyAndExtract()
        }
    }

    /// `SignedConnectAccept` signs under the DISTINCT `.connectAccept`
    /// purpose, so this must throw at the header check, before signature
    /// verification is attempted, regardless of the (compatible) inner
    /// shape.
    @Test("a connectAccept-purpose JWS from SignedConnectAccept is REJECTED by SignedConnectRequest.verifyAndExtract (domain separation)")
    func acceptJWSRejectedAsRequestDomainSeparated() throws {
        let bob = try bobIdentity()
        let accept = try ConnectAccept(
            displayName: "Bob", signingDID: bob.did,
            agreementPublicKey: Data(bob.agreement.publicKey.rawRepresentation), sentAt: fixedSentAt(),
            sessionId: "session-bob-1", requestHash: String(repeating: "9", count: 64),
            keyConfirmation: fixtureKeyConfirmation,
            pqSigningPublicKey: bob.pqSigningPublicKey, kemPublicKey: PQFixture.kemPublicKey
        )
        let signedAccept = try SignedConnectAccept.sign(accept, with: bob.signer)
        let disguisedAsRequest = SignedConnectRequest(jws: signedAccept.jws)
        #expect(throws: JWSError.invalidHeader) {
            _ = try disguisedAsRequest.verifyAndExtract()
        }
    }

    /// The third leg's mirror of
    /// `acceptJWSRejectedAsRequestDomainSeparated`, one of the six pairwise
    /// directions among request/accept/ack.
    ///
    /// SAME ASYMMETRIC-FAILURE-MODE CAVEAT `requestJWSRejectedAsAcceptDomainSeparated`
    /// documents (below): `ConnectAck`'s shape (`session_id`/`signing_did`/
    /// `accept_hash`) shares only TWO of `ConnectRequest`'s FIVE required
    /// keys — `display_name`/`agreement_public_key`/`sent_at` are all
    /// missing — so the unauthenticated shape decode inside
    /// `verifyAndExtract` fails BEFORE the purpose header is ever checked.
    /// Asserts rejection, not a specific error type, for the same reason
    /// that test does: which check catches it is an artifact of which
    /// shape is a superset of the other, not a security-relevant
    /// distinction — either way the message is refused.
    @Test("a connectAck-purpose JWS from SignedConnectAck is REJECTED by SignedConnectRequest.verifyAndExtract (domain separation)")
    func ackJWSRejectedAsRequestDomainSeparated() throws {
        let alice = try aliceIdentity()
        let ack = try ConnectAck(
            sessionId: "session-alice-1", signingDID: alice.did, acceptHash: String(repeating: "7", count: 64),
            keyConfirmation: fixtureKeyConfirmation,
            pqSigningPublicKey: alice.pqSigningPublicKey, kemCiphertext: PQFixture.kemCiphertext
        )
        let signedAck = try SignedConnectAck.sign(ack, with: alice.signer)
        let disguisedAsRequest = SignedConnectRequest(jws: signedAck.jws)
        #expect(throws: (any Error).self) {
            _ = try disguisedAsRequest.verifyAndExtract()
        }
    }
}

@Suite("SignedConnectAccept — Proof of Possession")
struct SignedConnectAcceptTests {
    @Test("sign then verifyAndExtract round-trips to an equal ConnectAccept")
    func signVerifyRoundTrip() throws {
        let bob = try bobIdentity()
        let accept = try ConnectAccept(
            displayName: "Bob", signingDID: bob.did,
            agreementPublicKey: Data(bob.agreement.publicKey.rawRepresentation), sentAt: fixedSentAt(),
            sessionId: "session-bob-1", requestHash: String(repeating: "9", count: 64),
            keyConfirmation: fixtureKeyConfirmation,
            pqSigningPublicKey: bob.pqSigningPublicKey, kemPublicKey: PQFixture.kemPublicKey
        )
        let signed = try SignedConnectAccept.sign(accept, with: bob.signer)
        let extracted = try signed.verifyAndExtract()
        #expect(extracted == accept)
    }

    /// `acceptHash` is a pure function of `jws` (SHA-256 of its exact UTF-8
    /// bytes) — mirrors
    /// `SignedConnectRequestTests.requestHashMatchesIndependentSHA256`
    /// exactly, one level up the handshake.
    @Test("acceptHash is the lowercase hex SHA-256 digest of the exact JWS bytes")
    func acceptHashMatchesIndependentSHA256() throws {
        let bob = try bobIdentity()
        let accept = try ConnectAccept(
            displayName: "Bob", signingDID: bob.did,
            agreementPublicKey: Data(bob.agreement.publicKey.rawRepresentation), sentAt: fixedSentAt(),
            sessionId: "session-bob-1", requestHash: String(repeating: "9", count: 64),
            keyConfirmation: fixtureKeyConfirmation,
            pqSigningPublicKey: bob.pqSigningPublicKey, kemPublicKey: PQFixture.kemPublicKey
        )
        let signed = try SignedConnectAccept.sign(accept, with: bob.signer)
        let independentDigest = SHA256.hash(data: Data(signed.jws.utf8))
        let independentHex = independentDigest.map { String(format: "%02x", $0) }.joined()
        #expect(signed.acceptHash == independentHex)
        #expect(signed.acceptHash.count == 64)
    }

    @Test("sign throws signerNotAdvertisedDID when signingKey doesn't match accept.signingDID")
    func signThrowsWhenSignerDoesNotMatchAdvertisedDID() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let accept = try ConnectAccept(
            displayName: "Bob", signingDID: bob.did,
            agreementPublicKey: Data(bob.agreement.publicKey.rawRepresentation), sentAt: fixedSentAt(),
            sessionId: "session-bob-1", requestHash: String(repeating: "9", count: 64),
            keyConfirmation: fixtureKeyConfirmation,
            pqSigningPublicKey: bob.pqSigningPublicKey, kemPublicKey: PQFixture.kemPublicKey
        )
        #expect(throws: SignedConnectError.signerNotAdvertisedDID) {
            _ = try SignedConnectAccept.sign(accept, with: alice.signer)
        }
    }

    @Test("verifyAndExtract throws when the JWS claims a DID it wasn't actually signed by (PoP enforced at verify too)")
    func verifyThrowsWhenAdvertisedDIDDoesNotMatchActualSigner() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let accept = try ConnectAccept(
            displayName: "Bob", signingDID: bob.did,
            agreementPublicKey: Data(bob.agreement.publicKey.rawRepresentation), sentAt: fixedSentAt(),
            sessionId: "session-bob-1", requestHash: String(repeating: "9", count: 64),
            keyConfirmation: fixtureKeyConfirmation,
            pqSigningPublicKey: bob.pqSigningPublicKey, kemPublicKey: PQFixture.kemPublicKey
        )
        let payload = try DaywardWireCoding.encoder().encode(accept)
        let forgedJWS = try JWS.sign(payload: payload, with: alice.signer, purpose: .connectAccept)
        let forged = SignedConnectAccept(jws: forgedJWS)
        #expect(throws: JWSError.self) {
            _ = try forged.verifyAndExtract()
        }
    }

    /// Mirror direction of
    /// `SignedConnectRequestTests.acceptJWSRejectedAsRequestDomainSeparated`.
    /// A genuine request JWS, signed under `.connectRequest`, must be
    /// rejected by `SignedConnectAccept.verifyAndExtract`.
    ///
    /// This test asserts REJECTION, not a specific error type: which check
    /// catches it (the purpose header or the payload shape) is not a
    /// security-relevant distinction.
    @Test("a connectRequest-purpose JWS from SignedConnectRequest is REJECTED by SignedConnectAccept.verifyAndExtract (domain separation, mirror direction)")
    func requestJWSRejectedAsAcceptDomainSeparated() throws {
        let alice = try aliceIdentity()
        let request = try ConnectRequest(
            displayName: "Alice", signingDID: alice.did,
            agreementPublicKey: Data(alice.agreement.publicKey.rawRepresentation), sentAt: fixedSentAt(),
            sessionId: "session-alice-1",
            initiatorPQSigningKeyCommitment: alice.pqSigningKeyCommitment
        )
        let signedRequest = try SignedConnectRequest.sign(request, with: alice.signer)
        let disguisedAsAccept = SignedConnectAccept(jws: signedRequest.jws)
        #expect(throws: (any Error).self) {
            _ = try disguisedAsAccept.verifyAndExtract()
        }
    }

    /// Mirrors `requestJWSRejectedAsAcceptDomainSeparated`'s
    /// asymmetric-failure-mode caveat: `ConnectAck` shares only
    /// `session_id`/`signing_did` with `ConnectAccept`'s five required keys
    /// (`display_name`/`agreement_public_key`/`sent_at`/ `request_hash` are
    /// all missing from an ack payload), so the unauthenticated shape
    /// decode fails before the purpose header is ever reached. Asserts
    /// rejection, not a specific error type, for the same reason.
    @Test("a connectAck-purpose JWS from SignedConnectAck is REJECTED by SignedConnectAccept.verifyAndExtract (domain separation)")
    func ackJWSRejectedAsAcceptDomainSeparated() throws {
        let bob = try bobIdentity()
        let ack = try ConnectAck(
            sessionId: "session-bob-1", signingDID: bob.did, acceptHash: String(repeating: "7", count: 64),
            keyConfirmation: fixtureKeyConfirmation,
            pqSigningPublicKey: bob.pqSigningPublicKey, kemCiphertext: PQFixture.kemCiphertext
        )
        let signedAck = try SignedConnectAck.sign(ack, with: bob.signer)
        let disguisedAsAccept = SignedConnectAccept(jws: signedAck.jws)
        #expect(throws: (any Error).self) {
            _ = try disguisedAsAccept.verifyAndExtract()
        }
    }
}

/// The third leg's PoP wrapper. Mirrors `SignedConnectRequestTests`/
/// `SignedConnectAcceptTests`' structure exactly (sign/verify round trip,
/// self-binding-at-sign-time, verify-time PoP enforcement, tamper, domain
/// separation against BOTH sibling purposes).
@Suite("SignedConnectAck — Proof of Possession (the third leg)")
struct SignedConnectAckTests {
    @Test("sign then verifyAndExtract round-trips to an equal ConnectAck")
    func signVerifyRoundTrip() throws {
        let alice = try aliceIdentity()
        let ack = try ConnectAck(
            sessionId: "session-alice-1", signingDID: alice.did, acceptHash: String(repeating: "7", count: 64),
            keyConfirmation: fixtureKeyConfirmation,
            pqSigningPublicKey: alice.pqSigningPublicKey, kemCiphertext: PQFixture.kemCiphertext
        )
        let signed = try SignedConnectAck.sign(ack, with: alice.signer)
        let extracted = try signed.verifyAndExtract(initiatorPQSigningKeyCommitment: alice.pqSigningKeyCommitment)
        #expect(extracted == ack)
    }

    @Test("sign throws signerNotAdvertisedDID when signingKey doesn't match ack.signingDID")
    func signThrowsWhenSignerDoesNotMatchAdvertisedDID() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let ack = try ConnectAck(
            sessionId: "session-alice-1", signingDID: alice.did, acceptHash: String(repeating: "7", count: 64),
            keyConfirmation: fixtureKeyConfirmation,
            pqSigningPublicKey: alice.pqSigningPublicKey, kemCiphertext: PQFixture.kemCiphertext
        )
        #expect(throws: SignedConnectError.signerNotAdvertisedDID) {
            _ = try SignedConnectAck.sign(ack, with: bob.signer)
        }
    }

    @Test("verifyAndExtract throws when the JWS claims a DID it wasn't actually signed by (PoP enforced at verify too)")
    func verifyThrowsWhenAdvertisedDIDDoesNotMatchActualSigner() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let ack = try ConnectAck(
            sessionId: "session-alice-1", signingDID: alice.did, acceptHash: String(repeating: "7", count: 64),
            keyConfirmation: fixtureKeyConfirmation,
            pqSigningPublicKey: alice.pqSigningPublicKey, kemCiphertext: PQFixture.kemCiphertext
        )
        let payload = try DaywardWireCoding.encoder().encode(ack)
        let forgedJWS = try JWS.sign(payload: payload, with: bob.signer, purpose: .connectAck)
        let forged = SignedConnectAck(jws: forgedJWS)
        #expect(throws: JWSError.self) {
            _ = try forged.verifyAndExtract(initiatorPQSigningKeyCommitment: alice.pqSigningKeyCommitment)
        }
    }

    @Test("verifyAndExtract throws on a tampered payload")
    func verifyThrowsOnTamperedPayload() throws {
        let alice = try aliceIdentity()
        let ack = try ConnectAck(
            sessionId: "session-alice-1", signingDID: alice.did, acceptHash: String(repeating: "7", count: 64),
            keyConfirmation: fixtureKeyConfirmation,
            pqSigningPublicKey: alice.pqSigningPublicKey, kemCiphertext: PQFixture.kemCiphertext
        )
        let signed = try SignedConnectAck.sign(ack, with: alice.signer)
        let parts = signed.jws.split(separator: ".")
        var payloadBytes = [UInt8](Base64URL.decode(String(parts[1]))!)
        payloadBytes[0] ^= 0xFF
        let tampered = SignedConnectAck(jws: "\(parts[0]).\(Base64URL.encode(Data(payloadBytes))).\(parts[2])")
        #expect(throws: (any Error).self) {
            _ = try tampered.verifyAndExtract(initiatorPQSigningKeyCommitment: alice.pqSigningKeyCommitment)
        }
    }

    /// The remaining two of the six pairwise directions among
    /// request/accept/ack (the other four are covered by
    /// `acceptJWSRejectedAsRequestDomainSeparated`,
    /// `requestJWSRejectedAsAcceptDomainSeparated`,
    /// `ackJWSRejectedAsRequestDomainSeparated`,
    /// `ackJWSRejectedAsAcceptDomainSeparated`) — a genuine request or
    /// accept JWS, disguised as an ack. `ConnectAck` requires
    /// `accept_hash`, which NEITHER `ConnectRequest` nor `ConnectAccept`
    /// payloads carry, so both fail the unauthenticated shape decode
    /// before the purpose header is ever reached — same asymmetric-
    /// failure-mode caveat as the other four; asserts rejection, not a
    /// specific error type.
    @Test("a connectRequest-purpose JWS from SignedConnectRequest is REJECTED by SignedConnectAck.verifyAndExtract (domain separation)")
    func requestJWSRejectedAsAckDomainSeparated() throws {
        let alice = try aliceIdentity()
        let request = try ConnectRequest(
            displayName: "Alice", signingDID: alice.did,
            agreementPublicKey: Data(alice.agreement.publicKey.rawRepresentation), sentAt: fixedSentAt(),
            sessionId: "session-alice-1",
            initiatorPQSigningKeyCommitment: alice.pqSigningKeyCommitment
        )
        let signedRequest = try SignedConnectRequest.sign(request, with: alice.signer)
        let disguisedAsAck = SignedConnectAck(jws: signedRequest.jws)
        #expect(throws: (any Error).self) {
            _ = try disguisedAsAck.verifyAndExtract(initiatorPQSigningKeyCommitment: alice.pqSigningKeyCommitment)
        }
    }

    @Test("a connectAccept-purpose JWS from SignedConnectAccept is REJECTED by SignedConnectAck.verifyAndExtract (domain separation)")
    func acceptJWSRejectedAsAckDomainSeparated() throws {
        let bob = try bobIdentity()
        let accept = try ConnectAccept(
            displayName: "Bob", signingDID: bob.did,
            agreementPublicKey: Data(bob.agreement.publicKey.rawRepresentation), sentAt: fixedSentAt(),
            sessionId: "session-bob-1", requestHash: String(repeating: "9", count: 64),
            keyConfirmation: fixtureKeyConfirmation,
            pqSigningPublicKey: bob.pqSigningPublicKey, kemPublicKey: PQFixture.kemPublicKey
        )
        let signedAccept = try SignedConnectAccept.sign(accept, with: bob.signer)
        let disguisedAsAck = SignedConnectAck(jws: signedAccept.jws)
        #expect(throws: (any Error).self) {
            _ = try disguisedAsAck.verifyAndExtract(initiatorPQSigningKeyCommitment: bob.pqSigningKeyCommitment)
        }
    }
}

// MARK: - SignedConnectRequest/Accept/Ack jws shape validation

/// ALSO: "SignedConnectRequest/Accept/Ack.init(jws:) accept any string
/// without the 3-segment base64url shape check that
/// SignedEnvelope.validateJWSShape applies." Mirrors
/// `SignedEnvelopeJWSShapeTests`'s structure and malformed-shape fixture
/// list exactly, one section per type — plus a test per type proving
/// the DELIBERATE asymmetry: `init(jws:)` itself stays unchecked (see
/// `ConnectJWSShapeValidation`'s doc, `ConnectProofOfPossession.swift`,
/// for why only decode has this check).
@Suite("SignedConnectRequest/Accept/Ack jws shape validation")
struct SignedConnectJWSShapeTests {
    private static let malformedShapes: [String] = [
        "",                                  // empty
        "only-one-part",                      // 1 part
        "two.parts",                          // 2 parts
        "a.b.c.d",                             // 4 parts
        "a..c",                                // empty middle segment
        ".b.c",                                // empty first segment
        "a.b.",                                // empty last segment
        "a.b.c=",                              // padding character
        "a.b+.c",                              // '+' (standard, not url-safe, base64)
        "a.b/.c",                              // '/' (standard, not url-safe, base64)
        "a. b.c"                               // embedded space
    ]

    // MARK: SignedConnectRequest

    @Test("SignedConnectRequest decode throws invalidJWSShape for a malformed jws string", arguments: SignedConnectJWSShapeTests.malformedShapes)
    func requestDecodeRejectsMalformedShape(jws: String) throws {
        let json = Data(#"{"jws":"\#(jws)"}"#.utf8)
        #expect(throws: SignedConnectError.invalidJWSShape) {
            _ = try DaywardWireCoding.decoder().decode(SignedConnectRequest.self, from: json)
        }
    }

    @Test("SignedConnectRequest.init(jws:) itself stays UNCHECKED — deliberate asymmetry with decode")
    func requestInitJWSStaysUnchecked() {
        let constructed = SignedConnectRequest(jws: "not-even-close-to-a-jws")
        #expect(constructed.jws == "not-even-close-to-a-jws")
    }

    @Test("the honest path (SignedConnectRequest.sign) still round-trips through encode/decode")
    func requestHonestPathStillRoundTrips() throws {
        let alice = try aliceIdentity()
        let request = try ConnectRequest(
            displayName: "Alice", signingDID: alice.did,
            agreementPublicKey: Data(alice.agreement.publicKey.rawRepresentation), sentAt: fixedSentAt(),
            sessionId: "session-alice-1",
            initiatorPQSigningKeyCommitment: alice.pqSigningKeyCommitment
        )
        let signed = try SignedConnectRequest.sign(request, with: alice.signer)
        let data = try DaywardWireCoding.encoder().encode(signed)
        let decoded = try DaywardWireCoding.decoder().decode(SignedConnectRequest.self, from: data)
        #expect(decoded == signed)
    }

    // MARK: SignedConnectAccept

    @Test("SignedConnectAccept decode throws invalidJWSShape for a malformed jws string", arguments: SignedConnectJWSShapeTests.malformedShapes)
    func acceptDecodeRejectsMalformedShape(jws: String) throws {
        let json = Data(#"{"jws":"\#(jws)"}"#.utf8)
        #expect(throws: SignedConnectError.invalidJWSShape) {
            _ = try DaywardWireCoding.decoder().decode(SignedConnectAccept.self, from: json)
        }
    }

    @Test("SignedConnectAccept.init(jws:) itself stays UNCHECKED — deliberate asymmetry with decode")
    func acceptInitJWSStaysUnchecked() {
        let constructed = SignedConnectAccept(jws: "not-even-close-to-a-jws")
        #expect(constructed.jws == "not-even-close-to-a-jws")
    }

    @Test("the honest path (SignedConnectAccept.sign) still round-trips through encode/decode")
    func acceptHonestPathStillRoundTrips() throws {
        let bob = try bobIdentity()
        let accept = try ConnectAccept(
            displayName: "Bob", signingDID: bob.did,
            agreementPublicKey: Data(bob.agreement.publicKey.rawRepresentation), sentAt: fixedSentAt(),
            sessionId: "session-bob-1", requestHash: String(repeating: "9", count: 64),
            keyConfirmation: fixtureKeyConfirmation,
            pqSigningPublicKey: bob.pqSigningPublicKey, kemPublicKey: PQFixture.kemPublicKey
        )
        let signed = try SignedConnectAccept.sign(accept, with: bob.signer)
        let data = try DaywardWireCoding.encoder().encode(signed)
        let decoded = try DaywardWireCoding.decoder().decode(SignedConnectAccept.self, from: data)
        #expect(decoded == signed)
    }

    // MARK: SignedConnectAck

    @Test("SignedConnectAck decode throws invalidJWSShape for a malformed jws string", arguments: SignedConnectJWSShapeTests.malformedShapes)
    func ackDecodeRejectsMalformedShape(jws: String) throws {
        let json = Data(#"{"jws":"\#(jws)"}"#.utf8)
        #expect(throws: SignedConnectError.invalidJWSShape) {
            _ = try DaywardWireCoding.decoder().decode(SignedConnectAck.self, from: json)
        }
    }

    @Test("SignedConnectAck.init(jws:) itself stays UNCHECKED — deliberate asymmetry with decode")
    func ackInitJWSStaysUnchecked() {
        let constructed = SignedConnectAck(jws: "not-even-close-to-a-jws")
        #expect(constructed.jws == "not-even-close-to-a-jws")
    }

    @Test("the honest path (SignedConnectAck.sign) still round-trips through encode/decode")
    func ackHonestPathStillRoundTrips() throws {
        let alice = try aliceIdentity()
        let ack = try ConnectAck(
            sessionId: "session-alice-1", signingDID: alice.did, acceptHash: String(repeating: "7", count: 64),
            keyConfirmation: fixtureKeyConfirmation,
            pqSigningPublicKey: alice.pqSigningPublicKey, kemCiphertext: PQFixture.kemCiphertext
        )
        let signed = try SignedConnectAck.sign(ack, with: alice.signer)
        let data = try DaywardWireCoding.encoder().encode(signed)
        let decoded = try DaywardWireCoding.decoder().decode(SignedConnectAck.self, from: data)
        #expect(decoded == signed)
    }
}

// MARK: - ConnectKeyConfirmation (`rdv-kc-v1`)

/// The agreement-key substitution (unknown key share). See
/// `ConnectKeyConfirmation.swift`'s file doc for the attack and the
/// construction; this suite pins the construction byte-for-byte and
/// exercises each way it is supposed to fail closed.
///
/// GOLDEN-VECTORED THE WAY `PairIDTests.goldenVector` PINS `derive`. The
/// constants below were computed by a SEPARATE program written from
/// `Spec/PROTOCOL.md` §8.5 rather than from this implementation, using only CryptoKit primitives plus a hand-written
/// base58btc encoder for the DIDs. That is the point of a golden vector
/// here: transcript bytes and `K_conf` are wire-visible in effect —
/// change either and two devices on different builds silently stop being
/// able to pair — so they need a pin that does not merely re-run the code
/// under test.
///
/// Fixed keys throughout, no `Date()`, no key generation.
@Suite("ConnectKeyConfirmation — rdv-kc-v1 transcript + tag")
struct ConnectKeyConfirmationTests {
    private static let sessionId = "session-kc-1"
    private static let acceptBinding = String(repeating: "9", count: 64)
    private static let ackBinding = String(repeating: "7", count: 64)
    private static let pairId = "pair-kc-1"
    /// 0.7: `.accept`/`.ack` are keyed from the pair's `PairSecret`. A
    /// fixed secret (bytes 0x00..0x1f) keeps the golden tags reproducible;
    /// the tag values were computed independently (Python hmac/hashlib).
    private static let pairSecret = try! PairSecret(rawRepresentation: Data((0..<32).map { UInt8($0) }))

    private static func hex(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }

    /// The transcript both sides compute for leg 2. Built here EXACTLY the
    /// way an honest device builds it — Alice is the initiator because
    /// she sent leg 1, Bob is the responder because he sent leg 2, and
    /// that assignment does not change depending on who is computing.
    private static func acceptTranscript(
        initiator: PairIdentity, responder: PairIdentity
    ) throws -> ConnectConfirmationTranscript {
        try ConnectConfirmationTranscript(
            leg: .accept, sessionId: sessionId, bindingHash: acceptBinding,
            initiatorDID: initiator.did,
            initiatorAgreementPublicKey: Data(initiator.agreement.publicKey.rawRepresentation),
            responderDID: responder.did,
            responderAgreementPublicKey: Data(responder.agreement.publicKey.rawRepresentation)
        )
    }

    private static func ackTranscript(
        initiator: PairIdentity, responder: PairIdentity
    ) throws -> ConnectConfirmationTranscript {
        try ConnectConfirmationTranscript(
            leg: .ack, sessionId: sessionId, bindingHash: ackBinding,
            initiatorDID: initiator.did,
            initiatorAgreementPublicKey: Data(initiator.agreement.publicKey.rawRepresentation),
            responderDID: responder.did,
            responderAgreementPublicKey: Data(responder.agreement.publicKey.rawRepresentation)
        )
    }

    /// A bootstrap (X25519-keyed) leg over the same parties: the
    /// degenerate- and malformed-key guards live on that path only.
    private static func depositTranscript(
        initiator: PairIdentity, responder: PairIdentity
    ) throws -> ConnectConfirmationTranscript {
        try ConnectConfirmationTranscript(
            leg: .oneScanDeposit, sessionId: sessionId, bindingHash: acceptBinding,
            initiatorDID: initiator.did,
            initiatorAgreementPublicKey: Data(initiator.agreement.publicKey.rawRepresentation),
            responderDID: responder.did,
            responderAgreementPublicKey: Data(responder.agreement.publicKey.rawRepresentation)
        )
    }

    // MARK: Transcript golden bytes

    /// PINS: field order, the `UInt32` big-endian length prefix on EVERY
    /// field INCLUDING the first, the two label strings, and — by
    /// exhibiting the whole byte string — that no separator character
    /// exists anywhere in it. A regression in any one of those changes
    /// this hex.
    @Test("golden vector: the leg-2 transcript encodes to the exact pinned bytes")
    func confirmationTranscriptGoldenBytesAccept() throws {
        let transcript = try Self.acceptTranscript(initiator: try aliceIdentity(), responder: try bobIdentity())
        let golden =
            "000000107264762d6b632d6163636570742d76310000000c73657373696f6e2d6b632d31" +
            "000000403939393939393939393939393939393939393939393939393939393939393939" +
            "393939393939393939393939393939393939393939393939393939393939393900000038" +
            "6469643a6b65793a7a364d6b7339333161656d584c6d5444477261736241705838617261" +
            "756350577852687a503869714c37584868586543000000203c5c6ce2dd99e10d2c3de05d" +
            "773aa15e3e6d971ed4e41389c93b4bbdda177212000000386469643a6b65793a7a364d6b" +
            "6a45766f656d6f62563263626e346336686136317153636b514d6a6566514b756f52426e" +
            "4e4352616b6a705200000020db48257e1237976a74ad8cfedca00213408fe89ac6251f1b" +
            "930245f242b5c31a"
        #expect(Self.hex(transcript.encoded()) == golden)
        #expect(transcript.encoded().count == 296)
    }

    @Test("golden vector: the leg-3 transcript encodes to the exact pinned bytes")
    func confirmationTranscriptGoldenBytesAck() throws {
        let transcript = try Self.ackTranscript(initiator: try aliceIdentity(), responder: try bobIdentity())
        let golden =
            "0000000d7264762d6b632d61636b2d76310000000c73657373696f6e2d6b632d31000000" +
            "403737373737373737373737373737373737373737373737373737373737373737373737" +
            "373737373737373737373737373737373737373737373737373737373700000038646964" +
            "3a6b65793a7a364d6b7339333161656d584c6d5444477261736241705838617261756350" +
            "577852687a503869714c37584868586543000000203c5c6ce2dd99e10d2c3de05d773aa1" +
            "5e3e6d971ed4e41389c93b4bbdda177212000000386469643a6b65793a7a364d6b6a4576" +
            "6f656d6f62563263626e346336686136317153636b514d6a6566514b756f52426e4e4352" +
            "616b6a705200000020db48257e1237976a74ad8cfedca00213408fe89ac6251f1b930245" +
            "f242b5c31a"
        #expect(Self.hex(transcript.encoded()) == golden)
        #expect(transcript.encoded().count == 293)
    }

    /// The structural statement behind the golden hex, so a future reader
    /// who breaks one of these knows WHICH property they broke rather than
    /// only that "the hex changed": the encoding begins with a length
    /// prefix (not the label bytes), the label lengths differ between the
    /// legs so the prefixes diverge at byte 3, and the byte `0x7C` (`|`) —
    /// a separator — appears nowhere.
    @Test("the transcript is length-prefixed from byte 0 and contains no separator byte anywhere")
    func transcriptIsLengthPrefixedWithNoSeparator() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let accept = try Self.acceptTranscript(initiator: alice, responder: bob).encoded()
        let ack = try Self.ackTranscript(initiator: alice, responder: bob).encoded()

        #expect(Array(accept.prefix(4)) == [0x00, 0x00, 0x00, 0x10]) // 16 == "rdv-kc-accept-v1"
        #expect(Array(ack.prefix(4)) == [0x00, 0x00, 0x00, 0x0D])    // 13 == "rdv-kc-ack-v1"
        #expect(!accept.contains(0x7C))
        #expect(!ack.contains(0x7C))
    }

    // MARK: Key derivation

    /// PINS: the HKDF salt, the length-prefixed `info` framing, and the
    /// 32-byte output length. Reached through the internal seam because
    /// that is the only entry point that takes a raw secret; the seam's
    /// equivalence to the production `SharedSecret` path is pinned
    /// separately, immediately below.
    @Test("golden vector: a fixed ECDH + sessionId derives the pinned 32-byte confirmation key")
    func confirmationKeyGoldenVector() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let secret = try alice.agreement.sharedSecretFromKeyAgreement(with: bob.agreement.publicKey)
        let rawSecret = secret.withUnsafeBytes { Data($0) }
        #expect(Self.hex(rawSecret) == "d46f035d591c7467c20f391c7f45b8c9bafe634cc71d2115f7732526a123a75b")

        let key = try ConnectKeyConfirmation.confirmationKey(
            rawSharedSecret: rawSecret, sessionId: Self.sessionId
        )
        let keyHex = key.withUnsafeBytes { Self.hex(Data($0)) }
        #expect(keyHex == "7ebfe8f89f61c26c32fe67a139ff71da5f1dd47aed8ba72be6a72ee47671f25a")
        #expect(key.bitCount == 256)
    }

    /// PINS THAT THE TEST SEAM IS EXACT, which is what makes every test
    /// written against it a test of production behaviour. CryptoKit's
    /// `SharedSecret.hkdfDerivedSymmetricKey(using:salt:sharedInfo:…)`
    /// passes `sharedInfo` straight through as HKDF's `info`, with no
    /// extra framing — measured, not assumed. If a future CryptoKit
    /// changed that, this test fails loudly instead of the seam quietly
    /// becoming a different function from the one production uses.
    @Test("the raw-IKM seam and SharedSecret.hkdfDerivedSymmetricKey produce byte-identical keys")
    func confirmationKeyMatchesSharedSecretDerivation() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let secret = try alice.agreement.sharedSecretFromKeyAgreement(with: bob.agreement.publicKey)
        let viaSharedSecret = secret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: Data("rendezvous-connect-confirm-v1".utf8),
            sharedInfo: ConnectKeyConfirmation.lengthPrefixed([
                Data("rdv-kc-v1".utf8), Data(Self.sessionId.utf8)
            ]),
            outputByteCount: 32
        )
        let viaSeam = try ConnectKeyConfirmation.confirmationKey(
            rawSharedSecret: secret.withUnsafeBytes { Data($0) }, sessionId: Self.sessionId
        )
        #expect(viaSeam == viaSharedSecret)
    }

    /// KEY SEPARATION. The confirmation key and the envelope MESSAGE key
    /// are derived from the SAME static-static shared secret — the pair's
    /// only one, for its whole lifetime — so nothing but the salt and
    /// info separates them. The envelope's derivation is restated here
    /// from `Envelope`'s own documented parameters rather than called
    /// through (`derivedKey` is private), which also makes this a
    /// statement of what those parameters are.
    @Test("the confirmation key is not the envelope message key derived from the same shared secret")
    func confirmationKeyIsNotTheEnvelopeKey() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let secret = try alice.agreement.sharedSecretFromKeyAgreement(with: bob.agreement.publicKey)
        let envelopeKey = secret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: Data("rendezvous-v1".utf8),
            sharedInfo: Data(Self.pairId.utf8),
            outputByteCount: 32
        )
        let confirmationKey = try ConnectKeyConfirmation.confirmationKey(
            rawSharedSecret: secret.withUnsafeBytes { Data($0) }, sessionId: Self.sessionId
        )
        #expect(confirmationKey != envelopeKey)
    }

    /// The `sessionId` lives in the HKDF `info` specifically so a
    /// confirmation key cannot outlive its handshake — which matters
    /// because the shared secret it comes from very much does.
    @Test("two different sessionIds derive different confirmation keys from the same shared secret")
    func confirmationKeyIsSessionScoped() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let rawSecret = try alice.agreement
            .sharedSecretFromKeyAgreement(with: bob.agreement.publicKey)
            .withUnsafeBytes { Data($0) }
        let first = try ConnectKeyConfirmation.confirmationKey(rawSharedSecret: rawSecret, sessionId: "session-kc-1")
        let second = try ConnectKeyConfirmation.confirmationKey(rawSharedSecret: rawSecret, sessionId: "session-kc-2")
        #expect(first != second)
    }

    // MARK: The happy path — both sides reach the same tag

    /// X25519's commutativity is what makes key confirmation checkable at
    /// all: the responder computes the tag from ITS private key and the
    /// initiator's public one, and the initiator verifies it from the
    /// mirror pair. The transcript is IDENTICAL on both sides because its
    /// slots are role-keyed, not sender-keyed.
    @Test("golden vector: the responder's leg-2 tag is the pinned value, and the initiator accepts it")
    func acceptTagGoldenVectorAndMutualAgreement() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let transcript = try Self.acceptTranscript(initiator: alice, responder: bob)

        let tag = try ConnectKeyConfirmation.tag(for: transcript, myAgreementPrivateKey: bob.agreement, peerAgreementPublicKey: Data(alice.agreement.publicKey.rawRepresentation))
        #expect(tag.count == ConnectKeyConfirmation.tagByteCount)
        #expect(Self.hex(tag) == "94d5f70ad89891808c1e18a386d52992360cab238db8a1e31e2fd9883543809f")
        // Since the 0.7 fix round leg 2 is X25519-keyed (rdv-kc-v1): the
        // responder has no PairSecret when it sends the accept.
        #expect(throws: ConnectKeyConfirmationError.legRequiresAgreementKeys) {
            try ConnectKeyConfirmation.tag(for: transcript, pairSecret: Self.pairSecret)
        }

        let accepted = try ConnectKeyConfirmation.verify(tag, for: transcript, myAgreementPrivateKey: alice.agreement, peerAgreementPublicKey: Data(bob.agreement.publicKey.rawRepresentation))
        #expect(accepted)
    }

    @Test("golden vector: the initiator's leg-3 tag is the pinned value, and the responder accepts it")
    func ackTagGoldenVectorAndMutualAgreement() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let transcript = try Self.ackTranscript(initiator: alice, responder: bob)

        let tag = try ConnectKeyConfirmation.tag(for: transcript, pairSecret: Self.pairSecret)
        #expect(Self.hex(tag) == "92dd258006c1f94d1f4f3c2b7ac369d4d4c20a9e9175b1357dc0f77e64765618")

        let accepted = try ConnectKeyConfirmation.verify(tag, for: transcript, pairSecret: Self.pairSecret)
        #expect(accepted)
    }

    @Test("a tampered tag, and a wrong-length tag, both verify as false rather than trapping")
    func tamperedAndWrongLengthTagsAreRefused() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let transcript = try Self.acceptTranscript(initiator: alice, responder: bob)
        let tag = try ConnectKeyConfirmation.tag(for: transcript, myAgreementPrivateKey: bob.agreement, peerAgreementPublicKey: Data(alice.agreement.publicKey.rawRepresentation))
        var tampered = tag
        tampered[0] ^= 0xFF
        let verifyOne = try ConnectKeyConfirmation.verify(tampered, for: transcript, myAgreementPrivateKey: alice.agreement, peerAgreementPublicKey: Data(bob.agreement.publicKey.rawRepresentation))
        #expect(!verifyOne)

        let verifyTwo = try ConnectKeyConfirmation.verify(tag.dropLast(), for: transcript, myAgreementPrivateKey: alice.agreement, peerAgreementPublicKey: Data(bob.agreement.publicKey.rawRepresentation))
        #expect(!verifyTwo)
    }

    // MARK: Reflection between the legs

    /// Leg separation is carried by the transcript three times over (the
    /// label's content, the label's LENGTH, and the binding hash being a
    /// digest of a different message), which is why one confirmation key
    /// for both legs is sufficient. A leg-2 tag replayed as leg 3 must
    /// fail, and vice versa.
    @Test("an accept tag is rejected as an ack tag, and an ack tag is rejected as an accept tag")
    func acceptTagIsRejectedAsAckAndViceVersa() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let alicePublic = Data(alice.agreement.publicKey.rawRepresentation)
        let bobPublic = Data(bob.agreement.publicKey.rawRepresentation)
        let acceptTranscript = try Self.acceptTranscript(initiator: alice, responder: bob)
        let ackTranscript = try Self.ackTranscript(initiator: alice, responder: bob)

        let acceptTag = try ConnectKeyConfirmation.tag(for: acceptTranscript, myAgreementPrivateKey: bob.agreement, peerAgreementPublicKey: Data(alice.agreement.publicKey.rawRepresentation))
        let ackTag = try ConnectKeyConfirmation.tag(for: ackTranscript, pairSecret: Self.pairSecret)
        #expect(acceptTag != ackTag)

        let acceptAsAck = try ConnectKeyConfirmation.verify(acceptTag, for: ackTranscript, pairSecret: Self.pairSecret)
        #expect(!acceptAsAck)

        let ackAsAccept = try ConnectKeyConfirmation.verify(ackTag, for: acceptTranscript, myAgreementPrivateKey: alice.agreement, peerAgreementPublicKey: Data(bob.agreement.publicKey.rawRepresentation))
        #expect(!ackAsAccept)
    }

    // MARK: Session binding and the SIGMA attack

    @Test("a tag produced under one sessionId does not verify under another")
    func tagFromAnotherSessionFails() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let alicePublic = Data(alice.agreement.publicKey.rawRepresentation)
        let bobPublic = Data(bob.agreement.publicKey.rawRepresentation)

        let original = try Self.acceptTranscript(initiator: alice, responder: bob)
        let tag = try ConnectKeyConfirmation.tag(for: original, myAgreementPrivateKey: bob.agreement, peerAgreementPublicKey: Data(alice.agreement.publicKey.rawRepresentation))

        // Same everything, different sessionId — which changes BOTH the
        // transcript (field 2) and the confirmation key (HKDF info).
        let otherSession = try ConnectConfirmationTranscript(
            leg: .accept, sessionId: "session-kc-2", bindingHash: Self.acceptBinding,
            initiatorDID: alice.did, initiatorAgreementPublicKey: alicePublic,
            responderDID: bob.did, responderAgreementPublicKey: bobPublic
        )
        let accepted = try ConnectKeyConfirmation.verify(tag, for: otherSession, myAgreementPrivateKey: alice.agreement, peerAgreementPublicKey: Data(bob.agreement.publicKey.rawRepresentation))
        #expect(!accepted)
    }

    /// ═══ THE SIGMA REGRESSION TEST — DO NOT DELETE, DO NOT WEAKEN ═══
    ///
    /// This is direction 2 of the attack, the strictly worse one, because
    /// the initiator activates on leg 2 alone.
    ///
    /// Mallory intercepts Alice's invite, relays it to Bob to harvest a
    /// real accept, and then presents Alice an accept claiming
    /// `{signingDID: DID_M, agreementPublicKey: X_Bob}`. Note what she
    /// GETS RIGHT: the confirmation key is correct (it is
    /// `X25519(a_priv, X_Bob)` either way) and the sessionId is correct,
    /// because Bob echoes both. Everything Bob genuinely computed is
    /// available to her.
    ///
    /// It fails on EXACTLY ONE FIELD: transcript slot 6, `responderDID`.
    /// Bob's transcript carries `DID_B` because Bob fills his own role's
    /// slot from his own local state; the transcript Alice checks against
    /// carries `DID_M`, because that is who the accept in her hand claims
    /// to be from. The tag diverges and she refuses.
    ///
    /// THIS IS WHY THE SLOTS ARE KEYED BY ROLE AND FILLED FROM LOCAL STATE.
    /// A construction that MAC'd only the shared secret, or only the secret
    /// and the sessionId, would leave this direction wide open. Pinning
    /// BOTH DIDs beside BOTH keys is not decoration; it is the whole of it.
    /// If this test is ever "simplified" away, the attack is half-open
    /// again with everything else still looking correct.
    @Test("SIGMA attack: a tag over a substituted peer DID, rather than that peer's own role slot, fails")
    func tagOverPeerDIDInsteadOfOwnRoleSlotFails() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let mallory = try charlieIdentity()
        let alicePublic = Data(alice.agreement.publicKey.rawRepresentation)
        let bobPublic = Data(bob.agreement.publicKey.rawRepresentation)

        // What BOB honestly computes and sends: his own DID in the
        // responder slot, sourced from his own identity.
        let bobsTranscript = try ConnectConfirmationTranscript(
            leg: .accept, sessionId: Self.sessionId, bindingHash: Self.acceptBinding,
            initiatorDID: alice.did, initiatorAgreementPublicKey: alicePublic,
            responderDID: bob.did, responderAgreementPublicKey: bobPublic
        )
        let bobsTag = try ConnectKeyConfirmation.tag(for: bobsTranscript, myAgreementPrivateKey: bob.agreement, peerAgreementPublicKey: Data(alice.agreement.publicKey.rawRepresentation))

        // What ALICE checks against after Mallory relabels the accept:
        // Bob's key, Mallory's DID. ONE FIELD DIFFERS.
        let alicesTranscript = try ConnectConfirmationTranscript(
            leg: .accept, sessionId: Self.sessionId, bindingHash: Self.acceptBinding,
            initiatorDID: alice.did, initiatorAgreementPublicKey: alicePublic,
            responderDID: mallory.did, responderAgreementPublicKey: bobPublic
        )
        #expect(bobsTranscript.encoded() != alicesTranscript.encoded())

        // Alice derives the SAME confirmation key Bob did — the attack's
        // premise, stated as an assertion so this test cannot pass for
        // the wrong reason (e.g. because the key happened to differ).
        let bobsKey = try ConnectKeyConfirmation.confirmationKey(
            rawSharedSecret: try bob.agreement
                .sharedSecretFromKeyAgreement(with: alice.agreement.publicKey)
                .withUnsafeBytes { Data($0) },
            sessionId: Self.sessionId
        )
        let alicesKey = try ConnectKeyConfirmation.confirmationKey(
            rawSharedSecret: try alice.agreement
                .sharedSecretFromKeyAgreement(with: bob.agreement.publicKey)
                .withUnsafeBytes { Data($0) },
            sessionId: Self.sessionId
        )
        #expect(bobsKey == alicesKey)

        // And still the tag does not verify.
        let accepted = try ConnectKeyConfirmation.verify(bobsTag, for: alicesTranscript, myAgreementPrivateKey: alice.agreement, peerAgreementPublicKey: Data(bob.agreement.publicKey.rawRepresentation))
        #expect(!accepted)
    }

    /// The initiator-side mirror of the same rule: substituting the
    /// INITIATOR's DID (slot 4) while keeping the initiator's key is
    /// direction 1 of Mallory advertising `{DID_M, X_Alice}` on leg 1 — and
    /// it fails for the identical reason, one slot over.
    @Test("SIGMA attack, mirror: substituting the initiator DID beside the initiator key also fails")
    func tagOverSubstitutedInitiatorDIDFails() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let mallory = try charlieIdentity()
        let alicePublic = Data(alice.agreement.publicKey.rawRepresentation)
        let bobPublic = Data(bob.agreement.publicKey.rawRepresentation)

        let honest = try ConnectConfirmationTranscript(
            leg: .ack, sessionId: Self.sessionId, bindingHash: Self.ackBinding,
            initiatorDID: alice.did, initiatorAgreementPublicKey: alicePublic,
            responderDID: bob.did, responderAgreementPublicKey: bobPublic
        )
        let alicesTag = try ConnectKeyConfirmation.tag(for: honest, pairSecret: Self.pairSecret)

        let substituted = try ConnectConfirmationTranscript(
            leg: .ack, sessionId: Self.sessionId, bindingHash: Self.ackBinding,
            initiatorDID: mallory.did, initiatorAgreementPublicKey: alicePublic,
            responderDID: bob.did, responderAgreementPublicKey: bobPublic
        )
        let accepted = try ConnectKeyConfirmation.verify(alicesTag, for: substituted, pairSecret: Self.pairSecret)
        #expect(!accepted)
    }

    /// The binding hash is field 3 for a reason: it is what ties a tag to
    /// the SPECIFIC previous leg. A tag over one `requestHash` must not
    /// verify against another.
    @Test("a tag over one binding hash does not verify against a different binding hash")
    func tagOverAnotherBindingHashFails() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let alicePublic = Data(alice.agreement.publicKey.rawRepresentation)
        let bobPublic = Data(bob.agreement.publicKey.rawRepresentation)

        let original = try Self.acceptTranscript(initiator: alice, responder: bob)
        let tag = try ConnectKeyConfirmation.tag(for: original, myAgreementPrivateKey: bob.agreement, peerAgreementPublicKey: Data(alice.agreement.publicKey.rawRepresentation))
        let different = try ConnectConfirmationTranscript(
            leg: .accept, sessionId: Self.sessionId, bindingHash: String(repeating: "a", count: 64),
            initiatorDID: alice.did, initiatorAgreementPublicKey: alicePublic,
            responderDID: bob.did, responderAgreementPublicKey: bobPublic
        )
        let accepted = try ConnectKeyConfirmation.verify(tag, for: different, myAgreementPrivateKey: alice.agreement, peerAgreementPublicKey: Data(bob.agreement.publicKey.rawRepresentation))
        #expect(!accepted)
    }

    // MARK: Degenerate and malformed keys

    /// All seven canonical low-order u-coordinates: `0`, `1`, the two
    /// order-8 points, `p−1`, `p`, `p+1`.
    private static let lowOrderPoints: [String] = [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
    ]

    /// DOCUMENTED TESTING TRAP: every one of these passes VIA CRYPTOKIT'S
    /// OWN THROW at `sharedSecretFromKeyAgreement`
    /// (`underlyingCoreCryptoError(-7)`, measured), NOT via the all-zero
    /// guard in `confirmationKey`. All seven construct successfully as a
    /// `Curve25519.KeyAgreement.PublicKey` first. So this test proves the
    /// FAILURE IS CLOSED, and proves nothing whatsoever about the guard —
    /// `allZeroSharedSecretIsRefused`, below, is the only test that
    /// reaches the guard, and it needs the internal seam to do it. Anyone
    /// deleting that seam because "the low-order test already covers it"
    /// would be deleting the only coverage of the branch that a
    /// swift-crypto/BoringSSL build of this same source WOULD rely on.
    @Test("every canonical low-order peer key fails closed as degenerateAgreementKey", arguments: ConnectKeyConfirmationTests.lowOrderPoints)
    func lowOrderPeerKeyFailsClosed(pointHex: String) throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let transcript = try Self.depositTranscript(initiator: alice, responder: bob)
        let point = hexData(pointHex)
        // The premise: CryptoKit ACCEPTS these as public keys.
        #expect(throws: Never.self) {
            _ = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: point)
        }
        #expect(throws: ConnectKeyConfirmationError.degenerateAgreementKey) {
            _ = try ConnectKeyConfirmation.tag(
                for: transcript, myAgreementPrivateKey: bob.agreement, peerAgreementPublicKey: point
            )
        }
        #expect(throws: ConnectKeyConfirmationError.degenerateAgreementKey) {
            _ = try ConnectKeyConfirmation.verify(
                Data(repeating: 0x00, count: 32), for: transcript,
                myAgreementPrivateKey: bob.agreement, peerAgreementPublicKey: point
            )
        }
    }

    /// THE ONLY WAY TO REACH THE ALL-ZERO GUARD on Apple platforms, and the
    /// reason the internal `confirmationKey(rawSharedSecret:sessionId:)`
    /// seam exists at all: CryptoKit throws first for every input that
    /// could produce a zero secret, so a test that goes through the public
    /// API can never exercise this branch. The branch is kept because a
    /// swift-crypto/BoringSSL build deliberately does not perform the
    /// contributory-behaviour check.
    @Test("an all-zero shared secret is refused through the internal seam (the guard CryptoKit hides)")
    func allZeroSharedSecretIsRefused() throws {
        #expect(throws: ConnectKeyConfirmationError.degenerateAgreementKey) {
            _ = try ConnectKeyConfirmation.confirmationKey(
                rawSharedSecret: Data(repeating: 0x00, count: 32), sessionId: Self.sessionId
            )
        }
        // An empty secret folds into the same case rather than deriving
        // a key from nothing.
        #expect(throws: ConnectKeyConfirmationError.degenerateAgreementKey) {
            _ = try ConnectKeyConfirmation.confirmationKey(rawSharedSecret: Data(), sessionId: Self.sessionId)
        }
        // Sanity: a single non-zero byte anywhere is enough to pass the
        // guard, so the guard is testing what it claims to.
        var almostZero = Data(repeating: 0x00, count: 32)
        almostZero[31] = 0x01
        #expect(throws: Never.self) {
            _ = try ConnectKeyConfirmation.confirmationKey(rawSharedSecret: almostZero, sessionId: Self.sessionId)
        }
    }

    @Test("a peer agreement key that isn't 32 bytes throws malformedAgreementKey, not degenerateAgreementKey", arguments: [0, 31, 33])
    func malformedPeerKeyIsDistinctFromDegenerate(byteCount: Int) throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let transcript = try Self.depositTranscript(initiator: alice, responder: bob)
        #expect(throws: ConnectKeyConfirmationError.malformedAgreementKey) {
            _ = try ConnectKeyConfirmation.tag(
                for: transcript, myAgreementPrivateKey: bob.agreement,
                peerAgreementPublicKey: Data(repeating: 0x09, count: byteCount)
            )
        }
    }

    // MARK: Transcript field validation

    @Test("the transcript rejects a malformed DID, a malformed agreement key, and a malformed session id")
    func transcriptValidatesItsFields() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let alicePublic = Data(alice.agreement.publicKey.rawRepresentation)
        let bobPublic = Data(bob.agreement.publicKey.rawRepresentation)

        #expect(throws: ConnectError.invalidSigningDID) {
            _ = try ConnectConfirmationTranscript(
                leg: .accept, sessionId: Self.sessionId, bindingHash: Self.acceptBinding,
                initiatorDID: "not-a-did", initiatorAgreementPublicKey: alicePublic,
                responderDID: bob.did, responderAgreementPublicKey: bobPublic
            )
        }
        #expect(throws: ConnectError.invalidAgreementKey(31)) {
            _ = try ConnectConfirmationTranscript(
                leg: .accept, sessionId: Self.sessionId, bindingHash: Self.acceptBinding,
                initiatorDID: alice.did, initiatorAgreementPublicKey: Data(repeating: 0x09, count: 31),
                responderDID: bob.did, responderAgreementPublicKey: bobPublic
            )
        }
        #expect(throws: ConnectError.invalidSessionId) {
            _ = try ConnectConfirmationTranscript(
                leg: .accept, sessionId: "   ", bindingHash: Self.acceptBinding,
                initiatorDID: alice.did, initiatorAgreementPublicKey: alicePublic,
                responderDID: bob.did, responderAgreementPublicKey: bobPublic
            )
        }
    }

    /// The binding-hash validator is chosen BY LEG, so each field's error
    /// case stays self-describing: a bad hash on leg 2 reports as
    /// `invalidRequestHash`, on leg 3 as `invalidAcceptHash`.
    @Test("the binding hash is validated as a requestHash on leg 2 and as an acceptHash on leg 3")
    func transcriptBindingHashErrorIsLegSpecific() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let alicePublic = Data(alice.agreement.publicKey.rawRepresentation)
        let bobPublic = Data(bob.agreement.publicKey.rawRepresentation)
        let malformed = String(repeating: "9", count: 63) + "G"

        #expect(throws: ConnectError.invalidRequestHash) {
            _ = try ConnectConfirmationTranscript(
                leg: .accept, sessionId: Self.sessionId, bindingHash: malformed,
                initiatorDID: alice.did, initiatorAgreementPublicKey: alicePublic,
                responderDID: bob.did, responderAgreementPublicKey: bobPublic
            )
        }
        #expect(throws: ConnectError.invalidAcceptHash) {
            _ = try ConnectConfirmationTranscript(
                leg: .ack, sessionId: Self.sessionId, bindingHash: malformed,
                initiatorDID: alice.did, initiatorAgreementPublicKey: alicePublic,
                responderDID: bob.did, responderAgreementPublicKey: bobPublic
            )
        }
    }
}

// MARK: - Non-canonical X25519 encodings

/// X25519 MASKS THE HIGH BIT of the u-coordinate, so the high-bit-set twin
/// of a valid public key is a DIFFERENT 32-byte string with an IDENTICAL
/// shared secret. Without rejecting it, a key-confirmation tag would prove
/// possession of the private half of an EQUIVALENCE CLASS of encodings
/// rather than of the exact bytes the peer advertised — which is precisely
/// the property key confirmation claims to establish.
@Suite("ConnectValidation — non-canonical X25519 encodings")
struct NonCanonicalAgreementKeyTests {
    /// THE COMPANION THAT SHOWS WHY (`Spec/PROTOCOL.md` §3.5): the
    /// twin really does produce an identical shared secret, so this is
    /// not a hypothetical tidiness rule. If CryptoKit ever stopped
    /// accepting the twin at all, this test fails and the next reader
    /// learns the landscape changed rather than deleting a check they
    /// cannot justify.
    @Test("the high-bit-set twin of a valid key is a DIFFERENT byte string with an IDENTICAL shared secret")
    func highBitTwinHasTheSameSharedSecret() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let honest = Data(bob.agreement.publicKey.rawRepresentation)
        var twinBytes = [UInt8](honest)
        twinBytes[31] |= 0x80
        let twin = Data(twinBytes)
        #expect(twin != honest)

        let twinKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: twin)
        let honestSecret = try alice.agreement
            .sharedSecretFromKeyAgreement(with: bob.agreement.publicKey)
            .withUnsafeBytes { Data($0) }
        let twinSecret = try alice.agreement
            .sharedSecretFromKeyAgreement(with: twinKey)
            .withUnsafeBytes { Data($0) }
        #expect(twinSecret == honestSecret)
    }

    @Test("validateAgreementPublicKey rejects the high-bit-set twin as nonCanonicalAgreementKey")
    func nonCanonicalPeerKeyIsRejectedAtValidation() throws {
        let bob = try bobIdentity()
        var twinBytes = [UInt8](bob.agreement.publicKey.rawRepresentation)
        twinBytes[31] |= 0x80
        #expect(throws: ConnectError.nonCanonicalAgreementKey) {
            try ConnectValidation.validateAgreementPublicKey(Data(twinBytes))
        }
        // And the honest key still passes, so the check is not simply
        // rejecting everything.
        #expect(throws: Never.self) {
            try ConnectValidation.validateAgreementPublicKey(Data(bob.agreement.publicKey.rawRepresentation))
        }
    }

    /// The wire types are where this actually bites: a non-canonical key
    /// can never reach a transcript slot or a persisted row, because
    /// every advertised key passes through these initializers first.
    @Test("ConnectRequest, ConnectAccept and the confirmation transcript all refuse a non-canonical key")
    func wireTypesRefuseNonCanonicalKeys() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        var twinBytes = [UInt8](bob.agreement.publicKey.rawRepresentation)
        twinBytes[31] |= 0x80
        let twin = Data(twinBytes)

        #expect(throws: ConnectError.nonCanonicalAgreementKey) {
            _ = try ConnectRequest(
                displayName: "Bob", signingDID: bob.did, agreementPublicKey: twin,
                sentAt: fixedSentAt(), sessionId: "session-kc-1",
                initiatorPQSigningKeyCommitment: bob.pqSigningKeyCommitment
            )
        }
        #expect(throws: ConnectError.nonCanonicalAgreementKey) {
            _ = try ConnectAccept(
                displayName: "Bob", signingDID: bob.did, agreementPublicKey: twin,
                sentAt: fixedSentAt(), sessionId: "session-kc-1",
                requestHash: String(repeating: "9", count: 64),
                keyConfirmation: fixtureKeyConfirmation,
                pqSigningPublicKey: bob.pqSigningPublicKey, kemPublicKey: PQFixture.kemPublicKey
            )
        }
        #expect(throws: ConnectError.nonCanonicalAgreementKey) {
            _ = try ConnectConfirmationTranscript(
                leg: .accept, sessionId: "session-kc-1", bindingHash: String(repeating: "9", count: 64),
                initiatorDID: alice.did,
                initiatorAgreementPublicKey: Data(alice.agreement.publicKey.rawRepresentation),
                responderDID: bob.did, responderAgreementPublicKey: twin
            )
        }
    }

    /// The rule is `value < 2^255 − 19`, not merely "the high bit is
    /// clear": `p` and `p+1` have the high bit clear and are still
    /// non-canonical, while `p−1` is the largest legal value. Boundary
    /// cases, stated as boundaries.
    @Test("the canonicality boundary is p, not the high bit: p-1 passes, p and p+1 do not")
    func canonicalityBoundaryIsTheFieldPrime() throws {
        var pMinusOne = [UInt8](repeating: 0xFF, count: 32)
        pMinusOne[0] = 0xEC
        pMinusOne[31] = 0x7F
        var p = pMinusOne
        p[0] = 0xED
        var pPlusOne = pMinusOne
        pPlusOne[0] = 0xEE

        #expect(ConnectValidation.isCanonicalAgreementPublicKey(Data(pMinusOne)))
        #expect(!ConnectValidation.isCanonicalAgreementPublicKey(Data(p)))
        #expect(!ConnectValidation.isCanonicalAgreementPublicKey(Data(pPlusOne)))
        #expect(ConnectValidation.isCanonicalAgreementPublicKey(Data(repeating: 0x00, count: 32)))
        #expect(!ConnectValidation.isCanonicalAgreementPublicKey(Data(repeating: 0xFF, count: 32)))
        // Wrong-length input is not canonical either — the predicate never
        // reads out of bounds.
        #expect(!ConnectValidation.isCanonicalAgreementPublicKey(Data(repeating: 0x00, count: 31)))
    }

    /// MEASURED CLAIM, RE-STATED AS A TEST: honestly generated public
    /// keys are always reduced field elements, so this check can never
    /// reject one. 0 of 2000 generated keys had the high bit set in the
    /// original measurement; a smaller sample is run here so the suite
    /// stays fast, and key GENERATION is the one thing this suite is
    /// allowed to do non-deterministically because it is what is under
    /// test.
    @Test("freshly generated agreement public keys are always canonical")
    func generatedKeysAreAlwaysCanonical() {
        for _ in 0..<200 {
            let key = Curve25519.KeyAgreement.PrivateKey().publicKey.rawRepresentation
            #expect(ConnectValidation.isCanonicalAgreementPublicKey(Data(key)))
        }
    }
}

// MARK: - PairID

@Suite("PairID.derive")
struct PairIDTests {
    @Test("derive is symmetric regardless of argument order")
    func deriveIsSymmetric() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        #expect(PairID.derive(alice.did, bob.did) == PairID.derive(bob.did, alice.did))
    }

    @Test("derive is deterministic across repeated calls")
    func deriveIsDeterministic() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        #expect(PairID.derive(alice.did, bob.did) == PairID.derive(alice.did, bob.did))
    }

    @Test("derive produces a lowercase 64-character hex string (SHA256)")
    func deriveProducesLowercaseHex64() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let pairId = PairID.derive(alice.did, bob.did)
        #expect(pairId.count == 64)
        #expect(pairId == pairId.lowercased())
        #expect(pairId.allSatisfy { $0.isHexDigit })
    }

    @Test("derive differs for a different pair of DIDs")
    func deriveDiffersForDifferentPairs() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let charlie = try charlieIdentity()
        #expect(PairID.derive(alice.did, bob.did) != PairID.derive(alice.did, charlie.did))
    }

    @Test("golden vector: a fixed pair of DIDs derives the pinned SHA256 hex string")
    func goldenVector() {
        // sorted(["did:key:zB", "did:key:zA"]) == ["did:key:zA", "did:key:zB"]
        // (already lexicographically ordered), joined "did:key:zA|did:key:zB".
        // Golden hex independently computed via
        // `printf '%s' "did:key:zA|did:key:zB" | shasum -a 256`.
        let golden = "9dc296816a029157e3483a8c54f4a99788b22f69815808fca514b1b978a43949"
        #expect(PairID.derive("did:key:zB", "did:key:zA") == golden)
        #expect(PairID.derive("did:key:zA", "did:key:zB") == golden)
    }

    /// PINS `derive`'s hashing under its own name, so a regression in EITHER this test or `goldenVector` above is caught
    /// independently.
    @Test("derive's output for the golden vector is byte-identical")
    func deriveOutputMatchesTheGoldenVector() {
        let goldenBeforeF5 = "9dc296816a029157e3483a8c54f4a99788b22f69815808fca514b1b978a43949"
        #expect(PairID.derive("did:key:zA", "did:key:zB") == goldenBeforeF5)
    }
}

// MARK: - PairID.deriveChecked

/// `PairID.derive` is separator-ambiguous; `deriveChecked` closes the
/// ambiguity by REJECTING any input that isn't a well-formed `did:key` —
/// including the exact strings the collision example uses
/// (`"a|b"`/`"c"` vs. `"a"`/`"b|c"`). `derive` itself accepts them (see
/// `PairIDTests.deriveOutputMatchesTheGoldenVector`, above, and `deriveChecked`'s own doc in `ConnectProofOfPossession.swift`
/// for why).
@Suite("PairID.deriveChecked")
struct PairIDDeriveCheckedTests {
    @Test("deriveChecked produces the SAME output as derive for two genuinely well-formed did:keys")
    func deriveCheckedMatchesDeriveForValidDIDs() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let checked = try PairID.deriveChecked(alice.did, bob.did)
        #expect(checked == PairID.derive(alice.did, bob.did))
    }

    @Test("deriveChecked is still symmetric regardless of argument order, like derive")
    func deriveCheckedIsSymmetric() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        #expect(try PairID.deriveChecked(alice.did, bob.did) == PairID.deriveChecked(bob.did, alice.did))
    }

    @Test("deriveChecked throws invalidDID when the FIRST argument isn't a well-formed did:key")
    func throwsForMalformedFirstArgument() throws {
        let bob = try bobIdentity()
        #expect(throws: PairIDError.invalidDID) {
            _ = try PairID.deriveChecked("not-a-did", bob.did)
        }
    }

    @Test("deriveChecked throws invalidDID when the SECOND argument isn't a well-formed did:key")
    func throwsForMalformedSecondArgument() throws {
        let alice = try aliceIdentity()
        #expect(throws: PairIDError.invalidDID) {
            _ = try PairID.deriveChecked(alice.did, "not-a-did")
        }
    }

    /// THE COLLISION: `derive("a|b","c")` and `derive("a","b|c")` produce
    /// the SAME hash (both join to `"a|b|c"` internally). Neither `"a|b"`,
    /// `"c"`, `"a"`, nor `"b|c"` is a well-formed `did:key`, so
    /// `deriveChecked` refuses ALL FOUR of these inputs — the ambiguous
    /// pair can never be constructed through this entry point.
    @Test("deriveChecked refuses the exact separator-ambiguous construction (\"a|b\"/\"c\" vs. \"a\"/\"b|c\")")
    func refusesTheExactAmbiguityConstruction() {
        // Sanity: derive really does collide on these, so
        // the test is exercising the REAL ambiguity, not a strawman.
        #expect(PairID.derive("a|b", "c") == PairID.derive("a", "b|c"))

        #expect(throws: PairIDError.invalidDID) {
            _ = try PairID.deriveChecked("a|b", "c")
        }
        #expect(throws: PairIDError.invalidDID) {
            _ = try PairID.deriveChecked("a", "b|c")
        }
    }

    @Test("deriveChecked throws invalidDID when both arguments are malformed")
    func throwsWhenBothArgumentsAreMalformed() {
        #expect(throws: PairIDError.invalidDID) {
            _ = try PairID.deriveChecked("not-a-did", "also-not-a-did")
        }
    }
}

// MARK: - PairIdentity.PersistedRepresentation

/// Proves that a `PairIdentity` surviving a serialize/deserialize round
/// trip (standing in for an application's store, restart, load) is STILL
/// the same identity in every way the protocol cares about — same
/// `did:key`, and still able to open an `Envelope` sealed for the original
/// before persistence.
@Suite("PairIdentity.PersistedRepresentation round trip")
struct PairIdentityPersistenceTests {
    @Test("a freshly-generated identity's persistedRepresentation restores to an identity with the identical did")
    func restoredIdentityProducesIdenticalDID() throws {
        let original = try PairIdentity() // fresh, CSPRNG-generated — see PairIdentity.init()'s doc.
        let persisted = original.persistedRepresentation
        let restored = try PairIdentity(persistedRepresentation: persisted)
        #expect(restored.did == original.did)
        #expect(restored.publicIdentity == original.publicIdentity)
    }

    @Test("a restored identity's raw key bytes are byte-for-byte identical to the original's")
    func restoredIdentityRawBytesMatch() throws {
        let original = try PairIdentity()
        let restored = try PairIdentity(persistedRepresentation: original.persistedRepresentation)
        #expect(restored.signing.rawRepresentation == original.signing.rawRepresentation)
        #expect(restored.agreement.rawRepresentation == original.agreement.rawRepresentation)
    }

    /// THE load-bearing case: a restored identity is not just "the same
    /// DID" but genuinely the same CRYPTOGRAPHIC identity — it can open an
    /// `Envelope` a peer sealed for the ORIGINAL (pre-persistence)
    /// identity, and the peer can open an `Envelope` the RESTORED identity
    /// seals. This is the property persistence needs: a process restart
    /// between "receive an invite" and "open the reply" must not lose the
    /// ability to decrypt.
    @Test("a restored identity can open an Envelope sealed for the original identity, and vice versa")
    func restoredIdentityInteropsWithOriginalForEnvelope() throws {
        let originalAlice = try PairIdentity()
        let bob = try bobIdentity()
        let pairId = PairID.derive(originalAlice.did, bob.did)

        // Bob seals for Alice's PUBLIC identity — unaffected by whether
        // Alice's private key is later persisted/restored.
        let sealedForAlice = try Envelope.sealBootstrap(
            plaintext: Data("hello alice, post-restart".utf8),
            from: bob, to: originalAlice.publicIdentity, pairId: pairId
        )

        let restoredAlice = try PairIdentity(persistedRepresentation: originalAlice.persistedRepresentation)
        let openedByRestoredAlice = try Envelope.openBootstrap(
            sealedForAlice, with: restoredAlice.agreement,
            senderAgreementKey: bob.publicIdentity.agreement, pairId: pairId
        )
        #expect(openedByRestoredAlice == Data("hello alice, post-restart".utf8))

        // And the reverse direction: the RESTORED identity seals, Bob
        // (who only ever knew the original's public identity) still opens
        // it — proving the restored identity's public half is identical
        // to the original's, not merely "a valid-looking new identity".
        let sealedByRestoredAlice = try Envelope.sealBootstrap(
            plaintext: Data("hi bob, from the restored identity".utf8),
            from: restoredAlice, to: bob.publicIdentity, pairId: pairId
        )
        let openedByBob = try Envelope.openBootstrap(
            sealedByRestoredAlice, with: bob.agreement,
            senderAgreementKey: originalAlice.publicIdentity.agreement, pairId: pairId
        )
        #expect(openedByBob == Data("hi bob, from the restored identity".utf8))
    }

    @Test("init(persistedRepresentation:) throws for a wrong-length signing key")
    func wrongLengthSigningKeyThrows() throws {
        let valid = try PairIdentity().persistedRepresentation
        let malformed = PairIdentity.PersistedRepresentation(
            signingRawRepresentation: Data(repeating: 0x01, count: 31),
            agreementRawRepresentation: valid.agreementRawRepresentation,
            pqSigningSeedRepresentation: valid.pqSigningSeedRepresentation,
            kemSeedRepresentation: valid.kemSeedRepresentation
        )
        #expect(throws: (any Error).self) {
            _ = try PairIdentity(persistedRepresentation: malformed)
        }
    }

    @Test("init(persistedRepresentation:) throws for a wrong-length agreement key")
    func wrongLengthAgreementKeyThrows() throws {
        let valid = try PairIdentity().persistedRepresentation
        let malformed = PairIdentity.PersistedRepresentation(
            signingRawRepresentation: valid.signingRawRepresentation,
            agreementRawRepresentation: Data(repeating: 0x02, count: 33),
            pqSigningSeedRepresentation: valid.pqSigningSeedRepresentation,
            kemSeedRepresentation: valid.kemSeedRepresentation
        )
        #expect(throws: (any Error).self) {
            _ = try PairIdentity(persistedRepresentation: malformed)
        }
    }
}
