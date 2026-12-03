// WireDuplicateKeyTests.swift
// DaywardKitTests
//
// `PROTOCOL.md` §6.1 rule 16.
//
// The first suite pins the raw `JSONDecoder` behaviour the rule exists to
// stop being load-bearing. Without the preflight, each of these payloads
// decodes silently to one of its two meanings.

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import Foundation
import Testing

@testable import DaywardKit

/// 2026-08-02T12:34:56Z — the fixed instant the rest of the suite uses.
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

// MARK: - The measurement the rule rests on

/// The header table of `WireDuplicateKeys.swift`, as executable assertions.
/// **These are deliberately NOT tests of desired behaviour** — they pin
/// what Foundation does, so that if a future Foundation ever changes its
/// mind, the rule's justification is re-read rather than silently
/// invalidated. The other three columns of that table (Go, Python, Node —
/// all last-wins) cannot be measured from here; they are recorded in
/// `PROTOCOL.md` §6.1 rule 16.
@Suite("Duplicate JSON keys — what the platform actually does")
struct DuplicateKeyPlatformBehaviourTests {
    private let payload = Data(#"{"session_id":"session-A","x":1,"session_id":"session-B"}"#.utf8)

    private struct Probe: Decodable {
        let sessionId: String
        private enum CodingKeys: String, CodingKey { case sessionId = "session_id" }
    }

    @Test("Swift's JSONDecoder resolves a duplicate key FIRST-wins")
    func jsonDecoderIsFirstWins() throws {
        let probe = try JSONDecoder().decode(Probe.self, from: payload)
        #expect(probe.sessionId == "session-A")
    }

    @Test("JSONSerialization duplicate-key behavior is platform-dependent")
    func jsonSerializationIsFirstWins() throws {
        let object = try JSONSerialization.jsonObject(with: payload) as? [String: Any]
        #if os(Linux)
        #expect(object?["session_id"] as? String == "session-B")
        #else
        #expect(object?["session_id"] as? String == "session-A")
        #endif
    }
}

// MARK: - The preflight

@Suite("DaywardWireCoding.rejectDuplicateKeys — §6.1 rule 16")
struct DuplicateKeyPreflightTests {
    private func expectDuplicate(_ json: String, key: String, sourceLocation: SourceLocation = #_sourceLocation) {
        #expect(
            throws: DaywardWireDecodingError.duplicateKey(key),
            sourceLocation: sourceLocation
        ) {
            try DaywardWireCoding.rejectDuplicateKeys(in: Data(json.utf8))
        }
    }

    private func expectAccepted(_ json: String, sourceLocation: SourceLocation = #_sourceLocation) {
        #expect(throws: Never.self, sourceLocation: sourceLocation) {
            try DaywardWireCoding.rejectDuplicateKeys(in: Data(json.utf8))
        }
    }

    /// The two values differ.
    @Test("a duplicated key whose two values differ is rejected")
    func duplicateWithDifferingValuesIsRejected() {
        expectDuplicate(#"{"session_id":"session-A","x":1,"session_id":"session-B"}"#, key: "session_id")
    }

    @Test("a duplicated key whose two values are IDENTICAL is rejected just the same")
    func duplicateWithEqualValuesIsRejected() {
        // Rule 16 is about the document, not about whether the ambiguity
        // happens to matter in this instance — a reader that allowed the
        // harmless case would have to decode both values to know it was
        // harmless, which is the comparison the rule exists to avoid.
        expectDuplicate(#"{"a":1,"a":1}"#, key: "a")
    }

    @Test("a duplicate nested one object deep is rejected")
    func duplicateInNestedObjectIsRejected() {
        expectDuplicate(#"{"outer":{"round":1,"round":2},"z":3}"#, key: "round")
    }

    @Test("a duplicate inside an object inside an array is rejected")
    func duplicateInsideArrayElementIsRejected() {
        expectDuplicate(#"{"slots":[{"start":"a"},{"end":"b","end":"c"}]}"#, key: "end")
    }

    @Test("a key repeated in a \\uXXXX spelling is the same key")
    func unicodeEscapedDuplicateIsRejected() {
        // The second "round" has its leading 'r' written as an escape.
        // Rule 14 makes a reader treat the escape as equivalent to the raw
        // character, so a scanner comparing source bytes would miss this —
        // which is the evasion, not an edge case.
        // Written via `escape` rather than as a literal so the intent —
        // "a JSON \u escape, not a Swift one" — cannot be lost to a future
        // editor helpfully resolving it.
        let escape = String(UnicodeScalar(0x5C)!) + "u0072"   // the escape for 'r'
        expectDuplicate("{\"round\":1,\"\(escape)ound\":2}", key: "round")
    }

    @Test("a key spelled with a short escape is the same key")
    func shortEscapedDuplicateIsRejected() {
        expectDuplicate(#"{"a\/b":1,"a/b":2}"#, key: "a/b")
    }

    // MARK: Non-duplicates the check must not refuse

    @Test("the same key name in two SIBLING objects is not a duplicate")
    func siblingObjectsMayShareKeyNames() {
        expectAccepted(#"{"a":{"seq":1},"b":{"seq":2}}"#)
    }

    @Test("a key name that also appears as a VALUE is not a duplicate")
    func valueEqualToAKeyNameIsNotADuplicate() {
        expectAccepted(#"{"round":"round","x":"round"}"#)
    }

    @Test("a value string containing braces, commas and escaped quotes does not confuse the scan")
    func punctuationInsideStringsIsInert() {
        expectAccepted(#"{"note":"{\"round\":1,\"round\":2}","round":1}"#)
    }

    @Test("an array of scalars, an empty object and an empty array all pass")
    func emptyAndScalarContainersPass() {
        expectAccepted(#"{"a":[],"b":{},"c":[1,2,3],"d":null,"e":true,"f":-1.5e3}"#)
    }

    /// Swift `String` equality is canonical-equivalence based, so a naive
    /// implementation comparing decoded `String`s would report these two
    /// distinct keys as a duplicate and refuse a document every other
    /// implementation accepts. See `WireJSONDuplicateKeyScanner`'s doc.
    @Test("two keys differing only by Unicode normalization are NOT a duplicate")
    func normalizationDistinctKeysArePreserved() {
        let precomposed = "\u{00E9}"          // é
        let decomposed = "e\u{0301}"          // e + combining acute
        #expect(precomposed == decomposed, "Swift String equality is canonical — this is the trap")
        expectAccepted("{\"\(precomposed)\":1,\"\(decomposed)\":2}")
    }

    @Test("malformed JSON is left to JSONDecoder, not reported as a duplicate")
    func malformedInputIsNotThisCheckSProblem() {
        expectAccepted(#"{"a":1,"b"#)           // truncated mid-key
        expectAccepted(#"{"a":1,"b":"unterminated"#)
        expectAccepted(#"{"a":1]"#)             // mismatched close
        expectAccepted(#"{"a":1,"b":"\q"}"#)    // invalid escape
        expectAccepted("not json at all")
        expectAccepted("")
    }

    /// The one case where a document is BOTH malformed and duplicated:
    /// the duplicate is reported, because the scanner reached it before
    /// the damage. That is the right precedence — a truncated document
    /// that already repeated a key is not made safe by being truncated.
    @Test("a duplicate seen before the malformation is still reported")
    func duplicateBeforeTruncationIsStillReported() {
        expectDuplicate(#"{"a":1,"a""#, key: "a")
    }

    @Test("deep nesting is walked iteratively, not recursively")
    func deepNestingDoesNotOverflow() {
        let depth = 20_000
        let json = String(repeating: #"{"a":"#, count: depth) + "1" + String(repeating: "}", count: depth)
        expectAccepted(json)
    }
}

// MARK: - The wire seams that run it

@Suite("§6.1 rule 16 at the reference's wire boundaries")
struct DuplicateKeyWireBoundaryTests {
    /// The headline scenario, end to end: one JWS, signed once, whose
    /// signature verifies perfectly — and which this package refuses to
    /// interpret, because it has two readings and cryptography cannot tell
    /// them apart.
    @Test("a signed ConnectRequest naming session_id twice verifies cryptographically and is still refused")
    func connectRequestWithDuplicateSessionIdIsRefused() throws {
        let alice = try aliceIdentity()
        let agreementKey = Data(alice.agreement.publicKey.rawRepresentation).base64EncodedString()

        // Hand-built canonical-ish bytes: sorted keys, no whitespace, with
        // `session_id` present twice. `SignedConnectRequest.sign` cannot
        // produce this — an encoder never emits a duplicate — so the
        // payload is signed directly, which is exactly what a hostile or
        // divergent peer would do.
        let payload = Data(
            """
            {"agreement_public_key":"\(agreementKey)","display_name":"Alice",\
            "sent_at":"2026-08-02T12:34:56Z","session_id":"session-A",\
            "signing_did":"\(alice.did)","session_id":"session-B"}
            """.utf8
        )
        let compact = try JWS.signClassical(payload: payload, with: alice.signer.ed25519, purpose: .connectRequest)
        let signed = SignedConnectRequest(jws: compact)

        // THE CRYPTOGRAPHY IS FINE. This is the whole point of the
        // point: the signature verifies, over these exact bytes, under
        // the correct purpose and the correct key.
        let verified = try JWS.verifyClassical(compact, with: alice.publicIdentity.verifier.ed25519, purpose: .connectRequest)
        #expect(verified == payload)

        // And the message is still refused, because it does not have one
        // meaning: a first-wins reader would bind to `session-A` and a
        // last-wins reader of the identical bytes to `session-B`.
        #expect(throws: DaywardWireDecodingError.duplicateKey("session_id")) {
            _ = try signed.verifyAndExtract()
        }
    }

    /// A duplicate must NOT be folded into `.malformedPayload` — that case
    /// means "a peer on an older build" (see its doc), and no build of any
    /// conformant writer produces a duplicate key.
    @Test("the connect path reports a duplicate as a duplicate, not as malformedPayload")
    func duplicateIsNotReportedAsMalformedPayload() throws {
        let alice = try aliceIdentity()
        let payload = Data(#"{"display_name":"Alice","display_name":"Mallory"}"#.utf8)
        let compact = try JWS.signClassical(payload: payload, with: alice.signer.ed25519, purpose: .connectRequest)
        let error = #expect(throws: DaywardWireDecodingError.self) {
            _ = try SignedConnectRequest(jws: compact).verifyAndExtract()
        }
        #expect(error == .duplicateKey("display_name"))
    }

    /// The envelope leg: `SignedEnvelope.verifyAndExtract` decodes an
    /// authenticated `SealedEnvelope` out of a JWS payload, and a
    /// duplicated `sender_did` there is an attribution split-brain that
    /// every signature check passes.
    @Test("a SealedEnvelope payload naming sender_did twice is refused after the signature verifies")
    func sealedEnvelopeWithDuplicateSenderDIDIsRefused() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let pairId = String(repeating: "ab", count: 32)
        let payload = Data(
            """
            {"pair_id":"\(pairId)","recipient_did":"\(bob.did)","sealed":"AAAA",\
            "sender_did":"\(alice.did)","sender_did":"\(bob.did)"}
            """.utf8
        )
        let compact = try JWS.sign(payload: payload, with: alice.signer, purpose: .envelope)
        #expect(throws: DaywardWireDecodingError.duplicateKey("sender_did")) {
            _ = try SignedEnvelope(jws: compact).verifyAndExtract(with: alice.publicIdentity.verifier)
        }
    }

    /// The QR leg, which is entirely unsigned and whose bytes are hashed
    /// into `qrPayloadHash` — one byte string, two readings, one hash.
    @Test("a one-scan QR payload naming session_id twice is refused")
    func oneScanInviteWithDuplicateSessionIdIsRefused() throws {
        let alice = try aliceIdentity()
        let agreementKey = Data(alice.agreement.publicKey.rawRepresentation).base64EncodedString()
        let invite = Data(
            """
            {"capability":"0123456789abcdef0123456789abcdef",\
            "expires_at":"2026-08-02T12:44:56Z",\
            "initiator_agreement_public_key":"\(agreementKey)",\
            "initiator_did":"\(alice.did)","initiator_display_name":"Alice",\
            "session_id":"session-A","session_id":"session-B"}
            """.utf8
        )
        let text = OneScanQRCode.scheme + Base64URL.encode(invite)
        #expect(throws: DaywardWireDecodingError.duplicateKey("session_id")) {
            _ = try OneScanQRCode.decode(text)
        }
    }

    /// The check must be invisible to every message the reference itself
    /// produces — a regression here would break the whole protocol, so it
    /// is pinned rather than assumed.
    @Test("an ordinary signed ConnectRequest still round-trips untouched")
    func honestMessagesAreUnaffected() throws {
        let alice = try aliceIdentity()
        let request = try ConnectRequest(
            displayName: "Alice", signingDID: alice.did,
            agreementPublicKey: Data(alice.agreement.publicKey.rawRepresentation),
            sentAt: fixedSentAt(), sessionId: "session-alice-1",
            initiatorPQSigningKeyCommitment: alice.pqSigningKeyCommitment
        )
        let signed = try SignedConnectRequest.sign(request, with: alice.signer)
        #expect(try signed.verifyAndExtract() == request)
    }

    /// The message leg: `Envelope.openMessage` decodes the OPENED AEAD
    /// PLAINTEXT as a `DaywardProtocolMessage`. This package's own encoder
    /// can never emit a
    /// repeated key, so — exactly like
    /// `connectRequestWithDuplicateSessionIdIsRefused` above signs a
    /// hand-built payload instead of encoding a real `ConnectRequest` —
    /// the hostile plaintext here is hand-built bytes, sealed directly
    /// with `Envelope.seal`, never round-tripped through this package's
    /// own JSON encoder.
    @Test("an opened AEAD plaintext naming a key twice is refused, not decoded as two different messages")
    func openMessageWithDuplicateKeyIsRefused() throws {
        let alice = try aliceIdentity()
        let bob = try bobIdentity()
        let pairId = String(repeating: "cd", count: 32)

        // Hand-built plaintext: a duplicated `type` key. Nothing about
        // the rest of the object needs to be a real, complete
        // `DaywardProtocolMessage` — the duplicate-key preflight runs
        // BEFORE `JSONDecoder` ever attempts to build one, exactly as
        // `duplicateIsNotReportedAsMalformedPayload` above relies on for
        // its own incomplete payload.
        let plaintext = Data(#"{"type":"outcome","type":"finalize"}"#.utf8)
        let secret = try PairFixture.pairSecret(initiator: alice, responder: bob)
        let sealed = try Envelope.seal(
            plaintext: plaintext, from: alice, to: bob.publicIdentity, pairSecret: secret, pairId: pairId
        )

        // THE CRYPTOGRAPHY IS FINE — the AEAD tag verifies over these
        // exact bytes; only the decoded MEANING is in dispute, exactly
        // like the JWS-payload cases above.
        #expect(throws: DaywardWireDecodingError.duplicateKey("type")) {
            _ = try Envelope.openMessage(sealed, pairSecret: secret, pairId: pairId)
        }
    }

    /// The mandate leg: `MandateSigner.verify` decodes the VERIFIED JWS
    /// PAYLOAD as a `Mandate`. As with every other case in this suite, the
    /// duplicate check runs before `JSONDecoder` ever attempts to build the
    /// target type, so the hostile payload doesn't need to be an
    /// otherwise-complete `Mandate` — only signed, and duplicated.
    @Test("a signed Mandate payload naming a key twice is refused after the signature verifies")
    func mandateWithDuplicateKeyIsRefused() throws {
        let alice = try aliceIdentity()
        let payload = Data(#"{"id":"mandate-1","id":"mandate-2"}"#.utf8)
        let compact = try JWS.sign(payload: payload, with: alice.signer, purpose: .mandate)

        // THE CRYPTOGRAPHY IS FINE, same as every other case here.
        let verified = try JWS.verify(compact, with: alice.publicIdentity.verifier, purpose: .mandate)
        #expect(verified == payload)

        #expect(throws: DaywardWireDecodingError.duplicateKey("id")) {
            _ = try MandateSigner.verify(
                compact, expectedIssuerDID: alice.did, issuerPQSigningPublicKey: alice.pqSigningPublicKey
            )
        }
    }
}

// MARK: - The invariant, not just the instances

/// Rule 16 is an invariant over every boundary, so this scan pins it for
/// call sites that do not exist yet: the tests above each cover one.
///
/// This suite asserts the invariant directly: no production source in
/// this package calls the unguarded `DaywardWireCoding.decoder()
/// .decode` outside a short, explicitly-reasoned allowlist.
///
/// This suite fails at every point where the scan could come up empty for
/// the wrong
/// reason: it cannot find `Sources/DaywardKit`, enumeration produces
/// no `.swift` files, or an individual file can't be read — each of
/// those calls `Issue.record` (a real, visible failure) rather than
/// returning quietly. A structural check that cannot see the code it is
/// supposed to police has no business reporting success.
@Suite("Structural: every peer-bytes decode goes through the duplicate-key guard")
struct WireDecodeInvariantTests {
    /// Named, reviewed exceptions to the scan below — each entry is a
    /// call site that decodes via the BARE `DaywardWireCoding
    /// .decoder().decode` because what it decodes is never a peer's
    /// bytes (e.g. this device round-tripping its own freshly-encoded
    /// value, where `WireDuplicateKeys.swift`'s own doc says a duplicate
    /// key "is not expressible"). Matched by filename PREFIX against
    /// `"<file>.swift:<line>"`, so an entry stays valid across
    /// unrelated edits earlier in the same file but does not silently
    /// cover a second, unreviewed occurrence.
    ///
    /// Empty today — there is currently no boundary in this package
    /// where the bare decoder is the correct call. A real addition here
    /// requires its own review; it must never be widened just to make a
    /// failing scan pass.
    private static let allowlist: [String] = []

    @Test("no Sources file calls the unguarded DaywardWireCoding.decoder().decode outside the allowlist")
    func onlyTheGuardedDecodeIsUsedOnPeerBytes() throws {
        // WireDuplicateKeyTests.swift lives at
        // Tests/DaywardKitTests/WireDuplicateKeyTests.swift; three
        // `deletingLastPathComponent()` calls reach the package root, resolved
        // via `#filePath` (a compile-time value).
        let testFile = URL(fileURLWithPath: #filePath)
        let packageRoot = testFile
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let sourceRoot = packageRoot.appendingPathComponent("Sources/DaywardKit")

        guard FileManager.default.fileExists(atPath: sourceRoot.path) else {
            let message: String = "Could not find \(sourceRoot.path) — the duplicate-key guard invariant "
                + "was NOT checked. This is a scan failure, not a pass."
            Issue.record("\(message)")
            return
        }

        let swiftFiles = FileManager.default
            .enumerator(at: sourceRoot, includingPropertiesForKeys: nil)?
            .compactMap { $0 as? URL }
            .filter { $0.pathExtension == "swift" } ?? []
        guard !swiftFiles.isEmpty else {
            let message: String = "Enumerating \(sourceRoot.path) produced zero .swift files — the "
                + "invariant was NOT checked. Treated as a scan failure, not a pass."
            Issue.record("\(message)")
            return
        }

        let needle = "DaywardWireCoding.decoder().decode"
        var offenders: [String] = []
        for file in swiftFiles {
            guard let text = try? String(contentsOf: file, encoding: .utf8) else {
                let message: String = "Could not read \(file.path) as UTF-8 — treated as a scan failure, not a pass."
                Issue.record("\(message)")
                continue
            }
            for (zeroBasedIndex, line) in text.split(separator: "\n", omittingEmptySubsequences: false).enumerated() {
                guard line.contains(needle) else { continue }
                let descriptor = "\(file.lastPathComponent):\(zeroBasedIndex + 1)"
                if Self.allowlist.contains(where: { descriptor.hasPrefix($0) }) { continue }
                offenders.append("\(descriptor): \(line.trimmingCharacters(in: .whitespaces))")
            }
        }

        let expectationMessage: String = "Found unguarded DaywardWireCoding.decoder().decode call(s) "
            + "outside the allowlist — route each through DaywardWireCoding.decode(_:from:) or add a "
            + "named, reasoned allowlist entry: \(offenders)"
        #expect(offenders.isEmpty, "\(expectationMessage)")
    }
}
