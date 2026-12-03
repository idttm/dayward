// InputHardeningTests.swift
// DaywardKitTests
//
// Regression tests for inputs that two implementations could read in two
// ways: non-UTF-8 or malformed JSON, inexact integers,
// non-canonical base64, canonically equivalent strings, grapheme clusters in
// ICS output, instants outside the modern calendar, and the unauthenticated
// key of a one-scan first-contact message.

import Foundation
import Testing
@testable import DaywardKit
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

/// Two spellings that Swift's `String ==` treats as equal and their UTF-8
/// bytes do not.
private let nfc = "id-\u{E9}"
private let nfd = "id-e\u{301}"

private func identity(_ byte: UInt8) throws -> PairIdentity {
    var seed = Data(repeating: 0, count: 32)
    seed[0] = byte
    seed[31] = byte
    return try PairIdentity(
        signing: try Curve25519.Signing.PrivateKey(rawRepresentation: seed),
        agreement: try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: seed)
    )
}

private let sentAt = Date(timeIntervalSince1970: 1_785_674_096)

// MARK: - UTF-8 without a BOM (PROTOCOL.md §6.1 rule 1)

@Suite("JSON that is not UTF-8 without a BOM is refused")
struct NonUTF8JSONTests {
    private struct Probe: Decodable { let session_id: String }

    private static func bytes(_ text: String, _ encoding: String.Encoding) throws -> Data {
        try #require(text.data(using: encoding))
    }

    @Test("a duplicate key hidden in UTF-16 is refused", arguments: [
        "\u{225C}", "\u{2200}", "\u{15C}", "\u{122}"
    ])
    func duplicateKeyInUTF16(derailing: String) throws {
        let text = #"{"x":"\#(derailing)","session_id":"A","session_id":"B"}"#
        for encoding in [String.Encoding.utf16BigEndian, .utf16LittleEndian] {
            let data = try Self.bytes(text, encoding)
            #expect(throws: DaywardWireDecodingError.notUTF8) {
                _ = try DaywardWireCoding.decode(Probe.self, from: data)
            }
        }
        #expect(throws: DaywardWireDecodingError.duplicateKey("session_id")) {
            _ = try DaywardWireCoding.decode(Probe.self, from: Data(text.utf8))
        }
    }

    @Test("documents without duplicates are refused in UTF-16, UTF-32, with a BOM, or as invalid UTF-8")
    func otherEncodings() throws {
        let text = #"{"session_id":"A"}"#
        var documents = try [
            String.Encoding.utf16BigEndian, .utf16LittleEndian, .utf32BigEndian, .utf32LittleEndian
        ].map { try Self.bytes(text, $0) }
        documents.append(Data([0xEF, 0xBB, 0xBF]) + Data(text.utf8))
        documents.append(Data([0xFE, 0xFF]) + (try Self.bytes(text, .utf16BigEndian)))
        documents.append(Data([0xFF, 0xFE]) + (try Self.bytes(text, .utf16LittleEndian)))
        documents.append(Data(#"{"session_id":"A"#.utf8) + Data([0xC3, 0x28]) + Data(#""}"#.utf8))
        for data in documents {
            #expect(throws: DaywardWireDecodingError.notUTF8) {
                _ = try DaywardWireCoding.decode(Probe.self, from: data)
            }
        }
        // A slice with a non-zero start index is checked from its own start.
        let slice = (Data([0x20]) + Data(text.utf8)).dropFirst()
        #expect(try DaywardWireCoding.decode(Probe.self, from: slice).session_id == "A")
    }

    @Test("a QR payload and a signed connect payload in UTF-16 are malformed payloads")
    func mappedAtTheBoundaries() throws {
        let data = try Self.bytes(#"{"session_id":"A"}"#, .utf16LittleEndian)
        #expect(throws: OneScanQRCodeError.malformedPayload) {
            _ = try OneScanQRCode.decode(OneScanQRCode.scheme + Base64URL.encode(data))
        }
        let alice = try identity(0xA1)
        let jws = try JWS.signClassical(payload: data, with: alice.signer.ed25519, purpose: .connectRequest)
        #expect(throws: SignedConnectError.malformedPayload) {
            _ = try SignedConnectRequest(jws: jws).verifyAndExtract()
        }
    }
}

// MARK: - Strict JSON (PROTOCOL.md §6.1 rules 10, 14 and 16)

@Suite("DaywardWireCoding.decode reads only RFC 8259 JSON")
struct StrictJSONTests {
    private struct Probe: Decodable { let n: Int }
    private struct Round: Decodable { let round: Int }

    private static func rejectsAsMalformed(_ data: Data) -> Bool {
        do {
            _ = try DaywardWireCoding.decode(Probe.self, from: data)
            return false
        } catch DecodingError.dataCorrupted(let context) {
            return context.codingPath.isEmpty
        } catch {
            return false
        }
    }

    @Test("malformed grammar is refused", arguments: [
        "", " ", "{", "}", "[", "]", #"{"n":1"#, #"{"n":1}}"#, #"{"n":1}{}"#, #"{"n":1} x"#, #"{"n":1]"#,
        #"{"n":1,}"#, #"{,"n":1}"#, #"{"n":1,,"z":2}"#, #"{"n":1,"z":[1,]}"#, #"{"n":1,"z":[,1]}"#,
        #"{"n":1,"z":[1,,2]}"#, #"{"n":1,"z":[1 2]}"#, #"{"n":1,"z":{"a":1,}}"#, #"{"n":1,"z":[}"#,
        #"{"n":1 "z":2}"#, #"{"n" 1}"#, #"{"n"::1}"#, #"{"n"}"#, #"{"n":}"#, #"{n:1}"#, #"{'n':1}"#, #"{1:1}"#,
        #"{"n":1,"z":tru}"#, #"{"n":1,"z":True}"#, #"{"n":1,"z":nulll}"#, #"{"n":1,"z":NaN}"#,
        #"{"n":1,"z":Infinity}"#, #"{"n":1}/**/"#, "{\u{A0}\"n\":1}", "{\u{0B}\"n\":1}", "{\u{0C}\"n\":1}"
    ])
    func grammar(json: String) {
        #expect(Self.rejectsAsMalformed(Data(json.utf8)))
    }

    @Test("an ill-formed number in an unknown member is refused", arguments: [
        "01", "-01", "00", "-", "+1", ".5", "1.", "1.e3", "1e", "1e+", "1e-", "1.5.5", "0x1", "1_000", "--1", "1e1.5",
        "\u{661}"
    ])
    func numbers(token: String) {
        #expect(Self.rejectsAsMalformed(Data(#"{"n":1,"z":\#(token)}"#.utf8)))
    }

    @Test("an ill-formed string in an unknown member is refused", arguments: [
        #""\ud800""#, #""\udc00""#, #""\udc00\ud800""#, #""\ud800x""#, #""\ud800\n""#, #""\ud800\u0041""#,
        #""\ud800\ud800\udc00""#, #""\u12""#, #""\u12G4""#, #""\q""#, #""\""#, #""unterminated"#,
        "\"\u{1F}\"", "\"\n\"", "\"\t\""
    ])
    func strings(token: String) {
        #expect(Self.rejectsAsMalformed(Data(#"{"n":1,"z":\#(token)}"#.utf8)))
        #expect(Self.rejectsAsMalformed(Data(#"{"n":1,\#(token):0}"#.utf8)))
        #expect(Self.rejectsAsMalformed(Data(#"{"n":1,"z":[{"y":\#(token)}]}"#.utf8)))
    }

    @Test("every well-formed unknown member is ignored", arguments: [
        "0", "-0", "0.0", "-1.5e3", "1E+2", "1e-2", "1e400", "1e-400", "1e999999999999999999999",
        String(repeating: "9", count: 5_000), "0." + String(repeating: "9", count: 5_000),
        "true", "false", "null", "[]", "{}", "[ ]", "{ }", "[[],{}]", "\"\"", #""\ud83d\ude00""#,
        #""\"\\\/\b\f\n\r\t\u00e9\uFFFF""#, "\"\u{7F}\u{E9}\u{2028}\u{1F600}\"",
        #"{"round":1.5}"#, #"[{"round":1.00000000000000000001}]"#
    ])
    func wellFormed(token: String) throws {
        let json = "\r\n\t {\t\"z\" : \(token) ,\n\"n\" :\r1 } \n"
        #expect(try DaywardWireCoding.decode(Probe.self, from: Data(json.utf8)).n == 1)
    }

    @Test("128 levels of nesting are read and 129 are refused")
    func nesting() throws {
        func document(_ levels: Int, _ open: String, _ close: String) -> Data {
            let inner = String(repeating: open, count: levels - 1) + "0" + String(repeating: close, count: levels - 1)
            return Data(#"{"n":1,"z":\#(inner)}"#.utf8)
        }
        for (open, close) in [("[", "]"), (#"{"a":"#, "}")] {
            #expect(try DaywardWireCoding.decode(Probe.self, from: document(128, open, close)).n == 1)
            #expect(Self.rejectsAsMalformed(document(129, open, close)))
            #expect(Self.rejectsAsMalformed(document(100_000, open, close)))
        }
    }

    /// 4 MiB of each shape takes well under the limit when the pass is
    /// linear, and hours when it is not.
    @Test("a large hostile document is validated in linear time", .timeLimit(.minutes(1)))
    func linear() throws {
        let shapes = [
            (#"["#, #"{"round":1.0},"#, "0]"),
            (#"["#, #""\ud83d\ude00","#, "0]"),
            (#"["#, #"1e9,"#, "0]"),
            ("\"", #"\ud800"#, "\"")
        ]
        for (prefix, unit, suffix) in shapes {
            let json = prefix + String(repeating: unit, count: 4_194_304 / unit.utf8.count) + suffix
            let out = try WireJSONValidator.validated(
                Data(json.utf8), integerMembers: ["round"], unpairedSurrogates: .replace
            )
            #expect(!out.isEmpty)
        }
    }

    @Test("a malformed QR or signed connect payload stays a malformed payload")
    func mappedAtTheBoundaries() throws {
        let data = Data(#"{"session_id":"A",}"#.utf8)
        #expect(throws: OneScanQRCodeError.malformedPayload) {
            _ = try OneScanQRCode.decode(OneScanQRCode.scheme + Base64URL.encode(data))
        }
        let alice = try identity(0xA1)
        let jws = try JWS.signClassical(payload: data, with: alice.signer.ed25519, purpose: .connectRequest)
        #expect(throws: SignedConnectError.malformedPayload) {
            _ = try SignedConnectRequest(jws: jws).verifyAndExtract()
        }
    }

    // MARK: Rule 10

    @Test("a number token whose value is exactly the integer is read", arguments: [
        ("1", 1), ("1.0", 1), ("1.000000000000000000000000000000", 1), ("1e0", 1), ("1E0", 1), ("1e+0", 1),
        ("10e-1", 1), ("0.1e1", 1), ("0.2E+1", 2), ("1000000000000000000000000e-24", 1),
        ("0." + String(repeating: "0", count: 400) + "1e401", 1),
        ("1" + String(repeating: "0", count: 400) + "e-400", 1),
        ("-0", 0), ("-0.0", 0), ("0e999999999999999999999", 0), ("-2.0", -2),
        ("9007199254740993.0", 9_007_199_254_740_993), ("9223372036854775807.0", .max), ("-9223372036854775808.0", .min)
    ])
    func exactIntegers(token: String, value: Int) throws {
        #expect(try DaywardWireCoding.decode(Round.self, from: Data(#"{"round":\#(token)}"#.utf8)).round == value)
        #expect(try DaywardWireCoding.decode(Round.self, from: Data(#"{"r\u006fund" : \#(token)}"#.utf8)).round == value)
    }

    @Test("a nonzero fraction or an overflow is refused", arguments: [
        "1.5", "1.00000000000000000001", "0.99999999999999999999", "1.9999999999999999999999", "1e-1", "1e-400",
        "15e-1", "1." + String(repeating: "0", count: 5_000) + "1", "9223372036854775808.0", "1e19", "1e20", "1e400",
        "1e999999999999999999999", "1e-999999999999999999999", #""1""#, "true", "null"
    ])
    func inexactIntegers(token: String) throws {
        for key in ["round", #"r\u006fund"#] {
            #expect(throws: DecodingError.self) {
                _ = try DaywardWireCoding.decode(Round.self, from: Data(#"{"\#(key)":\#(token)}"#.utf8))
            }
        }
    }

    @Test("a counter-proposal round follows rule 10", arguments: [
        ("1", true), ("2.0", true), ("1e0", true), ("1.00000000000000000001", false), ("0.99999999999999999999", false),
        ("1.9999999999999999999999", false)
    ])
    func counterProposal(token: String, accepted: Bool) {
        let json = Data("""
        {"body":{"proposal_id":"p","round":\(token),"slots":[{"end":"2026-08-02T13:00:00Z",\
        "start":"2026-08-02T12:00:00Z"}],"title":"t"},"body_type":"counter",\
        "header":{"context_id":"c","message_id":"m","protocol_version":"0.2","sent_at":"2026-08-02T12:34:56Z"},\
        "intent":"meet.invite.v1"}
        """.utf8)
        do {
            _ = try DaywardWireCoding.decode(DaywardProtocolMessage.self, from: json)
            #expect(accepted)
        } catch {
            #expect(!accepted, "\(error)")
            #expect(error is DecodingError)
        }
    }
}

// MARK: - Canonical base64 (PROTOCOL.md §6.1 rule 8)

@Suite("A binary field has one accepted spelling")
struct CanonicalBinaryTests {
    private struct Box: Codable, Equatable { let data: Data }

    @Test("canonical standard base64 decodes", arguments: [
        ("", 0), ("AA==", 1), ("AAA=", 2), ("AAAA", 3), ("+/+/", 3), ("\\/\\/\\/\\/", 3)
    ])
    func canonical(text: String, count: Int) throws {
        #expect(try DaywardWireCoding.decode(Box.self, from: Data(#"{"data":"\#(text)"}"#.utf8)).data.count == count)
    }

    @Test("any other spelling is refused", arguments: [
        "AB==", "AP==", "AAB=", "AAD=", "AA", "AAA", "AA=", "A===", "A", "====", "AAAA====", "AA==AA==", "-_-_",
        " AAAA", "AAAA\\n", "AA AA", "AA\\r\\nAA", "\u{FF21}AAA"
    ])
    func nonCanonical(text: String) {
        for decode in [
            { try DaywardWireCoding.decode(Box.self, from: $0) },
            { try DaywardWireCoding.decoder().decode(Box.self, from: $0) }
        ] as [(Data) throws -> Box] {
            #expect(throws: DecodingError.self) {
                _ = try decode(Data(#"{"data":"\#(text)"}"#.utf8))
            }
        }
    }

    @Test("a sealed field with non-zero trailing bits is refused")
    func sealedEnvelope() throws {
        let alice = try identity(0xA1), bob = try identity(0xB2)
        let pairId = PairID.derive(alice.did, bob.did)
        func envelope(_ sealed: String) -> Data {
            Data(#"{"pair_id":"\#(pairId)","recipient_did":"\#(bob.did)","sealed":"\#(sealed)","sender_did":"\#(alice.did)"}"#.utf8)
        }
        #expect(try DaywardWireCoding.decode(SealedEnvelope.self, from: envelope("AA==")).sealed == Data([0]))
        #expect(throws: DecodingError.self) {
            _ = try DaywardWireCoding.decode(SealedEnvelope.self, from: envelope("AB=="))
        }
    }

    @Test("every length round-trips")
    func roundTrip() throws {
        for count in 0...70 {
            let box = Box(data: Data((0..<count).map { UInt8(truncatingIfNeeded: $0 &* 151 &+ 7) }))
            #expect(try DaywardWireCoding.decode(Box.self, from: DaywardWireCoding.encoder().encode(box)) == box)
        }
    }
}

// MARK: - protocol_version (MESSAGES.md §9.6)

@Suite("DaywardProtocolMessage refuses another protocol_version")
struct ProtocolVersionTests {
    private static func message(version: String) -> Data {
        Data(#"{"body":{"text":"hi"},"body_type":"ask","header":{"context_id":"c","message_id":"m","protocol_version":"\#(version)","sent_at":"2026-08-02T12:34:56Z"},"intent":"thread.message.v1"}"#.utf8)
    }

    @Test("0.2 decodes; anything else — including a 0.6 peer's 0.1 — is refused before the intent is read")
    func version() throws {
        _ = try DaywardWireCoding.decode(DaywardProtocolMessage.self, from: Self.message(version: "0.2"))
        for other in ["0.1", "0.3", "", "0.2 ", "1"] {
            #expect(throws: ProtocolVersionError.unsupportedProtocolVersion) {
                _ = try DaywardWireCoding.decode(DaywardProtocolMessage.self, from: Self.message(version: other))
            }
        }
        let unknownIntent = Data(#"{"body":{},"body_type":"future","header":{"context_id":"c","message_id":"m","protocol_version":"0.1","sent_at":"2026-08-02T12:34:56Z"},"intent":"future.v9"}"#.utf8)
        #expect(throws: ProtocolVersionError.unsupportedProtocolVersion) {
            _ = try DaywardWireCoding.decode(DaywardProtocolMessage.self, from: unknownIntent)
        }
    }

    @Test("a bare header still decodes with any version")
    func bareHeader() throws {
        let json = Data(#"{"context_id":"c","message_id":"m","protocol_version":"0.2","sent_at":"2026-08-02T12:34:56Z"}"#.utf8)
        #expect(try DaywardWireCoding.decode(DaywardMessageHeader.self, from: json).protocolVersion == "0.2")
    }
}

// MARK: - openMessage recipient check

@Suite("Envelope.openMessage checks the recipient")
struct OpenMessageRecipientTests {
    @Test("expectedRecipientDID is forwarded to open")
    func recipient() throws {
        let alice = try identity(0xA1), bob = try identity(0xB2), mallory = try identity(0xC3)
        let pairId = PairID.derive(alice.did, bob.did)
        let message = DaywardProtocolMessage(
            header: DaywardMessageHeader(protocolVersion: DaywardProtocolMessage.protocolVersion, contextId: "c", messageId: "m", sentAt: sentAt),
            intent: .threadMessage, body: .ask(try Ask(text: "hi"))
        )
        let pairSecret = try PairFixture.pairSecret(initiator: alice, responder: bob)
        let sealed = try Envelope.seal(message: message, from: alice, to: bob.publicIdentity, pairSecret: pairSecret, pairId: pairId)
        let opened = try Envelope.openMessage(
            sealed, pairSecret: pairSecret, pairId: pairId, expectedRecipientDID: bob.did
        )
        #expect(opened == message)
        #expect(throws: EnvelopeError.recipientMismatch) {
            _ = try Envelope.openMessage(
                sealed, pairSecret: pairSecret, pairId: pairId, expectedRecipientDID: mallory.did
            )
        }
    }
}

// MARK: - Byte-exact identifiers (PROTOCOL.md §6.1 rule 15)

@Suite("Identifiers are compared by bytes, not by canonical equivalence")
struct ByteExactIdentifierTests {
    @Test("the premise: Swift String equality treats the two spellings as equal")
    func premise() {
        #expect(nfc == nfd)
        #expect(!WireIdentifier.equal(nfc, nfd))
        #expect(WireIdentifier.equal(nfc, nfc))
    }

    @Test("MessageDedupeKey keeps two byte-different ids apart")
    func dedupeKey() {
        let keys: Set = [
            MessageDedupeKey(pairId: "p", messageId: nfc), MessageDedupeKey(pairId: "p", messageId: nfd),
            MessageDedupeKey(pairId: nfc, messageId: "m"), MessageDedupeKey(pairId: nfd, messageId: "m"),
            MessageDedupeKey(pairId: "p", messageId: nfc)
        ]
        #expect(keys.count == 4)
    }

    @Test("Envelope.open refuses the other spelling of pair_id")
    func envelopePairId() throws {
        let alice = try identity(0xA1), bob = try identity(0xB2)
        let sealed = try Envelope.sealBootstrap(plaintext: Data("x".utf8), from: alice, to: bob.publicIdentity, pairId: nfc)
        #expect(throws: EnvelopeError.pairIdMismatch) {
            _ = try Envelope.openBootstrap(
                sealed, with: bob.agreement, senderAgreementKey: alice.agreement.publicKey, pairId: nfd
            )
        }
    }

    @Test("finalize naming the other spelling of proposal_id is a mismatch")
    func finalizeProposalId() throws {
        var machine = NegotiationStateMachine(role: .responder)
        machine = try machine.receiving(.proposalReceived(id: nfc))
        machine = try machine.receiving(.humanConfirmed(side: .initiator))
        machine = try machine.receiving(.humanConfirmed(side: .responder))
        #expect(throws: NegotiationError.self) {
            _ = try machine.receiving(.finalizeReceived(proposalId: nfd))
        }
        #expect(try machine.receiving(.finalizeReceived(proposalId: nfc)).state == .completed)
    }

    @Test("a mandate's pair_id and revocation_id are byte-exact")
    func mandate() throws {
        let issuer = try identity(0xA1), subject = try identity(0xB2)
        let grant = try ConsentGrant(
            pairId: nfc, read: [.freeBusy], disclose: [.slotsOnly], tier: .friend, dial: .prepareDrafts
        )
        let mandate = try Mandate(
            id: "m", issuerDID: issuer.did, subjectDID: subject.did, grant: grant,
            issuedAt: sentAt, revocationId: nfc
        )
        #expect(MandateRevocationList(revokedIds: [nfd]).isValid(mandate, now: sentAt) == .valid)
        #expect(MandateRevocationList(revokedIds: [nfc]).isValid(mandate, now: sentAt) == .revoked)
        #expect(MandateRevocationList(revokedIds: Set([nfc])).isValid(mandate, now: sentAt) == .revoked)

        let jws = try MandateSigner.sign(mandate, with: issuer.signer)
        func authorize(pairId: String) throws -> Mandate {
            try MandateAuthorizer.authorize(
                jws: jws, expectedIssuerDID: issuer.did, issuerPQSigningPublicKey: issuer.pqSigningPublicKey, expectedSubjectDID: subject.did,
                pairId: pairId, now: sentAt, crl: MandateRevocationList()
            )
        }
        #expect(try authorize(pairId: nfc) == mandate)
        #expect(throws: MandateAuthorizationError.self) { _ = try authorize(pairId: nfd) }
    }

    @Test("an unpair notice's pair_id is byte-exact")
    func unpairNotice() throws {
        let json = Data(#"{"kind":"rdv-unpair-v1","pair_id":"\#(nfc)","reason":"user_unpaired","sent_at":"2026-08-29T08:00:00Z"}"#.utf8)
        let notice = try DaywardWireCoding.decode(UnpairNotice.self, from: json)
        try UnpairNoticeVerification.validate(notice, expectedPairId: nfc)
        #expect(throws: UnpairNoticeVerificationError.pairIdMismatch) {
            try UnpairNoticeVerification.validate(notice, expectedPairId: nfd)
        }
    }
}

// MARK: - Compact JWS alphabet

@Suite("The compact JWS shape check is ASCII only")
struct JWSAlphabetTests {
    @Test("a combining mark or U+212A is not base64url", arguments: ["a\u{30D}", "\u{212A}", "\u{FF41}"])
    func refused(segment: String) throws {
        #expect(throws: SignedEnvelopeError.invalidJWSShape) {
            _ = try SignedEnvelope(jws: "\(segment).b.c")
        }
        let json = try JSONEncoder().encode(["jws": "\(segment).b.c"])
        #expect(throws: SignedConnectError.invalidJWSShape) {
            _ = try DaywardWireCoding.decode(SignedConnectRequest.self, from: json)
        }
    }

    @Test("every base64url character is accepted and no other ASCII character is")
    func alphabet() {
        let accepted = (0..<128).compactMap { Unicode.Scalar($0) }.map { Character($0) }
            .filter(Base64URL.isURLSafeBase64Character)
        #expect(accepted.count == 64)
    }
}

// MARK: - ICS text

@Suite("ICS text is escaped by Unicode scalar")
struct ICSScalarEscapingTests {
    private static func calendar(
        summary: String = "s", description: String? = nil, location: String? = nil,
        commonName: String? = nil, start: Date = sentAt
    ) throws -> String {
        let event = try ICSEvent(
            uid: "u@example.com", sequence: 0, dtStamp: sentAt,
            start: .utc(start), end: .utc(start.addingTimeInterval(1800)),
            summary: summary, description: description, location: location,
            organizerEmail: "alice@example.com",
            attendees: [try ICSAttendee(email: "bob@example.com", commonName: commonName)]
        )
        return try ICSWriter.calendar(method: .request, events: [event], prodID: "-//Dayward//EN")
    }

    @Test("a special character before a combining mark or a joiner is still escaped", arguments: ["\u{301}", "\u{200D}"])
    func escaped(mark: String) throws {
        let text = try Self.calendar(summary: "x\r\(mark)A,\(mark);\(mark)\\\(mark)\n\(mark)", location: "a\r\nb")
        let scalars = Array(text.unicodeScalars)
        for (index, scalar) in scalars.enumerated() where scalar == "\r" {
            #expect(index + 1 < scalars.count && scalars[index + 1] == "\n")
        }
        #expect(Data(text.utf8).range(of: Data("SUMMARY:x\\n\(mark)A\\,\(mark)\\;\(mark)\\\\\(mark)\\n\(mark)\r\n".utf8)) != nil)
        #expect(Data(text.utf8).range(of: Data("LOCATION:a\\nb\r\n".utf8)) != nil)
    }

    @Test("other control characters are dropped from TEXT; HTAB stays")
    func controls() throws {
        let text = try Self.calendar(description: "a\u{0}b\u{7F}c\u{1B}\td")
        #expect(Data(text.utf8).range(of: Data("DESCRIPTION:abc\td\r\n".utf8)) != nil)
    }

    @Test("a CN with a separator before a combining mark is quoted", arguments: [":", ";", ","])
    func quotedCommonName(separator: String) throws {
        let name = "x\(separator)\u{301}y"
        let text = try Self.calendar(commonName: name)
        #expect(Data(text.utf8).range(of: Data("CN=\"\(name)\"".utf8)) != nil)
    }

    @Test("an address with a second '@' hidden behind a combining mark is refused")
    func emailShape() {
        #expect(!ICSTextValidation.isValidEmailShape("a@b@\u{301}c"))
        #expect(!ICSTextValidation.isValidEmailShape("@b"))
        #expect(!ICSTextValidation.isValidEmailShape("a@"))
        #expect(ICSTextValidation.isValidEmailShape("a@b"))
    }

    @Test("no physical line exceeds 75 octets, even for one long grapheme cluster")
    func folding() throws {
        let cluster = "l" + String(repeating: "\u{301}", count: 80)
        let text = try Self.calendar(location: cluster)
        let data = Data(text.utf8)
        var lines: [Data] = []
        var rest = data[...]
        while let end = rest.range(of: Data("\r\n".utf8)) {
            lines.append(rest[rest.startIndex..<end.lowerBound])
            rest = rest[end.upperBound...]
        }
        #expect(lines.allSatisfy { $0.count <= 75 && String(data: $0, encoding: .utf8) != nil })
        let unfolded = String(decoding: data, as: UTF8.self)
            .unicodeScalars.map(String.init).joined()
            .replacingOccurrences(of: "\r\n ", with: "", options: .literal)
        #expect(Data(unfolded.utf8).range(of: Data("LOCATION:\(cluster)".utf8)) != nil)
    }

    @Test("a start before 1582 is written on its own proleptic Gregorian day")
    func historicalStart() throws {
        let start = try #require(DaywardTimestampDecoding.epochSeconds("1500-01-01T00:00:00Z"))
        let text = try Self.calendar(start: Date(timeIntervalSince1970: TimeInterval(start)))
        #expect(text.contains("DTSTART:15000101T000000Z"))
    }
}

// MARK: - Timestamp encoding

@Suite("Encoded timestamps round-trip over the whole accepted range")
struct TimestampEncodingTests {
    private struct Box: Codable { let at: Date }

    @Test("decode then encode returns the same text", arguments: [
        "0001-01-01T00:00:00Z", "0004-02-29T23:59:59Z", "1500-01-01T00:00:00Z", "1582-10-04T00:00:00Z",
        "1582-10-15T00:00:00Z", "1600-02-29T12:00:00Z", "1900-03-01T00:00:00Z", "1969-12-31T23:59:59Z",
        "1970-01-01T00:00:00Z", "2000-02-29T00:00:00Z", "2026-08-02T12:34:56Z", "2100-02-28T23:59:59Z",
        "9999-12-31T23:59:59Z"
    ])
    func roundTrip(text: String) throws {
        let json = Data(#"{"at":"\#(text)"}"#.utf8)
        let box = try DaywardWireCoding.decode(Box.self, from: json)
        #expect(try DaywardWireCoding.encoder().encode(box) == json)
    }

    @Test("every day from 0001 to 9999 inverts daysFromCivil")
    func everyDay() {
        var days: Int64 = -719_162
        for year in 1...9999 {
            for month in 1...12 {
                for day in [1, DaywardTimestampDecoding.daysInMonth(month: month, year: year)] {
                    days = DaywardTimestampDecoding.daysFromCivil(year: year, month: month, day: day)
                    let civil = DaywardTimestampEncoding.civilTime(
                        Date(timeIntervalSince1970: TimeInterval(days * 86_400))
                    )
                    guard civil?.year == year, civil?.month == month, civil?.day == day else {
                        Issue.record("\(year)-\(month)-\(day) -> \(String(describing: civil))")
                        return
                    }
                }
            }
        }
        #expect(days * 86_400 + 86_399 == DaywardTimestampDecoding.latestEpochSecond)
    }

    @Test("a fraction is floored, also before 1970")
    func floored() throws {
        #expect(DaywardTimestampEncoding.string(Date(timeIntervalSince1970: 0.999)) == "1970-01-01T00:00:00Z")
        #expect(DaywardTimestampEncoding.string(Date(timeIntervalSince1970: -0.5)) == "1969-12-31T23:59:59Z")
    }

    @Test("an instant outside years 0001-9999 does not encode", arguments: [
        1e12, -62_135_596_801, 253_402_300_800, Double.infinity, -Double.infinity, Double.nan
    ])
    func outOfRange(seconds: Double) {
        // Describing a `Date` this far out traps on Linux, so neither the
        // date nor an error holding it reaches an expectation.
        var encodes = true
        var errorHoldsDate = false
        do {
            _ = try DaywardWireCoding.encoder().encode(Box(at: Date(timeIntervalSince1970: seconds)))
        } catch EncodingError.invalidValue(let value, _) {
            encodes = false
            errorHoldsDate = value is Date
        } catch {}
        #expect(!encodes)
        #expect(!errorHoldsDate)
    }
}

// MARK: - One-scan first contact

@Suite("A first-contact message's outer agreement key is not authenticated")
struct FirstContactOuterKeyTests {
    /// `p = 2^255 - 19`, little-endian.
    private static let p: [UInt8] = [0xED] + [UInt8](repeating: 0xFF, count: 30) + [0x7F]

    /// `a * b mod p` over little-endian 32-byte values. Schoolbook and slow:
    /// a test-only helper, public values only.
    private static func multiply(_ a: [UInt8], _ b: [UInt8]) -> [UInt8] {
        var wide = [UInt32](repeating: 0, count: 64)
        for i in 0..<32 {
            var carry: UInt32 = 0
            for j in 0..<32 {
                let value = wide[i + j] + UInt32(a[i]) * UInt32(b[j]) + carry
                wide[i + j] = value & 0xFF
                carry = value >> 8
            }
            wide[i + 32] += carry
        }
        // 2^256 = 38 mod p, folded until the value fits 32 bytes.
        var low = wide[0..<32].map { $0 }
        for i in 0..<32 { low[i] += wide[i + 32] * 38 }
        for _ in 0..<3 {
            var carry: UInt32 = 0
            for i in 0..<32 {
                let value = low[i] + carry
                low[i] = value & 0xFF
                carry = value >> 8
            }
            low[0] += carry * 38
        }
        var bytes = low.map { UInt8($0) }
        while !ConnectValidation.isCanonicalAgreementPublicKey(Data(bytes)) {
            var borrow = 0
            for i in 0..<32 {
                let value = Int(bytes[i]) - Int(p[i]) - borrow
                bytes[i] = UInt8(truncatingIfNeeded: value)
                borrow = value < 0 ? 1 : 0
            }
        }
        return bytes
    }

    /// `u^(p-2) mod p`.
    private static func inverse(_ u: [UInt8]) -> [UInt8] {
        var exponent = p
        exponent[0] -= 2
        var result: [UInt8] = [1] + [UInt8](repeating: 0, count: 31)
        for bit in stride(from: 254, through: 0, by: -1) {
            result = multiply(result, result)
            if exponent[bit / 8] >> UInt8(bit % 8) & 1 == 1 { result = multiply(result, u) }
        }
        return result
    }

    @Test("u^-1 opens, and openDeposit refuses it")
    func substitutedKey() throws {
        let alice = try identity(0xA2), bob = try identity(0xB2)
        let capability = try OneScanCapability(bytes: [UInt8](repeating: 0x42, count: OneScanCapability.byteCount))
        let mid = OneScanMailbox.derive(capability: capability)
        let bobKey = bob.agreement.publicKey.rawRepresentation
        let deposit = try OneScanDeposit(
            responderDisplayName: "Bob", sessionId: "s", qrPayloadHash: String(repeating: "a", count: 64),
            responderDID: bob.did, responderAgreementPublicKey: bobKey,
            keyConfirmation: Data(repeating: 1, count: ConnectKeyConfirmation.tagByteCount),
            responderPQSigningPublicKey: bob.pqSigningPublicKey, responderKEMPublicKey: bob.kemPublicKey
        )
        let honest = try OneScanFirstContactMessage.seal(
            plaintext: try DaywardWireCoding.encoder().encode(deposit),
            from: bob, to: alice.publicIdentity, pairId: mid
        )
        let opened = try honest.openDeposit(with: alice.agreement, pairId: mid, expectedRecipientDID: alice.did)
        #expect(opened.deposit == deposit)
        #expect(opened.senderDID == bob.did)

        let twin = Data(Self.inverse([UInt8](bobKey)))
        #expect(Self.multiply([UInt8](twin), [UInt8](bobKey)) == [1] + [UInt8](repeating: 0, count: 31))
        #expect(twin != bobKey)
        let tampered = try OneScanFirstContactMessage(
            senderAgreementPublicKey: twin, senderPQSigningPublicKey: honest.senderPQSigningPublicKey, envelope: honest.envelope
        )
        #expect(tampered.depositBindingHash() == honest.depositBindingHash())

        // The premise: a different key opens the same ciphertext.
        let raw = try tampered.openFirstContact(with: alice.agreement, pairId: mid, expectedRecipientDID: alice.did)
        #expect(raw.senderAgreementPublicKey == twin)
        #expect(throws: OneScanFirstContactError.senderAgreementKeyMismatch) {
            _ = try tampered.openDeposit(with: alice.agreement, pairId: mid, expectedRecipientDID: alice.did)
        }
    }

    /// The peer signs the envelope as itself and names its own agreement
    /// key, but puts another person's DID in the deposit.
    @Test("a deposit that names a DID other than its signer is refused")
    func foreignResponderDID() throws {
        let alice = try identity(0xA2), bob = try identity(0xB2), carol = try identity(0xC2)
        let capability = try OneScanCapability(bytes: [UInt8](repeating: 0x43, count: OneScanCapability.byteCount))
        let mid = OneScanMailbox.derive(capability: capability)
        let deposit = try OneScanDeposit(
            responderDisplayName: "Carol", sessionId: "s", qrPayloadHash: String(repeating: "a", count: 64),
            responderDID: carol.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation,
            keyConfirmation: Data(repeating: 1, count: ConnectKeyConfirmation.tagByteCount),
            responderPQSigningPublicKey: carol.pqSigningPublicKey, responderKEMPublicKey: carol.kemPublicKey
        )
        let message = try OneScanFirstContactMessage.seal(
            plaintext: try DaywardWireCoding.encoder().encode(deposit),
            from: bob, to: alice.publicIdentity, pairId: mid
        )

        // The premise: signature, AEAD and both agreement keys are in order.
        let raw = try message.openFirstContact(
            with: alice.agreement, pairId: mid, expectedRecipientDID: alice.did,
            crossCheckAgreementKey: deposit.responderAgreementPublicKey
        )
        #expect(raw.senderDID == bob.did)
        #expect(throws: OneScanFirstContactError.responderDIDMismatch) {
            _ = try message.openDeposit(with: alice.agreement, pairId: mid, expectedRecipientDID: alice.did)
        }
    }
}
