// LifecycleWireTests.swift
// DaywardKitTests
//
// Swift Testing suite for the task-lifecycle wire types:
// DaywardMessageHeader (+ the shared DaywardWireCoding recipe),
// FinalizeNonce, the DaywardTaskState transition matrix, and
// MessageDedupeKey. All fixtures use fixed, hand-constructed values (no
// Date()/UUID()) so encodings are byte-for-byte reproducible.
//
// Covers sentAt subsecond canonicalization, the
// strict-write/lenient-read date contract, and strict ASCII-hex nibble
// parsing for FinalizeNonce ("+f..." and fullwidth digits).

import Foundation
import Testing
@testable import DaywardKit

/// 2026-08-02T12:34:56Z, built from components rather than `Date()` so
/// every test run produces the identical instant. Already sits on a
/// whole-second boundary, so it is unaffected by `sentAt` canonicalization
/// and safe to use as a golden fixture value directly.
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

@Suite("DaywardMessageHeader wire format")
struct DaywardMessageHeaderTests {
    @Test("encodes to the exact pinned golden JSON, causation_id present")
    func encodesGoldenFixtureWithCausation() throws {
        let header = DaywardMessageHeader(
            protocolVersion: DaywardProtocolMessage.protocolVersion,
            contextId: "ctx-2026-08-02-001",
            messageId: "msg-0002",
            causationId: "msg-0001",
            sentAt: fixedSentAt()
        )
        let data = try DaywardWireCoding.encoder().encode(header)
        let encoded = String(decoding: data, as: UTF8.self)
        let golden = "{\"causation_id\":\"msg-0001\",\"context_id\":\"ctx-2026-08-02-001\"," +
            "\"message_id\":\"msg-0002\",\"protocol_version\":\"0.2\"," +
            "\"sent_at\":\"2026-08-02T12:34:56Z\"}"
        #expect(encoded == golden)
    }

    @Test("decoding the golden fixture round-trips to an equal header")
    func decodesGoldenFixtureBackToEquality() throws {
        let header = DaywardMessageHeader(
            protocolVersion: DaywardProtocolMessage.protocolVersion,
            contextId: "ctx-2026-08-02-001",
            messageId: "msg-0002",
            causationId: "msg-0001",
            sentAt: fixedSentAt()
        )
        let encoder = DaywardWireCoding.encoder()
        let decoder = DaywardWireCoding.decoder()
        let data = try encoder.encode(header)
        let decoded = try decoder.decode(DaywardMessageHeader.self, from: data)
        #expect(decoded == header)
    }

    @Test("causation_id key is omitted (not encoded as null) when nil")
    func omitsCausationIdKeyWhenNil() throws {
        let header = DaywardMessageHeader(
            protocolVersion: DaywardProtocolMessage.protocolVersion,
            contextId: "ctx-2026-08-02-001",
            messageId: "msg-0001",
            sentAt: fixedSentAt()
        )
        let data = try DaywardWireCoding.encoder().encode(header)
        let encoded = String(decoding: data, as: UTF8.self)
        #expect(!encoded.contains("causation_id"))
        #expect(!encoded.contains("null"))
        let golden = "{\"context_id\":\"ctx-2026-08-02-001\",\"message_id\":\"msg-0001\"," +
            "\"protocol_version\":\"0.2\",\"sent_at\":\"2026-08-02T12:34:56Z\"}"
        #expect(encoded == golden)

        let decoded = try DaywardWireCoding.decoder().decode(DaywardMessageHeader.self, from: data)
        #expect(decoded.causationId == nil)
    }

    @Test("causation_id explicitly null decodes to nil (pins the lenient-read contract)")
    func explicitNullCausationIdDecodesToNil() throws {
        let json = Data("""
        {"causation_id":null,"context_id":"ctx-2026-08-02-001","message_id":"msg-0001",\
        "protocol_version":"0.2","sent_at":"2026-08-02T12:34:56Z"}
        """.utf8)
        let decoded = try DaywardWireCoding.decoder().decode(DaywardMessageHeader.self, from: json)
        #expect(decoded.causationId == nil)
    }

    // MARK: - sentAt canonicalization (subsecond truncation at construction)

    @Test("sentAt is canonicalized (floored) to the whole second at construction")
    func sentAtIsCanonicalizedAtConstruction() {
        let wholeSecond = fixedSentAt()
        let withFraction = wholeSecond.addingTimeInterval(0.999)
        let header = DaywardMessageHeader(
            protocolVersion: DaywardProtocolMessage.protocolVersion,
            contextId: "ctx-1",
            messageId: "msg-1",
            sentAt: withFraction
        )
        #expect(header.sentAt == wholeSecond)
        #expect(header.sentAt.timeIntervalSince1970 == wholeSecond.timeIntervalSince1970)
    }

    @Test("headers built from Dates differing only in fractional seconds are Equatable-equal")
    func fractionalSecondsDoNotAffectEquatable() {
        let base = fixedSentAt()
        let a = DaywardMessageHeader(
            protocolVersion: DaywardProtocolMessage.protocolVersion, contextId: "ctx-1", messageId: "msg-1", sentAt: base
        )
        let b = DaywardMessageHeader(
            protocolVersion: DaywardProtocolMessage.protocolVersion, contextId: "ctx-1", messageId: "msg-1",
            sentAt: base.addingTimeInterval(0.5)
        )
        #expect(a == b)
    }

    @Test("canonicalized sentAt re-encodes to the same wire bytes regardless of input subsecond")
    func canonicalizedSentAtReencodesIdentically() throws {
        let base = fixedSentAt()
        let a = DaywardMessageHeader(
            protocolVersion: DaywardProtocolMessage.protocolVersion, contextId: "ctx-1", messageId: "msg-1", sentAt: base
        )
        let b = DaywardMessageHeader(
            protocolVersion: DaywardProtocolMessage.protocolVersion, contextId: "ctx-1", messageId: "msg-1",
            sentAt: base.addingTimeInterval(0.999)
        )
        let encoder = DaywardWireCoding.encoder()
        #expect(try encoder.encode(a) == encoder.encode(b))
    }

    // MARK: - Decode is a lenient-read superset of what this library writes

    @Test("decode accepts fractional seconds (lenient-read superset), but the fraction is floored away")
    func decodeAcceptsFractionalSeconds() throws {
        // The JSONDecoder-level ISO-8601 parse doesn't reject the
        // fraction (that's the "superset" leniency); the initializer then floors the
        // parsed instant to the whole second like every other
        // construction path, so the in-memory result is exactly `whole`,
        // not merely close to it.
        let json = Data("""
        {"context_id":"ctx-1","message_id":"msg-1","protocol_version":"0.2",\
        "sent_at":"2026-08-02T12:34:56.789Z"}
        """.utf8)
        let decoded = try DaywardWireCoding.decoder().decode(DaywardMessageHeader.self, from: json)
        let whole = fixedSentAt()
        #expect(decoded.sentAt == whole)
    }

    // MARK: - A Date held by any Dayward wire type is ALWAYS
    // whole-second — floored at construction AND at decode.

    @Test("decode floors a peer's fractional sent_at to the whole second, and re-encoding is byte-stable")
    func decodeFloorsFractionalSentAtAndReencodesStably() throws {
        let json = Data("""
        {"context_id":"ctx-1","message_id":"msg-1","protocol_version":"0.2",\
        "sent_at":"2026-08-02T12:34:56.999Z"}
        """.utf8)
        let decoded = try DaywardWireCoding.decoder().decode(DaywardMessageHeader.self, from: json)
        #expect(decoded.sentAt == fixedSentAt())
        #expect(decoded.sentAt.timeIntervalSince1970 == fixedSentAt().timeIntervalSince1970)

        // Re-encoding the decoded (now-floored) value must reproduce the
        // exact whole-second wire bytes a directly-constructed header
        // with the same whole-second instant would produce — a peer's
        // fractional seconds cannot leak into what this library re-emits.
        let directlyConstructed = DaywardMessageHeader(
            protocolVersion: DaywardProtocolMessage.protocolVersion, contextId: "ctx-1", messageId: "msg-1", sentAt: fixedSentAt()
        )
        let encoder = DaywardWireCoding.encoder()
        #expect(try encoder.encode(decoded) == encoder.encode(directlyConstructed))
    }

    @Test("decode accepts a non-Z numeric zone offset")
    func decodeAcceptsNumericOffset() throws {
        // 14:34:56+02:00 is the same instant as 12:34:56Z.
        let json = Data("""
        {"context_id":"ctx-1","message_id":"msg-1","protocol_version":"0.2",\
        "sent_at":"2026-08-02T14:34:56+02:00"}
        """.utf8)
        let decoded = try DaywardWireCoding.decoder().decode(DaywardMessageHeader.self, from: json)
        #expect(decoded.sentAt.timeIntervalSince1970 == fixedSentAt().timeIntervalSince1970)
    }

    @Test("decode rejects a timezone-less date string")
    func decodeRejectsTimezoneLessString() {
        let json = Data("""
        {"context_id":"ctx-1","message_id":"msg-1","protocol_version":"0.2",\
        "sent_at":"2026-08-02T12:34:56"}
        """.utf8)
        #expect(throws: (any Error).self) {
            try DaywardWireCoding.decoder().decode(DaywardMessageHeader.self, from: json)
        }
    }
}

/// PROTOCOL.md §6.1 rule 7: the ONE receive grammar all five
/// implementations share. The cross-implementation half is
/// `Spec/vectors/timestamps.json` (`ConformanceVectorsTests`); these
/// tests pin the decoder's own edges, the live `DaywardWireCoding`
/// path, and agreement with Foundation on every form an honest sender
/// emits.
@Suite("Timestamps — the one exact rule-7 grammar")
struct DaywardTimestampDecodingTests {
    private func decodeSentAt(_ text: String) throws -> Date {
        let json = Data("""
        {"context_id":"ctx-1","message_id":"msg-1","protocol_version":"0.2",\
        "sent_at":"\(text)"}
        """.utf8)
        return try DaywardWireCoding.decoder()
            .decode(DaywardMessageHeader.self, from: json).sentAt
    }

    @Test(
        "a day that does not exist in its month is refused, never rolled forward",
        arguments: [
            "2026-02-31T12:00:00Z", "2027-02-29T12:00:00Z", "2026-04-31T12:00:00Z",
            "2026-06-31T12:00:00Z", "2026-09-31T12:00:00Z", "2026-11-31T12:00:00Z",
            "1900-02-29T12:00:00Z"   // 1900 is NOT a leap year: divisible by 100, not by 400
        ]
    )
    func refusesCalendarInvalidDays(text: String) {
        #expect(DaywardTimestampDecoding.epochSeconds(text) == nil)
        #expect(throws: (any Error).self) { try decodeSentAt(text) }
    }

    @Test(
        "every real end-of-month day still decodes",
        arguments: [
            "2026-01-31T12:00:00Z", "2026-02-28T12:00:00Z", "2026-03-31T12:00:00Z",
            "2026-04-30T12:00:00Z", "2026-05-31T12:00:00Z", "2026-06-30T12:00:00Z",
            "2026-07-31T12:00:00Z", "2026-08-31T12:00:00Z", "2026-09-30T12:00:00Z",
            "2026-10-31T12:00:00Z", "2026-11-30T12:00:00Z", "2026-12-31T12:00:00Z",
            "2028-02-29T12:00:00Z", "2000-02-29T12:00:00Z"
        ]
    )
    func acceptsEveryRealDay(text: String) throws {
        _ = try decodeSentAt(text)
    }

    @Test("fractions of 1–9 digits and ±HH:MM offsets decode to the floored instant", arguments: [
        "2026-08-02T12:34:56Z", "2026-08-02T12:34:56.7Z", "2026-08-02T12:34:56.789Z",
        "2026-08-02T12:34:56.999999999Z", "2026-08-02T14:34:56.789+02:00",
        "2026-08-02T10:34:56-02:00", "2026-08-02T12:34:56-00:00",
        "2026-08-03T12:33:56+23:59", "2026-08-01T12:35:56-23:59"
    ])
    func acceptedForms(text: String) throws {
        #expect(DaywardTimestampDecoding.epochSeconds(text) == 1_785_674_096)
        #expect(try decodeSentAt(text) == fixedSentAt())
    }

    @Test("every leniency the platform parser had is refused", arguments: [
        // Foundation's `.iso8601` alone accepted every one of these on macOS
        // 27.2.1, except `+99:00`.
        "2026-08-02T12:34:56z", "2026-08-02T14:34:56+02", "2026-08-02T14:34:56+0200",
        "2026-08-02T24:00:00Z", "2026-08-02T25:00:00Z", "2026-08-02T12:61:00Z",
        "2026-08-02T12:60:00Z", "2026-08-31T23:59:60Z", "2026-08-02T12:34:61Z",
        "2026-08-02T12:34:56Z\n", "2026-08-02T12:34:56+99:00", "2026-08-02T12:34:56+24:00",
        "2026-08-02T12:34:56+02:60", "26-08-02T12:34:56Z", "12026-08-02T12:34:56Z",
        // And the forms every platform's own parser refuses too.
        "2026-08-02t12:34:56Z", "2026-08-02T12:34:56", "2026-08-02T12:34:56.Z",
        "2026-08-02T12:34:56.1234567890Z", "2026-08-02T12:34:56,5Z", "2026-08-02 12:34:56Z",
        " 2026-08-02T12:34:56Z", "2026-08-02T12:34:56Ztrailing", "2026-08-02T12:34:56.789+2",
        "2026-08-02T12:34:56.789+02:", "\u{0662}\u{0660}\u{0662}\u{0666}-08-02T12:34:56Z",
        "2026-08-02T12:34:56\u{2212}02:00", "+2026-08-02T12:34:56Z", "", "2026-08-02T12:34Z",
        "2026-13-01T12:00:00Z", "2026-08-00T12:00:00Z", "2026-00-01T12:00:00Z",
        "0000-01-01T00:00:00Z", "0001-01-01T00:00:00+00:01", "9999-12-31T23:59:59-00:01"
    ])
    func refusedForms(text: String) {
        #expect(DaywardTimestampDecoding.epochSeconds(text) == nil)
        #expect(throws: (any Error).self) { try decodeSentAt(text) }
    }

    @Test("a 5,000-digit fraction is refused without being parsed")
    func hugeFractionIsRefused() {
        let text = "2026-08-02T12:34:56." + String(repeating: "1", count: 5_000) + "Z"
        #expect(DaywardTimestampDecoding.epochSeconds(text) == nil)
        #expect(throws: (any Error).self) { try decodeSentAt(text) }
    }

    @Test("the error never carries the rejected value")
    func errorDoesNotEchoTheValue() {
        do {
            _ = try decodeSentAt("2026-08-02T12:34:56+99:00")
            Issue.record("expected a refusal")
        } catch {
            #expect(!String(describing: error).contains("+99:00"))
        }
    }

    @Test("the representable range ends exactly at years 0001 and 9999")
    func rangeEdges() {
        #expect(DaywardTimestampDecoding.epochSeconds("0001-01-01T00:00:00Z") == -62_135_596_800)
        #expect(DaywardTimestampDecoding.epochSeconds("9999-12-31T23:59:59Z") == 253_402_300_799)
        #expect(DaywardTimestampDecoding.epochSeconds("9999-12-31T23:59:59.999999999Z") == 253_402_300_799)
        #expect(DaywardTimestampDecoding.epochSeconds("1970-01-01T00:00:00Z") == 0)
        #expect(DaywardTimestampDecoding.epochSeconds("1969-12-31T23:59:59Z") == -1)
    }

    /// The compatibility claim: for every form an honest 0.3.0 / 0.4.0
    /// writer emits, the new arithmetic and Foundation's own parser agree
    /// to the second. Covers each month boundary and leap rule across the
    /// range real protocol timestamps live in.
    @Test("honest canonical timestamps decode exactly as Foundation decodes them")
    func agreesWithFoundationOnCanonicalForms() throws {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        let encoder = DaywardWireCoding.encoder()
        var checked = 0
        var instant: Int64 = 0           // 1970-01-01
        let step: Int64 = 86_400 * 37 + 3_671   // walks every month and time of day
        while instant < 4_102_444_800 {          // 2100-01-01
            let date = Date(timeIntervalSince1970: TimeInterval(instant))
            // What an honest sender writes: this package's own encoder.
            let wire = try encoder.encode([date])
            let text = try #require(String(data: wire, encoding: .utf8))
                .trimmingCharacters(in: CharacterSet(charactersIn: "[]\""))
            #expect(DaywardTimestampDecoding.epochSeconds(text) == instant, "\(text)")
            #expect(formatter.date(from: text) == date, "\(text)")
            checked += 1
            instant += step
        }
        #expect(checked > 1_000)
    }

    @Test("the calendar arithmetic, independent of any parser")
    func daysInMonthTable() {
        let lengths = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
        for (index, expected) in lengths.enumerated() {
            #expect(DaywardTimestampDecoding.daysInMonth(month: index + 1, year: 2026) == expected)
        }
        #expect(DaywardTimestampDecoding.daysInMonth(month: 2, year: 2028) == 29)
        #expect(DaywardTimestampDecoding.daysInMonth(month: 2, year: 1900) == 28)
        #expect(DaywardTimestampDecoding.daysInMonth(month: 2, year: 2000) == 29)
        #expect(DaywardTimestampDecoding.daysFromCivil(year: 1970, month: 1, day: 1) == 0)
        #expect(DaywardTimestampDecoding.daysFromCivil(year: 2000, month: 3, day: 1) == 11_017)
        #expect(DaywardTimestampDecoding.daysFromCivil(year: 1, month: 1, day: 1) == -719_162)
    }
}

@Suite("FinalizeNonce")
struct FinalizeNonceTests {
    @Test("hex round-trips through Codable")
    func hexRoundTripsThroughCodable() throws {
        let bytes: [UInt8] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]
        let nonce = try FinalizeNonce(bytes: bytes)
        #expect(nonce.hexString == "000102030405060708090a0b0c0d0e0f")

        let data = try DaywardWireCoding.encoder().encode(nonce)
        #expect(String(decoding: data, as: UTF8.self) == "\"000102030405060708090a0b0c0d0e0f\"")

        let decoded = try DaywardWireCoding.decoder().decode(FinalizeNonce.self, from: data)
        #expect(decoded == nonce)
        #expect(decoded.bytes == bytes)
    }

    @Test(
        "init(bytes:) rejects any length other than 16",
        arguments: [0, 1, 15, 17, 32]
    )
    func rejectsWrongLength(count: Int) {
        let bytes = [UInt8](repeating: 0xAB, count: count)
        do {
            _ = try FinalizeNonce(bytes: bytes)
            Issue.record("expected FinalizeNonceError.invalidLength(\(count)) but init succeeded")
        } catch let error as FinalizeNonceError {
            #expect(error == .invalidLength(count))
        } catch {
            Issue.record("expected FinalizeNonceError, got \(error)")
        }
    }

    @Test("uppercase hex digits decode successfully (case-insensitive read); encode stays lowercase")
    func decodesUppercaseHex() throws {
        let bytes: [UInt8] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]
        let upper = "000102030405060708090A0B0C0D0E0F"
        let json = try JSONEncoder().encode(upper)
        let decoded = try DaywardWireCoding.decoder().decode(FinalizeNonce.self, from: json)
        #expect(decoded.bytes == bytes)
        #expect(decoded.hexString == "000102030405060708090a0b0c0d0e0f")
    }

    // MARK: - Strict ASCII-hex decode

    @Test(
        "malformed hex strings are rejected with FinalizeNonceError.invalidHexString, not a generic error",
        arguments: [
            "",                                                              // empty
            String(repeating: "0", count: 31),                              // odd length
            String(repeating: "0", count: 30),                              // too short (even)
            String(repeating: "0", count: 34),                              // too long (even)
            "+f" + String(repeating: "0", count: 30),                       // leading '+', correct length
            String(repeating: "\u{FF10}", count: 32),                       // fullwidth digits, correct length
            String(repeating: "0", count: 16) + "g" + String(repeating: "0", count: 15) // bad nibble mid-string
        ]
    )
    func rejectsMalformedHex(hex: String) throws {
        let json = try JSONEncoder().encode(hex)
        do {
            _ = try DaywardWireCoding.decoder().decode(FinalizeNonce.self, from: json)
            Issue.record("expected FinalizeNonceError.invalidHexString for \(hex.debugDescription) but decode succeeded")
        } catch let error as FinalizeNonceError {
            #expect(error == .invalidHexString(hex))
        } catch {
            Issue.record("expected FinalizeNonceError, got \(type(of: error)): \(error)")
        }
    }

    @Test("init(generator:) is deterministic for a fixed generator seed")
    func generatorInitIsDeterministic() {
        var first = FixedSequenceGenerator(seed: 42)
        var second = FixedSequenceGenerator(seed: 42)
        let nonceA = FinalizeNonce(generator: &first)
        let nonceB = FinalizeNonce(generator: &second)
        #expect(nonceA == nonceB)
        #expect(nonceA.bytes.count == FinalizeNonce.byteCount)
    }
}

/// A trivial deterministic `RandomNumberGenerator` for tests: a linear
/// congruential generator seeded explicitly, so two instances built from
/// the same seed always produce the same sequence. Not cryptographically
/// meaningful — test-only.
private struct FixedSequenceGenerator: RandomNumberGenerator {
    private var state: UInt64

    init(seed: UInt64) {
        state = seed
    }

    mutating func next() -> UInt64 {
        // Numerical Recipes LCG constants — fine for deterministic test
        // fixtures, not for anything security-sensitive.
        state = state &* 6364136223846793005 &+ 1442695040888963407
        return state
    }
}

/// A directed pair of `DaywardTaskState`s. Hashable key type for the
/// transition-matrix oracle below — this is independent scaffolding for
/// the test, not a mirror of `DaywardTaskState.canTransition`'s own
/// switch statement.
private struct TaskStateEdge: Hashable {
    let from: DaywardTaskState
    let to: DaywardTaskState
}

/// The 8 legal transitions, spelled out independently of the
/// implementation under test (see `DaywardTaskState.canTransition`'s
/// doc comment for the same list in prose).
private let legalTaskStateEdges: Set<TaskStateEdge> = [
    TaskStateEdge(from: .working, to: .inputRequired),
    TaskStateEdge(from: .working, to: .completed),
    TaskStateEdge(from: .working, to: .failed),
    TaskStateEdge(from: .working, to: .cancelled),
    TaskStateEdge(from: .inputRequired, to: .working),
    TaskStateEdge(from: .inputRequired, to: .completed),
    TaskStateEdge(from: .inputRequired, to: .failed),
    TaskStateEdge(from: .inputRequired, to: .cancelled)
]

/// All ordered pairs of `DaywardTaskState`, generated from
/// `allCases x allCases` rather than hand-maintained — a hand-typed tuple
/// list can silently drop or duplicate a pair without the test catching
/// it; generating from `allCases` guarantees all 25 pairs are present
/// exactly once.
private let allTaskStatePairs: [(DaywardTaskState, DaywardTaskState)] =
    DaywardTaskState.allCases.flatMap { from in
        DaywardTaskState.allCases.map { to in (from, to) }
    }

@Suite("DaywardTaskState transitions")
struct DaywardTaskStateTransitionTests {
    @Test(
        "exhaustive transition matrix generated from allCases x allCases",
        arguments: allTaskStatePairs
    )
    func transitionMatrix(from: DaywardTaskState, to: DaywardTaskState) {
        let expected = legalTaskStateEdges.contains(TaskStateEdge(from: from, to: to))
        #expect(from.canTransition(to: to) == expected)
    }

    @Test("the generated matrix has exactly 25 unique ordered pairs")
    func matrixIsExhaustiveAndUnique() {
        #expect(allTaskStatePairs.count == 25)
        let unique = Set(allTaskStatePairs.map { TaskStateEdge(from: $0.0, to: $0.1) })
        #expect(unique.count == 25)
    }

    @Test("exactly 8 ordered pairs are legal transitions")
    func exactlyEightLegalEdges() {
        #expect(legalTaskStateEdges.count == 8)
    }
}

@Suite("MessageDedupeKey")
struct MessageDedupeKeyTests {
    @Test("equal pairId + messageId are equal and hash equal")
    func equalFieldsAreEqualAndHashEqual() {
        let a = MessageDedupeKey(pairId: "pair-1", messageId: "msg-1")
        let b = MessageDedupeKey(pairId: "pair-1", messageId: "msg-1")
        #expect(a == b)
        #expect(a.hashValue == b.hashValue)
    }

    @Test("differing messageId makes keys unequal")
    func differingMessageIdIsUnequal() {
        let a = MessageDedupeKey(pairId: "pair-1", messageId: "msg-1")
        let b = MessageDedupeKey(pairId: "pair-1", messageId: "msg-2")
        #expect(a != b)
    }

    @Test("differing pairId makes keys unequal even with the same messageId")
    func differingPairIdIsUnequal() {
        let a = MessageDedupeKey(pairId: "pair-1", messageId: "msg-1")
        let b = MessageDedupeKey(pairId: "pair-2", messageId: "msg-1")
        #expect(a != b)
    }

    @Test("init(pairId:header:) derives the same key as the direct init")
    func headerConvenienceInitMatchesDirectInit() {
        let header = DaywardMessageHeader(
            protocolVersion: DaywardProtocolMessage.protocolVersion,
            contextId: "ctx-1",
            messageId: "msg-1",
            sentAt: fixedSentAt()
        )
        let viaHeader = MessageDedupeKey(pairId: "pair-1", header: header)
        let direct = MessageDedupeKey(pairId: "pair-1", messageId: "msg-1")
        #expect(viaHeader == direct)
    }
}
