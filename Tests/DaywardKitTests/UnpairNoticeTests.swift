// UnpairNoticeTests.swift
// DaywardKitTests
//
// Coverage for `Lifecycle/UnpairNotice.swift`: round-trip
// encode/decode, every `UnpairNoticeVerification.validate` rejection
// path, a duplicate-key body, and an unknown-`reason` body. Swift
// Testing, matching this package's own `LifecycleWireTests.swift`/
// `WireDuplicateKeyTests.swift` style — fixed fixtures, no `Date()`.
//
// `MessageBody.unpairNotice` carries the notice: `body_type` is
// `"unpair_notice"`, intent `DaywardIntentType.pairUnpair`.
// covers the router half — deliberately a separate suite, because the
// direct-decode tests above cannot fail when the ROUTER is what breaks.

import Foundation
import Testing
@testable import DaywardKit

private let validPairId = String(repeating: "a", count: 64)
private let otherPairId = String(repeating: "b", count: 64)

/// 2026-08-18T00:00:00Z, as Unix seconds — an arbitrary but fixed and
/// obviously-in-range instant for the suite's "valid" fixtures.
private let fixedSentAt = Date(timeIntervalSince1970: 1_787_990_400)
/// The wire spelling of `fixedSentAt`. Written out rather than formatted,
/// so the golden fixture pins BYTES and not this file's own formatter.
private let fixedSentAtWire = "2026-08-29T08:00:00Z"

@Suite("UnpairNotice wire format")
struct UnpairNoticeWireTests {
    @Test("construction stamps the canonical wireKind")
    func constructionStampsWireKind() throws {
        let notice = try UnpairNotice(pairId: validPairId, sentAt: fixedSentAt, reason: .userUnpaired)
        #expect(notice.kind == UnpairNotice.wireKind)
        #expect(notice.kind == "rdv-unpair-v1")
    }

    @Test("construction rejects a malformed pairId before it ever becomes a notice")
    func constructionRejectsMalformedPairId() {
        #expect(throws: RelayPreflightError.self) {
            _ = try UnpairNotice(pairId: "not-a-pair-id", sentAt: fixedSentAt, reason: .userUnpaired)
        }
    }

    @Test("encodes to the exact pinned golden JSON, sorted keys, sent_at as an ISO-8601 string")
    func encodesGoldenFixture() throws {
        let notice = try UnpairNotice(pairId: validPairId, sentAt: fixedSentAt, reason: .userUnpaired)
        let data = try DaywardWireCoding.encoder().encode(notice)
        let encoded = String(decoding: data, as: UTF8.self)
        let golden = "{\"kind\":\"rdv-unpair-v1\",\"pair_id\":\"\(validPairId)\"," +
            "\"reason\":\"user_unpaired\",\"sent_at\":\"\(fixedSentAtWire)\"}"
        #expect(encoded == golden)
    }

    @Test("round-trips through DaywardWireCoding.decode back to an equal value")
    func roundTripsThroughWireCoding() throws {
        let notice = try UnpairNotice(pairId: validPairId, sentAt: fixedSentAt, reason: .userUnpaired)
        let data = try DaywardWireCoding.encoder().encode(notice)
        let decoded = try DaywardWireCoding.decode(UnpairNotice.self, from: data)
        #expect(decoded == notice)
    }

    @Test("decode REFUSES a wrong kind — it is not preserved, and not silently corrected")
    func decodeRefusesWrongKind() {
        // A wrong `kind` is refused at decode: the router dispatches on
        // `body_type` alone and cannot call `validate` (it has no
        // `expectedPairId`), so a body declaring one thing in `body_type` and
        // another in `kind` would otherwise reach every consumer with its
        // identity unchecked.
        let json = Data(
            """
            {"kind":"rdv-something-else-v1","pair_id":"\(validPairId)",\
            "reason":"user_unpaired","sent_at":"\(fixedSentAtWire)"}
            """.utf8
        )
        #expect(throws: UnpairNoticeDecodingError.kindMismatch(got: "rdv-something-else-v1")) {
            _ = try DaywardWireCoding.decode(UnpairNotice.self, from: json)
        }
    }

    @Test("a bare integer sent_at is refused — this key is an ISO-8601 string everywhere in the format")
    func integerSentAtIsRefused() {
        // PROTOCOL.md 6.1 rule 5 makes timestamps ISO-8601 strings, and
        // rule 10 enumerates the bare-integer fields exhaustively without
        // naming `sent_at`. This type shipped with an Int64 for one day.
        let json = Data(
            """
            {"kind":"rdv-unpair-v1","pair_id":"\(validPairId)",\
            "reason":"user_unpaired","sent_at":1787990400}
            """.utf8
        )
        #expect(throws: (any Error).self) {
            _ = try DaywardWireCoding.decode(UnpairNotice.self, from: json)
        }
    }

    @Test("a body naming pair_id twice is refused before either type-specific check runs")
    func duplicatePairIdKeyIsRefused() {
        let json = Data(
            """
            {"kind":"rdv-unpair-v1","pair_id":"\(validPairId)","pair_id":"\(otherPairId)",\
            "reason":"user_unpaired","sent_at":"\(fixedSentAtWire)"}
            """.utf8
        )
        #expect(throws: DaywardWireDecodingError.duplicateKey("pair_id")) {
            _ = try DaywardWireCoding.decode(UnpairNotice.self, from: json)
        }
    }

    @Test("an unrecognized reason is rejected at decode, never silently mapped to userUnpaired")
    func unknownReasonIsRejectedAtDecode() {
        let json = Data(
            """
            {"kind":"rdv-unpair-v1","pair_id":"\(validPairId)",\
            "reason":"peer_requested","sent_at":\(fixedSentAt)}
            """.utf8
        )
        #expect(throws: (any Error).self) {
            _ = try DaywardWireCoding.decode(UnpairNotice.self, from: json)
        }
    }

    @Test("a missing field fails decode outright — decode, never decodeIfPresent")
    func missingFieldFailsDecode() {
        let json = Data(
            """
            {"kind":"rdv-unpair-v1","pair_id":"\(validPairId)","sent_at":\(fixedSentAt)}
            """.utf8
        )
        #expect(throws: (any Error).self) {
            _ = try DaywardWireCoding.decode(UnpairNotice.self, from: json)
        }
    }
}

// MARK: - The router path

/// `UnpairNotice` as a first-class `MessageBody` case, exercised THROUGH
/// `DaywardProtocolMessage` rather than standalone.
///
/// WHY THIS SUITE EXISTS SEPARATELY FROM THE ONE ABOVE. `MessageBody`'s
/// own doc makes a guarantee — "every associated value is a type that
/// ALREADY validates itself at construction/decode … this enum adds no
/// new validation of its own, it only routes." Every test above proves
/// the first half for a DIRECT `UnpairNotice` decode. None of them
/// touches the router, and the router is where the guarantee could
/// actually fail: it dispatches on `body_type` alone, it has no
/// `expectedPairId` and so cannot call
/// `UnpairNoticeVerification.validate`, and `unpair_notice` is the only
/// body carrying a second, independent identity claim (`kind`) that can
/// disagree with the first. A test that decodes `UnpairNotice` directly
/// would keep passing even if the routing arm were changed to construct
/// the value some other way.
@Suite("UnpairNotice as a MessageBody")
struct UnpairNoticeRoutingTests {
    private static let header = DaywardMessageHeader(
        protocolVersion: "0.1",
        contextId: "ctx-unpair-1",
        messageId: "msg-unpair-1",
        // NIL ON PURPOSE, and this is the contract, not the fixture's
        // convenience: a notice answers nothing, so `causation_id` is
        // always absent (and §6.1 omits an absent optional rather than
        // writing null).
        causationId: nil,
        sentAt: fixedSentAt
    )

    @Test("body_type is the pinned \"unpair_notice\", and the notice rides pair.unpair.v1")
    func encodesPinnedDiscriminatorAndIntent() throws {
        let notice = try UnpairNotice(pairId: validPairId, sentAt: fixedSentAt, reason: .userUnpaired)
        let message = DaywardProtocolMessage(header: Self.header, intent: .pairUnpair, body: .unpairNotice(notice))
        #expect(message.body.bodyType == "unpair_notice")

        let encoded = String(decoding: try DaywardWireCoding.encoder().encode(message), as: UTF8.self)
        let golden = "{\"body\":{\"kind\":\"rdv-unpair-v1\",\"pair_id\":\"\(validPairId)\"," +
            "\"reason\":\"user_unpaired\",\"sent_at\":\"\(fixedSentAtWire)\"}," +
            "\"body_type\":\"unpair_notice\"," +
            "\"header\":{\"context_id\":\"ctx-unpair-1\",\"message_id\":\"msg-unpair-1\"," +
            "\"protocol_version\":\"0.1\",\"sent_at\":\"\(fixedSentAtWire)\"}," +
            "\"intent\":\"pair.unpair.v1\"}"
        #expect(encoded == golden)
    }

    @Test("round-trips through the router back to an equal message")
    func roundTripsThroughRouter() throws {
        let notice = try UnpairNotice(pairId: validPairId, sentAt: fixedSentAt, reason: .userUnpaired)
        let message = DaywardProtocolMessage(header: Self.header, intent: .pairUnpair, body: .unpairNotice(notice))
        let data = try DaywardWireCoding.encoder().encode(message)
        let decoded = try DaywardWireCoding.decode(DaywardProtocolMessage.self, from: data)
        #expect(decoded == message)
        guard case .unpairNotice(let routed) = decoded.body else {
            Issue.record("expected the router to produce a .unpairNotice body, got \(decoded.body.bodyType)")
            return
        }
        #expect(routed == notice)
    }

    @Test("THE ROUTING GUARANTEE: body_type says unpair_notice, kind says otherwise, the ROUTER refuses it")
    func routerRefusesKindDisagreeingWithBodyType() {
        // The case `MessageBody`'s doc and `UnpairNotice.kind`'s doc
        // describe. `body_type` is the only thing the router reads; if
        // `kind` were settled anywhere later than decode, this document
        // would reach every `case .unpairNotice(let notice)` consumer with
        // its self-declared identity unchecked.
        let json = Data(
            """
            {"body":{"kind":"rdv-something-else-v1","pair_id":"\(validPairId)",\
            "reason":"user_unpaired","sent_at":"\(fixedSentAtWire)"},\
            "body_type":"unpair_notice",\
            "header":{"context_id":"ctx-unpair-1","message_id":"msg-unpair-1",\
            "protocol_version":"0.1","sent_at":"\(fixedSentAtWire)"},\
            "intent":"pair.unpair.v1"}
            """.utf8
        )
        #expect(throws: UnpairNoticeDecodingError.kindMismatch(got: "rdv-something-else-v1")) {
            _ = try DaywardWireCoding.decode(DaywardProtocolMessage.self, from: json)
        }
    }

    @Test("the notice inherits rule 16: a duplicate key INSIDE the nested body is refused")
    func routerInheritsDuplicateKeyRefusal() {
        // Not a re-implementation — `DaywardWireCoding.decode` already
        // scans the whole document, and this pins that the nested body is
        // in scope rather than only the top level. The two `kind` members
        // disagree, so a first-wins/last-wins decoder would pick one and
        // route (or refuse) on a coin flip; rule 16 refuses before the
        // decoder gets to choose.
        let json = Data(
            """
            {"body":{"kind":"rdv-unpair-v1","kind":"rdv-something-else-v1",\
            "pair_id":"\(validPairId)","reason":"user_unpaired","sent_at":"\(fixedSentAtWire)"},\
            "body_type":"unpair_notice",\
            "header":{"context_id":"ctx-unpair-1","message_id":"msg-unpair-1",\
            "protocol_version":"0.1","sent_at":"\(fixedSentAtWire)"},\
            "intent":"pair.unpair.v1"}
            """.utf8
        )
        #expect(throws: DaywardWireDecodingError.duplicateKey("kind")) {
            _ = try DaywardWireCoding.decode(DaywardProtocolMessage.self, from: json)
        }
    }

    @Test("an unpair body under a stale build's vocabulary is refused on INTENT first, not body_type")
    func unknownIntentIsRefusedBeforeBodyType() {
        // Ordering, pinned because it decides what a peer sees in its
        // logs. `DaywardProtocolMessage.init(from:)` decodes `intent`
        // before `body_type`, so a receiver that knows neither reports
        // `unknownIntent`. A port that reads `body_type` first reports a
        // different, equally-refusing error — same verdict, different
        // diagnosis, and the vectors pin the diagnosis too.
        let json = Data(
            """
            {"body":{"kind":"rdv-unpair-v1","pair_id":"\(validPairId)",\
            "reason":"user_unpaired","sent_at":"\(fixedSentAtWire)"},\
            "body_type":"unpair_notice",\
            "header":{"context_id":"ctx-unpair-1","message_id":"msg-unpair-1",\
            "protocol_version":"0.1","sent_at":"\(fixedSentAtWire)"},\
            "intent":"pair.unpair.v99"}
            """.utf8
        )
        #expect(throws: DaywardIntentTypeError.unknownIntent("pair.unpair.v99")) {
            _ = try DaywardWireCoding.decode(DaywardProtocolMessage.self, from: json)
        }
    }
}

@Suite("UnpairNoticeVerification.validate")
struct UnpairNoticeVerificationTests {
    @Test("a well-formed notice for the expected pair verifies cleanly")
    func wellFormedNoticeVerifies() throws {
        let notice = try UnpairNotice(pairId: validPairId, sentAt: fixedSentAt, reason: .userUnpaired)
        try UnpairNoticeVerification.validate(notice, expectedPairId: validPairId)
    }

    @Test("a notice naming a different pair than expected is rejected, carrying no pairId")
    func mismatchedPairIdIsRejected() throws {
        let notice = try UnpairNotice(pairId: validPairId, sentAt: fixedSentAt, reason: .userUnpaired)
        #expect(throws: UnpairNoticeVerificationError.pairIdMismatch) {
            try UnpairNoticeVerification.validate(notice, expectedPairId: otherPairId)
        }
    }

    @Test("a sentAt before the protocol existed is rejected as out of the sane absolute range")
    func prehistoricSentAtIsRejected() throws {
        let json = Data(
            """
            {"kind":"rdv-unpair-v1","pair_id":"\(validPairId)",\
            "reason":"user_unpaired","sent_at":"1969-12-31T23:59:59Z"}
            """.utf8
        )
        let notice = try DaywardWireCoding.decode(UnpairNotice.self, from: json)
        #expect(throws: UnpairNoticeVerificationError.sentAtOutOfRange(Date(timeIntervalSince1970: -1))) {
            try UnpairNoticeVerification.validate(notice, expectedPairId: validPairId)
        }
    }

    @Test("a sentAt far beyond the sane ceiling (year 2100) is rejected")
    func farFutureSentAtIsRejected() throws {
        let tooFar = UnpairNoticeVerification.saneSentAtRange.upperBound.addingTimeInterval(1)
        let tooFarWire = "2100-01-01T00:00:01Z"
        let json = Data(
            """
            {"kind":"rdv-unpair-v1","pair_id":"\(validPairId)",\
            "reason":"user_unpaired","sent_at":"\(tooFarWire)"}
            """.utf8
        )
        let notice = try DaywardWireCoding.decode(UnpairNotice.self, from: json)
        #expect(throws: UnpairNoticeVerificationError.sentAtOutOfRange(tooFar)) {
            try UnpairNoticeVerification.validate(notice, expectedPairId: validPairId)
        }
    }

    /// ISO-8601 spelling for a `Date`, so a boundary can be written into
    /// raw JSON. Local to the test — the package's encoder is what the
    /// golden fixture pins; this is only for constructing inputs.
    static func wire(_ date: Date) -> String {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime]
        f.timeZone = TimeZone(secondsFromGMT: 0)
        return f.string(from: date)
    }

    @Test("the sane range's own boundaries are inclusive — a property of `contains`, NOT of the bounds")
    func rangeBoundariesAreInclusive() throws {
        for boundary in [UnpairNoticeVerification.saneSentAtRange.lowerBound, UnpairNoticeVerification.saneSentAtRange.upperBound] {
            let json = Data(
                """
                {"kind":"rdv-unpair-v1","pair_id":"\(validPairId)",\
                "reason":"user_unpaired","sent_at":"\(Self.wire(boundary))"}
                """.utf8
            )
            let notice = try DaywardWireCoding.decode(UnpairNotice.self, from: json)
            try UnpairNoticeVerification.validate(notice, expectedPairId: validPairId)
        }
    }

    @Test("the sane floor is the PROTOCOL's epoch, not the Unix epoch — 1970 is refused")
    func unixEpochIsRefused() throws {
        // `rangeBoundariesAreInclusive` below derives its inputs
        // from the constant under test, so it passes for ANY bounds —
        // including `Int64.min...`. This one names a concrete instant and
        // asserts a verdict about it, which is the only kind of assertion
        // that can disagree with the constant.
        //
        // `0` is not an arbitrary bad value: it is what an unset integer
        // field serialises to, so it is the likeliest real instance of the
        // "never meant to be a timestamp" garbage this range exists to
        // refuse.
        let epoch = Date(timeIntervalSince1970: 0)
        let json = Data(
            """
            {"kind":"rdv-unpair-v1","pair_id":"\(validPairId)",\
            "reason":"user_unpaired","sent_at":"1970-01-01T00:00:00Z"}
            """.utf8
        )
        let notice = try DaywardWireCoding.decode(UnpairNotice.self, from: json)
        #expect(throws: UnpairNoticeVerificationError.sentAtOutOfRange(epoch)) {
            try UnpairNoticeVerification.validate(notice, expectedPairId: validPairId)
        }
    }

    @Test("the floor is a named instant, so widening it is a visible change and not an invisible one")
    func floorIsPinnedToAConcreteInstant() {
        // Pins the CONSTANT, not the comparison. Without this, moving the
        // floor back to the Unix epoch would break no test in this file.
        #expect(
            UnpairNoticeVerification.saneSentAtRange.lowerBound
                == Date(timeIntervalSince1970: 1_767_225_600),
            "the sane floor should be 2026-01-01T00:00:00Z, the protocol's own epoch"
        )
    }
}
