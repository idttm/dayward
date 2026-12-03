// ThreadMessageTests.swift
// DaywardKitTests
//
// Coverage for `Lifecycle/ThreadMessage.swift`: round-trip
// encode/decode for `Ask` and `Tell`, every construction/decode
// rejection path, the `expires_at` present/absent/`null` triad, the
// whole-second floor on both paths, §6.1 rule 16 (duplicate keys) and
// rule 13 (unknown keys). Swift Testing, matching this package's own
// `UnpairNoticeTests.swift` style — fixed fixtures, no `Date()`.
//
// STRUCTURED IN TWO HALVES, DELIBERATELY, exactly as
// `UnpairNoticeTests.swift` is. The direct-decode suites below cannot
// fail when the ROUTER is what breaks: they never touch
// `DaywardProtocolMessage`. `ThreadMessageRoutingTests` is the half
// that exercises `body_type` dispatch, the shared `thread.message.v1`
// intent, and the `context_id`/`causation_id` contract that makes an
// `ask`/`tell` pair a conversation rather than two unrelated messages.

import Foundation
import Testing
@testable import DaywardKit

/// 2026-08-29T08:00:00Z — the same arbitrary-but-fixed instant
/// `UnpairNoticeTests` uses, so a reader comparing the two files is not
/// also comparing two clocks.
private let fixedExpiry = Date(timeIntervalSince1970: 1_787_990_400)
/// The wire spelling of `fixedExpiry`. Written out rather than
/// formatted, so the golden fixtures pin BYTES and not this file's own
/// formatter.
private let fixedExpiryWire = "2026-08-29T08:00:00Z"

@Suite("Ask wire format")
struct AskWireTests {
    @Test("encodes to the exact pinned golden JSON — expires_at BEFORE text, sorted keys")
    func encodesGoldenFixtureWithExpiry() throws {
        let ask = try Ask(text: "Still on for 7?", expiresAt: fixedExpiry)
        let data = try DaywardWireCoding.encoder().encode(ask)
        let encoded = String(decoding: data, as: UTF8.self)
        #expect(encoded == "{\"expires_at\":\"\(fixedExpiryWire)\",\"text\":\"Still on for 7?\"}")
    }

    @Test("an absent expires_at is OMITTED from the JSON entirely — never written as null")
    func absentExpiryIsOmittedNotNulled() throws {
        let ask = try Ask(text: "Still on for 7?")
        let encoded = String(
            decoding: try DaywardWireCoding.encoder().encode(ask), as: UTF8.self
        )
        #expect(encoded == "{\"text\":\"Still on for 7?\"}")
        #expect(!encoded.contains("null"))
        #expect(!encoded.contains("expires_at"))
    }

    @Test("round-trips through DaywardWireCoding.decode back to an equal value, with and without an expiry")
    func roundTrips() throws {
        for ask in [try Ask(text: "Still on for 7?"), try Ask(text: "Still on for 7?", expiresAt: fixedExpiry)] {
            let data = try DaywardWireCoding.encoder().encode(ask)
            #expect(try DaywardWireCoding.decode(Ask.self, from: data) == ask)
        }
    }

    @Test("expires_at is floored to the whole second at CONSTRUCTION")
    func expiryIsFlooredAtConstruction() throws {
        let ask = try Ask(text: "Still on for 7?", expiresAt: fixedExpiry.addingTimeInterval(0.789))
        #expect(ask.expiresAt == fixedExpiry)
    }

    @Test("expires_at is floored to the whole second at DECODE too, not only at construction")
    func expiryIsFlooredAtDecode() throws {
        // §6.1 rule 6, the same rule `sent_at` lives under. A port that
        // keeps `.789` re-emits a different string and every hash over
        // the message diverges.
        let json = Data("{\"expires_at\":\"2026-08-29T08:00:00.789Z\",\"text\":\"Still on for 7?\"}".utf8)
        let ask = try DaywardWireCoding.decode(Ask.self, from: json)
        #expect(ask.expiresAt == fixedExpiry)
        let reencoded = String(
            decoding: try DaywardWireCoding.encoder().encode(ask), as: UTF8.self
        )
        #expect(reencoded == "{\"expires_at\":\"\(fixedExpiryWire)\",\"text\":\"Still on for 7?\"}")
    }

    @Test("an explicit \"expires_at\": null decodes as ABSENT — the rule causation_id already lives under")
    func explicitNullExpiryDecodesAsAbsent() throws {
        // PINNED, because refusing `null` is a plausible alternative. The
        // package's answer is in a committed vector:
        // `accept_header_with_explicit_null_causation` accepts a `null`
        // `causation_id` on the way IN and collapses it to omission on
        // the way OUT. Lenient read, strict write. `expires_at` follows
        // that rule rather than inventing a second one, and this test is
        // what stops a later "tighten the decode" change from splitting
        // the two.
        let json = Data("{\"expires_at\":null,\"text\":\"Still on for 7?\"}".utf8)
        let ask = try DaywardWireCoding.decode(Ask.self, from: json)
        #expect(ask.expiresAt == nil)
        let reencoded = String(
            decoding: try DaywardWireCoding.encoder().encode(ask), as: UTF8.self
        )
        #expect(reencoded == "{\"text\":\"Still on for 7?\"}")
    }

    @Test("rule 13: an unknown member is read past and NOT echoed back on re-encode")
    func unknownMemberIsToleratedAndNotEchoed() throws {
        let json = Data(
            "{\"expires_at\":\"\(fixedExpiryWire)\",\"future_member\":{\"x\":1},\"text\":\"Still on for 7?\"}".utf8
        )
        let ask = try DaywardWireCoding.decode(Ask.self, from: json)
        #expect(ask.text == "Still on for 7?")
        let reencoded = String(
            decoding: try DaywardWireCoding.encoder().encode(ask), as: UTF8.self
        )
        #expect(reencoded == "{\"expires_at\":\"\(fixedExpiryWire)\",\"text\":\"Still on for 7?\"}")
    }

    @Test("rule 16: a body naming text twice is refused before any field check runs")
    func duplicateTextKeyIsRefused() {
        let json = Data("{\"text\":\"first\",\"text\":\"second\"}".utf8)
        #expect(throws: DaywardWireDecodingError.duplicateKey("text")) {
            _ = try DaywardWireCoding.decode(Ask.self, from: json)
        }
    }

    @Test("a missing text fails decode outright — decode, never decodeIfPresent")
    func missingTextFailsDecode() {
        #expect(throws: (any Error).self) {
            _ = try DaywardWireCoding.decode(Ask.self, from: Data("{\"expires_at\":\"\(fixedExpiryWire)\"}".utf8))
        }
    }
}

@Suite("Ask.text validation")
struct AskTextValidationTests {
    @Test("empty text is refused, at construction and at decode alike")
    func emptyTextIsRefused() {
        #expect(throws: ThreadMessageError.emptyText(field: "ask.text")) {
            _ = try Ask(text: "")
        }
        #expect(throws: ThreadMessageError.emptyText(field: "ask.text")) {
            _ = try DaywardWireCoding.decode(Ask.self, from: Data("{\"text\":\"\"}".utf8))
        }
    }

    @Test("whitespace-only text is refused as EMPTY, not as a control character")
    func whitespaceOnlyTextIsRefusedAsEmpty() {
        // Plain spaces and a non-breaking space: all three are in the
        // 26-scalar trim set (§9.8) and none is an ASCII control
        // character, so this input must reach the emptiness check rather
        // than the scan that runs before it. NOTE what this case does
        // NOT prove: U+0020 is the one scalar every language's built-in
        // trim agrees on, so passing it says nothing about whether an
        // implementation has the right SET. `ThreadMessageTrimSetTests`
        // at the end of this file is where that is pinned.
        #expect(throws: ThreadMessageError.emptyText(field: "ask.text")) {
            _ = try Ask(text: "  \u{00A0} ")
        }
    }

    @Test("a tab-and-newline-only text is refused as a CONTROL CHARACTER, not as empty")
    func controlOnlyTextIsRefusedAsControlCharacter() {
        // THE ORDERING TEST, and the reason this file's validator does
        // not simply copy `ProposalFieldValidation`. There, the emptiness
        // check runs first and an all-tab title reports `.emptyTitle` —
        // one input, two defensible answers. These reason strings are
        // what a PORT reproduces, so the ambiguity is not affordable:
        // the control-character scan runs first, over the UNTRIMMED
        // value, and every input gets exactly one answer.
        #expect(throws: ThreadMessageError.controlCharacterInText(field: "ask.text")) {
            _ = try Ask(text: "\t\n")
        }
    }

    @Test("a control character EMBEDDED mid-string is refused even though trimming would not remove it")
    func embeddedControlCharacterIsRefused() {
        #expect(throws: ThreadMessageError.controlCharacterInText(field: "ask.text")) {
            _ = try Ask(text: "before\u{0007}after")
        }
        #expect(throws: ThreadMessageError.controlCharacterInText(field: "ask.text")) {
            _ = try DaywardWireCoding.decode(
                Ask.self, from: Data("{\"text\":\"before\\u0007after\"}".utf8)
            )
        }
    }

    @Test("DEL (0x7F) is a control character too — the boundary the < 0x20 test alone would miss")
    func deleteCharacterIsRefused() {
        #expect(throws: ThreadMessageError.controlCharacterInText(field: "ask.text")) {
            _ = try Ask(text: "before\u{007F}after")
        }
    }

    // MARK: SECURITY.md §15.4 — bidi controls

    /// `Ask.text`/`Tell.text` are rendered to a human as the counterpart's
    /// own words, so the §15.4 rule applies here for the same reason it
    /// applies to `display_name`. The reason string is
    /// `thread_text_control_character`, the same one ASCII controls report:
    /// §9.8 pins the reason as a port-observable CLASS, and the class is
    /// "there is an invisible character in this text".
    @Test("a bidi control EMBEDDED mid-string is refused as a control character (SECURITY.md §15.4)")
    func embeddedBidiControlIsRefused() {
        #expect(throws: ThreadMessageError.controlCharacterInText(field: "ask.text")) {
            _ = try Ask(text: "before\u{202E}after")
        }
        #expect(throws: ThreadMessageError.controlCharacterInText(field: "ask.text")) {
            _ = try DaywardWireCoding.decode(
                Ask.self, from: Data("{\"text\":\"before\\u202eafter\"}".utf8)
            )
        }
    }

    @Test(
        "every one of the twelve Bidi_Control=Yes scalars is refused in an ask and in a tell",
        arguments: [
            0x061C, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
            0x2066, 0x2067, 0x2068, 0x2069
        ] as [UInt32]
    )
    func everyBidiControlScalarIsRefusedInThreadText(scalar: UInt32) {
        let text = "before\(Unicode.Scalar(scalar)!)after"
        #expect(
            throws: ThreadMessageError.controlCharacterInText(field: "ask.text"),
            "U+\(String(format: "%04X", scalar)) must be refused"
        ) { _ = try Ask(text: text) }
        #expect(
            throws: ThreadMessageError.controlCharacterInText(field: "tell.text"),
            "U+\(String(format: "%04X", scalar)) must be refused"
        ) { _ = try Tell(text: text) }
    }

    /// The bidi scan runs FIRST, exactly as the ASCII-control scan does —
    /// so a text made of ONE bidi control is a control-character
    /// rejection, not an emptiness one. None of the twelve is in §9.8's
    /// 26-scalar trim set, so without the ordering this would report
    /// `thread_text_too_short`-shaped emptiness in some ports and a
    /// control character in others: one input, two answers.
    @Test("a text of nothing but a bidi control is a CONTROL CHARACTER, not empty")
    func bidiOnlyTextIsRefusedAsControlCharacter() {
        #expect(throws: ThreadMessageError.controlCharacterInText(field: "ask.text")) {
            _ = try Ask(text: "\u{202E}")
        }
    }

    /// U+200D ZWJ and U+200C ZWNJ are `Cf` but NOT `Bidi_Control`, and
    /// U+2028/U+2029 are `Zl`/`Zp` and pinned ACCEPTED by
    /// `wire_encoding.json`'s `accept_title_line_separator_not_escaped`.
    /// Widening past the twelve breaks every one of these.
    @Test("format and separator characters that are NOT bidi controls stay accepted in thread text")
    func nonBidiFormatCharactersStayAcceptedInThreadText() throws {
        for text in ["👩‍👩‍👧", "بی\u{200C}نظیر", "a\u{2028}b", "a\u{2029}b", "a\u{FEFF}b"] {
            _ = try Ask(text: text)
            _ = try Tell(text: text)
        }
    }

    @Test("text at exactly the 2000-scalar cap is accepted; 2001 is refused")
    func askCapBoundary() throws {
        let atCap = String(repeating: "a", count: Ask.textMaxLength)
        _ = try Ask(text: atCap)
        let overCap = String(repeating: "a", count: Ask.textMaxLength + 1)
        #expect(
            throws: ThreadMessageError.textTooLong(
                field: "ask.text", scalarCount: 2001, maxLength: 2000
            )
        ) {
            _ = try Ask(text: overCap)
        }
    }

    @Test("the cap counts UNICODE SCALARS, not Characters — 2000 emoji is over a 2000 cap only if scalars are counted")
    func capCountsUnicodeScalars() {
        // A flag emoji is ONE `Character` and TWO Unicode scalars. 1500
        // of them is 1500 Characters — comfortably "under 2000" to a
        // `.count`-based reader — and 3000 scalars, which is over. Every
        // other length check in this package counts scalars; this pins
        // that this one does too.
        let flags = String(repeating: "🇺🇦", count: 1500)
        #expect(flags.count == 1500)
        #expect(flags.unicodeScalars.count == 3000)
        #expect(
            throws: ThreadMessageError.textTooLong(
                field: "ask.text", scalarCount: 3000, maxLength: 2000
            )
        ) {
            _ = try Ask(text: flags)
        }
    }
}

@Suite("Ask.expiresAt sanity range")
struct AskExpiryRangeTests {
    @Test("the range IS UnpairNotice's, not a second constant holding the same instants")
    func rangeIsSharedNotDuplicated() {
        // Pins the SHARING, not the values. Without this, someone could
        // replace `Ask.saneExpiresAtRange` with a literal pair of dates
        // that happens to match today and drift the day the floor moves
        // (see `UnpairNoticeVerification.saneSentAtRange`'s doc for how the
        // floor is chosen).
        #expect(Ask.saneExpiresAtRange == UnpairNoticeVerification.saneSentAtRange)
        #expect(Ask.saneExpiresAtRange.lowerBound == Date(timeIntervalSince1970: 1_767_225_600))
    }

    @Test("a 1970 expires_at is refused, at construction and at decode alike")
    func unixEpochExpiryIsRefused() {
        let epoch = Date(timeIntervalSince1970: 0)
        #expect(throws: ThreadMessageError.expiresAtOutOfRange(epoch)) {
            _ = try Ask(text: "Still on for 7?", expiresAt: epoch)
        }
        #expect(throws: ThreadMessageError.expiresAtOutOfRange(epoch)) {
            _ = try DaywardWireCoding.decode(
                Ask.self,
                from: Data("{\"expires_at\":\"1970-01-01T00:00:00Z\",\"text\":\"Still on for 7?\"}".utf8)
            )
        }
    }

    @Test("an expires_at past the 2100 ceiling is refused")
    func farFutureExpiryIsRefused() {
        let tooFar = Ask.saneExpiresAtRange.upperBound.addingTimeInterval(1)
        #expect(throws: ThreadMessageError.expiresAtOutOfRange(tooFar)) {
            _ = try Ask(text: "Still on for 7?", expiresAt: tooFar)
        }
    }

    @Test("both range boundaries are inclusive")
    func boundariesAreInclusive() throws {
        for boundary in [Ask.saneExpiresAtRange.lowerBound, Ask.saneExpiresAtRange.upperBound] {
            _ = try Ask(text: "Still on for 7?", expiresAt: boundary)
        }
    }

    @Test("an ALREADY-PAST expiry is accepted — this is a plausibility check, never a freshness check")
    func pastButPlausibleExpiryIsAccepted() throws {
        // The distinction that must survive: an expired ask is EXPIRED,
        // which is a fact the application acts on, not a reason the bytes
        // fail to parse. Nothing in `ThreadMessage.swift` calls `Date()`,
        // and this test is what fails if someone adds a `now` parameter
        // and starts refusing the past.
        let ask = try Ask(text: "Still on for 7?", expiresAt: Ask.saneExpiresAtRange.lowerBound)
        #expect(ask.expiresAt == Ask.saneExpiresAtRange.lowerBound)
    }
}

@Suite("Tell wire format and validation")
struct TellWireTests {
    @Test("encodes to the exact pinned golden JSON — one member, no discriminator of its own")
    func encodesGoldenFixture() throws {
        let tell = try Tell(text: "Yes, bringing it.")
        let encoded = String(
            decoding: try DaywardWireCoding.encoder().encode(tell), as: UTF8.self
        )
        #expect(encoded == "{\"text\":\"Yes, bringing it.\"}")
        // The absence IS the contract — see `MessageBody`'s type doc on
        // why a second identity claim is not repeated here.
        #expect(!encoded.contains("kind"))
        #expect(!encoded.contains("_id"))
    }

    @Test("round-trips through DaywardWireCoding.decode back to an equal value")
    func roundTrips() throws {
        let tell = try Tell(text: "Yes, bringing it.")
        let data = try DaywardWireCoding.encoder().encode(tell)
        #expect(try DaywardWireCoding.decode(Tell.self, from: data) == tell)
    }

    @Test("rule 13: an unknown member is read past and NOT echoed back")
    func unknownMemberIsToleratedAndNotEchoed() throws {
        let json = Data("{\"future_member\":[1,2],\"text\":\"Yes, bringing it.\"}".utf8)
        let tell = try DaywardWireCoding.decode(Tell.self, from: json)
        let reencoded = String(
            decoding: try DaywardWireCoding.encoder().encode(tell), as: UTF8.self
        )
        #expect(reencoded == "{\"text\":\"Yes, bringing it.\"}")
    }

    @Test("rule 16: a body naming text twice is refused")
    func duplicateTextKeyIsRefused() {
        #expect(throws: DaywardWireDecodingError.duplicateKey("text")) {
            _ = try DaywardWireCoding.decode(
                Tell.self, from: Data("{\"text\":\"first\",\"text\":\"second\"}".utf8)
            )
        }
    }

    @Test("empty and whitespace-only text are refused, naming the tell field")
    func emptyAndWhitespaceTextAreRefused() {
        #expect(throws: ThreadMessageError.emptyText(field: "tell.text")) {
            _ = try Tell(text: "")
        }
        #expect(throws: ThreadMessageError.emptyText(field: "tell.text")) {
            _ = try Tell(text: "   ")
        }
    }

    @Test("a control character is refused, naming the tell field")
    func controlCharacterIsRefused() {
        #expect(throws: ThreadMessageError.controlCharacterInText(field: "tell.text")) {
            _ = try Tell(text: "before\u{000B}after")
        }
    }

    @Test("text at exactly the 4000-scalar cap is accepted; 4001 is refused")
    func tellCapBoundary() throws {
        _ = try Tell(text: String(repeating: "a", count: Tell.textMaxLength))
        #expect(
            throws: ThreadMessageError.textTooLong(
                field: "tell.text", scalarCount: 4001, maxLength: 4000
            )
        ) {
            _ = try Tell(text: String(repeating: "a", count: Tell.textMaxLength + 1))
        }
    }

    @Test("the two caps are NOT the same number — a tell may say more than an ask asks")
    func capsAreDeliberatelyAsymmetric() {
        #expect(Ask.textMaxLength == 2000)
        #expect(Tell.textMaxLength == 4000)
        // The over-cap boundary for an ASK is comfortably inside a
        // TELL's, so a copy-paste that gave both the same cap fails here
        // rather than silently truncating answers.
        #expect(throws: Never.self) {
            _ = try Tell(text: String(repeating: "a", count: Ask.textMaxLength + 1))
        }
    }
}

@Suite("ThreadMessageError reason strings")
struct ThreadMessageReasonStringTests {
    @Test("every case maps to its pinned, distinct wire reason string")
    func reasonStringsArePinnedAndDistinct() {
        let cases: [ThreadMessageError] = [
            .emptyText(field: "ask.text"),
            .controlCharacterInText(field: "ask.text"),
            .textTooLong(field: "ask.text", scalarCount: 2001, maxLength: 2000),
            .expiresAtOutOfRange(Date(timeIntervalSince1970: 0))
        ]
        let reasons = cases.map(\.wireReason)
        #expect(reasons == [
            "thread_text_empty",
            "thread_text_control_character",
            "thread_text_too_long",
            "thread_expires_at_out_of_range"
        ])
        #expect(Set(reasons).count == reasons.count, "reason strings must be pairwise distinct")
    }

    @Test("ask and tell SHARE the reason strings — the body is already named by body_type")
    func askAndTellShareReasonStrings() {
        #expect(
            ThreadMessageError.emptyText(field: "ask.text").wireReason
                == ThreadMessageError.emptyText(field: "tell.text").wireReason
        )
    }
}

// MARK: - The router path

/// `Ask`/`Tell` as first-class `MessageBody` cases, exercised THROUGH
/// `DaywardProtocolMessage` rather than standalone.
///
/// WHY THIS SUITE EXISTS SEPARATELY FROM THE ONES ABOVE — the same
/// reasoning `UnpairNoticeRoutingTests` states for itself. Every test
/// above proves a DIRECT `Ask`/`Tell` decode. None touches the router,
/// and the router is where a new `body_type` actually goes wrong: a
/// missing arm, an arm wired to the wrong payload type, a discriminator
/// string that does not match what `bodyType` returns. A test that
/// decodes `Ask` directly keeps passing through all three.
@Suite("Ask and Tell as MessageBody cases")
struct ThreadMessageRoutingTests {
    private static func header(messageId: String, causationId: String? = nil) -> DaywardMessageHeader {
        DaywardMessageHeader(
            protocolVersion: DaywardProtocolMessage.protocolVersion,
            contextId: "ctx-thread-1",
            messageId: messageId,
            causationId: causationId,
            sentAt: fixedExpiry
        )
    }

    @Test("body_type is the pinned \"ask\", and an ask rides thread.message.v1")
    func askEncodesPinnedDiscriminatorAndIntent() throws {
        let ask = try Ask(text: "Still on for 7?", expiresAt: fixedExpiry)
        let message = DaywardProtocolMessage(
            header: Self.header(messageId: "msg-ask-1"), intent: .threadMessage, body: .ask(ask)
        )
        #expect(message.body.bodyType == "ask")
        let encoded = String(
            decoding: try DaywardWireCoding.encoder().encode(message), as: UTF8.self
        )
        let golden = "{\"body\":{\"expires_at\":\"\(fixedExpiryWire)\",\"text\":\"Still on for 7?\"}," +
            "\"body_type\":\"ask\"," +
            "\"header\":{\"context_id\":\"ctx-thread-1\",\"message_id\":\"msg-ask-1\"," +
            "\"protocol_version\":\"0.2\",\"sent_at\":\"\(fixedExpiryWire)\"}," +
            "\"intent\":\"thread.message.v1\"}"
        #expect(encoded == golden)
    }

    @Test("body_type is the pinned \"tell\", and a tell rides THE SAME intent an ask does")
    func tellEncodesPinnedDiscriminatorAndSharesTheIntent() throws {
        let tell = try Tell(text: "Yes, bringing it.")
        let message = DaywardProtocolMessage(
            header: Self.header(messageId: "msg-tell-1", causationId: "msg-ask-1"),
            intent: .threadMessage,
            body: .tell(tell)
        )
        #expect(message.body.bodyType == "tell")
        #expect(message.intent.wireValue == "thread.message.v1")
        let encoded = String(
            decoding: try DaywardWireCoding.encoder().encode(message), as: UTF8.self
        )
        let golden = "{\"body\":{\"text\":\"Yes, bringing it.\"}," +
            "\"body_type\":\"tell\"," +
            "\"header\":{\"causation_id\":\"msg-ask-1\",\"context_id\":\"ctx-thread-1\"," +
            "\"message_id\":\"msg-tell-1\",\"protocol_version\":\"0.2\"," +
            "\"sent_at\":\"\(fixedExpiryWire)\"}," +
            "\"intent\":\"thread.message.v1\"}"
        #expect(encoded == golden)
    }

    @Test("round-trips through the router back to equal messages, for both bodies")
    func roundTripsThroughRouter() throws {
        let ask = DaywardProtocolMessage(
            header: Self.header(messageId: "msg-ask-1"),
            intent: .threadMessage,
            body: .ask(try Ask(text: "Still on for 7?", expiresAt: fixedExpiry))
        )
        let tell = DaywardProtocolMessage(
            header: Self.header(messageId: "msg-tell-1", causationId: "msg-ask-1"),
            intent: .threadMessage,
            body: .tell(try Tell(text: "Yes, bringing it."))
        )
        for message in [ask, tell] {
            let data = try DaywardWireCoding.encoder().encode(message)
            #expect(try DaywardWireCoding.decode(DaywardProtocolMessage.self, from: data) == message)
        }

        // …and the router produced the RIGHT case, not merely an equal
        // message: a mis-wired arm that decoded `ask` into `.tell` would
        // fail the `Equatable` check above, but an arm that decoded the
        // right payload type under the wrong case name would not, if the
        // two payloads happened to be structurally similar. These are.
        let decodedAsk = try DaywardWireCoding.decode(
            DaywardProtocolMessage.self, from: try DaywardWireCoding.encoder().encode(ask)
        )
        guard case .ask(let routedAsk) = decodedAsk.body else {
            Issue.record("expected the router to produce an .ask body, got \(decodedAsk.body.bodyType)")
            return
        }
        #expect(routedAsk.text == "Still on for 7?")
        let decodedTell = try DaywardWireCoding.decode(
            DaywardProtocolMessage.self, from: try DaywardWireCoding.encoder().encode(tell)
        )
        guard case .tell(let routedTell) = decodedTell.body else {
            Issue.record("expected the router to produce a .tell body, got \(decodedTell.body.bodyType)")
            return
        }
        #expect(routedTell.text == "Yes, bringing it.")
    }

    @Test("THE CONTRACT: a tell answers an ask through header.causation_id, and shares its context_id")
    func tellAnswersAskThroughTheHeader() throws {
        let ask = DaywardProtocolMessage(
            header: Self.header(messageId: "msg-ask-1"),
            intent: .threadMessage,
            body: .ask(try Ask(text: "Still on for 7?"))
        )
        let tell = DaywardProtocolMessage(
            header: Self.header(messageId: "msg-tell-1", causationId: ask.header.messageId),
            intent: .threadMessage,
            body: .tell(try Tell(text: "Yes, bringing it."))
        )
        #expect(tell.header.causationId == ask.header.messageId)
        #expect(tell.header.contextId == ask.header.contextId)
        // The other half of the contract: an UNSOLICITED tell is the same
        // body with no causation at all, and §6.1 omits it rather than
        // writing null.
        let unsolicited = DaywardProtocolMessage(
            header: Self.header(messageId: "msg-tell-2"),
            intent: .threadMessage,
            body: .tell(try Tell(text: "The projector is in the hall cupboard, by the way."))
        )
        #expect(unsolicited.header.causationId == nil)
        let encoded = String(
            decoding: try DaywardWireCoding.encoder().encode(unsolicited), as: UTF8.self
        )
        #expect(!encoded.contains("causation_id"))
    }

    @Test("a body_type of ask over a body that is not an ask is refused by the ask's OWN validation")
    func routerCannotMintAnInvalidAsk() {
        // `MessageBody`'s guarantee, checked for these cases: "every
        // associated value is a type that ALREADY validates itself at
        // construction/decode … this enum adds no new validation of its
        // own, it only routes." An empty `text` must therefore be refused
        // THROUGH the router, not merely by a direct `Ask` decode.
        let json = Data(
            """
            {"body":{"text":"   "},"body_type":"ask",\
            "header":{"context_id":"ctx-thread-1","message_id":"msg-ask-1",\
            "protocol_version":"0.2","sent_at":"\(fixedExpiryWire)"},\
            "intent":"thread.message.v1"}
            """.utf8
        )
        #expect(throws: ThreadMessageError.emptyText(field: "ask.text")) {
            _ = try DaywardWireCoding.decode(DaywardProtocolMessage.self, from: json)
        }
    }

    @Test("an over-cap tell is refused THROUGH the router, at the tell's own cap and not the ask's")
    func routerAppliesTheTellCapNotTheAskCap() {
        let overAskCapButUnderTellCap = String(repeating: "a", count: Ask.textMaxLength + 1)
        let underCapJSON = Data(
            """
            {"body":{"text":"\(overAskCapButUnderTellCap)"},"body_type":"tell",\
            "header":{"context_id":"ctx-thread-1","message_id":"msg-tell-1",\
            "protocol_version":"0.2","sent_at":"\(fixedExpiryWire)"},\
            "intent":"thread.message.v1"}
            """.utf8
        )
        #expect(throws: Never.self) {
            _ = try DaywardWireCoding.decode(DaywardProtocolMessage.self, from: underCapJSON)
        }

        let overTellCap = String(repeating: "a", count: Tell.textMaxLength + 1)
        let overCapJSON = Data(
            """
            {"body":{"text":"\(overTellCap)"},"body_type":"tell",\
            "header":{"context_id":"ctx-thread-1","message_id":"msg-tell-1",\
            "protocol_version":"0.2","sent_at":"\(fixedExpiryWire)"},\
            "intent":"thread.message.v1"}
            """.utf8
        )
        #expect(
            throws: ThreadMessageError.textTooLong(
                field: "tell.text", scalarCount: 4001, maxLength: 4000
            )
        ) {
            _ = try DaywardWireCoding.decode(DaywardProtocolMessage.self, from: overCapJSON)
        }
    }

    @Test("rule 16 reaches INSIDE the nested body: a duplicate text member is refused")
    func routerInheritsDuplicateKeyRefusal() {
        let json = Data(
            """
            {"body":{"text":"first","text":"second"},"body_type":"ask",\
            "header":{"context_id":"ctx-thread-1","message_id":"msg-ask-1",\
            "protocol_version":"0.2","sent_at":"\(fixedExpiryWire)"},\
            "intent":"thread.message.v1"}
            """.utf8
        )
        #expect(throws: DaywardWireDecodingError.duplicateKey("text")) {
            _ = try DaywardWireCoding.decode(DaywardProtocolMessage.self, from: json)
        }
    }

    @Test("an ask under a stale build's vocabulary is refused on INTENT first, not body_type")
    func unknownIntentIsRefusedBeforeBodyType() {
        // Ordering, pinned because it decides what a peer sees in its
        // logs — the same property `UnpairNoticeRoutingTests` pins for
        // `pair.unpair.v1`. `DaywardProtocolMessage.init(from:)`
        // decodes `intent` before `body_type`.
        let json = Data(
            """
            {"body":{"text":"Still on for 7?"},"body_type":"ask",\
            "header":{"context_id":"ctx-thread-1","message_id":"msg-ask-1",\
            "protocol_version":"0.2","sent_at":"\(fixedExpiryWire)"},\
            "intent":"thread.message.v99"}
            """.utf8
        )
        #expect(throws: DaywardIntentTypeError.unknownIntent("thread.message.v99")) {
            _ = try DaywardWireCoding.decode(DaywardProtocolMessage.self, from: json)
        }
    }

    @Test("the intent round-trips as its own case, not collapsed into meetInvite")
    func intentRoundTrips() throws {
        let json = Data("\"thread.message.v1\"".utf8)
        let intent = try DaywardWireCoding.decode(DaywardIntentType.self, from: json)
        #expect(intent == .threadMessage)
        #expect(intent.wireValue == "thread.message.v1")
    }
}


// MARK: - The trim set

/// §9.8's emptiness check, pinned **scalar by scalar**.
///
/// WHY THIS SUITE EXISTS. "Empty once leading and trailing whitespace is
/// trimmed" is not a rule until the character set is named: the built-in
/// trims of common languages are DIFFERENT sets, none of them the one §9.8
/// pins:
///
/// | scalar | Swift (reference) | Go `TrimSpace` | Python `strip()` | JS `trim()` |
/// |---|---|---|---|---|
/// | `U+200B` ZERO WIDTH SPACE | **trims** | no | no | no |
/// | `U+0085` NEXT LINE | **trims** | trims | trims | no |
/// | `U+FEFF` BOM / ZWNBSP | **does not** | no | no | **trims** |
///
/// So a `text` of nothing but zero-width spaces is `thread_text_empty`
/// under §9.8 and would pass a built-in trim in Go, Python or JavaScript.
/// `Spec/vectors/wire_encoding.json` pins all three rows; this suite
/// is the same contract stated in Swift, so that a change to the
/// reference's own behaviour fails HERE, naming the scalar, rather than
/// only as an opaque byte-compare diff in the vector file.
///
/// **The set is `White_Space=Yes` PLUS `U+200B`.** `U+200B` was removed
/// from the `White_Space` property in Unicode 4.0.1 and is not in it
/// today, so "use Unicode `White_Space`" is NOT a restatement of this
/// set — it is a different, 25-scalar set. That distinction is
/// the single most important line in this file.
@Suite("The trim set — §9.8's 26 scalars, pinned scalar by scalar")
struct ThreadMessageTrimSetTests {

    /// The normative set, written out. This literal IS the spec text
    /// (`Spec/MESSAGES.md` §9.8, `Spec/PROTOCOL.md` §8.2) — if the two
    /// ever disagree, one of them is a bug.
    static let trimSet: [UInt32] = [
        0x0009, 0x000A, 0x000B, 0x000C, 0x000D, 0x0020, 0x0085, 0x00A0,
        0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006,
        0x2007, 0x2008, 0x2009, 0x200A, 0x200B, 0x2028, 0x2029, 0x202F,
        0x205F, 0x3000
    ]

    /// The five members that CHECK 1 refuses before check 2 can see
    /// them: they are ASCII control characters (`< 0x20`). They stay in
    /// `trimSet` because the same set serves `display_name`/`title`,
    /// whose emptiness check runs FIRST — an implementation sharing one
    /// trim helper must not end up with two sets.
    static let asciiControlMembers: Set<UInt32> = [0x0009, 0x000A, 0x000B, 0x000C, 0x000D]

    /// The twelve `Bidi_Control=Yes` scalars, which CHECK 1 also owns
    /// (`Spec/SECURITY.md` §15.4). NOT members of `trimSet` — none of them
    /// is `White_Space`, and the two sets are asserted disjoint by
    /// `bidiSetAndTrimSetAreDisjoint` below. Written out here rather than
    /// read from `WireTextValidation` on purpose: this literal is the spec
    /// text, and a test that asks the implementation what its own set is
    /// proves nothing.
    static let bidiControlMembers: Set<UInt32> = [
        0x061C, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
        0x2066, 0x2067, 0x2068, 0x2069
    ]

    @Test("the set has exactly 26 members, and is White_Space=Yes plus U+200B — not White_Space=Yes")
    func setShape() {
        #expect(Self.trimSet.count == 26)
        #expect(Self.trimSet.contains(0x200B), "U+200B is IN the set and is NOT White_Space=Yes")
        #expect(!Self.trimSet.contains(0xFEFF), "U+FEFF is NOT in the set — it is content")
    }

    @Test("every one of the 26 scalars, alone, makes an ask empty (or control-character for the five ASCII ones)")
    func everyMemberIsRefused() throws {
        for value in Self.trimSet {
            let text = String(Unicode.Scalar(value)!)
            let expected: ThreadMessageError = Self.asciiControlMembers.contains(value)
                ? .controlCharacterInText(field: "ask.text")
                : .emptyText(field: "ask.text")
            #expect(throws: expected, "U+\(String(format: "%04X", value)) must be refused") {
                _ = try Ask(text: text)
            }
        }
    }

    @Test("the same 26 behave identically in a tell — the set belongs to the shared check, not to either body")
    func everyMemberIsRefusedInTell() throws {
        for value in Self.trimSet {
            let text = String(Unicode.Scalar(value)!)
            let expected: ThreadMessageError = Self.asciiControlMembers.contains(value)
                ? .controlCharacterInText(field: "tell.text")
                : .emptyText(field: "tell.text")
            #expect(throws: expected, "U+\(String(format: "%04X", value)) must be refused") {
                _ = try Tell(text: text)
            }
        }
    }

    /// THE EXHAUSTIVE HALF. Every scalar in `U+0000...U+10FFFF` outside
    /// the 26 must NOT make a text empty. This is what turns "the set is
    /// these 26" from a claim into a fact: a Foundation change, or a
    /// well-meant swap to a `White_Space` property lookup, is caught
    /// here naming the offending scalar.
    ///
    /// Scalars are tested through the real `Ask` initializer rather than
    /// against `CharacterSet` directly, so this pins the REFERENCE's
    /// behaviour and not Foundation's — the two are the same today only
    /// because `validateText` is written the way it is.
    ///
    /// Check 1 owns exactly the twelve bidi controls besides the ASCII
    /// controls; `bidiControlMembers` names them, and
    /// `everyBidiControlIsACheckOneRejection` asserts what they do, so this
    /// exclusion has an assertion behind it.
    @Test("no scalar outside the 26 is ever trimmed — all of U+0000...U+10FFFF, exhaustively")
    func nothingOutsideTheSetIsTrimmed() throws {
        let members = Set(Self.trimSet)
        var wronglyEmpty: [UInt32] = []
        for value in UInt32(0)...0x10FFFF where !(0xD800...0xDFFF).contains(value) {
            guard !members.contains(value), let scalar = Unicode.Scalar(value) else { continue }
            // Check 1 owns every ASCII control character and every bidi
            // control, so neither can reach the emptiness check and neither is
            // this test's business.
            if scalar.isASCII && (value < 0x20 || value == 0x7F) { continue }
            if Self.bidiControlMembers.contains(value) { continue }
            do {
                _ = try Ask(text: String(scalar))
            } catch ThreadMessageError.emptyText {
                wronglyEmpty.append(value)
            } catch {
                // .textTooLong / .expiresAtOutOfRange are unreachable for
                // a single-scalar text with no expiry; anything else is a
                // real surprise and is reported by the expectation below.
                wronglyEmpty.append(value)
            }
        }
        #expect(
            wronglyEmpty.isEmpty,
            "scalars outside the 26-member trim set were treated as empty: \(wronglyEmpty.map { String(format: "U+%04X", $0) })"
        )
    }

    /// The other half of the exclusion above: the twelve are skipped by
    /// the sweep because check 1 refuses them, so something has to say
    /// that check 1 does. `.controlCharacterInText`, not
    /// `.emptyText` — none of the twelve is in the 26-scalar trim set,
    /// so the reason cannot be reached by emptiness at all.
    @Test("each of the twelve bidi controls is refused by CHECK 1, alone, in an ask and a tell")
    func everyBidiControlIsACheckOneRejection() {
        for value in Self.bidiControlMembers.sorted() {
            let text = String(Unicode.Scalar(value)!)
            #expect(
                throws: ThreadMessageError.controlCharacterInText(field: "ask.text"),
                "U+\(String(format: "%04X", value)) must be a check-1 rejection"
            ) { _ = try Ask(text: text) }
            #expect(
                throws: ThreadMessageError.controlCharacterInText(field: "tell.text"),
                "U+\(String(format: "%04X", value)) must be a check-1 rejection"
            ) { _ = try Tell(text: text) }
        }
    }

    /// The two sets are DISJOINT, and that is load-bearing rather than
    /// incidental: `U+2028`/`U+2029` are in the trim set and are NOT bidi
    /// controls (`wire_encoding.json`'s
    /// `accept_title_line_separator_not_escaped` pins them accepted in a
    /// title), so check 1 never takes an input that belongs to the
    /// emptiness check.
    @Test("the twelve bidi controls and the 26 trim scalars do not overlap")
    func bidiSetAndTrimSetAreDisjoint() {
        #expect(Self.bidiControlMembers.intersection(Set(Self.trimSet)).isEmpty)
        #expect(Self.bidiControlMembers.count == 12)
        #expect(!Self.bidiControlMembers.contains(0x2028) && !Self.bidiControlMembers.contains(0x2029))
        #expect(!Self.bidiControlMembers.contains(0x200C) && !Self.bidiControlMembers.contains(0x200D))
    }

    @Test("U+FEFF is CONTENT, not emptiness — the case a JavaScript port fails by REFUSING valid text")
    func zeroWidthNoBreakSpaceIsContent() throws {
        // `String.prototype.trim()` strips U+FEFF; the reference does
        // not. This is the dangerous direction of the divergence: a port
        // built on `.trim()` reports `thread_text_empty` and DROPS a
        // message the reference accepts, rather than merely admitting one
        // it would have refused.
        let ask = try Ask(text: "\u{FEFF}")
        #expect(ask.text == "\u{FEFF}")
        let tell = try Tell(text: "\u{FEFF}")
        #expect(tell.text == "\u{FEFF}")
    }

    @Test("the trim is VALIDATION-ONLY — the untrimmed value is what is stored and signed")
    func trimDoesNotNormalizeTheValue() throws {
        // The obvious wrong fix for the U+200B divergence is to
        // normalize `text` to its trimmed form. That produces different
        // canonical bytes, and therefore a different signature, for the
        // identical logical input.
        let padded = "\u{200B} hi \u{200B}"
        let ask = try Ask(text: padded)
        #expect(ask.text == padded, "text must be stored exactly as it arrived, trim set and all")
        let json = try DaywardWireCoding.encoder().encode(ask)
        #expect(
            String(decoding: json, as: UTF8.self) == "{\"text\":\"\u{200B} hi \u{200B}\"}",
            "the wire form carries the UNTRIMMED value, as raw UTF-8"
        )
    }

    @Test("the near-misses are content: U+180E, U+200C, U+200D, U+2060, U+2800, U+3164 and U+FEFF")
    func visuallyBlankNearMissesAreAccepted() throws {
        // The set is a pinned finite list for interop, NOT an attempt to
        // enumerate everything that renders blank — that has no
        // principled closure, which is why U+FEFF and the rest are content.
        for value in [0x180E, 0x200C, 0x200D, 0x2060, 0x2800, 0x3164, 0xFEFF] as [UInt32] {
            let text = String(Unicode.Scalar(value)!)
            let ask = try Ask(text: text)
            #expect(ask.text == text, "U+\(String(format: "%04X", value)) must be accepted as content")
        }
    }
}
