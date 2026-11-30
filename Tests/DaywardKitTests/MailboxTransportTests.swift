// MailboxTransportTests.swift
// DaywardKitTests
//
// Swift Testing suite for the Binding A transport seam: the relay DTOs
// (`RelayAppendRequest`/`RelayAppendResponse`/`RelayStoredMessage`/
// `RelayListResponse`/`RelayErrorBody`), `RelayError.from`,
// `RelayPreflight`'s boundary validation, and `RelayCursor.next`'s
// pagination semantics. Mirrors `LifecycleWireTests.swift`'s golden-JSON
// idiom (byte-for-byte string literals, no live network) and
// `IdentityTests.swift`'s do/catch pattern for asserting an exact error
// case with associated values.
//
// The decode fixtures below are EXACT JSON strings in the Binding A relay
// format — see `RelayDTOs.swift`'s header for the contract these pin.

import Foundation
import Testing
@testable import DaywardKit

// MARK: - RelayDTOs: decode relay JSON

@Suite("RelayDTOs — decode/encode against Binding A JSON")
struct RelayDTOsTests {
    @Test("decodes the live 201 append response (fresh write, duplicate:false)")
    func decodesFreshAppendResponse() throws {
        let json = Data(#"{"seq":1,"duplicate":false}"#.utf8)
        let decoded = try RelayWireCoding.decode(RelayAppendResponse.self, from: json)
        #expect(decoded == RelayAppendResponse(seq: 1, duplicate: false))
    }

    @Test("decodes the live 200 append response (at-least-once retry, duplicate:true)")
    func decodesDuplicateAppendResponse() throws {
        let json = Data(#"{"seq":1,"duplicate":true}"#.utf8)
        let decoded = try RelayWireCoding.decode(RelayAppendResponse.self, from: json)
        #expect(decoded == RelayAppendResponse(seq: 1, duplicate: true))
    }

    @Test("decodes the live list response byte-for-byte into RelayListResponse/RelayStoredMessage")
    func decodesLiveListResponse() throws {
        let json = Data(
            #"{"messages":[{"seq":1,"messageId":"smoke-1","body":"hello-relay","receivedAt":1785866728}],"latest":1}"#
                .utf8
        )
        let decoded = try RelayWireCoding.decode(RelayListResponse.self, from: json)
        #expect(decoded.latest == 1)
        #expect(decoded.messages.count == 1)
        let message = try #require(decoded.messages.first)
        #expect(message.seq == 1)
        #expect(message.messageId == "smoke-1")
        #expect(message.body == "hello-relay")
        #expect(message.receivedAt == 1_785_866_728)
    }

    @Test("decodes an empty list response (caught up)")
    func decodesEmptyListResponse() throws {
        let json = Data(#"{"messages":[],"latest":0}"#.utf8)
        let decoded = try RelayWireCoding.decode(RelayListResponse.self, from: json)
        #expect(decoded.messages.isEmpty)
        #expect(decoded.latest == 0)
    }

    @Test("encodes RelayAppendRequest to the exact relay-shape camelCase JSON")
    func encodesAppendRequestGoldenJSON() throws {
        let request = RelayAppendRequest(messageId: "smoke-1", body: "hello-relay")
        let data = try RelayWireCoding.encoder().encode(request)
        let encoded = String(decoding: data, as: UTF8.self)
        // .sortedKeys: "body" < "messageId" alphabetically.
        #expect(encoded == #"{"body":"hello-relay","messageId":"smoke-1"}"#)
    }

    @Test("decodes a RelayErrorBody with a message present")
    func decodesErrorBodyWithMessage() throws {
        let json = Data(#"{"error":"not_found","message":"pair not found"}"#.utf8)
        let decoded = try RelayWireCoding.decode(RelayErrorBody.self, from: json)
        #expect(decoded.error == "not_found")
        #expect(decoded.message == "pair not found")
    }

    @Test("decodes a RelayErrorBody with no message field to message == nil")
    func decodesErrorBodyWithoutMessage() throws {
        let json = Data(#"{"error":"not_found"}"#.utf8)
        let decoded = try RelayWireCoding.decode(RelayErrorBody.self, from: json)
        #expect(decoded.error == "not_found")
        #expect(decoded.message == nil)
    }

    // MARK: - Negative decode: the Dayward protocol's snake_case must NOT decode here

    /// Regression guard for the two-wire-protocol split this file's
    /// header documents: `RelayStoredMessage` decodes camelCase
    /// (`messageId`), never the Dayward protocol wire's snake_case
    /// (`message_id`). If this ever silently started succeeding, it
    /// would mean the two coding recipes had been accidentally crossed.
    @Test("a payload using the Dayward protocol's snake_case message_id key FAILS to decode as RelayStoredMessage")
    func snakeCaseMessageIdKeyFailsToDecode() {
        let json = Data(
            #"{"seq":1,"message_id":"smoke-1","body":"hello-relay","receivedAt":1785866728}"#.utf8
        )
        #expect(throws: (any Error).self) {
            _ = try RelayWireCoding.decode(RelayStoredMessage.self, from: json)
        }
    }
}

// MARK: - One malformed row does not block a page

@Suite("RelayWireCoding.decode — a row cannot block its page")
struct RelayPageDecodingTests {
    private func page(body: String) -> Data {
        Data("""
        {"messages":[{"seq":1,"messageId":"a","body":"\(body)","receivedAt":1},\
        {"seq":2,"messageId":"b","body":"ok","receivedAt":2}],"latest":2}
        """.utf8)
    }

    @Test("a relay response that is not UTF-8 is refused")
    func relayResponseMustBeUTF8() {
        var data = Data(#"{"messages":[],"latest":1,"x":""#.utf8)
        data.append(0xFF)
        data.append(contentsOf: Data(#""}"#.utf8))
        #expect(throws: DaywardWireDecodingError.notUTF8) {
            try RelayWireCoding.decode(RelayListResponse.self, from: data)
        }
    }

    @Test("a relay response that repeats a member is refused")
    func relayResponseMustNotRepeatAMember() {
        let data = Data(#"{"messages":[],"latest":1,"latest":900}"#.utf8)
        #expect(throws: DaywardWireDecodingError.duplicateKey("latest")) {
            try RelayWireCoding.decode(RelayListResponse.self, from: data)
        }
    }

    @Test("an unpaired surrogate reads as U+FFFD and the next row is delivered", arguments: [
        (#"\ud800"#, "\u{FFFD}"),
        (#"\udc00x"#, "\u{FFFD}x"),
        (#"\uD800\n"#, "\u{FFFD}\n"),
        (#"\ud800\ud800\udc00"#, "\u{FFFD}\u{10000}"),
        (#"\udc00\ud800"#, "\u{FFFD}\u{FFFD}"),
        (#"\ud800\u0041"#, "\u{FFFD}A"),
        (#"\\ud800"#, #"\ud800"#),
        (#"\\\ud800"#, "\\\u{FFFD}"),
        (#"\ud83d\ude00"#, "\u{1F600}")
    ])
    func unpairedSurrogate(body: String, expected: String) throws {
        let decoded = try RelayWireCoding.decode(RelayListResponse.self, from: page(body: body))
        #expect(decoded.messages.map(\.seq) == [1, 2])
        #expect(decoded.messages.first.map { Array($0.body.utf8) } == Array(expected.utf8))
        #expect(decoded.messages.last?.body == "ok")
        #expect(RelayCursor.next(after: decoded, current: 0) == .advance(2))
    }

    @Test("a row whose body is a message with a lone surrogate is refused as that row only")
    func rowIsRefusedWhenDecoded() throws {
        let decoded = try RelayWireCoding.decode(
            RelayListResponse.self, from: page(body: #"{\"jws\":\"\\ud800\"}"#)
        )
        #expect(decoded.messages.map(\.seq) == [1, 2])
        let body = try #require(decoded.messages.first?.body)
        #expect(throws: DecodingError.self) {
            _ = try DaywardWireCoding.decode(SignedConnectRequest.self, from: Data(body.utf8))
        }
    }

    @Test("an error body and an append response are read the same way")
    func otherResponses() throws {
        let error = try RelayWireCoding.decode(
            RelayErrorBody.self, from: Data(#"{"error":"not_found","message":"\ud800"}"#.utf8)
        )
        #expect(error == RelayErrorBody(error: "not_found", message: "\u{FFFD}"))
        let append = try RelayWireCoding.decode(
            RelayAppendResponse.self, from: Data(#"{"seq":7.0,"duplicate":false,"\udfff":0}"#.utf8)
        )
        #expect(append == RelayAppendResponse(seq: 7, duplicate: false))
    }

    @Test("a seq that is not exactly an integer, or a malformed page, is refused", arguments: [
        #"{"messages":[],"latest":1.00000000000000000001}"#,
        #"{"messages":[{"seq":0.99999999999999999999,"messageId":"a","body":"","receivedAt":1}],"latest":1}"#,
        #"{"messages":[{"seq":1,"messageId":"a","body":"","receivedAt":1.5}],"latest":1}"#,
        #"{"messages":[],"latest":1,}"#,
        #"{"messages":[],"latest":1"#
    ])
    func refused(json: String) {
        #expect(throws: DecodingError.self) {
            _ = try RelayWireCoding.decode(RelayListResponse.self, from: Data(json.utf8))
        }
    }
}

// MARK: - RelayError.from: server error code mapping

@Suite("RelayError.from — server error code mapping")
struct RelayErrorFromTests {
    @Test("not_found (404) maps to .notFound")
    func mapsNotFound() {
        let error = RelayError.from(
            statusCode: 404, body: RelayErrorBody(error: "not_found", message: "pair not found"), retryAfterSeconds: nil
        )
        #expect(error == .notFound(message: "pair not found"))
    }

    @Test("method_not_allowed (405) maps to .methodNotAllowed")
    func mapsMethodNotAllowed() {
        let error = RelayError.from(
            statusCode: 405, body: RelayErrorBody(error: "method_not_allowed", message: "use POST"), retryAfterSeconds: nil
        )
        #expect(error == .methodNotAllowed(message: "use POST"))
    }

    @Test("bad_request (400) maps to .badRequest")
    func mapsBadRequest() {
        let error = RelayError.from(
            statusCode: 400, body: RelayErrorBody(error: "bad_request", message: "invalid pairId"), retryAfterSeconds: nil
        )
        #expect(error == .badRequest(message: "invalid pairId"))
    }

    /// A relay emits `bad_message_id` (not a collapsed `bad_request`) for
    /// an invalid `messageId`. This is captured JSON for an empty-messageId
    /// append.
    @Test("bad_message_id (400) maps to .badMessageId, not .badRequest")
    func mapsBadMessageId() throws {
        let json = Data(#"{"error":"bad_message_id","message":"messageId must be non-empty"}"#.utf8)
        let body = try RelayWireCoding.decode(RelayErrorBody.self, from: json)
        let error = RelayError.from(statusCode: 400, body: body, retryAfterSeconds: nil)
        #expect(error == .badMessageId(message: "messageId must be non-empty"))
    }

    @Test("bad_cursor (400) maps to .badCursor, not .badRequest")
    func mapsBadCursor() {
        let error = RelayError.from(
            statusCode: 400, body: RelayErrorBody(error: "bad_cursor", message: "since must be a non-negative integer"),
            retryAfterSeconds: nil
        )
        #expect(error == .badCursor(message: "since must be a non-negative integer"))
    }

    @Test("body_too_large (413) maps to .bodyTooLarge")
    func mapsBodyTooLarge() {
        let error = RelayError.from(
            statusCode: 413, body: RelayErrorBody(error: "body_too_large", message: "body exceeds limit"), retryAfterSeconds: nil
        )
        #expect(error == .bodyTooLarge(message: "body exceeds limit"))
    }

    @Test("mailbox_full (507) maps to .mailboxFull")
    func mapsMailboxFull() {
        let error = RelayError.from(
            statusCode: 507, body: RelayErrorBody(error: "mailbox_full", message: "mailbox full"), retryAfterSeconds: nil
        )
        #expect(error == .mailboxFull(message: "mailbox full"))
    }

    @Test("internal_error (500) maps to .internalError")
    func mapsInternalError() {
        let error = RelayError.from(
            statusCode: 500, body: RelayErrorBody(error: "internal_error", message: "unexpected"), retryAfterSeconds: nil
        )
        #expect(error == .internalError(message: "unexpected"))
    }

    @Test("rate_limited (429) with a parsed Retry-After header uses that exact value")
    func mapsRateLimitedWithRetryAfter() {
        let error = RelayError.from(
            statusCode: 429, body: RelayErrorBody(error: "rate_limited", message: "slow down"), retryAfterSeconds: 30
        )
        #expect(error == .rateLimited(retryAfterSeconds: 30, message: "slow down"))
    }

    @Test("rate_limited (429) with a missing Retry-After header falls back to the server's own 60s default")
    func mapsRateLimitedWithoutRetryAfterFallsBackTo60() {
        let error = RelayError.from(
            statusCode: 429, body: RelayErrorBody(error: "rate_limited", message: "slow down"), retryAfterSeconds: nil
        )
        #expect(error == .rateLimited(retryAfterSeconds: RelayError.defaultRetryAfterSeconds, message: "slow down"))
        #expect(RelayError.defaultRetryAfterSeconds == 60)
    }

    @Test("a nil body (undecodable response) maps to .undecodable(statusCode:)")
    func mapsNilBodyToUndecodable() {
        let error = RelayError.from(statusCode: 500, body: nil, retryAfterSeconds: nil)
        #expect(error == .undecodable(statusCode: 500))
    }

    // MARK: - A 429 with an undecodable body must not discard a parsed Retry-After

    @Test("a nil body on a 429 WITH a parsed Retry-After still maps to .rateLimited, not .undecodable")
    func mapsNilBody429WithRetryAfterToRateLimited() {
        let error = RelayError.from(statusCode: 429, body: nil, retryAfterSeconds: 12)
        #expect(error == .rateLimited(retryAfterSeconds: 12, message: nil))
    }

    @Test("a nil body on a 429 with NO Retry-After still maps to .rateLimited, falling back to the 60s default")
    func mapsNilBody429WithoutRetryAfterFallsBackTo60() {
        let error = RelayError.from(statusCode: 429, body: nil, retryAfterSeconds: nil)
        #expect(error == .rateLimited(retryAfterSeconds: RelayError.defaultRetryAfterSeconds, message: nil))
    }

    @Test("a nil body on any OTHER status code (not 429) still maps to .undecodable")
    func mapsNilBodyNon429StillUndecodable() {
        let error = RelayError.from(statusCode: 502, body: nil, retryAfterSeconds: nil)
        #expect(error == .undecodable(statusCode: 502))
    }

    @Test("an unrecognized error code string maps to .undecodable(statusCode:) (forward-compat)")
    func mapsUnrecognizedCodeToUndecodable() {
        let error = RelayError.from(
            statusCode: 418, body: RelayErrorBody(error: "im_a_teapot", message: "??"), retryAfterSeconds: nil
        )
        #expect(error == .undecodable(statusCode: 418))
    }

    // MARK: - a 429 never loses its Retry-After signal, decodable body or not

    /// The fail-safe: a 429 whose body DID decode,
    /// but named an `error` code this build has never heard of (an
    /// intermediary — e.g. an edge rate limiter in front of the relay —
    /// producing a differently-shaped 429 than the relay itself does) must
    /// preserve `retryAfterSeconds`, not discard it via `.undecodable`.
    @Test("429 with an UNRECOGNIZED error code still maps to .rateLimited, preserving Retry-After and the message")
    func mapsUnrecognizedCode429StillRateLimited() {
        let error = RelayError.from(
            statusCode: 429,
            body: RelayErrorBody(error: "edge_throttled", message: "too many requests"),
            retryAfterSeconds: 45
        )
        #expect(error == .rateLimited(retryAfterSeconds: 45, message: "too many requests"))
    }

    @Test("429 with an UNRECOGNIZED error code and NO Retry-After header still falls back to the 60s default")
    func mapsUnrecognizedCode429WithoutRetryAfterFallsBackTo60() {
        let error = RelayError.from(
            statusCode: 429,
            body: RelayErrorBody(error: "edge_throttled", message: "too many requests"),
            retryAfterSeconds: nil
        )
        #expect(error == .rateLimited(retryAfterSeconds: RelayError.defaultRetryAfterSeconds, message: "too many requests"))
    }

    /// SCOPE GUARD, the other direction from the test above: the fail-safe
    /// lives ONLY in the `default:` branch (an UNRECOGNIZED code) — it must
    /// not overreach into a code that already has its own `switch` case.
    /// One of the eight OTHER recognized codes (`"not_found"`) riding a 429
    /// instead of its documented 404 still maps to `.notFound`: `.from`
    /// trusts `body.error` over `statusCode` for anything it recognizes —
    /// this type's own header documents that stance ("a
    /// mismatch between `error` and the HTTP status ... is a server bug
    /// this factory doesn't try to paper over; it trusts the code string").
    @Test("429 carrying a KNOWN code (\"not_found\") still maps to .notFound — the fail-safe only touches UNRECOGNIZED codes")
    func mapsKnownCode429StillTrustsTheCode() {
        let error = RelayError.from(
            statusCode: 429,
            body: RelayErrorBody(error: "not_found", message: "unexpected shape"),
            retryAfterSeconds: 12
        )
        #expect(error == .notFound(message: "unexpected shape"))
    }

    /// Scope guard: the fail-safe is 429-SPECIFIC. The exact same
    /// unrecognized-code body on a DIFFERENT status code must still fall
    /// through to `.undecodable` — `mapsUnrecognizedCodeToUndecodable`
    /// above already pins this at 418; this test pins it again at 500 to
    /// make the "429 only" scope explicit rather than incidental.
    @Test("an unrecognized error code on a NON-429 status (500) maps to .undecodable — the Retry-After fail-safe is scoped to 429")
    func mapsUnrecognizedCodeNon429StillUndecodable() {
        let error = RelayError.from(
            statusCode: 500,
            body: RelayErrorBody(error: "edge_throttled", message: "too many requests"),
            retryAfterSeconds: 45
        )
        #expect(error == .undecodable(statusCode: 500))
    }
}

// MARK: - RelayPreflight: boundary validation

@Suite("RelayPreflight.validate(pairId:) — ^[a-f0-9]{64}$ boundary")
struct RelayPreflightPairIdTests {
    @Test("exactly 64 lowercase hex characters is accepted")
    func acceptsExactly64LowercaseHex() throws {
        let pairId = String(repeating: "a", count: 64)
        try RelayPreflight.validate(pairId: pairId)
    }

    @Test("63 characters is rejected")
    func rejects63Characters() {
        let pairId = String(repeating: "a", count: 63)
        do {
            try RelayPreflight.validate(pairId: pairId)
            Issue.record("expected RelayPreflightError.badPairId but validate succeeded")
        } catch let error as RelayPreflightError {
            // The thrown value is a REDACTED preview (first 8
            // chars + "…"), never the full pairId — every fixture here
            // starts with 8+ "a"s, so the preview is always "aaaaaaaa…".
            #expect(error == .badPairId("aaaaaaaa…"))
        } catch {
            Issue.record("expected RelayPreflightError, got \(error)")
        }
    }

    @Test("65 characters is rejected")
    func rejects65Characters() {
        let pairId = String(repeating: "a", count: 65)
        do {
            try RelayPreflight.validate(pairId: pairId)
            Issue.record("expected RelayPreflightError.badPairId but validate succeeded")
        } catch let error as RelayPreflightError {
            // The thrown value is a REDACTED preview (first 8
            // chars + "…"), never the full pairId — every fixture here
            // starts with 8+ "a"s, so the preview is always "aaaaaaaa…".
            #expect(error == .badPairId("aaaaaaaa…"))
        } catch {
            Issue.record("expected RelayPreflightError, got \(error)")
        }
    }

    @Test("uppercase hex (correct length) is rejected — server pattern is lowercase-only")
    func rejectsUppercaseHex() {
        let pairId = String(repeating: "a", count: 63) + "F"
        do {
            try RelayPreflight.validate(pairId: pairId)
            Issue.record("expected RelayPreflightError.badPairId but validate succeeded")
        } catch let error as RelayPreflightError {
            // The thrown value is a REDACTED preview (first 8
            // chars + "…"), never the full pairId — every fixture here
            // starts with 8+ "a"s, so the preview is always "aaaaaaaa…".
            #expect(error == .badPairId("aaaaaaaa…"))
        } catch {
            Issue.record("expected RelayPreflightError, got \(error)")
        }
    }

    @Test("a non-hex character (correct length) is rejected")
    func rejectsNonHexCharacter() {
        let pairId = String(repeating: "a", count: 63) + "g"
        // Redacted preview, not the full pairId — see the
        // note at the `catch`-based assertions above in this suite.
        #expect(throws: RelayPreflightError.badPairId("aaaaaaaa…")) {
            try RelayPreflight.validate(pairId: pairId)
        }
    }

    @Test("empty string is rejected")
    func rejectsEmptyString() {
        // Empty input redacts to "(empty)", not "".
        #expect(throws: RelayPreflightError.badPairId("(empty)")) {
            try RelayPreflight.validate(pairId: "")
        }
    }

    /// Locks the scalar-value-range check (`0x30...0x39` / `0x61...0x66`)
    /// against a fullwidth Unicode hex-digit look-alike — mirrors
    /// `FinalizeNonce`'s "fullwidth digits" regression case
    /// (`Lifecycle/MessageHeader.swift`). `"\u{FF46}"` is FULLWIDTH LATIN
    /// SMALL LETTER F: `Character.hexDigitValue` recognizes it as `15`,
    /// but it is not an ASCII scalar in `0x61...0x66`, so it must be
    /// rejected even though the string is otherwise the correct length.
    @Test("a fullwidth Unicode hex-digit look-alike (correct length) is rejected")
    func rejectsFullwidthHexLookAlike() {
        let pairId = String(repeating: "a", count: 63) + "\u{FF46}"
        #expect(pairId.unicodeScalars.count == 64) // one scalar, not decomposed — length check alone can't catch this.
        // Redacted preview, not the full pairId — see the
        // note at the `catch`-based assertions above in this suite.
        #expect(throws: RelayPreflightError.badPairId("aaaaaaaa…")) {
            try RelayPreflight.validate(pairId: pairId)
        }
    }
}

@Suite("RelayPreflight.validate(messageId:) — 1...256 UTF-8 bytes")
struct RelayPreflightMessageIdTests {
    @Test("exactly 256 bytes is accepted")
    func accepts256Bytes() throws {
        let messageId = String(repeating: "m", count: 256)
        try RelayPreflight.validate(messageId: messageId)
    }

    @Test("257 bytes is rejected — REDACTED preview, not the full messageId")
    func rejects257Bytes() {
        let messageId = String(repeating: "m", count: 257)
        // `badMessageId` carries a REDACTED
        // preview (first 8 chars + "…"), mirroring `.badPairId` — never
        // the full, oversized, attacker-controlled `messageId`.
        #expect(throws: RelayPreflightError.badMessageId("mmmmmmmm…")) {
            try RelayPreflight.validate(messageId: messageId)
        }
    }

    @Test("exactly 1 byte is accepted (lower boundary)")
    func acceptsOneByte() throws {
        try RelayPreflight.validate(messageId: "m")
    }

    @Test("empty string is rejected — redacts to \"(empty)\"")
    func rejectsEmptyString() {
        #expect(throws: RelayPreflightError.badMessageId("(empty)")) {
            try RelayPreflight.validate(messageId: "")
        }
    }

    // MARK: - badMessageId never embeds the rejected value in full

    /// A near-cap-length hostile
    /// `messageId` (well past the 256-byte cap, chosen to be much larger
    /// than the 8-character preview) must produce a SHORT preview, not an
    /// error carrying the whole adversarial string.
    @Test("a very long (10,000-byte) hostile messageId is redacted to an 8-character preview, not embedded whole")
    func badMessageIdNeverEmbedsAnOversizedValueInFull() {
        let hostileMessageId = String(repeating: "x", count: 10_000)
        do {
            try RelayPreflight.validate(messageId: hostileMessageId)
            Issue.record("expected RelayPreflightError.badMessageId but validate succeeded")
        } catch let error as RelayPreflightError {
            #expect(error == .badMessageId("xxxxxxxx…"))
            if case .badMessageId(let preview) = error {
                #expect(preview.count < hostileMessageId.count)
                #expect(preview != hostileMessageId)
            }
        } catch {
            Issue.record("expected RelayPreflightError, got \(error)")
        }
    }

    /// `.bodyTooLarge` carries only `byteCount: Int`, never `body` itself;
    /// this pins that, so a future refactor that accidentally added a
    /// `body` payload to that case would be caught here.
    @Test("bodyTooLarge never carries the body value — only byteCount")
    func bodyTooLargeCarriesOnlyByteCountNeverTheValue() {
        let hostileBody = String(repeating: "y", count: 100_000)
        #expect(throws: RelayPreflightError.bodyTooLarge(byteCount: 100_000)) {
            try RelayPreflight.validate(body: hostileBody)
        }
    }

    // MARK: Multibyte boundary — mirrors `RelayPreflightBodyTests`' pattern:
    // proves `validate(messageId:)` counts UTF-8 BYTES, not Characters,
    // at the 256-byte cap.

    @Test("64 four-byte scalars (exactly 256 UTF-8 bytes) is accepted at the multibyte boundary")
    func acceptsMultibyteMessageIdAtExactBoundary() throws {
        let messageId = String(repeating: "\u{1D11E}", count: 64)
        #expect(messageId.utf8.count == 256)
        #expect(messageId.count == 64) // Character count is 4x smaller than the byte count.
        try RelayPreflight.validate(messageId: messageId)
    }

    @Test("64 four-byte scalars plus one ASCII byte (257 UTF-8 bytes) is rejected despite a small Character count")
    func rejectsMultibyteMessageIdOneByteOverBoundary() {
        let messageId = String(repeating: "\u{1D11E}", count: 64) + "a"
        #expect(messageId.utf8.count == 257)
        #expect(messageId.count == 65) // Far under 256 — a Character-count check would wrongly accept this.
        // Redacted preview (first 8 Characters —
        // all "𝄞" here, "a" is the 65th and last) + "…", never the full
        // 257-byte messageId.
        let expectedPreview = String(repeating: "\u{1D11E}", count: 8) + "…"
        #expect(throws: RelayPreflightError.badMessageId(expectedPreview)) {
            try RelayPreflight.validate(messageId: messageId)
        }
    }
}

@Suite("RelayPreflight.validate(body:) — ≤65536 UTF-8 bytes")
struct RelayPreflightBodyTests {
    @Test("exactly 65536 bytes is accepted")
    func accepts65536Bytes() throws {
        let body = String(repeating: "b", count: 65536)
        try RelayPreflight.validate(body: body)
    }

    @Test("65537 bytes is rejected")
    func rejects65537Bytes() {
        let body = String(repeating: "b", count: 65537)
        #expect(throws: RelayPreflightError.bodyTooLarge(byteCount: 65537)) {
            try RelayPreflight.validate(body: body)
        }
    }

    @Test("empty body is accepted (no documented lower bound)")
    func acceptsEmptyBody() throws {
        try RelayPreflight.validate(body: "")
    }

    // MARK: Multibyte boundary — proves the check counts UTF-8 BYTES, not
    // Characters. A 4-byte-per-scalar character (U+1D11E MUSICAL SYMBOL
    // G CLEF, "𝄞") makes byte count and Character count diverge sharply:
    // an implementation that mistakenly validated `.count` instead of
    // `.utf8.count` would wrongly ACCEPT a body whose true byte length is
    // far over the cap, because its Character count looks small.

    @Test("16384 four-byte scalars (exactly 65536 UTF-8 bytes) is accepted at the multibyte boundary")
    func acceptsMultibyteBodyAtExactBoundary() throws {
        let body = String(repeating: "\u{1D11E}", count: 16384)
        #expect(body.utf8.count == 65536)
        #expect(body.count == 16384) // Character count is ~4x smaller than the byte count.
        try RelayPreflight.validate(body: body)
    }

    @Test("16384 four-byte scalars plus one ASCII byte (65537 UTF-8 bytes) is rejected despite a small Character count")
    func rejectsMultibyteBodyOneByteOverBoundary() {
        let body = String(repeating: "\u{1D11E}", count: 16384) + "a"
        #expect(body.utf8.count == 65537)
        #expect(body.count == 16385) // Far under 65536 — a Character-count check would wrongly accept this.
        #expect(throws: RelayPreflightError.bodyTooLarge(byteCount: 65537)) {
            try RelayPreflight.validate(body: body)
        }
    }
}

// MARK: - RelayCursor.next: pagination semantics

@Suite("RelayCursor.next — never jump the cursor to latest")
struct RelayCursorTests {
    private func message(seq: Int64) -> RelayStoredMessage {
        RelayStoredMessage(seq: seq, messageId: "msg-\(seq)", body: "body-\(seq)", receivedAt: 1_785_866_728)
    }

    @Test("a full page (all available rows returned) advances to the last returned seq")
    func fullPageAdvancesToLastSeq() {
        let page = RelayListResponse(messages: [message(seq: 1), message(seq: 2), message(seq: 3)], latest: 3)
        #expect(RelayCursor.next(after: page, current: 0) == .advance(3))
    }

    @Test("an empty page (already caught up) reports caughtUp")
    func emptyPageReturnsNil() {
        let page = RelayListResponse(messages: [], latest: 0)
        #expect(RelayCursor.next(after: page, current: 0) == .caughtUp)
    }

    @Test("an empty page with latest > current (GC'd past the cursor) still reports caughtUp, never latest")
    func emptyPageWithLatestAheadOfCurrentReturnsNil() {
        // Documented GC semantics: an empty page means nothing surviving
        // at or after `current` exists to read, even though `latest`
        // shows the mailbox has moved past `current` — the caller must
        // NOT fast-forward its cursor to `latest`.
        let page = RelayListResponse(messages: [], latest: 5)
        #expect(RelayCursor.next(after: page, current: 2) == .caughtUp)
    }

    @Test("a partial page (limit truncated it) advances to the last RETURNED seq, not latest")
    func partialPageAdvancesToLastReturnedSeqNotLatest() {
        // Server has 5 rows total (latest: 5), but this page (limit: 2)
        // only returned the first two.
        let page = RelayListResponse(messages: [message(seq: 1), message(seq: 2)], latest: 5)
        let next = RelayCursor.next(after: page, current: 0)
        #expect(next == .advance(2))
        #expect(next != .advance(page.latest))
    }

    /// A page with a GAP in its sequence (some `seq` values never written,
    /// or GC'd out from between surviving rows) still resolves to its
    /// highest `seq`.
    @Test("a page with a gap in seq (1, 3, 7) advances to 7 — the last returned seq, gap notwithstanding")
    func gapPageAdvancesToLastReturnedSeq() {
        let page = RelayListResponse(messages: [message(seq: 1), message(seq: 3), message(seq: 7)], latest: 7)
        #expect(RelayCursor.next(after: page, current: 0) == .advance(7))
    }

    /// `TRANSPORT.md` §13.6: the next cursor is the MAXIMUM `seq` over the
    /// page, never the last array element. Every other page in these suites
    /// is ASCENDING, where the two coincide; this one is DESCENDING so they
    /// diverge: the max over `{5, 3}` is 5, the last element is 3.
    @Test("a descending page advances to the maximum seq, not the last element (§13.6)")
    func descendingPageAdvancesToMaximum() {
        let page = RelayListResponse(messages: [message(seq: 5), message(seq: 3)], latest: 5)
        #expect(RelayCursor.next(after: page, current: 0) == .advance(5))
    }
}

// MARK: - RelayCursor: the bound

/// Without a bound each of these pages returns a plain advance to the
/// fabricated value, and a monotonic cursor store then makes it permanent.
@Suite("RelayCursor — a relay-chosen seq cannot permanently kill a mailbox")
struct RelayCursorBoundTests {
    private func message(seq: Int64) -> RelayStoredMessage {
        RelayStoredMessage(seq: seq, messageId: "msg-\(seq)", body: "body-\(seq)", receivedAt: 1_785_866_728)
    }

    /// One message carrying `seq: Int64.max` would otherwise end that
    /// mailbox forever.
    @Test("Int64.max is refused — the largest value a seq can carry")
    func int64MaxIsRefused() {
        let page = RelayListResponse(messages: [message(seq: .max)], latest: .max)
        #expect(
            RelayCursor.next(after: page, current: 0)
                == .unreconcilable(.seqOutOfRange(seq: .max))
        )
    }

    @Test("the range check is the wire format's own: 2^53 − 1 passes the range test, one more does not")
    func interoperableSeqBoundary() {
        let atCeiling = RelayCursor.maximumInteroperableSeq
        // At the ceiling it clears rule 1 and rule 2 and is caught by rule
        // 3 instead — which is the honest answer: a seq that size is not a
        // wire-format violation, it is an impossible jump.
        let inRange = RelayListResponse(messages: [message(seq: atCeiling)], latest: atCeiling)
        #expect(
            RelayCursor.next(after: inRange, current: 0)
                == .unreconcilable(
                    .advanceTooLarge(seq: atCeiling, cursor: 0, limit: RelayCursor.maximumCursorAdvance)
                )
        )

        let overCeiling = RelayListResponse(messages: [message(seq: atCeiling + 1)], latest: .max)
        #expect(
            RelayCursor.next(after: overCeiling, current: 0)
                == .unreconcilable(.seqOutOfRange(seq: atCeiling + 1))
        )
    }

    @Test("a seq above the page's own latest is the relay contradicting itself in one response")
    func seqAboveLatestIsRefused() {
        let page = RelayListResponse(messages: [message(seq: 1), message(seq: 9)], latest: 5)
        #expect(
            RelayCursor.next(after: page, current: 0)
                == .unreconcilable(.seqAboveLatest(seq: 9, latest: 5))
        )
    }

    /// The consistent lie: `latest` and `seq` agree, every value is inside
    /// the wire-format range, and the mailbox still dies. This is the case
    /// `maximumCursorAdvance` exists for, and the one a `latest`-only check
    /// cannot see.
    @Test("a self-consistent but impossible jump is refused by the derived ceiling")
    func consistentButImpossibleJumpIsRefused() {
        let far = RelayCursor.maximumCursorAdvance + 1
        let page = RelayListResponse(messages: [message(seq: far)], latest: far)
        #expect(
            RelayCursor.next(after: page, current: 0)
                == .unreconcilable(
                    .advanceTooLarge(seq: far, cursor: 0, limit: RelayCursor.maximumCursorAdvance)
                )
        )
    }

    @Test("the ceiling is measured from the current cursor, not from zero")
    func ceilingIsRelativeToCurrentCursor() {
        let seq = RelayCursor.maximumCursorAdvance + 500
        let page = RelayListResponse(messages: [message(seq: seq)], latest: seq)
        // From a cursor of 0 this is over the limit; from a cursor of 500
        // it is exactly at it, and allowed.
        #expect(
            RelayCursor.next(after: page, current: 0)
                == .unreconcilable(
                    .advanceTooLarge(seq: seq, cursor: 0, limit: RelayCursor.maximumCursorAdvance)
                )
        )
        #expect(RelayCursor.next(after: page, current: 500) == .advance(seq))
    }

    /// The poison need not be the last element — the guard scans the whole
    /// page, so it is independent of the logged last-vs-max deviation.
    @Test("a poisoned seq buried mid-page is caught even though .last is sane")
    func poisonMidPageIsCaught() {
        let page = RelayListResponse(
            messages: [message(seq: 1), message(seq: .max), message(seq: 3)], latest: .max
        )
        #expect(
            RelayCursor.next(after: page, current: 0)
                == .unreconcilable(.seqOutOfRange(seq: .max))
        )
    }

    @Test("seq 0 and a negative seq are both outside the relay's AUTOINCREMENT counter")
    func nonPositiveSeqIsRefused() {
        let zero = RelayListResponse(messages: [message(seq: 0)], latest: 5)
        #expect(RelayCursor.next(after: zero, current: 0) == .unreconcilable(.seqOutOfRange(seq: 0)))

        let negative = RelayListResponse(messages: [message(seq: -1)], latest: 5)
        #expect(RelayCursor.next(after: negative, current: 0) == .unreconcilable(.seqOutOfRange(seq: -1)))
    }

    /// The guard does not apply to the empty page, for the reasons §13.6
    /// gives.
    @Test("an empty page is caughtUp even when latest is absurd — nothing advances, so nothing is refused")
    func emptyPageWithAbsurdLatestIsStillCaughtUp() {
        let page = RelayListResponse(messages: [], latest: .max)
        #expect(RelayCursor.next(after: page, current: 7) == .caughtUp)
    }

    @Test("an ordinary busy page well inside every bound is untouched by the guard")
    func ordinaryPageStillAdvances() {
        let page = RelayListResponse(
            messages: [message(seq: 4_101), message(seq: 4_103), message(seq: 4_107)], latest: 4_400
        )
        #expect(RelayCursor.next(after: page, current: 4_100) == .advance(4_107))
    }

    /// A lower cursor is not a contradiction: it re-reads, which the
    /// seen-set deduplicates, and a caller that stores its cursor
    /// monotonically ignores it.
    @Test("a seq at or below the current cursor is allowed through, not refused")
    func seqBelowTheCursorIsNotAContradiction() {
        let page = RelayListResponse(messages: [message(seq: 2)], latest: 9)
        #expect(RelayCursor.next(after: page, current: 5) == .advance(2))
    }
}
