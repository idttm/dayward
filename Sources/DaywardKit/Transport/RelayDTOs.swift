// RelayDTOs.swift
// DaywardKit
//
// Binding A relay wire DTOs: the HTTP/JSON shape spoken by a Dayward relay
// (`Spec/TRANSPORT.md` §13). This is a DIFFERENT wire protocol from the
// Dayward PROTOCOL wire (`Lifecycle/MessageHeader.swift`'s
// `DaywardWireCoding`): the relay is a transport-layer HTTP API, not part
// of the signed/encrypted message format. A relay `body` field typically
// CARRIES an opaque Dayward wire payload as an already-serialized `String`
// — this layer never looks inside it.
//
// RELAY WIRE CONTRACT. The `{pairId}` path segment is the MAILBOX id (the
// derived address, or a one-scan `mid`), never the bare pair id:
//   - camelCase JSON keys (NOT the Dayward protocol's snake_case).
//   - `POST /pair/{pairId}/messages`, body `{"messageId":"...","body":"..."}`
//     → HTTP 201 `{"seq":1,"duplicate":false}` on first write, or HTTP
//     200 `{"seq":1,"duplicate":true}` on an at-least-once retry of the
//     same `messageId` (dedupe is first-writer-wins on `messageId`).
//   - `GET /pair/{pairId}/messages?since=0&limit=N` →
//     `{"messages":[{"seq":1,"messageId":"...","body":"...",
//     "receivedAt":1785866728}],"latest":1}`. `since` is EXCLUSIVE.
//     `latest` is a high-water mark: it survives GC and MAY exceed the
//     last row actually stored — see `RelayCursor` for the pagination
//     rule this implies.
//   - Errors: `{"error":"<code>","message":"..."}` — see `RelayError`.
//   - Server-side request limits this package's own `RelayPreflight`
//     mirrors client-side: `pairId` matches `^[a-f0-9]{64}$`
//     (`PairID.derive`'s output shape); `body` ≤ 65536 UTF-8 bytes AND
//     its JSON-escaped wrapper ≤ 66560 bytes (an escape-heavy `body` can
//     hit the wrapper cap first — compact-JSON/JWS bodies, this
//     package's actual payload shape, are safe); `messageId` is
//     1...256 UTF-8 bytes and MUST be unpredictable (a UUID) — see
//     `RelayPreflight.validate(messageId:)`'s doc for why a guessable
//     one is squattable.
//
// WHY THIS FILE DOES NOT REUSE `DaywardWireCoding`:
// `DaywardWireCoding` (`Lifecycle/MessageHeader.swift`) is the
// Dayward PROTOCOL's own coding recipe — snake_case keys,
// `.sortedKeys` output (because a later signing/hashing layer needs
// deterministic bytes to sign over), and a strict-write/lenient-read
// ISO-8601 `Date` strategy. None of that is right here, and reusing it
// anyway would be a coupling bug waiting to happen, not just a style
// mismatch: (1) casing — the relay is camelCase because it is a
// completely separate HTTP API owned by a different service (Binding A,
// not this package's protocol layer), and bolting `.convertToSnakeCase`
// or hand-written `CodingKeys` onto it just to share one encoder would
// make the two protocols' key conventions look coupled when they are
// not; (2) dates — `receivedAt` on this wire is a raw Int64 Unix
// timestamp in seconds, never an ISO-8601 string, so
// `DaywardWireCoding.decoder()`'s ISO-8601 date strategy would be
// actively wrong the moment any relay field were typed `Date` — keeping
// `receivedAt: Int64` here (see `RelayStoredMessage`) sidesteps that
// question entirely rather than relying on the two coding recipes never
// being crossed by accident; (3) independent versioning — a future
// change to the Dayward protocol wire (a new field, a new date rule)
// must never silently change what the relay DTOs accept or produce, and
// vice versa; sharing one `JSONEncoder`/`JSONDecoder` factory would make
// that separation implicit instead of structural. `.sortedKeys` also
// buys nothing on the relay side: the relay doesn't hash or sign over
// these bytes, so byte-determinism is a test convenience at most, never
// a protocol requirement — `RelayWireCoding.encoder()` below still turns
// it on, but purely so this package's own encode tests get one
// deterministic string to assert against, not because the relay cares.

import Foundation

/// The coding recipe for the Binding A relay's own wire format —
/// independent of `DaywardWireCoding` (see this file's header for
/// why). Every relay DTO in this file encodes/decodes through these
/// helpers rather than an ad-hoc `JSONEncoder()`/`JSONDecoder()` call, so
/// the relay layer has exactly one place to change if the server's own
/// conventions ever do. Each call returns a fresh instance — nothing
/// here is shared mutable state.
public enum RelayWireCoding {
    /// A fresh `JSONEncoder` for relay DTOs. Uses Foundation's default
    /// (camelCase) key encoding — every relay DTO's Swift property names
    /// already match the server's camelCase field names 1:1, so no key
    /// strategy is needed. Key order is sorted only so this package's
    /// own tests get one deterministic string to assert against; the
    /// relay itself does not care about JSON key order.
    public static func encoder() -> JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return encoder
    }

    /// A fresh `JSONDecoder` for relay DTOs. Default (camelCase) key
    /// decoding, no date strategy configured — every timestamp on this
    /// wire (`receivedAt`) is a plain `Int64`, never a `Date`.
    ///
    /// Decode a relay RESPONSE with `decode(_:from:)` instead: this decoder
    /// refuses a whole page over one unpaired surrogate escape.
    public static func decoder() -> JSONDecoder {
        JSONDecoder()
    }

    /// The decode entry point for a relay response.
    ///
    /// An unpaired surrogate escape reads as U+FFFD. Anyone who can write to
    /// a mailbox can store a body holding one, and refusing the page would
    /// let that one row block every other row. The body is refused when it
    /// is itself decoded with `DaywardWireCoding.decode(_:from:)`.
    ///
    /// The integers `seq`, `receivedAt` and `latest` are read exactly
    /// (`PROTOCOL.md` §6.1 rule 10).
    ///
    /// Bytes that are not UTF-8 without a BOM, and an object that names a
    /// key twice, are refused as everywhere else (§6.1 rules 1 and 16).
    ///
    /// - Throws: `DecodingError` for a response that is not RFC 8259 JSON,
    ///   nests deeper than 128 levels, or does not match `type`;
    ///   `DaywardWireDecodingError` for bytes that are not UTF-8 or a
    ///   repeated key.
    public static func decode<T: Decodable>(_ type: T.Type, from data: Data) throws -> T {
        try DaywardWireCoding.rejectDuplicateKeys(in: data)
        let document = try WireJSONValidator.validated(
            data, integerMembers: ["seq", "receivedAt", "latest"], unpairedSurrogates: .replace
        )
        return try decoder().decode(type, from: document)
    }
}

// MARK: - Append (POST /pair/{pairId}/messages)

/// The POST request body for appending one message to a pair's mailbox.
///
/// RELAY WIRE CONTRACT: `{"messageId":"...","body":"..."}`. `messageId`
/// must be unpredictable (a UUID) — see `RelayPreflight.validate
/// (messageId:)`'s doc for why. `body` is an opaque, already-serialized
/// string from this layer's point of view (typically a Dayward wire
/// payload) — see `RelayPreflight.validate(body:)` for the size cap.
///
/// Deliberately an unchecked, plain `Codable` struct — validation lives
/// in `RelayPreflight`, not here, so this type stays usable for both
/// directions: constructing a request to send AND (rare, but harmless)
/// decoding one a test or a mock server might hand back.
public struct RelayAppendRequest: Codable, Sendable, Equatable {
    public let messageId: String
    public let body: String

    public init(messageId: String, body: String) {
        self.messageId = messageId
        self.body = body
    }
}

/// The response to a successful append — HTTP 201 on first write, HTTP
/// 200 on an at-least-once retry of an already-seen `messageId`.
/// `duplicate` tells the caller which happened either way; the HTTP
/// status code itself is transport metadata this DTO doesn't carry (see
/// `MailboxTransport.append`'s doc: a duplicate append is still a
/// success from the caller's point of view, never an error).
///
/// RELAY WIRE CONTRACT: `{"seq":1,"duplicate":false}`.
public struct RelayAppendResponse: Codable, Sendable, Equatable {
    public let seq: Int64
    public let duplicate: Bool

    public init(seq: Int64, duplicate: Bool) {
        self.seq = seq
        self.duplicate = duplicate
    }
}

// MARK: - List (GET /pair/{pairId}/messages)

/// One stored message as returned by the list endpoint.
///
/// RELAY WIRE CONTRACT: `{"seq":1,"messageId":"...","body":"...",
/// "receivedAt":1785866728}`. `receivedAt` is Unix seconds, stamped by
/// the relay on receipt — NOT the sender's `sentAt` (that, if this
/// message's `body` happens to be a Dayward wire payload at all,
/// lives inside the encrypted/opaque `body` string, invisible at this
/// layer).
public struct RelayStoredMessage: Codable, Sendable, Equatable {
    public let seq: Int64
    public let messageId: String
    public let body: String
    public let receivedAt: Int64

    public init(seq: Int64, messageId: String, body: String, receivedAt: Int64) {
        self.seq = seq
        self.messageId = messageId
        self.body = body
        self.receivedAt = receivedAt
    }
}

/// The response to a list request.
///
/// RELAY WIRE CONTRACT: `{"messages":[...],"latest":1}`. `latest` is a
/// HIGH-WATER MARK, not a target: never jump the cursor straight to it.
///
/// Advance to the MAXIMUM `seq` over the page (`TRANSPORT.md` §13.6);
/// `RelayCursor.next` does this. The relay is not trusted, and cursor
/// correctness must not depend on its ordering.
public struct RelayListResponse: Codable, Sendable, Equatable {
    public let messages: [RelayStoredMessage]
    public let latest: Int64

    public init(messages: [RelayStoredMessage], latest: Int64) {
        self.messages = messages
        self.latest = latest
    }
}

// MARK: - Error body

/// The JSON body the relay sends alongside a non-2xx status code.
///
/// RELAY WIRE CONTRACT: `{"error":"<code>","message":"..."}` — `message`
/// is optional, since the relay contract does not guarantee it. See `RelayError`
/// for the typed mapping from `error`'s code string to a Swift case.
public struct RelayErrorBody: Codable, Sendable, Equatable {
    public let error: String
    public let message: String?

    public init(error: String, message: String? = nil) {
        self.error = error
        self.message = message
    }
}
