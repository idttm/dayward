// MessageHeader.swift
// DaywardKit
//
// Message envelope, shared wire-coding recipe, and the at-least-once
// delivery primitives (finalize nonce + dedupe key) every Dayward protocol
// message rides on top of. "contextId · messageId · causationId ·
// finalizeNonce (idempotency)".
//
// WIRE CONTRACT: JSON key names and formats defined in this file are part
// of the public Dayward wire format and are PINNED FOREVER once this
// ships. Do not rename keys, change casing, or change the date/hex
// formats. New fields must be additive and optional.

import Foundation

/// Shared JSON coding recipe for the Dayward wire format.
///
/// Every wire type in DaywardKit encodes/decodes through these helpers
/// rather than constructing its own `JSONEncoder`/`JSONDecoder`, so the
/// whole protocol shares one date format and one key-ordering policy.
/// Each call returns a fresh instance — nothing here is shared mutable
/// state — so these are safe to call from any isolation domain.
///
/// - Dates are **strict-write, lenient-read**:
///   - Encode is canonical: ISO-8601, UTC, whole seconds only, `Z` suffix
///     (e.g. `"2026-08-02T12:34:56Z"`) — no fractional seconds, no non-`Z`
///     offsets ever appear on the wire from this library. Computed by
///     `DaywardTimestampEncoding`; an instant outside years 0001-9999
///     throws. Canonicalization actually happens earlier, at
///     `DaywardMessageHeader.init` — see its `sentAt` doc — so the
///     in-memory value already sits on a whole-second boundary by the time
///     it reaches this encoder; the encoder's truncation is a backstop, not
///     the source of truth.
///   - Decode is deliberately a **superset** of what this library writes:
///     it accepts fractional seconds (`"...56.123Z"`) and non-`Z` numeric
///     zone offsets (`"...56+02:00"`), and rejects timezone-less strings
///     (`"...56"` with no offset at all, which fails to parse). This
///     leniency is intentional interop headroom for peers that emit a
///     stricter-superset ISO-8601 than this library's own writer — do not
///     "tighten" decode to match encode; that would reject wire bytes from
///     otherwise-conformant senders.
///   - The receive superset is ONE exact grammar, the same in all six
///     implementations (PROTOCOL.md §6.1 rule 7): fractional seconds of 1–9
///     digits and `±HH:MM` offsets are accepted; ranges are checked field
///     by field; impossible dates, a leap second, `+02`, `+0200`, a
///     lowercase `z` or `t` and any trailing byte are refused. See
///     `DaywardTimestampDecoding`.
/// - Binary fields are canonical standard base64 with padding in both
///   directions. See `DaywardBinaryDecoding`.
/// - Key order: `.sortedKeys`, so two encodings of the same value are
///   byte-identical. This isn't just test convenience: a later
///   signing/hashing layer over serialized messages needs deterministic
///   bytes to sign or hash over.
public enum DaywardWireCoding {
    /// A fresh `JSONEncoder` configured with the Dayward wire recipe.
    public static func encoder() -> JSONEncoder {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .custom(DaywardTimestampEncoding.encode(_:to:))
        encoder.outputFormatting = [.sortedKeys]
        return encoder
    }

    /// A fresh `JSONDecoder` configured with the Dayward wire recipe.
    public static func decoder() -> JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .custom(DaywardTimestampDecoding.decode(from:))
        decoder.dataDecodingStrategy = .custom(DaywardBinaryDecoding.decode(from:))
        return decoder
    }
}

/// The ONE receive form of a binary field (PROTOCOL.md §6.1 rule 8):
/// standard base64 with padding, canonical.
///
/// `Data(base64Encoded:)` ignores non-zero trailing bits, so `"AA=="` and
/// `"AB=="` both decode to one zero byte. The decoded bytes are encoded
/// again and compared, so each value has exactly one accepted spelling.
enum DaywardBinaryDecoding {
    /// The `.custom` data-decoding strategy `DaywardWireCoding.decoder()`
    /// installs.
    static func decode(from decoder: Decoder) throws -> Data {
        let container = try decoder.singleValueContainer()
        let text = try container.decode(String.self)
        guard let data = Data(base64Encoded: text),
              data.base64EncodedString().utf8.elementsEqual(text.utf8)
        else {
            // The value is peer-supplied and unbounded; it is never copied
            // into the error.
            throw DecodingError.dataCorrupted(
                DecodingError.Context(
                    codingPath: decoder.codingPath,
                    debugDescription: "not canonical standard base64 (PROTOCOL.md §6.1 rule 8)"
                )
            )
        }
        return data
    }
}

/// The ONE receive grammar for protocol timestamps (PROTOCOL.md §6.1
/// rule 7), implemented here exactly as every port implements it.
///
/// ```
/// YYYY-MM-DDTHH:MM:SS(.f{1,9})?(Z|[+-]HH:MM)
/// ```
///
/// ASCII digits only, the whole string anchored (nothing before, nothing
/// after, not even a newline), uppercase `T` and uppercase `Z` only.
/// Ranges: year 0001–9999, month 01–12, a day that exists in that month of
/// that (proleptic Gregorian) year, hour 00–23, minute 00–59, second 00–59
/// (no leap second: the specification never names one), offset hours
/// 00–23 and offset minutes 00–59, and the instant after applying the
/// offset inside `0001-01-01T00:00:00Z ... 9999-12-31T23:59:59Z`. The
/// fraction is validated and then dropped, never rounded (rule 6).
///
/// WHY THIS IS A PARSER AND NOT A GUARD IN FRONT OF FOUNDATION. Measured on
/// Apple platforms, the built-in `.iso8601` strategy alone accepted `+02`,
/// `+0200`, a lowercase `z`, hour 24 and 25, minute 61, second 60 and 61
/// (rolled forward) and a trailing newline, and refused fractions on some
/// OS versions but not others, so one signed message got different verdicts
/// on different clients. The value is computed with integer calendar
/// arithmetic from the validated fields, so no platform formatter decides
/// anything and Apple and Linux cannot differ.
///
/// WHY TIGHTENING IS SAFE FOR HONEST PEERS. Rule 5: a conformant writer —
/// this package's encoder on every released version included — emits only
/// `YYYY-MM-DDTHH:MM:SSZ` for a whole-second instant. Every form this
/// refuses that Foundation accepts is one no conformant writer produces.
/// Pinned by `Spec/vectors/timestamps.json`, which all six implementations
/// run.
enum DaywardTimestampDecoding {
    /// `0001-01-01T00:00:00Z`.
    static let earliestEpochSecond: Int64 = -62_135_596_800
    /// `9999-12-31T23:59:59Z`.
    static let latestEpochSecond: Int64 = 253_402_300_799
    /// `YYYY-MM-DDTHH:MM:SS` + `.` + nine digits + `+HH:MM`.
    static let maximumLength = 35

    /// The `.custom` date-decoding strategy `DaywardWireCoding
    /// .decoder()` installs.
    static func decode(from decoder: Decoder) throws -> Date {
        let container = try decoder.singleValueContainer()
        let text = try container.decode(String.self)
        guard let seconds = epochSeconds(text) else {
            // The value itself is peer-supplied and unbounded; it is never
            // copied into the error.
            throw DecodingError.dataCorrupted(
                DecodingError.Context(
                    codingPath: decoder.codingPath,
                    debugDescription: "not a protocol timestamp (PROTOCOL.md §6.1 rule 7)"
                )
            )
        }
        return Date(timeIntervalSince1970: TimeInterval(seconds))
    }

    /// The whole-second Unix time `text` names, or `nil` when `text` is
    /// outside the grammar above. Pure and platform-independent.
    static func epochSeconds(_ text: String) -> Int64? {
        // Copy at most one byte past the longest legal form: a hostile
        // megabyte-long "timestamp" costs 36 bytes on its way to refusal.
        let b = Array(text.utf8.prefix(maximumLength + 1))
        guard b.count >= 20, b.count <= maximumLength else { return nil }

        func isDigit(_ i: Int) -> Bool { b[i] >= 0x30 && b[i] <= 0x39 }
        func number(_ range: ClosedRange<Int>) -> Int? {
            var value = 0
            for i in range {
                guard isDigit(i) else { return nil }
                value = value * 10 + Int(b[i] - 0x30)
            }
            return value
        }

        guard b[4] == 0x2D, b[7] == 0x2D, b[10] == 0x54,   // '-' '-' 'T'
              b[13] == 0x3A, b[16] == 0x3A,                // ':' ':'
              let year = number(0...3), let month = number(5...6), let day = number(8...9),
              let hour = number(11...12), let minute = number(14...15), let second = number(17...18)
        else { return nil }

        var i = 19
        if b[i] == 0x2E {                                  // '.'
            var j = i + 1
            while j < b.count, isDigit(j) { j += 1 }
            let digits = j - i - 1
            guard digits >= 1, digits <= 9 else { return nil }
            i = j
        }
        guard i < b.count else { return nil }

        var offsetSeconds = 0
        if b[i] == 0x5A {                                  // 'Z'
            guard i + 1 == b.count else { return nil }
        } else if b[i] == 0x2B || b[i] == 0x2D {           // '+' '-'
            guard i + 6 == b.count, b[i + 3] == 0x3A,
                  let oh = number((i + 1)...(i + 2)), let om = number((i + 4)...(i + 5)),
                  oh <= 23, om <= 59
            else { return nil }
            offsetSeconds = (b[i] == 0x2B ? 1 : -1) * (oh * 3600 + om * 60)
        } else {
            return nil
        }

        guard (1...9999).contains(year), (1...12).contains(month),
              day >= 1, day <= daysInMonth(month: month, year: year),
              hour <= 23, minute <= 59, second <= 59
        else { return nil }

        let local = daysFromCivil(year: year, month: month, day: day) * 86_400
            + Int64(hour * 3600 + minute * 60 + second)
        let utc = local - Int64(offsetSeconds)
        guard utc >= earliestEpochSecond, utc <= latestEpochSecond else { return nil }
        return utc
    }

    /// Proleptic Gregorian, which is what ISO-8601 means by these
    /// digits. Written out rather than routed through `Calendar`
    /// because `Calendar` is locale- and timezone-shaped and this
    /// question is neither.
    static func daysInMonth(month: Int, year: Int) -> Int {
        switch month {
        case 1, 3, 5, 7, 8, 10, 12: return 31
        case 4, 6, 9, 11: return 30
        default:
            let isLeap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
            return isLeap ? 29 : 28
        }
    }

    /// Days from 1970-01-01 to the given proleptic Gregorian date
    /// (H. Hinnant's `days_from_civil`). `year` is 1...9999 here, so every
    /// intermediate value is non-negative.
    static func daysFromCivil(year: Int, month: Int, day: Int) -> Int64 {
        let y = Int64(month <= 2 ? year - 1 : year)
        let era = y / 400
        let yoe = y - era * 400
        let mp = Int64(month > 2 ? month - 3 : month + 9)
        let doy = (153 * mp + 2) / 5 + Int64(day) - 1
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy
        return era * 146_097 + doe - 719_468
    }
}

/// The ONE written form of a protocol timestamp (PROTOCOL.md §6.1 rules 5
/// and 6): `YYYY-MM-DDTHH:MM:SSZ`, floored to the whole second.
///
/// Integer proleptic Gregorian arithmetic, the inverse of
/// `DaywardTimestampDecoding.daysFromCivil`. Foundation's `.iso8601` strategy
/// switches to the Julian calendar before 1582-10-15 and writes years above
/// 9999, so it could re-encode a value this package accepts as a
/// different instant, or as text its own reader refuses.
enum DaywardTimestampEncoding {
    struct CivilTime: Equatable {
        let year: Int, month: Int, day: Int
        let hour: Int, minute: Int, second: Int
    }

    /// The `.custom` date-encoding strategy `DaywardWireCoding.encoder()`
    /// installs.
    ///
    /// - Throws: `EncodingError.invalidValue` for an instant outside
    ///   `0001-01-01T00:00:00Z ... 9999-12-31T23:59:59Z`. Its value is the
    ///   Unix time as a `Double`, never the `Date`: describing a non-finite
    ///   `Date` traps on Linux.
    static func encode(_ date: Date, to encoder: Encoder) throws {
        guard let text = string(date) else {
            throw EncodingError.invalidValue(
                date.timeIntervalSince1970,
                EncodingError.Context(
                    codingPath: encoder.codingPath,
                    debugDescription: "instant outside years 0001-9999 (PROTOCOL.md §6.1 rule 7)"
                )
            )
        }
        var container = encoder.singleValueContainer()
        try container.encode(text)
    }

    static func string(_ date: Date) -> String? {
        guard let c = civilTime(date) else { return nil }
        func padded(_ value: Int, _ width: Int) -> String {
            let digits = String(value)
            return String(repeating: "0", count: max(0, width - digits.count)) + digits
        }
        return padded(c.year, 4) + "-" + padded(c.month, 2) + "-" + padded(c.day, 2)
            + "T" + padded(c.hour, 2) + ":" + padded(c.minute, 2) + ":" + padded(c.second, 2) + "Z"
    }

    /// `date` floored to the whole second and split into UTC fields, or
    /// `nil` outside years 0001-9999 (or for a non-finite value).
    static func civilTime(_ date: Date) -> CivilTime? {
        let floored = date.timeIntervalSince1970.rounded(.down)
        guard floored.isFinite,
              floored >= Double(DaywardTimestampDecoding.earliestEpochSecond),
              floored <= Double(DaywardTimestampDecoding.latestEpochSecond)
        else { return nil }
        let epochSecond = Int64(floored)
        var secondOfDay = epochSecond % 86_400
        if secondOfDay < 0 { secondOfDay += 86_400 }
        let days = (epochSecond - secondOfDay) / 86_400

        // H. Hinnant's `civil_from_days`. The range check above keeps the
        // shifted day count positive, so every division truncates exactly.
        let z = days + 719_468
        let era = z / 146_097
        let doe = z - era * 146_097
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100)
        let mp = (5 * doy + 2) / 153
        let day = doy - (153 * mp + 2) / 5 + 1
        let month = mp < 10 ? mp + 3 : mp - 9
        let year = yoe + era * 400 + (month <= 2 ? 1 : 0)
        return CivilTime(
            year: Int(year), month: Int(month), day: Int(day),
            hour: Int(secondOfDay / 3600), minute: Int(secondOfDay % 3600 / 60), second: Int(secondOfDay % 60)
        )
    }
}

/// The envelope every Dayward protocol message carries.
///
/// `contextId` scopes a single negotiation thread end-to-end, `messageId`
/// identifies this specific message, and `causationId` (when present)
/// points back at the `messageId` this message responds to — enough to
/// reconstruct a causal chain without a central sequencer.
///
/// Transport is assumed to be at-least-once: the same message may arrive
/// more than once. `DaywardMessageHeader` does not itself deduplicate;
/// it only carries the identity a receiver needs to (see
/// `MessageDedupeKey`), and handlers keyed off it must be idempotent.
///
/// WIRE CONTRACT: encodes to snake_case JSON keys, PINNED FOREVER —
/// `protocol_version`, `context_id`, `message_id`, `causation_id`,
/// `sent_at`. `causationId` is omitted from the JSON entirely when `nil`
/// (never encoded as `null`), so readers that don't special-case `null`
/// still parse absent-causation messages correctly.
public struct DaywardMessageHeader: Codable, Sendable, Equatable {
    /// The Dayward wire-protocol version this message was produced
    /// under, e.g. `"0.1"`. This is a protocol version — bumped only
    /// when the wire format itself changes — not the package version.
    public let protocolVersion: String

    /// Identifies one negotiation thread. Every message belonging to the
    /// same logical exchange (a proposal and all its replies) shares one
    /// `contextId`.
    public let contextId: String

    /// Uniquely identifies this message within its sender's namespace.
    /// Combined with a pairwise identifier, this is the at-least-once
    /// dedupe key — see `MessageDedupeKey`.
    public let messageId: String

    /// The `messageId` of the message this one responds to, if any.
    /// `nil` for the message that opens a `contextId`.
    public let causationId: String?

    /// When the sender produced this message.
    ///
    /// Caller-injected on purpose: this library never calls `Date()`
    /// internally, so header construction stays deterministic and
    /// testable, and the value always reflects the sender's clock rather
    /// than whenever encoding happened to run.
    ///
    /// Subseconds are discarded at construction (rounded down to the
    /// whole second, so `sentAt` always equals its own floor) — the
    /// in-memory value always equals the wire value, so `Equatable`
    /// equality and wire-byte equality coincide. Without this, two
    /// `Date`s differing only in fractional seconds would compare
    /// unequal in memory (`Equatable`) while encoding to byte-identical
    /// wire JSON, which is exactly the kind of mismatch a future
    /// signing/hashing layer over the wire bytes cannot tolerate.
    ///
    /// This flooring also happens on the decode path (see `init(from:)`
    /// below), not just here: a `Date` held by any Dayward wire type
    /// is ALWAYS whole-second — floored at construction AND at decode —
    /// so a peer's fractional-second `sent_at` can't produce an
    /// in-memory value that silently diverges from what re-encoding it
    /// would produce.
    public let sentAt: Date

    public init(
        protocolVersion: String,
        contextId: String,
        messageId: String,
        causationId: String? = nil,
        sentAt: Date
    ) {
        self.protocolVersion = protocolVersion
        self.contextId = contextId
        self.messageId = messageId
        self.causationId = causationId
        self.sentAt = Date(timeIntervalSince1970: sentAt.timeIntervalSince1970.rounded(.down))
    }

    private enum CodingKeys: String, CodingKey {
        case protocolVersion = "protocol_version"
        case contextId = "context_id"
        case messageId = "message_id"
        case causationId = "causation_id"
        case sentAt = "sent_at"
    }

    /// Custom decode (rather than synthesized): routes through `init`, so
    /// a peer's fractional-second `sent_at` is floored to the whole
    /// second on the decode path exactly like the construction path
    /// above — see `sentAt`'s doc. `encode(to:)` stays synthesized;
    /// only the decode side needed this override.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            protocolVersion: try container.decode(String.self, forKey: .protocolVersion),
            contextId: try container.decode(String.self, forKey: .contextId),
            messageId: try container.decode(String.self, forKey: .messageId),
            causationId: try container.decodeIfPresent(String.self, forKey: .causationId),
            sentAt: try container.decode(Date.self, forKey: .sentAt)
        )
    }
}

/// Errors thrown while constructing or decoding a `FinalizeNonce`.
public enum FinalizeNonceError: Error, Equatable, Sendable {
    /// `init(bytes:)` was given a byte array whose count wasn't
    /// exactly `FinalizeNonce.byteCount`.
    case invalidLength(Int)

    /// A decoded wire string wasn't exactly `byteCount * 2` strict ASCII
    /// hex digits (`0-9`, `a-f`, `A-F` only — no sign characters, no
    /// non-ASCII digit forms, no separators).
    case invalidHexString(String)
}

/// A single-use 16-byte replay-protection value for the two-phase
/// `Finalize` commit ("`Finalize` double-guarded by `finalizeNonce` + fresh
/// free-busy recheck").
///
/// "Single-use" describes the value's *purpose*, not a guarantee this
/// type itself enforces — `FinalizeNonce` is an inert wire value with no
/// use-tracking state. Actually rejecting a reused nonce is the finalize
/// handler's job at L3/L4 (checking it against a per-context seen-set
/// before honoring a `Finalize`), not something checkable from the byte
/// value alone.
///
/// Encodes on the wire as a bare hex string, not a JSON object.
///
/// WIRE CONTRACT: exactly 32 ASCII hex digits (`0-9`, `a-f`, `A-F`).
/// Decode is case-insensitive (accepts either case, or a mix); encode
/// always emits lowercase. Any character outside that strict ASCII set
/// — including a leading sign (`"+f0102..."`, which `UInt8(_:radix:)`
/// would otherwise happily parse as a signed integer) and fullwidth
/// Unicode digit forms (which `Character.hexDigitValue` recognizes but
/// which are not ASCII) — is rejected.
public struct FinalizeNonce: Sendable, Equatable {
    /// The number of bytes a valid nonce must contain.
    public static let byteCount = 16

    private let storage: [UInt8]

    /// The raw bytes of this nonce.
    public var bytes: [UInt8] { storage }

    /// Lowercase hex representation, e.g. `"0f1e2d3c..."` (32 hex chars).
    public var hexString: String {
        storage.map { String(format: "%02x", $0) }.joined()
    }

    /// Creates a nonce from raw bytes.
    ///
    /// - Throws: `FinalizeNonceError.invalidLength` if `bytes.count` is
    ///   not exactly `FinalizeNonce.byteCount`.
    public init(bytes: [UInt8]) throws {
        guard bytes.count == FinalizeNonce.byteCount else {
            throw FinalizeNonceError.invalidLength(bytes.count)
        }
        storage = bytes
    }

    /// Creates a nonce by drawing `byteCount` bytes from the given
    /// generator.
    ///
    /// There is deliberately no default (no ambient
    /// `SystemRandomNumberGenerator`): a finalize nonce is a
    /// replay-protection value, so the caller should always be able to
    /// name exactly which randomness source produced it — an
    /// audited CSPRNG in production, a seeded generator in tests.
    public init(generator: inout some RandomNumberGenerator) {
        let bytes = (0..<FinalizeNonce.byteCount).map { _ in
            UInt8.random(in: 0...255, using: &generator)
        }
        // Force-try is safe: exactly `byteCount` bytes were just drawn.
        // swiftlint:disable:next force_try
        self = try! FinalizeNonce(bytes: bytes)
    }
}

extension FinalizeNonce: Codable {
    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let hex = try container.decode(String.self)
        guard let bytes = FinalizeNonce.bytes(fromHex: hex) else {
            throw FinalizeNonceError.invalidHexString(hex)
        }
        try self.init(bytes: bytes)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(hexString)
    }

    /// Strict ASCII-hex parse: every character must individually satisfy
    /// `isASCII && hexDigitValue != nil`.
    ///
    /// Deliberately NOT implemented as `UInt8(substring, radix: 16)` per
    /// byte pair — that overload accepts a leading sign character (e.g.
    /// `UInt8("+f", radix: 16) == 15`), which would let a string like
    /// `"+f0102...".padding(...)` decode as a valid nonce. Deliberately
    /// NOT implemented as bare `Character.hexDigitValue` either — that
    /// property also recognizes non-ASCII digit forms (e.g. fullwidth
    /// `"\u{FF46}"` also has `hexDigitValue == 15`), which are not valid
    /// wire hex. Both failure modes are covered by tests.
    private static func bytes(fromHex hex: String) -> [UInt8]? {
        guard hex.count == byteCount * 2 else { return nil }
        var result = [UInt8]()
        result.reserveCapacity(byteCount)
        var chars = hex.makeIterator()
        while let high = chars.next(), let low = chars.next() {
            guard let hi = nibbleValue(high), let lo = nibbleValue(low) else { return nil }
            result.append((hi << 4) | lo)
        }
        return result
    }

    private static func nibbleValue(_ character: Character) -> UInt8? {
        guard character.isASCII, let value = character.hexDigitValue else { return nil }
        return UInt8(value)
    }
}

/// The at-least-once delivery dedupe identity for a Dayward message.
///
/// Transport is at-least-once (mailbox relay, push-woken polling, retried
/// sends): the same message can arrive more than once. Receivers MUST
/// treat `(pairId, messageId)` as the dedupe identity — drop, without
/// reprocessing, any message whose `MessageDedupeKey` has already been
/// handled for that pair — before running any side effect derived from
/// the message. `messageId` alone is not sufficient: it is only
/// guaranteed unique within its sender's namespace, and two different
/// pairs are two different namespaces.
///
/// `pairId` intentionally stays an opaque `String` here rather than a
/// concrete identity type: L1 identity/transport (`Identity/
/// PairIdentity.swift`, `Identity/Envelope.swift`) exists in this package,
/// but `pairId` staying opaque at L2 is a deliberate design choice, not a
/// placeholder for a missing Dedupe only needs *some* stable
/// per-relationship identifier, never the pairwise identity's internal
/// shape (its signing/agreement keypairs, its `did:key` form).
/// `SealedEnvelope.pairId` (`Identity/Envelope.swift`) is the same opaque
/// `String`, for the same reason.
///
/// This type only carries the identity — it is a plain `Hashable` value,
/// not a set or a store. Actually enforcing "drop duplicates" (e.g. a
/// per-pair seen-set with eviction) is the receive pipeline's
/// responsibility, not something this type does or tracks itself.
public struct MessageDedupeKey: Hashable, Sendable {
    /// The pairwise relationship this message belongs to.
    public let pairId: String

    /// The message's own identity — see `DaywardMessageHeader.messageId`.
    public let messageId: String

    public init(pairId: String, messageId: String) {
        self.pairId = pairId
        self.messageId = messageId
    }

    /// Byte-exact (§6.1 rule 15): `String`'s own `==` treats canonically
    /// equivalent spellings as equal, so two different wire ids would
    /// collapse into one key and the second message would be dropped.
    public static func == (lhs: MessageDedupeKey, rhs: MessageDedupeKey) -> Bool {
        WireIdentifier.equal(lhs.pairId, rhs.pairId) && WireIdentifier.equal(lhs.messageId, rhs.messageId)
    }

    public func hash(into hasher: inout Hasher) {
        hasher.combine(Array(pairId.utf8))
        hasher.combine(Array(messageId.utf8))
    }

    /// Convenience for the common case of deriving the key straight from
    /// a header plus the pair it arrived on.
    public init(pairId: String, header: DaywardMessageHeader) {
        self.init(pairId: pairId, messageId: header.messageId)
    }
}
