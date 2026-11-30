// RelayPreflight.swift
// DaywardKit
//
// Client-side pre-flight validation for the Binding A relay's request shape
// rules, factored out as pure functions so every `MailboxTransport`
// implementation shares ONE copy of these checks (rather than each HTTP
// client reimplementing them slightly differently) and so this package's
// own tests can pin the boundaries with no network access at all. Mirrors
// the server's own rules exactly — see each function's doc for the specific
// server-side contract it checks against (captured in `RelayDTOs.swift`'s
// header).
//
// Deliberately hand-rolled character-by-character validation rather than
// `NSRegularExpression` / `String.range(of:options:.regularExpression)`
// — consistent with the rest of this package (see `FinalizeNonce`'s
// strict ASCII-hex nibble parser in `Lifecycle/MessageHeader.swift`, and
// `SealedEnvelope`'s control-character scan in `Identity/Envelope.swift`):
// a hand-rolled check has no ICU/locale-dependent surprises, and its
// exact accepted set is legible at the call site instead of hidden
// inside a regex engine.

import Foundation

/// Thrown by `RelayPreflight`'s validators when a value would be
/// rejected by the Binding A relay before a network call is even worth
/// making.
public enum RelayPreflightError: Error, Equatable, Sendable {
    /// `pairId` isn't exactly 64 lowercase ASCII hex characters.
    ///
    /// SECURITY: the associated `String` is a REDACTED PREVIEW of the
    /// rejected mailbox id — the first 8 characters followed by `"…"`, or
    /// `"(empty)"` for an empty string — NEVER the value in full. A mailbox
    /// id is a BEARER CAPABILITY (anyone holding it can read and write that
    /// mailbox), and `Error` values routinely flow into logs and crash
    /// reports. `validate(pairId:)` also only checks LENGTH/CHARSET, so an
    /// adversarial caller could otherwise have an unbounded string embedded
    /// in a thrown value.
    case badPairId(String)
    /// `messageId`'s UTF-8 byte length is outside `1...256`.
    ///
    /// SECURITY: the associated `String` is a REDACTED PREVIEW of the
    /// rejected `messageId` (`Self.redactedPreview`, the SAME helper
    /// `.badPairId` uses), never the value in full: `validate(messageId:)`
    /// checks LENGTH only, so an oversized or hostile value must not be
    /// copied into the error that reports it.
    case badMessageId(String)
    /// `body`'s UTF-8 byte length exceeds 65536.
    ///
    /// Carries only `byteCount` (an `Int`), never `body` itself.
    case bodyTooLarge(byteCount: Int)
}

/// Pure, network-free pre-flight checks mirroring the Binding A relay's
/// own server-side request validation.
///
/// Every `MailboxTransport` implementation SHOULD call these before
/// spending a round trip on a request the server will reject anyway.
/// Nothing in this package calls them automatically — there is no
/// implicit validation hidden inside DTO construction: `RelayAppendRequest
/// .init` deliberately stays a plain, unchecked struct so it can also
/// decode server RESPONSES (or test fixtures) this package didn't itself
/// produce, without this preflight layer standing in the way.
public enum RelayPreflight {
    /// Validates a `pairId` against the relay's own format:
    /// `^[a-f0-9]{64}$` — exactly 64 characters, each a lowercase ASCII
    /// hex digit. This is `PairID.derive`'s output shape (a
    /// SHA-256-sized hex digest). Uppercase hex, though a valid hex
    /// alphabet elsewhere in this package (`FinalizeNonce` reads
    /// case-insensitively), is rejected here because the server's own
    /// pattern is lowercase-only — a client that sent uppercase would
    /// round-trip into a `bad_request` from the relay, so this preflight
    /// matches the server exactly rather than being more lenient than
    /// it.
    ///
    /// The value checked here is a MAILBOX id. For an active pair's
    /// long-term mailbox that is `MailboxAddress.derive(...)`, not the
    /// bare `PairID.derive` value (Spec/TRANSPORT.md §13.11); for the
    /// one-scan deposit mailbox it is `OneScanMailbox.derive(capability:)`.
    /// All share this shape, which is why one check serves them all.
    ///
    /// - Throws: `RelayPreflightError.badPairId` if `pairId` isn't
    ///   exactly 64 lowercase ASCII hex characters — carrying a REDACTED
    ///   preview of `pairId`, never the value in full (see that case's
    ///   doc).
    public static func validate(pairId: String) throws {
        let scalars = Array(pairId.unicodeScalars)
        guard scalars.count == 64, scalars.allSatisfy(isLowercaseHexScalar) else {
            throw RelayPreflightError.badPairId(Self.redactedPreview(pairId))
        }
    }

    /// Validates a `messageId`'s length against the relay's own bound:
    /// 1...256 UTF-8 bytes.
    ///
    /// This checks LENGTH only. The relay's dedupe is first-writer-wins
    /// on `messageId`, so a guessable `messageId` is squattable by
    /// another party racing to write it first — `messageId` MUST also be
    /// unpredictable (a UUID) for that reason, but "unpredictable" isn't
    /// a structural property any pure function can check; generating one
    /// correctly is the caller's responsibility, not this validator's.
    ///
    /// - Throws: `RelayPreflightError.badMessageId` if `messageId`'s UTF-8
    ///   byte count isn't in `1...256` — carrying a REDACTED preview of
    ///   `messageId`, never the value in full (see that case's doc).
    public static func validate(messageId: String) throws {
        let byteCount = messageId.utf8.count
        guard (1...256).contains(byteCount) else {
            throw RelayPreflightError.badMessageId(Self.redactedPreview(messageId))
        }
    }

    /// Validates a `body`'s length against the relay's own PRIMARY
    /// bound: at most 65536 UTF-8 bytes.
    ///
    /// Deliberately does NOT also check the server's SECOND cap — the
    /// JSON-escaped wrapper (`{"messageId":"...","body":"..."}`) must
    /// stay ≤ 66560 bytes, which an escape-heavy `body` (lots of `"`,
    /// `\`, or control characters, each of which costs extra bytes once
    /// JSON-escaped) can blow even while `body` itself sits under 65536.
    /// Pre-computing the escaped size here would mean re-implementing
    /// (or re-running) JSON string escaping purely to check a bound the
    /// server enforces anyway — real double work, for a check that only
    /// ever bites pathological inputs. This package's actual payloads
    /// (compact-JSON / JWS-shaped strings — see `RelayDTOs.swift`'s
    /// header) use a small, mostly-unescaped character set (base64url +
    /// `.`) and are safe by construction; the 66560 wrapper cap is
    /// documented here, not enforced client-side.
    ///
    /// - Throws: `RelayPreflightError.bodyTooLarge` if `body`'s UTF-8
    ///   byte count exceeds 65536.
    public static func validate(body: String) throws {
        let byteCount = body.utf8.count
        guard byteCount <= 65536 else {
            throw RelayPreflightError.bodyTooLarge(byteCount: byteCount)
        }
    }

    private static func isLowercaseHexScalar(_ scalar: Unicode.Scalar) -> Bool {
        (scalar.value >= 0x30 && scalar.value <= 0x39) // '0'...'9'
            || (scalar.value >= 0x61 && scalar.value <= 0x66) // 'a'...'f'
    }

    /// Truncates an untrusted, possibly-sensitive,
    /// possibly-adversarially-long string to a short preview safe to embed
    /// in a thrown error's associated value — see
    /// `RelayPreflightError.badPairId`'s doc for why this exists. Used by
    /// BOTH `validate(pairId:)` and `validate(messageId:)`, so a rejected
    /// value is never copied verbatim into either error, regardless of
    /// which validator rejected it. Operates on `Character`s (grapheme
    /// clusters), so it never splits a multi-scalar grapheme even for
    /// non-hex/adversarial input, and is bounded regardless of the input's
    /// own length.
    private static func redactedPreview(_ value: String) -> String {
        let prefix = value.prefix(8)
        return prefix.isEmpty ? "(empty)" : "\(prefix)…"
    }
}
