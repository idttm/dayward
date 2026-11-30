// RelayError.swift
// DaywardKit
//
// The typed Swift error surface for a non-2xx Binding A relay response.
// Deliberately built as a pure FACTORY over already-decoded inputs
// (`statusCode`, an optional already-decoded `RelayErrorBody`, an optional
// already-parsed `Retry-After` header value) rather than something that
// itself performs HTTP or JSON decoding — see `MailboxTransport`'s doc for
// why: this package has no `URLSession`, so nothing here can read an
// `HTTPURLResponse` or a raw `Data` body directly. The application's HTTP
// client is responsible for: reading the status code, attempting to decode
// the response body as `RelayErrorBody` (passing `nil` if that decode
// fails), parsing an integer `Retry-After` header if present, and calling
// `RelayError.from(statusCode:body:retryAfterSeconds:)` with those three
// pure values.

import Foundation

/// A typed Binding A relay error, mapped from the server's `error` code
/// string (see `RelayErrorBody`).
///
/// RELAY WIRE CONTRACT — the NINE error codes (`TRANSPORT.md` §13.4).
/// `bad_message_id` and `bad_cursor` are their own stable codes, not
/// `bad_request` variants:
///   - `not_found` (404), `method_not_allowed` (405), `bad_request` (400,
///     generic malformed-request), `bad_message_id` (400, specifically an
///     invalid `messageId` — e.g. empty), `bad_cursor` (400, specifically
///     an invalid `since` cursor), `body_too_large` (413), `mailbox_full`
///     (507 — **TERMINAL**: there is no drain operation — no acknowledge
///     endpoint, no delete endpoint; only the 30-day retention timer ever
///     removes a row. Surface it to a human; never retry silently. See
///     `TRANSPORT.md` §13.7.), `rate_limited` (429, always paired with an
///     integer-seconds `Retry-After` header — see `.rateLimited`'s doc for
///     the fallback when a caller didn't see one), `internal_error` (500).
///
/// `.undecodable(statusCode:)` is the fallback for anything that isn't one
/// of the nine above: either the response body didn't decode as
/// `RelayErrorBody` at all (caller passes `body: nil`), or it decoded but
/// named an `error` code this build doesn't recognize — a forward-compat
/// posture mirroring `MessageBodyError.unknownBodyType`'s stance on an
/// unrecognized Dayward `body_type` — EXCEPT in BOTH cases when `statusCode
/// == 429`: see `.from`'s doc for the nil-body special case and the
/// unrecognized-code special case, which together mean a 429 ALWAYS
/// produces `.rateLimited`, regardless of whether its body decoded or what
/// `error` code it named.
public enum RelayError: Error, Equatable, Sendable {
    case notFound(message: String?)
    case methodNotAllowed(message: String?)
    case badRequest(message: String?)
    /// A specifically invalid `messageId` (e.g. empty, or over the
    /// 256-byte cap) — kept distinct from `.badRequest` because the
    /// server treats `bad_message_id` as its own stable wire code, not a
    /// `bad_request` alias (see this type's doc).
    case badMessageId(message: String?)
    /// A specifically invalid `since` cursor — kept distinct from
    /// `.badRequest` for the same reason as `.badMessageId`.
    case badCursor(message: String?)
    case bodyTooLarge(message: String?)
    case mailboxFull(message: String?)
    /// `retryAfterSeconds` is always present here even when the actual
    /// HTTP response's `Retry-After` header was missing —
    /// `from(statusCode:body:retryAfterSeconds:)` fills in
    /// `defaultRetryAfterSeconds` in that case, the same default the
    /// relay itself uses server-side, so a caller never has to
    /// special-case "no header" separately from "a 60-second header."
    /// This also holds when the 429's body itself failed to decode —
    /// see `from`'s doc for that special case.
    case rateLimited(retryAfterSeconds: Int, message: String?)
    case internalError(message: String?)
    case undecodable(statusCode: Int)

    /// The relay's own fallback `Retry-After` value, used when a 429
    /// response's header is missing or unparseable — see `.rateLimited`.
    public static let defaultRetryAfterSeconds = 60

    /// Builds a typed `RelayError` from the three pure facts an HTTP
    /// client observes about a non-2xx response: the status code, the
    /// response body already decoded as `RelayErrorBody` (or `nil` if
    /// that decode failed), and an already-parsed `Retry-After` header
    /// value in seconds (or `nil` if the header was absent or
    /// unparseable).
    ///
    /// `statusCode` is not itself consulted to pick the case — the
    /// server's `error` code string is the source of truth, and
    /// `statusCode` only feeds `.undecodable` when there is no usable
    /// code string to map. (A mismatch between `error` and the HTTP
    /// status — e.g. `"not_found"` riding a 500 — would be a server bug
    /// this factory doesn't try to paper over; it trusts the code
    /// string.)
    ///
    /// SPECIAL CASE — a nil `body` on a 429: a rate-limit response's
    /// `Retry-After` header is the actionable signal (how long to back
    /// off), and it is delivered as an HTTP header, entirely independent
    /// of whether the JSON body happened to decode. If the body decode
    /// failed but the caller DID manage to parse a `Retry-After` value
    /// (or the server's own 429s are simply expected here), collapsing
    /// this to `.undecodable` would silently throw away a
    /// `retryAfterSeconds` the caller already has in hand — so a nil
    /// body on a 429 still produces `.rateLimited`, using the same
    /// `defaultRetryAfterSeconds` fallback as the decoded-body path when
    /// `retryAfterSeconds` is also nil. Every OTHER status code with a
    /// nil body still falls through to `.undecodable` below.
    ///
    /// SECOND SPECIAL CASE — a DECODED `body` on a 429 whose `error` code
    /// ISN'T `"rate_limited"` (either unrecognized entirely, or one of the
    /// other eight codes riding an unexpected status): the `default:`
    /// branch below normally falls to `.undecodable`, but for statusCode ==
    /// 429 specifically it returns `.rateLimited` instead, for the
    /// identical reason as the nil-body special case above — `Retry-After`
    /// is a header-level signal, independent of `error`'s string value, and
    /// a caller's backoff logic needs it on ANY 429, not only the one shape
    /// this build happens to recognize. A relay pairs only
    /// `"error":"rate_limited"` with a 429, but an intermediary in front of
    /// it may emit a differently-shaped one. Every status code OTHER than
    /// 429 with an unrecognized `error` code falls through to
    /// `.undecodable`.
    public static func from(statusCode: Int, body: RelayErrorBody?, retryAfterSeconds: Int?) -> RelayError {
        guard let body else {
            if statusCode == 429 {
                return .rateLimited(retryAfterSeconds: retryAfterSeconds ?? defaultRetryAfterSeconds, message: nil)
            }
            return .undecodable(statusCode: statusCode)
        }
        switch body.error {
        case "not_found":
            return .notFound(message: body.message)
        case "method_not_allowed":
            return .methodNotAllowed(message: body.message)
        case "bad_request":
            return .badRequest(message: body.message)
        case "bad_message_id":
            return .badMessageId(message: body.message)
        case "bad_cursor":
            return .badCursor(message: body.message)
        case "body_too_large":
            return .bodyTooLarge(message: body.message)
        case "mailbox_full":
            return .mailboxFull(message: body.message)
        case "rate_limited":
            return .rateLimited(
                retryAfterSeconds: retryAfterSeconds ?? defaultRetryAfterSeconds,
                message: body.message
            )
        case "internal_error":
            return .internalError(message: body.message)
        default:
            // Fail-safe — see this method's doc: an unrecognized `error` code
            // on a 429 still preserves the backoff signal rather than
            // discarding it via `.undecodable`.
            if statusCode == 429 {
                return .rateLimited(
                    retryAfterSeconds: retryAfterSeconds ?? defaultRetryAfterSeconds,
                    message: body.message
                )
            }
            return .undecodable(statusCode: statusCode)
        }
    }
}
