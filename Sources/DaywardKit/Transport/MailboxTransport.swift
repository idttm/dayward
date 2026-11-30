// MailboxTransport.swift
// DaywardKit
//
// The Binding A transport SEAM. This protocol is the only thing the Dayward
// protocol layer (and this package's own tests) know about "how a message
// actually gets to the relay." A concrete implementation (an HTTP client)
// lives in the application, outside this package, on purpose.
//
// Dependencies are Foundation and the CryptoKit API (system CryptoKit on
// Apple platforms, apple/swift-crypto on Linux) — no `URLSession`, no
// networking of any kind, anywhere under `Sources/DaywardKit`. That is why
// this file stops at a `protocol`: the HTTP client sits one layer up, and a
// test can substitute a fake.

import Foundation

/// The seam between the Dayward protocol layer and however a message
/// actually reaches a pair's Binding A relay mailbox.
///
/// Conforming types live OUTSIDE this package (see this file's header).
/// Everything in `DaywardKit` itself — and this package's own test
/// suite — talks to a mailbox only through this protocol, never through
/// `URLSession` or any other concrete transport, so protocol-layer code
/// and tests never need real networking to run.
///
/// WHICH ID TO PASS. The `pairId:` argument of `append` and `list` is the
/// MAILBOX id, which is not always the pair's `pairId`
/// (Spec/TRANSPORT.md §13.11):
///   * an ACTIVE pair's long-term mailbox: `MailboxAddress.derive(
///     myAgreementKey:peerAgreementKey:pairId:)` — never the bare
///     `PairID.derive` value, which anyone who saw both DIDs can compute;
///   * the one-scan deposit mailbox during pairing:
///     `OneScanMailbox.derive(capability:)`, unchanged.
/// All of them have the same 64-lowercase-hex shape, so the relay and
/// `RelayPreflight.validate(pairId:)` treat them identically. The
/// envelope's own `pair_id` field is still the `pairId`.
public protocol MailboxTransport: Sendable {
    /// Appends one message to `pairId`'s mailbox.
    ///
    /// At-least-once delivery: if this call is retried after a prior
    /// attempt actually reached the server (e.g. the response was lost
    /// in transit even though the write landed), the relay's
    /// dedupe-by-`messageId` makes the retry succeed as
    /// `duplicate: true` rather than double-appending — see
    /// `RelayAppendResponse.duplicate`. Callers MUST reuse the same
    /// `messageId` across retries of the same logical send for this
    /// guarantee to hold; minting a fresh `messageId` per retry defeats
    /// it.
    ///
    /// - Parameters:
    ///   - pairId: the mailbox id — for an active pair's long-term
    ///     mailbox, `MailboxAddress.derive(...)`, not the bare `pairId`
    ///     (see this protocol's doc). Must satisfy
    ///     `RelayPreflight.validate(pairId:)`'s
    ///     rules. Implementations SHOULD preflight-validate before
    ///     spending a network round trip, but this protocol itself
    ///     doesn't enforce that.
    ///   - messageId: must satisfy `RelayPreflight.validate(messageId:)`
    ///     — 1...256 UTF-8 bytes, and unpredictable (a UUID), since the
    ///     relay's dedupe is first-writer-wins on this value.
    ///   - body: must satisfy `RelayPreflight.validate(body:)` — at most
    ///     65536 UTF-8 bytes.
    /// - Returns: the relay's response, including whether this was a
    ///   fresh write or a dedupe-matched retry.
    /// - Throws: `RelayError` for a decoded non-2xx server response
    ///   (built via `RelayError.from`), or an implementation-specific
    ///   error for a transport-level failure (no connection, an
    ///   undecodable 2xx body, etc).
    func append(pairId: String, messageId: String, body: String) async throws -> RelayAppendResponse

    /// Lists messages in `pairId`'s mailbox with `seq` strictly greater
    /// than `since` (an EXCLUSIVE cursor).
    ///
    /// - Parameters:
    ///   - pairId: same validation contract as `append`.
    ///   - since: exclusive cursor — pass `0` to read from the
    ///     beginning. Advance this across calls using `RelayCursor.next`
    ///     applied to the previous response; never by jumping straight
    ///     to a prior response's `latest` — see that type's doc for why.
    ///   - limit: page size; `nil` lets the implementation fall back to
    ///     the relay's own default (100). The relay's own max is 500 —
    ///     implementations SHOULD clamp a caller-supplied limit rather
    ///     than let an over-limit request round-trip into a
    ///     `bad_request`, but this protocol doesn't enforce that itself.
    /// - Returns: the page of messages plus the relay's current
    ///   high-water `latest` value.
    /// - Throws: `RelayError` or an implementation-specific transport
    ///   error, same posture as `append`.
    func list(pairId: String, since: Int64, limit: Int?) async throws -> RelayListResponse
}
