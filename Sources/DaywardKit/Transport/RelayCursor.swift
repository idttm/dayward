// RelayCursor.swift
// DaywardKit
//
// The pagination rule for reading a Binding A relay mailbox, as a pure
// helper so "how do I advance my cursor" has exactly ONE implementation
// shared by every `MailboxTransport` consumer, instead of each call site
// reinventing it (and risking the naive-but-wrong "just jump to `latest`"
// version — see this type's doc).

import Foundation

/// What a caller should do with its stored cursor after reading one page.
public enum RelayCursorAdvance: Equatable, Sendable {
    /// The page was empty: caught up with respect to surviving rows. Stop
    /// paging for now; do not touch the cursor.
    case caughtUp

    /// Advance the stored cursor to this value.
    case advance(Int64)

    /// **The page contradicts itself, or the relay's own documented
    /// limits. DO NOT ADVANCE THE CURSOR.**
    ///
    /// The required caller behaviour is exactly that and no more. In
    /// particular the page's messages are **not** thereby suspect: every
    /// message body carries its own signature, its own AEAD tag and its own
    /// `pairId` binding, none of which involve `seq` at all. `seq` is
    /// unauthenticated relay bookkeeping, so a caller SHOULD still open and
    /// deliver the bodies it can verify and SHOULD surface this
    /// contradiction — refusing authenticated mail because unauthenticated
    /// metadata was malformed loses real messages to fix nothing.
    case unreconcilable(RelayCursorContradiction)
}

/// Why a page's `seq` values could not be reconciled.
///
/// **The harm being prevented.** Cursor advancement is monotonic and there
/// is no reset. Without a bound, a single message carrying `seq: Int64.max`
/// would pin that mailbox's cursor to `Int64.max` permanently — every later
/// `list(since:)` would return an empty page — and the relay supplies
/// `seq`.
///
/// A hostile relay can already refuse to deliver, so this is not new
/// denial. What it adds is that **the denial survives the relay being
/// fixed**, which is precisely the "advancement is monotonic, that loss is
/// unrecoverable" harm `TRANSPORT.md` §13.6 names. A merely buggy relay
/// reaches the same terminal state with no malice at all.
///
/// **Why `latest` cannot be the only check.** `latest` is supplied by the
/// same party as `seq`, so "clamp to `latest`" is the same lie one step
/// removed. It is still worth checking — a relay that contradicts *itself*
/// is caught for free — but the ceiling below is what a relay cannot talk
/// its way past.
public enum RelayCursorContradiction: Equatable, Sendable {
    /// A `seq` was not a plausible mailbox counter value: at or below zero
    /// (the relay's counter is `AUTOINCREMENT`-style and starts at 1 —
    /// `TRANSPORT.md` §13.3), or above
    /// `RelayCursor.maximumInteroperableSeq`.
    case seqOutOfRange(seq: Int64)

    /// A `seq` exceeded the page's own `latest`. `latest` is a high-water
    /// mark — it may sit *ahead* of the highest returned `seq` (§13.6 names
    /// two normal reasons) but it can never sit *behind* one, so a page
    /// where it does is the relay contradicting itself in one response.
    case seqAboveLatest(seq: Int64, latest: Int64)

    /// A `seq` would move the cursor further in one page than any honest
    /// mailbox can move it — see `RelayCursor.maximumCursorAdvance` for the
    /// derivation.
    case advanceTooLarge(seq: Int64, cursor: Int64, limit: Int64)
}

/// Computes the next `since` cursor to use for a follow-up
/// `MailboxTransport.list` call, from the `RelayListResponse` just
/// received.
///
/// THE RULE, and why it is not "jump to `latest`": `RelayListResponse
/// .latest` is a HIGH-WATER MARK, not a target — it can exceed the
/// highest `seq` actually returned in `page.messages` in two entirely
/// normal (non-error) situations: (1) `limit` truncated the page; (2) old
/// rows were garbage-collected past this cursor (messages a reader never
/// picked up expire after 30 days). In EITHER case, setting
/// `since = latest` would silently skip messages between the old cursor
/// and `latest`.
///
/// A page whose `seq` values cannot be reconciled — with the wire format's
/// own integer range, with the page's own `latest`, or with how far any
/// honest mailbox can move in one page — advances the cursor **not at
/// all**. See `RelayCursorContradiction`.
///
///   - Non-empty page → the MAXIMUM `seq` in it. The value may still be
///     well short of `latest` when `limit` truncated the page: call `list`
///     again with the new cursor before treating the mailbox as drained.
///   - Empty page → `.caughtUp`, meaning "caught up with respect to
///     surviving rows", also when `page.latest > current`. A caller that
///     wants to detect "I may have lost messages to GC" compares
///     `page.latest` to its own cursor itself.
public enum RelayCursor {
    /// The largest `seq` this client will accept from a relay.
    ///
    /// **Not an arbitrary large number.** `TRANSPORT.md` §13.3 already
    /// states the interoperability floor this is the other half of: every
    /// value on the relay API SHOULD stay inside the IEEE-754 double
    /// safe-integer range, `|n| ≤ 2^53 − 1`, "since the relay's own
    /// implementation is JavaScript/TypeScript and any client built in a
    /// language whose JSON layer round-trips numbers through a double will
    /// silently corrupt a larger value." A `seq` above this bound could not
    /// have been assigned by a conformant relay and could not survive a
    /// round trip through one, so refusing it costs no honest traffic.
    public static let maximumInteroperableSeq: Int64 = 9_007_199_254_740_991 // 2^53 − 1

    /// The furthest one page may move the cursor.
    ///
    /// **Derived from the relay's own documented limits, not guessed.**
    /// `TRANSPORT.md` §13.5: a mailbox holds **1000 rows**, and a row is
    /// removed **only** by the 30-day retention timer — never on read
    /// (§13.7 is emphatic that no drain operation exists). Appends past the
    /// cap are refused with `mailbox_full`. So the relay can issue at most
    /// 1000 new `seq` values per 30-day retention window for a given
    /// mailbox, *whatever the reader does* — draining does not free a slot.
    /// One million is therefore on the order of eighty years of a
    /// permanently-saturated mailbox: unreachable by any honest deployment,
    /// while still bounding the damage a fabricated `seq` can do to
    /// something a later honest page can climb back over.
    ///
    /// This is the check that does the real work. The two above catch a
    /// relay that contradicts itself or the wire format; this one catches
    /// the relay that lies *consistently* — `{"latest": N, "messages":
    /// [{"seq": N}]}` for an enormous `N` passes both of them and is
    /// otherwise indistinguishable from a legitimately busy mailbox.
    ///
    /// **What it does not do, stated plainly.** A relay may still walk the
    /// cursor forward a million at a time, page after page, and reach any
    /// value it likes. That is not a hole this bound can close — the client
    /// has no independent knowledge of the counter — but each step is
    /// visible, none is a single silent jump to the end of the number line,
    /// and every one of them is a value a later honest page can still
    /// exceed within the same mailbox's lifetime.
    public static let maximumCursorAdvance: Int64 = 1_000_000

    /// - Parameters:
    ///   - page: the `RelayListResponse` just received.
    ///   - current: the `since` cursor value that produced `page` (i.e.
    ///     what the just-completed `list` call was made with); the baseline
    ///     `maximumCursorAdvance` is measured from.
    /// - Returns: `.caughtUp` for an empty page, `.advance` with the next
    ///   `since` value, or `.unreconcilable` when the page's `seq` values
    ///   do not add up — see `RelayCursorAdvance` for what a caller owes
    ///   each answer.
    ///
    /// THE MAXIMUM, NOT THE LAST ELEMENT (`TRANSPORT.md` §13.6). The relay
    /// is not trusted, so cursor correctness must not depend on its
    /// ordering: a page that arrives out of order must never regress the
    /// cursor, and the bound below is checked for EVERY message, so a
    /// hostile `seq` is refused wherever it sits. A gap in the sequence
    /// (e.g. `[1, 3, 7]` — rows deleted by the 30-day timer, or never
    /// written) is ordinary.
    ///
    /// ## THE BOUND
    ///
    /// An empty page is answered `.caughtUp` **before any check runs**.
    /// Nothing advances on an empty page, so there is no damage to bound,
    /// so the guard adds no failure mode to that case.
    ///
    /// For a non-empty page every message must satisfy all three of:
    ///
    ///   1. `1 ≤ seq ≤ maximumInteroperableSeq` — the wire-format bound;
    ///   2. `seq ≤ page.latest` — the relay's self-consistency;
    ///   3. `seq − current ≤ maximumCursorAdvance` — the derived ceiling.
    ///
    /// The FIRST message failing any of them decides the answer, in the
    /// page's own order, so the diagnostic names a value a reader can find
    /// in the response rather than a summary of it. `page.latest` itself is
    /// deliberately NOT range-checked: nothing advances to `latest` ever
    /// (that is this file's founding rule), so an absurd `latest` alongside
    /// sane `seq` values is a relay bug worth nobody's refusal.
    public static func next(after page: RelayListResponse, current: Int64) -> RelayCursorAdvance {
        guard !page.messages.isEmpty else { return .caughtUp }

        var highest: Int64 = 0
        for stored in page.messages {
            let seq = stored.seq
            guard seq >= 1, seq <= maximumInteroperableSeq else {
                return .unreconcilable(.seqOutOfRange(seq: seq))
            }
            guard seq <= page.latest else {
                return .unreconcilable(.seqAboveLatest(seq: seq, latest: page.latest))
            }
            // `max(current, 0)` rather than `current`: the cursor is read back
            // from local storage, and a corrupt negative value must not be able
            // to overflow this subtraction or widen the window. With a
            // non-negative baseline and `seq` already bounded above, the
            // difference cannot overflow. A `seq` at or below the baseline
            // yields a non-positive difference and passes — that moves the
            // cursor back, not too far ahead, and the caller's monotonic store
            // makes it a no-op.
            guard seq - max(current, 0) <= maximumCursorAdvance else {
                return .unreconcilable(
                    .advanceTooLarge(seq: seq, cursor: current, limit: maximumCursorAdvance)
                )
            }
            highest = max(highest, seq)
        }

        return .advance(highest)
    }
}
