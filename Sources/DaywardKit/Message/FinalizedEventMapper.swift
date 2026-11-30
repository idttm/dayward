// FinalizedEventMapper.swift
// DaywardKit
//
// The Outcome→ICS glue: a finalized negotiation's terminal artifact is an
// iCalendar/iTIP `.ics`. Every other negotiation primitive
// (`Proposal`/`CounterProposal`/`NegotiationStateMachine`) lives entirely
// on the negotiation side of that arrow; `ICSEvent`/`ICSWriter`
// (`ICS/ICSEvent.swift`, `ICS/ICSWriter.swift`) live entirely on the
// artifact side. THIS FILE IS THE SEAM BETWEEN THEM: the one place a
// `NegotiationOutcome.finalized`'s `TimeSlot` becomes the `ICSEvent`
// `ICSWriter` can actually serialize.
//
// Pure value mapping: no ambient clock, no ambient identifier generation
// — `uid`, `sequence`, and `dtStamp` are always caller-supplied (mirroring
// `ICSEvent.init`'s own contract), so this file never calls `Date()` or
// invents a UID.

import Foundation

/// Errors from `FinalizedEventMapper.icsEvent(outcome:...)`.
public enum FinalizedEventMapperError: Error, Sendable, Equatable {
    /// The `NegotiationOutcome` passed to
    /// `icsEvent(outcome:title:organizerEmail:attendees:uid:sequence:dtStamp:)`
    /// wasn't `.finalized`. `.declined`/`.expired`/`.cancelled` never
    /// produce a terminal artifact — there is nothing agreed to schedule
    /// (no decline reasons are synthesized; a declined/expired/
    /// cancelled negotiation has no `TimeSlot` to map).
    case outcomeNotFinalized
}

/// Maps a finalized negotiation's `TimeSlot` (`Negotiation/
/// Negotiation.swift`) onto an `ICSEvent` (`ICS/ICSEvent.swift`) — the
/// terminal artifact. A pure namespace — no stored state, no instances.
public enum FinalizedEventMapper {
    /// Builds an `ICSEvent` from a finalized negotiation's `slot`,
    /// using the `.utc` `ICSEventTime` form for both `DTSTART`/`DTEND`
    /// (a `TimeSlot`'s `start`/`end` are always precise instants, never
    /// all-day dates — see `TimeSlot`'s doc — so `.utc` is the only
    /// correct mapping; there is no `.allDay` case to choose between).
    ///
    /// Every other `ICSEvent` field the caller supplies passes straight
    /// through to `ICSEvent.init`, which performs its own validation
    /// (organizer email shape, etc.) — this function adds no additional
    /// validation of its own beyond the `.utc` construction.
    ///
    /// - Parameters:
    ///   - slot: The `TimeSlot` both humans confirmed — typically
    ///     `NegotiationOutcome.finalized`'s associated `slot`. See the
    ///     `icsEvent(outcome:...)` overload below for a convenience that
    ///     extracts this from a whole `NegotiationOutcome` directly.
    ///   - title: The meeting title, mapped to `ICSEvent.summary`.
    ///   - organizerEmail: Mapped to `ICSEvent.organizerEmail`.
    ///   - attendees: Mapped to `ICSEvent.attendees`, defaulting to none
    ///     — mirrors `ICSEvent.init`'s own default.
    ///   - uid: Mapped to `ICSEvent.uid`. Caller-owned per
    ///     `ICSEvent.uid`'s doc: the SAME uid must be reused across
    ///     REQUEST/REPLY/CANCEL for one logical meeting.
    ///   - sequence: Mapped to `ICSEvent.sequence`, defaulting to `0` —
    ///     mirrors `ICSEvent.init`'s own default (the caller bumps this
    ///     on subsequent updates; this function never bumps it).
    ///   - dtStamp: Mapped to `ICSEvent.dtStamp`. Caller-injected, never
    ///     `Date()` — mirrors `ICSEvent.dtStamp`'s doc.
    /// - Throws: whatever `ICSEvent.init` throws (see its doc) —
    ///   `ICSEventError.invalidOrganizerEmail` most commonly, since
    ///   `mismatchedTimeForm`/`invalidAllDayDate`/
    ///   `allDayEndNotAfterStart` can't occur here (both `start`/`end`
    ///   are always constructed as `.utc`), and `.utcEndNotAfterStart`
    ///   can't occur either, since `slot`'s own `TimeSlot.init` already
    ///   guarantees `end > start`.
    public static func icsEvent(
        slot: TimeSlot,
        title: String,
        organizerEmail: String,
        attendees: [ICSAttendee] = [],
        uid: String,
        sequence: Int = 0,
        dtStamp: Date
    ) throws -> ICSEvent {
        try ICSEvent(
            uid: uid,
            sequence: sequence,
            dtStamp: dtStamp,
            start: .utc(slot.start),
            end: .utc(slot.end),
            summary: title,
            organizerEmail: organizerEmail,
            attendees: attendees
        )
    }

    /// Convenience overload taking a whole `NegotiationOutcome` rather
    /// than a bare `TimeSlot`: extracts `.finalized`'s slot and forwards
    /// to `icsEvent(slot:title:organizerEmail:attendees:uid:sequence:
    /// dtStamp:)` above. This is the literal "outcome → terminal
    /// artifact" call a negotiation's finalize handler makes.
    ///
    /// - Throws: `FinalizedEventMapperError.outcomeNotFinalized` if
    ///   `outcome` isn't `.finalized`; otherwise whatever the `slot:`
    ///   overload throws.
    public static func icsEvent(
        outcome: NegotiationOutcome,
        title: String,
        organizerEmail: String,
        attendees: [ICSAttendee] = [],
        uid: String,
        sequence: Int = 0,
        dtStamp: Date
    ) throws -> ICSEvent {
        guard case .finalized(let slot, _) = outcome else {
            throw FinalizedEventMapperError.outcomeNotFinalized
        }
        return try icsEvent(
            slot: slot, title: title, organizerEmail: organizerEmail,
            attendees: attendees, uid: uid, sequence: sequence, dtStamp: dtStamp
        )
    }
}
