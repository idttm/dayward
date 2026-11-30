// ICSEvent.swift
// DaywardKit
//
// Pure value types for an iCalendar/iTIP VEVENT (RFC 5545 "Internet
// Calendaring and Scheduling Core Object Specification (iCalendar)" and RFC
// 5546 "iCalendar Transport-Independent Interoperability Protocol (iTIP)").
// These carry no ambient state: every clock reading (`dtStamp`) and every
// identifier (`uid`) is caller-supplied, so a given `ICSEvent` value always
// serializes to the same bytes via `ICSWriter` (ICSWriter.swift). No
// `Date()` / `UUID()` calls live in this file.
//
// SECURITY NOTE: `ICSAttendee` fields are validated at construction
// (throwing inits) but its properties are still mutable `var`s afterward —
// used intentionally by `ICSWriter.reply` to build a modified COPY with a
// decided PARTSTAT, never to mutate a value already embedded in a validated
// `ICSEvent`. `ICSEvent`'s OWN stored properties are `let` specifically to
// kill the "validate at construction, then mutate the live value into
// something unsafe before it reaches the writer" class of bug for the event
// itself — there is no way to reach into a `let`-held `[ICSAttendee]` array
// and mutate an element in place either (Swift requires the array itself to
// be mutable for element-subscript mutation), so an `ICSEvent`'s full
// attendee list is equally frozen once constructed. `ICSWriter` still
// re-validates attendee/organizer email and CN shape defensively at
// serialization time regardless — belt-and-braces, not the only line of
// defense, since `ICSAttendee` itself remains mutable in isolation (before
// it's ever placed into an `ICSEvent`).

import Foundation

/// The iTIP scheduling method for a calendar object (RFC 5546 §1.4, §3.2).
///
/// Only the three methods Dayward needs today are modeled. Each raw
/// value is the exact wire token that goes on the iCalendar METHOD
/// property line.
public enum ICSMethod: String, Sendable, Equatable {
    /// A new or updated meeting request, sent organizer -> attendees
    /// (RFC 5546 §3.2.1).
    case request = "REQUEST"

    /// An attendee's response to a REQUEST, sent attendee -> organizer
    /// (RFC 5546 §3.2.3).
    case reply = "REPLY"

    /// Cancellation of a previously sent REQUEST (RFC 5546 §3.2.5).
    case cancel = "CANCEL"
}

/// An attendee's participation status — the iCalendar PARTSTAT parameter
/// (RFC 5545 §3.2.12).
public enum ICSParticipationStatus: String, Sendable, Equatable {
    /// No reply has been received yet. The default PARTSTAT on a REQUEST.
    case needsAction = "NEEDS-ACTION"

    /// The attendee accepted.
    case accepted = "ACCEPTED"

    /// The attendee declined.
    case declined = "DECLINED"

    /// The attendee tentatively accepted.
    case tentative = "TENTATIVE"
}

/// An attendee's role — the iCalendar ROLE parameter (RFC 5545 §3.2.16).
public enum ICSRole: String, Sendable, Equatable {
    /// A required participant. The Dayward default: every attendee
    /// this protocol schedules is, by construction, someone whose
    /// presence the proposal is actually about.
    case reqParticipant = "REQ-PARTICIPANT"

    /// An optional participant.
    case optParticipant = "OPT-PARTICIPANT"

    /// The meeting chair.
    case chair = "CHAIR"

    /// Copied for information only; not expected to attend.
    case nonParticipant = "NON-PARTICIPANT"
}

/// Errors constructing an `ICSAttendee`.
public enum ICSAttendeeError: Error, Sendable, Equatable {
    /// `email` failed `ICSTextValidation.isValidEmailShape` — see that
    /// function's doc comment for exactly what's rejected.
    case invalidEmail

    /// `commonName` failed `ICSTextValidation.isSafeCommonName` — most
    /// importantly, it rejects ASCII control characters (including
    /// CR/LF), which could otherwise forge a second property line into
    /// the serialized calendar (a "\r\nSTATUS:CANCELLED"-style CN is a
    /// content-injection attack, since attendee display names routinely
    /// come from a peer, not from the local user).
    case invalidCommonName
}

/// One ATTENDEE property (RFC 5545 §3.8.4.1).
public struct ICSAttendee: Sendable, Equatable {
    /// The attendee's email address. Written as `ATTENDEE...:mailto:<email>`.
    public var email: String

    /// The attendee's display name (CN parameter), if known.
    public var commonName: String?

    /// PARTSTAT. Defaults to `.needsAction`, matching a freshly-sent REQUEST.
    public var participationStatus: ICSParticipationStatus

    /// ROLE. Defaults to `.reqParticipant`.
    public var role: ICSRole

    /// Creates an attendee.
    ///
    /// - Throws: `ICSAttendeeError.invalidEmail` if `email` isn't a
    ///   safe `mailto:` shape; `ICSAttendeeError.invalidCommonName` if
    ///   `commonName` contains a control character or a double quote.
    public init(
        email: String,
        commonName: String? = nil,
        participationStatus: ICSParticipationStatus = .needsAction,
        role: ICSRole = .reqParticipant
    ) throws {
        guard ICSTextValidation.isValidEmailShape(email) else {
            throw ICSAttendeeError.invalidEmail
        }
        if let commonName, !ICSTextValidation.isSafeCommonName(commonName) {
            throw ICSAttendeeError.invalidCommonName
        }
        self.email = email
        self.commonName = commonName
        self.participationStatus = participationStatus
        self.role = role
    }
}

/// A single point in time on an ICS property, in one of the two forms
/// Dayward supports.
///
/// v1 DECISION (deliberate): only `.utc` and `.allDay` exist — there is no
/// TZID / VTIMEZONE form. UTC (`...Z` suffix) is universally parseable
/// and unambiguous to every iCalendar consumer without shipping timezone
/// database data inside the file; local-timezone events with a TZID
/// property need a VTIMEZONE block to be unambiguous, which is real
/// complexity (DST transition rules, IANA-to-Windows name mapping) that
/// buys Dayward nothing for v1. Reintroduce TZID only when a concrete
/// need appears (e.g. preserving "this is 9am wherever the attendee is"
/// semantics across a DST change).
public enum ICSEventTime: Sendable, Equatable {
    /// A precise instant, written as `yyyyMMdd'T'HHmmss'Z'`. `ICSWriter`
    /// rejects a Date whose UTC year falls outside 1...9999 at
    /// serialization time (RFC 5545's DATE-TIME is a 4-digit year).
    case utc(Date)

    /// An all-day date, written as `yyyyMMdd` with `VALUE=DATE`. Carries
    /// no time-of-day or timezone. `ICSEvent.init` validates this is a
    /// real Gregorian calendar date with year in 1...9999.
    case allDay(year: Int, month: Int, day: Int)
}

/// STATUS for a VEVENT (RFC 5545 §3.8.1.11). Only the two values
/// Dayward's iTIP flows need are modeled.
public enum ICSStatus: String, Sendable, Equatable {
    case confirmed = "CONFIRMED"
    case cancelled = "CANCELLED"

    /// Held but not yet confirmed (RFC 5545 §3.8.1.11 — `TENTATIVE` is one
    /// of the three defined VEVENT STATUS values, alongside
    /// `CONFIRMED`/`CANCELLED`). Added: a `share_invite` Stage-1 artifact
    /// proposes MULTIPLE candidate times as separate VEVENTs on one
    /// calendar object — each one is a tentative OPTION, not a booking, and
    /// `TENTATIVE` is the RFC-correct way to say that on the wire rather
    /// than leaving `status` `nil` (which most calendar clients render
    /// identically to `CONFIRMED`).
    case tentative = "TENTATIVE"
}

/// Errors constructing an `ICSEvent`.
public enum ICSEventError: Error, Sendable, Equatable {
    /// `start` and `end` were not the same `ICSEventTime` form (e.g. one
    /// `.utc` and one `.allDay`). RFC 5545 §3.6.1 requires DTSTART and
    /// DTEND to share the same value type.
    case mismatchedTimeForm

    /// `organizerEmail` failed `ICSTextValidation.isValidEmailShape`.
    case invalidOrganizerEmail

    /// An `.allDay` `start` or `end` doesn't name a real Gregorian
    /// calendar date (e.g. February 30, or February 29 in a non-leap
    /// year), or its year is outside 1...9999.
    case invalidAllDayDate

    /// An `.allDay` `end` was not strictly after `start`. DTEND is
    /// EXCLUSIVE (RFC 5545 §3.6.1), so `end == start` would describe a
    /// zero-length event, which isn't representable.
    case allDayEndNotAfterStart

    /// A `.utc` `end` was not strictly after `start`. DTEND is EXCLUSIVE
    /// (RFC 5545 §3.6.1) for the `.utc` form exactly as it is for `.allDay`
    /// — a zero-length or negative-length instant range isn't a
    /// representable event either way.
    case utcEndNotAfterStart
}

/// A single VEVENT's worth of data — everything `ICSWriter` needs to
/// serialize one meeting into iCalendar text.
///
/// Pure value type: no ambient clock, no ambient identifier generation.
/// `uid` and `dtStamp` are always supplied by the caller, so the exact
/// same `ICSEvent` value always serializes to the exact same bytes.
public struct ICSEvent: Sendable, Equatable {
    /// A globally-unique, stable identifier for this event (RFC 5545
    /// §3.8.4.7). The SAME uid must be reused across REQUEST / REPLY /
    /// CANCEL for one logical meeting — callers own uid generation and
    /// persistence; this type never invents one.
    public let uid: String

    /// The revision number of this event (RFC 5545 §3.8.7.4). Starts at
    /// 0. Callers are responsible for incrementing it on every REQUEST
    /// update and before a CANCEL — this type never auto-bumps it.
    /// `ICSWriter.calendar(method:events:prodID:)` ENFORCES (but does
    /// not perform) the bump: it throws if a CANCEL event's `sequence`
    /// is still 0.
    public let sequence: Int

    /// When this iCalendar object was generated (RFC 5545 §3.8.7.2).
    /// Caller-injected — this type never calls `Date()`.
    public let dtStamp: Date

    /// DTSTART. Must be the same `ICSEventTime` form as `end`.
    public let start: ICSEventTime

    /// DTEND. Must be the same `ICSEventTime` form as `start`. For an
    /// all-day event this is EXCLUSIVE per RFC 5545 §3.6.1 — a one-day
    /// all-day event's DTEND is the calendar day AFTER the event, not the
    /// same day.
    public let end: ICSEventTime

    /// SUMMARY — the event title.
    public let summary: String

    /// DESCRIPTION, if any.
    public let description: String?

    /// LOCATION, if any.
    public let location: String?

    /// The organizer's email. Written as `ORGANIZER:mailto:<email>`.
    /// NON-OPTIONAL: ORGANIZER is a MUST-appear property on every
    /// method Dayward emits (REQUEST, REPLY, and CANCEL all require
    /// it per RFC 5546's per-method component tables in §3.2).
    public let organizerEmail: String

    /// ATTENDEE list, in the order they should appear on the wire.
    public let attendees: [ICSAttendee]

    /// STATUS, if any.
    public let status: ICSStatus?

    /// Creates an event.
    ///
    /// - Throws: `ICSEventError.mismatchedTimeForm` if `start` and `end`
    ///   aren't the same `ICSEventTime` case; `.invalidOrganizerEmail` if
    ///   `organizerEmail` isn't a safe `mailto:` shape;
    ///   `.invalidAllDayDate` if an `.allDay` start/end isn't a real
    ///   Gregorian date in year 1...9999; `.allDayEndNotAfterStart` if an
    ///   `.allDay` `end` doesn't come strictly after `start`;
    ///   `.utcEndNotAfterStart` if a `.utc` `end` doesn't come strictly
    ///   after `start`.
    public init(
        uid: String,
        sequence: Int = 0,
        dtStamp: Date,
        start: ICSEventTime,
        end: ICSEventTime,
        summary: String,
        description: String? = nil,
        location: String? = nil,
        organizerEmail: String,
        attendees: [ICSAttendee] = [],
        status: ICSStatus? = nil
    ) throws {
        guard ICSEvent.sameTimeForm(start, end) else {
            throw ICSEventError.mismatchedTimeForm
        }
        guard ICSTextValidation.isValidEmailShape(organizerEmail) else {
            throw ICSEventError.invalidOrganizerEmail
        }
        if case .allDay(let startYear, let startMonth, let startDay) = start,
           case .allDay(let endYear, let endMonth, let endDay) = end {
            guard ICSEvent.isValidGregorianDate(year: startYear, month: startMonth, day: startDay),
                  ICSEvent.isValidGregorianDate(year: endYear, month: endMonth, day: endDay) else {
                throw ICSEventError.invalidAllDayDate
            }
            let startKey = ICSEvent.dateSortKey(year: startYear, month: startMonth, day: startDay)
            let endKey = ICSEvent.dateSortKey(year: endYear, month: endMonth, day: endDay)
            guard endKey > startKey else {
                throw ICSEventError.allDayEndNotAfterStart
            }
        }
        if case .utc(let startDate) = start, case .utc(let endDate) = end {
            guard endDate > startDate else {
                throw ICSEventError.utcEndNotAfterStart
            }
        }
        self.uid = uid
        self.sequence = sequence
        self.dtStamp = dtStamp
        self.start = start
        self.end = end
        self.summary = summary
        self.description = description
        self.location = location
        self.organizerEmail = organizerEmail
        self.attendees = attendees
        self.status = status
    }

    private static func sameTimeForm(_ lhs: ICSEventTime, _ rhs: ICSEventTime) -> Bool {
        switch (lhs, rhs) {
        case (.utc, .utc), (.allDay, .allDay):
            return true
        case (.utc, .allDay), (.allDay, .utc):
            return false
        }
    }

    private static let utcCalendar: Calendar = {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "UTC")!
        return calendar
    }()

    /// Whether (year, month, day) is a real Gregorian calendar date with
    /// year in 1...9999. `Calendar.date(from:)` silently ROLLS OVER an
    /// out-of-range day (e.g. Feb 30 becomes Mar 2) rather than
    /// returning nil, so validity is checked by round-tripping the
    /// computed date back through `dateComponents` and comparing.
    private static func isValidGregorianDate(year: Int, month: Int, day: Int) -> Bool {
        guard (1...9999).contains(year), (1...12).contains(month), (1...31).contains(day) else {
            return false
        }
        var components = DateComponents()
        components.year = year
        components.month = month
        components.day = day
        guard let date = utcCalendar.date(from: components) else {
            return false
        }
        let roundTrip = utcCalendar.dateComponents([.year, .month, .day], from: date)
        return roundTrip.year == year && roundTrip.month == month && roundTrip.day == day
    }

    /// A monotonically-comparable key for (year, month, day) ordering.
    private static func dateSortKey(year: Int, month: Int, day: Int) -> Int {
        year * 10_000 + month * 100 + day
    }
}

/// Wire-shape validators shared by `ICSEvent`/`ICSAttendee`'s throwing
/// initializers and `ICSWriter`'s defense-in-depth re-checks at
/// serialization time. Internal (not `public`) — this is an
/// implementation detail of how the two files in this target keep their
/// validation rules identical, not part of the package's public API.
enum ICSTextValidation {
    /// Nonempty; contains exactly one "@"; nonempty local and domain
    /// parts; no ASCII control characters and no `Bidi_Control=Yes`
    /// scalar; none of the characters that would break out of `mailto:`
    /// value position on the content line (space, `:`, `;`, `,`, `"`,
    /// `<`, `>`).
    ///
    /// This is WIRE-SHAPE validation for safe embedding in an
    /// `ATTENDEE`/`ORGANIZER` property — not full RFC 5322 mailbox
    /// parsing (no quoted-local-part, comment, or IDN handling).
    ///
    /// IDENTIFIER, not peer-visible prose: an address is matched and
    /// dialled, not narrated. It uses the same
    /// `WireTextValidation.hasDisallowedControl` screen as
    /// `ConnectValidation.validateDisplayName`, so the two cannot drift.
    static func isValidEmailShape(_ email: String) -> Bool {
        guard !email.isEmpty else { return false }
        // Bytes, not `Character`s: "@" followed by a combining mark is a
        // different `Character` and would not be counted.
        let parts = email.utf8.split(separator: UInt8(ascii: "@"), omittingEmptySubsequences: false)
        guard parts.count == 2, !parts[0].isEmpty, !parts[1].isEmpty else { return false }
        if WireTextValidation.hasDisallowedControl(email) { return false }
        for scalar in email.unicodeScalars {
            switch scalar {
            case " ", ":", ";", ",", "\"", "<", ">":
                return false
            default:
                continue
            }
        }
        return true
    }

    /// Rejects ASCII control characters — including CR and LF, which
    /// could otherwise forge a CRLF line break and inject a second,
    /// attacker-chosen property line into the serialized calendar — a
    /// `Bidi_Control=Yes` scalar, and a literal double quote. RFC 5545's
    /// quoted-string param-value form forbids DQUOTE inside the value; v1
    /// rejects such names outright rather than RFC 6868 `^'`-escaping
    /// them.
    ///
    /// PEER-VISIBLE TEXT, and the ICS twin of
    /// `ConnectValidation.validateDisplayName`: `CN=` is the attendee name
    /// a calendar client renders next to the event, sourced from a
    /// peer-supplied `display_name`. `Spec/SECURITY.md` §15.4's rule
    /// applies to it for exactly the reason it applies there — and this
    /// string also ends up in a file other software renders, where no
    /// framing an application could apply survives.
    static func isSafeCommonName(_ commonName: String) -> Bool {
        if WireTextValidation.hasDisallowedControl(commonName) { return false }
        return !commonName.unicodeScalars.contains { $0 == "\"" }
    }
}
