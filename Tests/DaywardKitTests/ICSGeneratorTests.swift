// ICSGeneratorTests.swift
// DaywardKitTests
//
// Golden-string and property tests for ICSEvent/ICSWriter (RFC 5545
// iCalendar, RFC 5546 iTIP). Every date here is built from fixed
// `DateComponents` — no `Date()` — so results are reproducible. Golden
// strings were captured from a real build of ICSWriter and independently
// checked against RFC 5545's 75-octet line-folding rule (byte counts
// verified out-of-band), not hand-typed from the RFC.

import Foundation
import Testing
@testable import DaywardKit

/// Shared fixed-clock helpers so no test needs `Date()`.
private enum FixedClock {
    static let utcCalendar: Calendar = {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "UTC")!
        return calendar
    }()

    static func date(_ year: Int, _ month: Int, _ day: Int, _ hour: Int, _ minute: Int, _ second: Int) -> Date {
        var components = DateComponents()
        components.year = year
        components.month = month
        components.day = day
        components.hour = hour
        components.minute = minute
        components.second = second
        return utcCalendar.date(from: components)!
    }
}

/// Returns whether `text` contains a bare CR or LF that isn't part of a
/// CRLF pair. Swift's `Character` groups "\r\n" into a single extended
/// grapheme cluster (Unicode rule GB3), so a lone "\n" or "\r" Character
/// in the sequence can only come from an improperly-terminated line.
private func containsBareLineBreak(_ text: String) -> Bool {
    text.contains { $0 == "\n" || $0 == "\r" }
}

/// Removes RFC 5545 line folds (CRLF followed by exactly one space) and
/// splits what remains into logical (unfolded) lines.
private func unfoldedLines(_ text: String) -> [String] {
    text
        .replacingOccurrences(of: "\r\n ", with: "")
        .components(separatedBy: "\r\n")
        .filter { !$0.isEmpty }
}

@Suite("ICSWriter golden REQUEST")
struct ICSWriterRequestGoldenTests {
    /// `sequence`/`status` are parameterized: `ICSEvent` stored properties
    /// are `let`, so a test that needs a bumped `sequence` or a
    /// `.cancelled` status (e.g. for CANCEL coverage) constructs the event
    /// with the values it needs.
    static func makeRequestEvent(sequence: Int = 0, status: ICSStatus? = .confirmed) throws -> ICSEvent {
        try ICSEvent(
            uid: "evt-1@dayward.example",
            sequence: sequence,
            dtStamp: FixedClock.date(2026, 8, 1, 12, 0, 0),
            start: .utc(FixedClock.date(2026, 8, 3, 15, 0, 0)),
            end: .utc(FixedClock.date(2026, 8, 3, 15, 30, 0)),
            summary: "Coffee",
            description: "Catch up",
            location: "Blue Bottle",
            organizerEmail: "alice@example.com",
            attendees: [
                try ICSAttendee(email: "bob@example.com", commonName: "Bob", participationStatus: .needsAction, role: .reqParticipant),
                try ICSAttendee(email: "carol@example.com", commonName: nil, participationStatus: .accepted, role: .optParticipant)
            ],
            status: status
        )
    }

    /// Exact byte-for-byte match, including property order, folded
    /// ATTENDEE line, and trailing CRLF.
    @Test("exact golden text for a REQUEST with two attendees")
    func exactGoldenText() throws {
        let event = try Self.makeRequestEvent()
        let text = try ICSWriter.calendar(method: .request, events: [event], prodID: "-//Dayward//EN")

        let expected = [
            "BEGIN:VCALENDAR",
            "VERSION:2.0",
            "PRODID:-//Dayward//EN",
            "METHOD:REQUEST",
            "BEGIN:VEVENT",
            "UID:evt-1@dayward.example",
            "SEQUENCE:0",
            "DTSTAMP:20260801T120000Z",
            "DTSTART:20260803T150000Z",
            "DTEND:20260803T153000Z",
            "SUMMARY:Coffee",
            "DESCRIPTION:Catch up",
            "LOCATION:Blue Bottle",
            "ORGANIZER:mailto:alice@example.com",
            "ATTENDEE;CN=Bob;PARTSTAT=NEEDS-ACTION;ROLE=REQ-PARTICIPANT:mailto:bob@examp",
            " le.com",
            "ATTENDEE;PARTSTAT=ACCEPTED;ROLE=OPT-PARTICIPANT:mailto:carol@example.com",
            "STATUS:CONFIRMED",
            "END:VEVENT",
            "END:VCALENDAR"
        ].joined(separator: "\r\n") + "\r\n"

        #expect(text == expected)
    }

    @Test("REQUEST with zero attendees throws")
    func requestWithNoAttendeesThrows() throws {
        let event = try ICSEvent(
            uid: "evt-lonely@dayward.example",
            dtStamp: FixedClock.date(2026, 8, 1, 12, 0, 0),
            start: .utc(FixedClock.date(2026, 8, 3, 15, 0, 0)),
            end: .utc(FixedClock.date(2026, 8, 3, 15, 30, 0)),
            summary: "Solo",
            organizerEmail: "alice@example.com",
            attendees: []
        )
        #expect(throws: ICSWriterError.requestRequiresAtLeastOneAttendee) {
            _ = try ICSWriter.calendar(method: .request, events: [event], prodID: "-//Dayward//EN")
        }
    }

    /// `ICSStatus.tentative` — a multi-option REQUEST marks every VEVENT
    /// `STATUS:TENTATIVE` rather than leaving it unset.
    @Test("STATUS:TENTATIVE serializes correctly on a REQUEST")
    func tentativeStatusSerializes() throws {
        let event = try Self.makeRequestEvent(status: .tentative)
        let text = try ICSWriter.calendar(method: .request, events: [event], prodID: "-//Dayward//EN")
        #expect(text.contains("STATUS:TENTATIVE"))
        #expect(!text.contains("STATUS:CONFIRMED"))
    }
}

@Suite("ICSWriter line folding")
struct ICSWriterFoldingTests {
    /// A summary engineered so a naive per-BYTE (not per-character) fold
    /// at octet 75 would land in the middle of a multi-byte UTF-8
    /// sequence: Cyrillic (2 bytes/char) runs right up to the boundary,
    /// then an emoji run (4 bytes/char) crosses it again.
    static let longSummary =
        "Совещание по вопросам стратегического планирования и координации " +
        String(repeating: "\u{1F389}", count: 5) +
        " важное собрание команды"

    static func makeFoldEvent() throws -> ICSEvent {
        try ICSEvent(
            uid: "evt-fold@dayward.example",
            dtStamp: FixedClock.date(2026, 8, 1, 12, 0, 0),
            start: .utc(FixedClock.date(2026, 8, 3, 15, 0, 0)),
            end: .utc(FixedClock.date(2026, 8, 3, 15, 30, 0)),
            summary: longSummary,
            organizerEmail: "alice@example.com",
            attendees: [try ICSAttendee(email: "bob@example.com")]
        )
    }

    @Test("every physical line is at most 75 octets")
    func everyPhysicalLineFitsInOctetBudget() throws {
        let event = try Self.makeFoldEvent()
        let text = try ICSWriter.calendar(method: .request, events: [event], prodID: "-//Dayward//EN")

        let physicalLines = text.components(separatedBy: "\r\n")
        for line in physicalLines {
            #expect(line.utf8.count <= 75, "line exceeded 75 octets: \(line)")
        }
        // Sanity: the fold actually happened (more physical lines than
        // logical ones), otherwise the octet assertion above is vacuous.
        #expect(physicalLines.count > unfoldedLines(text).count)
    }

    @Test("unfolding restores the original logical SUMMARY line")
    func unfoldingRestoresLogicalLine() throws {
        let event = try Self.makeFoldEvent()
        let text = try ICSWriter.calendar(method: .request, events: [event], prodID: "-//Dayward//EN")

        let logical = unfoldedLines(text)
        #expect(logical.contains("SUMMARY:" + Self.longSummary))
    }

    @Test("no multi-byte character is split across a fold")
    func noMultiByteCharacterSplit() throws {
        let event = try Self.makeFoldEvent()
        let text = try ICSWriter.calendar(method: .request, events: [event], prodID: "-//Dayward//EN")

        // If a fold had split a multi-byte UTF-8 sequence, decoding each
        // physical line's raw bytes back to a String would either fail
        // or silently substitute replacement characters. Round-tripping
        // through UTF-8 bytes checks both.
        for line in text.components(separatedBy: "\r\n") {
            let bytes = Array(line.utf8)
            let roundTripped = String(decoding: bytes, as: UTF8.self)
            #expect(roundTripped == line)
            #expect(!roundTripped.contains("\u{FFFD}"))
        }
    }
}

@Suite("ICSWriter TEXT escaping")
struct ICSWriterEscapingTests {
    @Test("backslash, semicolon, comma, and newline are all escaped")
    func allFourSpecialsEscaped() throws {
        let event = try ICSEvent(
            uid: "evt-esc@dayward.example",
            dtStamp: FixedClock.date(2026, 8, 1, 12, 0, 0),
            start: .utc(FixedClock.date(2026, 8, 3, 15, 0, 0)),
            end: .utc(FixedClock.date(2026, 8, 3, 15, 30, 0)),
            summary: "A; B, C\\D",
            description: "Line one\nLine two",
            organizerEmail: "alice@example.com",
            attendees: [try ICSAttendee(email: "bob@example.com")]
        )
        let text = try ICSWriter.calendar(method: .request, events: [event], prodID: "-//Dayward//EN")

        let expected = [
            "BEGIN:VCALENDAR",
            "VERSION:2.0",
            "PRODID:-//Dayward//EN",
            "METHOD:REQUEST",
            "BEGIN:VEVENT",
            "UID:evt-esc@dayward.example",
            "SEQUENCE:0",
            "DTSTAMP:20260801T120000Z",
            "DTSTART:20260803T150000Z",
            "DTEND:20260803T153000Z",
            "SUMMARY:A\\; B\\, C\\\\D",
            "DESCRIPTION:Line one\\nLine two",
            "ORGANIZER:mailto:alice@example.com",
            "ATTENDEE;PARTSTAT=NEEDS-ACTION;ROLE=REQ-PARTICIPANT:mailto:bob@example.com",
            "END:VEVENT",
            "END:VCALENDAR"
        ].joined(separator: "\r\n") + "\r\n"

        #expect(text == expected)
    }
}

@Suite("ICSWriter all-day events")
struct ICSWriterAllDayTests {
    @Test("VALUE=DATE form with an exclusive DTEND")
    func valueDateFormWithExclusiveEnd() throws {
        // A one-day offsite on Aug 3: DTEND is Aug 4, the day AFTER,
        // per RFC 5545 §3.6.1's exclusive-end convention.
        let event = try ICSEvent(
            uid: "evt-allday@dayward.example",
            dtStamp: FixedClock.date(2026, 8, 1, 12, 0, 0),
            start: .allDay(year: 2026, month: 8, day: 3),
            end: .allDay(year: 2026, month: 8, day: 4),
            summary: "Offsite",
            organizerEmail: "alice@example.com",
            attendees: [try ICSAttendee(email: "bob@example.com")]
        )
        let text = try ICSWriter.calendar(method: .request, events: [event], prodID: "-//Dayward//EN")

        let expected = [
            "BEGIN:VCALENDAR",
            "VERSION:2.0",
            "PRODID:-//Dayward//EN",
            "METHOD:REQUEST",
            "BEGIN:VEVENT",
            "UID:evt-allday@dayward.example",
            "SEQUENCE:0",
            "DTSTAMP:20260801T120000Z",
            "DTSTART;VALUE=DATE:20260803",
            "DTEND;VALUE=DATE:20260804",
            "SUMMARY:Offsite",
            "ORGANIZER:mailto:alice@example.com",
            "ATTENDEE;PARTSTAT=NEEDS-ACTION;ROLE=REQ-PARTICIPANT:mailto:bob@example.com",
            "END:VEVENT",
            "END:VCALENDAR"
        ].joined(separator: "\r\n") + "\r\n"

        #expect(text == expected)
    }

    @Test("mismatched start/end forms throw")
    func mismatchedFormsThrow() {
        #expect(throws: ICSEventError.mismatchedTimeForm) {
            _ = try ICSEvent(
                uid: "evt-bad@dayward.example",
                dtStamp: FixedClock.date(2026, 8, 1, 12, 0, 0),
                start: .utc(FixedClock.date(2026, 8, 3, 15, 0, 0)),
                end: .allDay(year: 2026, month: 8, day: 4),
                summary: "Bad event",
                organizerEmail: "alice@example.com"
            )
        }
    }

    @Test("February 29 in a non-leap year throws")
    func feb29NonLeapYearThrows() {
        // 2026 is not a leap year (not divisible by 4).
        #expect(throws: ICSEventError.invalidAllDayDate) {
            _ = try ICSEvent(
                uid: "evt-feb29@dayward.example",
                dtStamp: FixedClock.date(2026, 8, 1, 12, 0, 0),
                start: .allDay(year: 2026, month: 2, day: 29),
                end: .allDay(year: 2026, month: 3, day: 1),
                summary: "Impossible day",
                organizerEmail: "alice@example.com"
            )
        }
    }

    @Test("year 10000 throws")
    func year10000Throws() {
        #expect(throws: ICSEventError.invalidAllDayDate) {
            _ = try ICSEvent(
                uid: "evt-year10000@dayward.example",
                dtStamp: FixedClock.date(2026, 8, 1, 12, 0, 0),
                start: .allDay(year: 10000, month: 1, day: 1),
                end: .allDay(year: 10000, month: 1, day: 2),
                summary: "Far future",
                organizerEmail: "alice@example.com"
            )
        }
    }

    @Test("all-day end equal to start throws")
    func allDayEndEqualToStartThrows() {
        #expect(throws: ICSEventError.allDayEndNotAfterStart) {
            _ = try ICSEvent(
                uid: "evt-zero-length@dayward.example",
                dtStamp: FixedClock.date(2026, 8, 1, 12, 0, 0),
                start: .allDay(year: 2026, month: 8, day: 3),
                end: .allDay(year: 2026, month: 8, day: 3),
                summary: "Zero length",
                organizerEmail: "alice@example.com"
            )
        }
    }
}

// MARK: - .utc end must be strictly after start

@Suite("ICSEvent .utc end-after-start validation")
struct ICSEventUTCEndAfterStartTests {
    @Test(".utc end equal to start throws utcEndNotAfterStart")
    func utcEndEqualToStartThrows() {
        let instant = FixedClock.date(2026, 8, 3, 15, 0, 0)
        #expect(throws: ICSEventError.utcEndNotAfterStart) {
            _ = try ICSEvent(
                uid: "evt-utc-zero-length@dayward.example",
                dtStamp: FixedClock.date(2026, 8, 1, 12, 0, 0),
                start: .utc(instant),
                end: .utc(instant),
                summary: "Zero length",
                organizerEmail: "alice@example.com"
            )
        }
    }

    @Test(".utc end before start throws utcEndNotAfterStart")
    func utcEndBeforeStartThrows() {
        #expect(throws: ICSEventError.utcEndNotAfterStart) {
            _ = try ICSEvent(
                uid: "evt-utc-reversed@dayward.example",
                dtStamp: FixedClock.date(2026, 8, 1, 12, 0, 0),
                start: .utc(FixedClock.date(2026, 8, 3, 15, 30, 0)),
                end: .utc(FixedClock.date(2026, 8, 3, 15, 0, 0)),
                summary: "Reversed",
                organizerEmail: "alice@example.com"
            )
        }
    }

    @Test(".utc end strictly after start succeeds")
    func utcEndAfterStartSucceeds() throws {
        let event = try ICSEvent(
            uid: "evt-utc-valid@dayward.example",
            dtStamp: FixedClock.date(2026, 8, 1, 12, 0, 0),
            start: .utc(FixedClock.date(2026, 8, 3, 15, 0, 0)),
            end: .utc(FixedClock.date(2026, 8, 3, 15, 30, 0)),
            summary: "Valid",
            organizerEmail: "alice@example.com"
        )
        #expect(event.start == .utc(FixedClock.date(2026, 8, 3, 15, 0, 0)))
    }
}

@Suite("ICSWriter iTIP REPLY")
struct ICSWriterReplyTests {
    @Test("REPLY contains only the replying attendee, with the given PARTSTAT")
    func replyContainsOnlyReplyingAttendee() throws {
        let event = try ICSWriterRequestGoldenTests.makeRequestEvent()
        let text = try ICSWriter.reply(event: event, replyingAttendee: "BOB@EXAMPLE.COM", partstat: .accepted, prodID: "-//Dayward//EN")

        let expected = [
            "BEGIN:VCALENDAR",
            "VERSION:2.0",
            "PRODID:-//Dayward//EN",
            "METHOD:REPLY",
            "BEGIN:VEVENT",
            "UID:evt-1@dayward.example",
            "SEQUENCE:0",
            "DTSTAMP:20260801T120000Z",
            "DTSTART:20260803T150000Z",
            "DTEND:20260803T153000Z",
            "SUMMARY:Coffee",
            "DESCRIPTION:Catch up",
            "LOCATION:Blue Bottle",
            "ORGANIZER:mailto:alice@example.com",
            "ATTENDEE;CN=Bob;PARTSTAT=ACCEPTED;ROLE=REQ-PARTICIPANT:mailto:bob@example.c",
            " om",
            "STATUS:CONFIRMED",
            "END:VEVENT",
            "END:VCALENDAR"
        ].joined(separator: "\r\n") + "\r\n"

        #expect(text == expected)
        #expect(!text.contains("carol@example.com"))
        #expect(text.components(separatedBy: "ATTENDEE").count - 1 == 1)
    }

    @Test("unknown replying attendee throws")
    func unknownAttendeeThrows() throws {
        let event = try ICSWriterRequestGoldenTests.makeRequestEvent()
        #expect(throws: ICSReplyError.attendeeNotFound) {
            _ = try ICSWriter.reply(event: event, replyingAttendee: "nobody@example.com", partstat: .accepted, prodID: "-//Dayward//EN")
        }
    }

    @Test("replying with needsAction throws")
    func needsActionReplyThrows() throws {
        let event = try ICSWriterRequestGoldenTests.makeRequestEvent()
        #expect(throws: ICSReplyError.invalidParticipationStatus) {
            _ = try ICSWriter.reply(event: event, replyingAttendee: "bob@example.com", partstat: .needsAction, prodID: "-//Dayward//EN")
        }
    }
}

@Suite("ICSWriter determinism and line termination")
struct ICSWriterDeterminismTests {
    @Test("identical inputs produce byte-identical output")
    func identicalInputsAreByteIdentical() throws {
        let event = try ICSWriterRequestGoldenTests.makeRequestEvent()
        let first = try ICSWriter.calendar(method: .request, events: [event], prodID: "-//Dayward//EN")
        let second = try ICSWriter.calendar(method: .request, events: [event], prodID: "-//Dayward//EN")
        #expect(first == second)
    }

    @Test("output uses CRLF exclusively, never a bare CR or LF")
    func crlfOnly() throws {
        let event = try ICSWriterRequestGoldenTests.makeRequestEvent()
        let text = try ICSWriter.calendar(method: .request, events: [event], prodID: "-//Dayward//EN")
        #expect(!containsBareLineBreak(text))
    }

    @Test("CANCEL serializes STATUS:CANCELLED without auto-bumping sequence")
    func cancelDoesNotAutoBumpSequence() throws {
        // sequence: 1 is the caller's own bump, per RFC 5546 §3.2.5 —
        // constructed directly (ICSEvent's stored properties are `let`).
        let event = try ICSWriterRequestGoldenTests.makeRequestEvent(sequence: 1, status: .cancelled)
        let text = try ICSWriter.calendar(method: .cancel, events: [event], prodID: "-//Dayward//EN")

        #expect(text.contains("METHOD:CANCEL\r\n"))
        #expect(text.contains("SEQUENCE:1\r\n"))
        #expect(text.contains("STATUS:CANCELLED\r\n"))
    }

    @Test("CANCEL with confirmed (non-cancelled) status throws")
    func cancelWithConfirmedStatusThrows() throws {
        let event = try ICSWriterRequestGoldenTests.makeRequestEvent(sequence: 1, status: .confirmed)
        #expect(throws: ICSWriterError.cancelRequiresCancelledStatus) {
            _ = try ICSWriter.calendar(method: .cancel, events: [event], prodID: "-//Dayward//EN")
        }
    }

    @Test("CANCEL with sequence still 0 throws")
    func cancelWithSequenceZeroThrows() throws {
        // sequence defaults to 0.
        let event = try ICSWriterRequestGoldenTests.makeRequestEvent(status: .cancelled)
        #expect(throws: ICSWriterError.cancelRequiresSequenceAtLeastOne) {
            _ = try ICSWriter.calendar(method: .cancel, events: [event], prodID: "-//Dayward//EN")
        }
    }
}

@Suite("ICSAttendee / ICSEvent content-injection guards")
struct ICSInjectionGuardTests {
    @Test("CN containing CRLF throws")
    func commonNameWithCRLFThrows() {
        #expect(throws: ICSAttendeeError.invalidCommonName) {
            _ = try ICSAttendee(email: "eve@example.com", commonName: "Eve\r\nSTATUS:CANCELLED")
        }
    }

    @Test("CN containing a lone LF throws")
    func commonNameWithLoneLFThrows() {
        #expect(throws: ICSAttendeeError.invalidCommonName) {
            _ = try ICSAttendee(email: "eve@example.com", commonName: "Eve\nX-INJECTED:true")
        }
    }

    @Test("CN containing a double quote throws")
    func commonNameWithDoubleQuoteThrows() {
        #expect(throws: ICSAttendeeError.invalidCommonName) {
            _ = try ICSAttendee(email: "eve@example.com", commonName: "Eve \"The Spy\" Smith")
        }
    }

    /// PEER-VISIBLE TEXT, and the case with the least framing available to
    /// it anywhere in this package: `CN=` is the attendee name a calendar
    /// client renders next to the event, sourced from a peer-supplied
    /// `display_name`, in a file other software renders. Whatever visual
    /// framing `Spec/SECURITY.md` §15.4's MUST obliges a client to apply on
    /// its own consent screen, none of it survives into somebody else's
    /// calendar app. Same reason string as the CRLF and DQUOTE cases above.
    @Test(
        "CN containing a bidi control throws (§15.4)",
        arguments: [
            0x061C, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
            0x2066, 0x2067, 0x2068, 0x2069
        ] as [UInt32]
    )
    func commonNameWithBidiControlThrows(scalar: UInt32) {
        #expect(
            throws: ICSAttendeeError.invalidCommonName,
            "U+\(String(format: "%04X", scalar)) must be refused"
        ) {
            _ = try ICSAttendee(email: "eve@example.com", commonName: "Eve\(Unicode.Scalar(scalar)!)Smith")
        }
    }

    /// The exclusions restated at the ICS boundary — a calendar entry is
    /// exactly where a family emoji or a Persian name legitimately shows
    /// up, and where over-rejecting is a visible product bug rather than
    /// a protocol nicety.
    @Test("CN containing a non-bidi format or separator character is ACCEPTED")
    func commonNameWithNonBidiFormatCharacterIsAccepted() throws {
        for name in ["👩‍👩‍👧", "بی\u{200C}نظیر", "Eve\u{2028}Smith", "Оля"] {
            _ = try ICSAttendee(email: "eve@example.com", commonName: name)
        }
    }

    @Test(
        "invalid attendee email shapes throw",
        arguments: [
            "",
            "no-at-sign.example.com",
            "eve@example.com\r\nSTATUS:CANCELLED",
            "eve @example.com",
            "eve@example.com@extra.com",
            "eve@",
            "@example.com",
            "eve@exa\"mple.com",
            // §15.4, IDENTIFIER: an address is matched and dialled, not
            // narrated, so the reordering attack does not reach it — but
            // `isValidEmailShape` and `ConnectValidation
            // .validateDisplayName` mirror each other by design, and a
            // rule that holds at one of a mirrored pair is how the §15.4
            // hole opened in the first place.
            "eve\u{202E}@example.com",
            "eve@exa\u{2066}mple.com"
        ]
    )
    func invalidAttendeeEmailThrows(email: String) {
        #expect(throws: ICSAttendeeError.invalidEmail) {
            _ = try ICSAttendee(email: email)
        }
    }

    @Test(
        "invalid organizer email shapes throw",
        arguments: [
            "",
            "no-at-sign.example.com",
            "alice@example.com\r\nSTATUS:CANCELLED",
            "alice @example.com"
        ]
    )
    func invalidOrganizerEmailThrows(email: String) throws {
        #expect(throws: ICSEventError.invalidOrganizerEmail) {
            _ = try ICSEvent(
                uid: "evt-bad-organizer@dayward.example",
                dtStamp: FixedClock.date(2026, 8, 1, 12, 0, 0),
                start: .utc(FixedClock.date(2026, 8, 3, 15, 0, 0)),
                end: .utc(FixedClock.date(2026, 8, 3, 15, 30, 0)),
                summary: "Meeting",
                organizerEmail: email
            )
        }
    }

    // There is no test that mutates an event after construction: `ICSEvent`'s
    // stored properties are `let`, so that is a compile error. The
    // injection-guard tests above (control characters / DQUOTE rejected at
    // `ICSAttendee` construction) and the malformed-email tests cover the
    // validation; see the SECURITY NOTE in `ICSEvent.swift` for what
    // `ICSWriter`'s own re-checks guard against.
}

// MARK: - ICSWriter.calendar() method shapes

/// The generic `calendar(method:events:prodID:)` entry point enforces the
/// SAME per-method shape rules as the higher-level convenience wrappers
/// (`reply(event:replyingAttendee:partstat:prodID:)`), so a caller invoking
/// `calendar()` directly cannot bypass them.
@Suite("ICSWriter.calendar() method-shape + empty-events rules")
struct ICSWriterCalendarHardeningTests {
    // MARK: - .reply enforcement cannot be bypassed

    @Test("calendar(method: .reply, ...) with more than one attendee throws replyRequiresExactlyOneAttendee")
    func replyWithMultipleAttendeesThrowsWhenCalledDirectly() throws {
        // Bypasses reply(event:replyingAttendee:partstat:prodID:) and
        // calls calendar() directly with the ORIGINAL full attendee list
        // — exactly the shape reply() would never itself produce.
        let event = try ICSWriterRequestGoldenTests.makeRequestEvent()
        #expect(event.attendees.count == 2)
        #expect(throws: ICSWriterError.replyRequiresExactlyOneAttendee) {
            _ = try ICSWriter.calendar(method: .reply, events: [event], prodID: "-//Dayward//EN")
        }
    }

    @Test("calendar(method: .reply, ...) with a needsAction attendee throws replyRequiresDecidedParticipationStatus")
    func replyWithNeedsActionThrowsWhenCalledDirectly() throws {
        let event = try ICSEvent(
            uid: "evt-reply-bypass@dayward.example",
            dtStamp: FixedClock.date(2026, 8, 1, 12, 0, 0),
            start: .utc(FixedClock.date(2026, 8, 3, 15, 0, 0)),
            end: .utc(FixedClock.date(2026, 8, 3, 15, 30, 0)),
            summary: "Coffee",
            organizerEmail: "alice@example.com",
            attendees: [try ICSAttendee(email: "bob@example.com", participationStatus: .needsAction)]
        )
        #expect(throws: ICSWriterError.replyRequiresDecidedParticipationStatus) {
            _ = try ICSWriter.calendar(method: .reply, events: [event], prodID: "-//Dayward//EN")
        }
    }

    @Test("calendar(method: .reply, ...) with exactly one decided attendee succeeds when called directly")
    func replyWithOneDecidedAttendeeSucceedsWhenCalledDirectly() throws {
        let event = try ICSEvent(
            uid: "evt-reply-direct@dayward.example",
            dtStamp: FixedClock.date(2026, 8, 1, 12, 0, 0),
            start: .utc(FixedClock.date(2026, 8, 3, 15, 0, 0)),
            end: .utc(FixedClock.date(2026, 8, 3, 15, 30, 0)),
            summary: "Coffee",
            organizerEmail: "alice@example.com",
            attendees: [try ICSAttendee(email: "bob@example.com", participationStatus: .accepted)]
        )
        let text = try ICSWriter.calendar(method: .reply, events: [event], prodID: "-//Dayward//EN")
        #expect(text.contains("METHOD:REPLY"))
        #expect(text.contains("PARTSTAT=ACCEPTED"))
    }

    // MARK: - Empty events array

    @Test("calendar with an empty events array throws calendarRequiresAtLeastOneEvent", arguments: [
        ICSMethod.request, .reply, .cancel
    ])
    func emptyEventsArrayThrows(method: ICSMethod) {
        #expect(throws: ICSWriterError.calendarRequiresAtLeastOneEvent) {
            _ = try ICSWriter.calendar(method: method, events: [], prodID: "-//Dayward//EN")
        }
    }
}

// MARK: - NegotiationOutcome.finalized → FinalizedEventMapper → ICSWriter

/// The terminal artifact, end to end: a finalized negotiation's `TimeSlot`
/// becomes an `ICSEvent` via `FinalizedEventMapper`, which `ICSWriter` then
/// serializes exactly like any other event. Structural assertions only (not
/// a full golden string) — the exact byte-for-byte REQUEST shape is already
/// covered by `ICSWriterRequestGoldenTests` above; this suite's job is
/// proving the glue between Negotiation and ICS, not re-proving ICSWriter's
/// format.
@Suite("FinalizedEventMapper — Outcome→ICS glue")
struct FinalizedEventMapperTests {
    private static func fixedSlot() throws -> TimeSlot {
        try TimeSlot(
            start: FixedClock.date(2026, 8, 3, 15, 0, 0),
            end: FixedClock.date(2026, 8, 3, 15, 30, 0)
        )
    }

    @Test("a finalized NegotiationOutcome maps through the factory to an ICSEvent with .utc times matching the slot")
    func finalizedOutcomeMapsToMatchingUTCTimes() throws {
        let slot = try Self.fixedSlot()
        let nonce = try FinalizeNonce(bytes: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15])
        let outcome = NegotiationOutcome.finalized(slot: slot, nonce: nonce)

        let event = try FinalizedEventMapper.icsEvent(
            outcome: outcome,
            title: "Coffee catch-up",
            organizerEmail: "alice@example.com",
            attendees: [try ICSAttendee(email: "bob@example.com", commonName: "Bob")],
            uid: "negotiation-1@dayward.example",
            dtStamp: FixedClock.date(2026, 8, 1, 12, 0, 0)
        )

        #expect(event.start == .utc(slot.start))
        #expect(event.end == .utc(slot.end))
        #expect(event.summary == "Coffee catch-up")
        #expect(event.uid == "negotiation-1@dayward.example")
        #expect(event.sequence == 0)
    }

    @Test("the mapped ICSEvent serializes through ICSWriter.calendar(.request) with the expected structural shape")
    func mappedEventSerializesAsRequest() throws {
        let slot = try Self.fixedSlot()
        let nonce = try FinalizeNonce(bytes: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15])
        let outcome = NegotiationOutcome.finalized(slot: slot, nonce: nonce)

        let event = try FinalizedEventMapper.icsEvent(
            outcome: outcome,
            title: "Coffee catch-up",
            organizerEmail: "alice@example.com",
            attendees: [try ICSAttendee(email: "bob@example.com", commonName: "Bob")],
            uid: "negotiation-1@dayward.example",
            dtStamp: FixedClock.date(2026, 8, 1, 12, 0, 0)
        )
        let text = try ICSWriter.calendar(method: .request, events: [event], prodID: "-//Dayward//EN")
        let logical = unfoldedLines(text)

        // Structural assertions (not a full golden string — see the
        // suite doc): the right method, the right UID, DTSTART/DTEND
        // matching the finalized slot's UTC instants, and the organizer/
        // attendee lines present.
        #expect(logical.contains("METHOD:REQUEST"))
        #expect(logical.contains("UID:negotiation-1@dayward.example"))
        #expect(logical.contains("DTSTART:20260803T150000Z"))
        #expect(logical.contains("DTEND:20260803T153000Z"))
        #expect(logical.contains("SUMMARY:Coffee catch-up"))
        #expect(logical.contains("ORGANIZER:mailto:alice@example.com"))
        #expect(logical.contains { $0.hasPrefix("ATTENDEE") && $0.contains("mailto:bob@example.com") })
    }

    @Test(
        "a non-finalized outcome throws FinalizedEventMapperError.outcomeNotFinalized",
        arguments: [NegotiationOutcome.declined, .expired, .cancelled]
    )
    func nonFinalizedOutcomeThrows(outcome: NegotiationOutcome) throws {
        #expect(throws: FinalizedEventMapperError.outcomeNotFinalized) {
            _ = try FinalizedEventMapper.icsEvent(
                outcome: outcome,
                title: "Coffee catch-up",
                organizerEmail: "alice@example.com",
                uid: "negotiation-2@dayward.example",
                dtStamp: FixedClock.date(2026, 8, 1, 12, 0, 0)
            )
        }
    }

    @Test("the slot:-based overload maps the same TimeSlot without going through a NegotiationOutcome")
    func slotBasedOverloadMatchesOutcomeBasedOverload() throws {
        let slot = try Self.fixedSlot()
        let viaSlot = try FinalizedEventMapper.icsEvent(
            slot: slot, title: "Coffee catch-up", organizerEmail: "alice@example.com",
            uid: "negotiation-3@dayward.example", dtStamp: FixedClock.date(2026, 8, 1, 12, 0, 0)
        )
        #expect(viaSlot.start == .utc(slot.start))
        #expect(viaSlot.end == .utc(slot.end))
    }
}
