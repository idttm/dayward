// ICSWriter.swift
// DaywardKit
//
// A pure iCalendar/iTIP serializer (RFC 5545 + RFC 5546). Turns `ICSEvent`
// values (ICSEvent.swift) into RFC 5545-conformant text.
//
// Determinism is load-bearing here: the same inputs must always produce
// byte-identical output. That means: fixed property order (no
// dictionary iteration), a fixed UTC calendar for date math (no ambient
// TimeZone/Locale.current), and no ambient clock or identifier
// generation anywhere in this file.
//
// SECURITY NOTE: `ICSEvent`/`ICSAttendee` validate email and CN shape at
// construction (ICSEvent.swift), but their properties are mutable `var`s
// afterward, so a value that validated at construction could still be
// mutated into something unsafe before it reaches this writer. Every
// function here that emits an email or a CN into the output
// RE-VALIDATES it first and throws rather than silently emitting —
// nothing is stripped or sanitized on the fly.

import Foundation

/// Errors building an iTIP REPLY calendar.
public enum ICSReplyError: Error, Sendable, Equatable {
    /// `replyingAttendee` didn't match any attendee's email on the event.
    case attendeeNotFound

    /// `partstat` was `.needsAction`. A REPLY exists to report a
    /// decision (RFC 5546 §3.2.3) — "no answer yet" is not a decision,
    /// so it isn't a valid REPLY participation status.
    case invalidParticipationStatus
}

/// Errors serializing a VCALENDAR.
public enum ICSWriterError: Error, Sendable, Equatable {
    /// A REQUEST's VEVENT had zero attendees. A meeting request with no
    /// one to request it of is not meaningful iTIP (RFC 5546 §3.2.1's
    /// component table lists ATTENDEE as required, 1+).
    case requestRequiresAtLeastOneAttendee

    /// A CANCEL's VEVENT didn't have `status == .cancelled`.
    case cancelRequiresCancelledStatus

    /// A CANCEL's VEVENT still had `sequence == 0`. This writer never
    /// bumps `sequence` itself (see `calendar(method:events:prodID:)`);
    /// it only enforces that the caller did.
    case cancelRequiresSequenceAtLeastOne

    /// An attendee's or the organizer's email didn't pass
    /// `ICSTextValidation.isValidEmailShape` at serialization time, even
    /// though it must have passed the same check at construction —
    /// meaning it was mutated afterward into something unsafe.
    case invalidAttendeeEmail
    case invalidOrganizerEmail

    /// An attendee's CN didn't pass `ICSTextValidation.isSafeCommonName`
    /// at serialization time (see `invalidAttendeeEmail`'s doc comment
    /// for why this can still happen after construction validated it).
    case invalidCommonName

    /// A `.utc` `ICSEventTime`'s Date has a UTC year outside 1...9999 —
    /// RFC 5545's DATE-TIME is a fixed 4-digit year, so this instant has
    /// no representable wire form.
    case utcYearOutOfRange

    /// A REPLY's VEVENT (`method: .reply`) didn't have EXACTLY one
    /// attendee. Enforced in `calendar(method:events:prodID:)` itself, as
    /// well as in the `reply(event:replyingAttendee:partstat:prodID:)`
    /// convenience, so a direct `calendar(method: .reply, ...)` call
    /// cannot bypass this rule (RFC 5546 §3.2.3: a REPLY's VEVENT MUST
    /// carry only the replying attendee's own ATTENDEE property).
    case replyRequiresExactlyOneAttendee

    /// A REPLY's single attendee still had `PARTSTAT == .needsAction` — "no
    /// answer yet" is not a decision, so it isn't a valid REPLY (RFC 5546
    /// §3.2.3). Enforced in `calendar(method:events:prodID:)` itself, like
    /// `.replyRequiresExactlyOneAttendee`.
    case replyRequiresDecidedParticipationStatus

    /// `calendar(method:events:prodID:)` was called with an empty `events`
    /// array. A VCALENDAR with zero VEVENTs is not meaningful iTIP for any
    /// method this package emits.
    case calendarRequiresAtLeastOneEvent
}

/// Serializes `ICSEvent` values into iCalendar (RFC 5545) text.
///
/// A pure namespace — no stored state, no instances. Every function is a
/// deterministic transform of its arguments.
public enum ICSWriter {
    /// The maximum content-line length in OCTETS (UTF-8 bytes), excluding
    /// the line break, per RFC 5545 §3.1.
    private static let maxLineOctets = 75

    // MARK: - Public API

    /// Builds a complete VCALENDAR document containing one VEVENT per
    /// entry in `events`.
    ///
    /// Property order within each VEVENT is fixed: UID, SEQUENCE,
    /// DTSTAMP, DTSTART, DTEND, SUMMARY, then the optional properties
    /// DESCRIPTION, LOCATION, then the required ORGANIZER, then ATTENDEE
    /// (one line per attendee, in `event.attendees` order), then STATUS.
    ///
    /// This function never mutates `sequence` or `status` — it only
    /// ENFORCES that the caller already put the event in a
    /// method-appropriate shape, and throws `ICSWriterError` if not:
    ///   - `.request`: every event must have at least one attendee.
    ///   - `.cancel`: every event must have `status == .cancelled` and
    ///     `sequence >= 1` (RFC 5546 §3.2.5 requires SEQUENCE to have
    ///     been incremented for a cancellation; bump it and set the
    ///     status on the `ICSEvent` yourself before calling this — this
    ///     function will never do either for you).
    ///   - `.reply`: every event must have EXACTLY one attendee, with
    ///     `participationStatus != .needsAction` — the SAME rule
    ///     `reply(event:replyingAttendee:partstat:prodID:)` enforces, checked
    ///     HERE too so a caller invoking this function directly with
    ///     `.reply` cannot bypass it. Using
    ///     `reply(event:replyingAttendee:partstat:prodID:)` is still the
    ///     recommended entry point — it also picks the single correct
    ///     ATTENDEE out of a full REQUEST's attendee list and decides the
    ///     PARTSTAT for you.
    /// `events` must be non-empty — a VCALENDAR with zero VEVENTs is not
    /// meaningful iTIP for any method this package emits.
    ///
    /// - Throws: `ICSWriterError.calendarRequiresAtLeastOneEvent` if
    ///   `events` is empty; `ICSWriterError` for a method/event shape
    ///   violation above, or for any organizer/attendee/date value that
    ///   fails defense-in-depth re-validation (see this file's SECURITY
    ///   NOTE).
    /// - Returns: CRLF-terminated, line-folded iCalendar text ending in
    ///   a trailing CRLF.
    public static func calendar(method: ICSMethod, events: [ICSEvent], prodID: String) throws -> String {
        guard !events.isEmpty else {
            throw ICSWriterError.calendarRequiresAtLeastOneEvent
        }
        var lines: [String] = []
        lines.append("BEGIN:VCALENDAR")
        lines.append("VERSION:2.0")
        lines.append("PRODID:\(escapeText(prodID))")
        lines.append("METHOD:\(method.rawValue)")
        for event in events {
            try validateMethodShape(method: method, event: event)
            lines.append(contentsOf: try veventLines(for: event))
        }
        lines.append("END:VCALENDAR")

        let folded = lines.map(foldLine)
        return folded.joined(separator: "\r\n") + "\r\n"
    }

    /// Builds an iTIP REPLY calendar (RFC 5546 §3.2.3) for one
    /// attendee's response to a REQUEST.
    ///
    /// Per §3.2.3, a REPLY's VEVENT MUST carry only the replying attendee's
    /// own ATTENDEE property — never the full attendee list from the
    /// original REQUEST. This looks up `replyingAttendee` in
    /// `event.attendees` (case-insensitive email match), builds a NEW
    /// `ICSEvent` (RE-VALIDATING through `ICSEvent.init` — `ICSEvent`'s
    /// stored properties are `let`) carrying only that one attendee with
    /// its PARTSTAT set to `partstat`, and serializes a calendar from it.
    ///
    /// - Parameter partstat: The attendee's decision. Must be
    ///   `.accepted`, `.declined`, or `.tentative` — `.needsAction`
    ///   describes the absence of a decision, so it can't be replied
    ///   with.
    /// - Throws: `ICSReplyError.attendeeNotFound` if no attendee on
    ///   `event` has that email; `ICSReplyError.invalidParticipationStatus`
    ///   if `partstat == .needsAction`; whatever `ICSEvent.init` throws
    ///   re-validating the rebuilt event (in practice unreachable here,
    ///   since every field but `attendees` is copied unchanged from an
    ///   already-valid `event`).
    public static func reply(
        event: ICSEvent,
        replyingAttendee: String,
        partstat: ICSParticipationStatus,
        prodID: String
    ) throws -> String {
        guard partstat != .needsAction else {
            throw ICSReplyError.invalidParticipationStatus
        }
        guard let attendee = event.attendees.first(where: {
            $0.email.caseInsensitiveCompare(replyingAttendee) == .orderedSame
        }) else {
            throw ICSReplyError.attendeeNotFound
        }
        var replyingAttendeeWithDecision = attendee
        replyingAttendeeWithDecision.participationStatus = partstat
        let replyEvent = try ICSEvent(
            uid: event.uid,
            sequence: event.sequence,
            dtStamp: event.dtStamp,
            start: event.start,
            end: event.end,
            summary: event.summary,
            description: event.description,
            location: event.location,
            organizerEmail: event.organizerEmail,
            attendees: [replyingAttendeeWithDecision],
            status: event.status
        )
        return try calendar(method: .reply, events: [replyEvent], prodID: prodID)
    }

    // MARK: - Method-aware shape enforcement

    private static func validateMethodShape(method: ICSMethod, event: ICSEvent) throws {
        switch method {
        case .request:
            guard !event.attendees.isEmpty else {
                throw ICSWriterError.requestRequiresAtLeastOneAttendee
            }
        case .cancel:
            guard event.status == .cancelled else {
                throw ICSWriterError.cancelRequiresCancelledStatus
            }
            guard event.sequence >= 1 else {
                throw ICSWriterError.cancelRequiresSequenceAtLeastOne
            }
        case .reply:
            // Enforced here as well as by the
            // reply(event:replyingAttendee:partstat:prodID:) convenience — see
            // calendar(method:events:prodID:)'s doc.
            guard event.attendees.count == 1 else {
                throw ICSWriterError.replyRequiresExactlyOneAttendee
            }
            guard event.attendees[0].participationStatus != .needsAction else {
                throw ICSWriterError.replyRequiresDecidedParticipationStatus
            }
        }
    }

    // MARK: - VEVENT assembly

    private static func veventLines(for event: ICSEvent) throws -> [String] {
        var lines: [String] = []
        lines.append("BEGIN:VEVENT")
        lines.append("UID:\(escapeText(event.uid))")
        lines.append("SEQUENCE:\(event.sequence)")
        lines.append("DTSTAMP:\(try utcDateTimeString(event.dtStamp))")
        lines.append(try dtProperty(name: "DTSTART", time: event.start))
        lines.append(try dtProperty(name: "DTEND", time: event.end))
        lines.append("SUMMARY:\(escapeText(event.summary))")
        if let description = event.description {
            lines.append("DESCRIPTION:\(escapeText(description))")
        }
        if let location = event.location {
            lines.append("LOCATION:\(escapeText(location))")
        }
        guard ICSTextValidation.isValidEmailShape(event.organizerEmail) else {
            throw ICSWriterError.invalidOrganizerEmail
        }
        lines.append("ORGANIZER:mailto:\(event.organizerEmail)")
        for attendee in event.attendees {
            lines.append(try attendeeLine(attendee))
        }
        if let status = event.status {
            lines.append("STATUS:\(status.rawValue)")
        }
        lines.append("END:VEVENT")
        return lines
    }

    private static func dtProperty(name: String, time: ICSEventTime) throws -> String {
        switch time {
        case .utc(let date):
            return "\(name):\(try utcDateTimeString(date))"
        case .allDay(let year, let month, let day):
            return "\(name);VALUE=DATE:\(dateOnlyString(year: year, month: month, day: day))"
        }
    }

    /// `ATTENDEE;CN=<name>;PARTSTAT=<status>;ROLE=<role>:mailto:<email>`
    /// (CN omitted when `commonName` is nil).
    ///
    /// - Throws: `ICSWriterError.invalidAttendeeEmail` /
    ///   `.invalidCommonName` on defense-in-depth re-validation failure
    ///   (see this file's SECURITY NOTE).
    private static func attendeeLine(_ attendee: ICSAttendee) throws -> String {
        guard ICSTextValidation.isValidEmailShape(attendee.email) else {
            throw ICSWriterError.invalidAttendeeEmail
        }
        if let commonName = attendee.commonName {
            guard ICSTextValidation.isSafeCommonName(commonName) else {
                throw ICSWriterError.invalidCommonName
            }
        }
        var params = ""
        if let commonName = attendee.commonName {
            params += ";CN=\(paramValue(commonName))"
        }
        params += ";PARTSTAT=\(attendee.participationStatus.rawValue)"
        params += ";ROLE=\(attendee.role.rawValue)"
        return "ATTENDEE\(params):mailto:\(attendee.email)"
    }

    // MARK: - TEXT escaping (RFC 5545 §3.3.11)

    /// Escapes a TEXT property value: backslash, semicolon, comma, and
    /// newline. CRLF, a lone CR and a lone LF each become one `\n`. Other
    /// C0 controls except HTAB, and DEL, are not valid in TEXT and are
    /// dropped.
    ///
    /// Works on Unicode scalars, not `Character`s: a comma, a backslash or
    /// a CR followed by a combining mark is one `Character` that compares
    /// unequal to the bare character and would pass through unescaped.
    private static func escapeText(_ text: String) -> String {
        var result = String.UnicodeScalarView()
        var previousWasCR = false
        for scalar in text.unicodeScalars {
            switch scalar {
            case "\\": result.append(contentsOf: "\\\\".unicodeScalars)
            case ";": result.append(contentsOf: "\\;".unicodeScalars)
            case ",": result.append(contentsOf: "\\,".unicodeScalars)
            case "\r": result.append(contentsOf: "\\n".unicodeScalars)
            case "\n":
                if !previousWasCR { result.append(contentsOf: "\\n".unicodeScalars) }
            default:
                let isControl = scalar.value < 0x20 || scalar.value == 0x7F
                if !isControl || scalar == "\t" { result.append(scalar) }
            }
            previousWasCR = scalar == "\r"
        }
        return String(result)
    }

    /// Quotes a parameter value (e.g. CN) when it contains a character
    /// that would otherwise be ambiguous in `;PARAM=value` position
    /// (RFC 5545 §3.2 param-value / QSAFE-CHAR). Values without any of
    /// COLON, SEMICOLON, or COMMA are left bare. Defense-in-depth only —
    /// `attendeeLine` rejects control characters and DQUOTE in `commonName`
    /// before this ever runs.
    ///
    /// Tests scalars, for the reason `escapeText` iterates them.
    private static func paramValue(_ value: String) -> String {
        if value.unicodeScalars.contains(where: { $0 == ":" || $0 == ";" || $0 == "," }) {
            return "\"\(value)\""
        }
        return value
    }

    // MARK: - Date formatting (fixed UTC, no ambient timezone/locale)

    /// `yyyyMMdd'T'HHmmss'Z'`, from the same proleptic Gregorian arithmetic
    /// the wire timestamps use (`DaywardTimestampEncoding`).
    ///
    /// - Throws: `ICSWriterError.utcYearOutOfRange` if `date`'s UTC year
    ///   isn't in 1...9999.
    private static func utcDateTimeString(_ date: Date) throws -> String {
        guard let civil = DaywardTimestampEncoding.civilTime(date) else {
            throw ICSWriterError.utcYearOutOfRange
        }
        return zeroPadded(civil.year, width: 4)
            + zeroPadded(civil.month, width: 2)
            + zeroPadded(civil.day, width: 2)
            + "T"
            + zeroPadded(civil.hour, width: 2)
            + zeroPadded(civil.minute, width: 2)
            + zeroPadded(civil.second, width: 2)
            + "Z"
    }

    /// `yyyyMMdd`. `year`/`month`/`day` are already validated by
    /// `ICSEvent.init` (real Gregorian date, year in 1...9999) before an
    /// `.allDay` value can exist, so no re-validation happens here.
    private static func dateOnlyString(year: Int, month: Int, day: Int) -> String {
        zeroPadded(year, width: 4) + zeroPadded(month, width: 2) + zeroPadded(day, width: 2)
    }

    /// Zero-pads an integer without going through any locale-sensitive
    /// number formatter (`String(format:)` can render digits in the
    /// current locale's numbering system on some platforms; this is
    /// plain ASCII digit math). Callers only ever pass values already
    /// known to be non-negative (validated years, or month/day/hour/
    /// minute/second from `DaywardTimestampEncoding.civilTime`).
    private static func zeroPadded(_ value: Int, width: Int) -> String {
        let digits = String(value)
        if digits.count >= width {
            return digits
        }
        return String(repeating: "0", count: width - digits.count) + digits
    }

    // MARK: - Line folding (RFC 5545 §3.1)

    /// Folds one logical content line into physical lines of at most 75
    /// octets each (excluding the CRLF break), joined by CRLF + a single
    /// space. Splits happen between Swift `Character`s (extended grapheme
    /// clusters), so an emoji ZWJ sequence is not divided across a fold. A
    /// `Character` too large for a line of its own is split between its
    /// Unicode scalars instead; a multi-byte UTF-8 sequence is never split
    /// (RFC 5545 §3.1: "Multi-octet characters MUST remain in a single
    /// line.").
    ///
    /// The first physical line gets the full 75-octet budget; each
    /// continuation line reserves 1 octet for its leading space, so its
    /// content budget is 74 octets.
    private static func foldLine(_ line: String) -> String {
        var output = ""
        var buffer = ""
        var bufferOctets = 0
        var isFirstLine = true

        func append(_ piece: String) {
            let pieceOctets = piece.utf8.count
            let budget = isFirstLine ? maxLineOctets : maxLineOctets - 1
            if bufferOctets > 0 && bufferOctets + pieceOctets > budget {
                output += buffer
                output += "\r\n "
                buffer = ""
                bufferOctets = 0
                isFirstLine = false
            }
            buffer += piece
            bufferOctets += pieceOctets
        }

        for character in line {
            let piece = String(character)
            if piece.utf8.count > maxLineOctets - 1 {
                piece.unicodeScalars.forEach { append(String($0)) }
            } else {
                append(piece)
            }
        }
        output += buffer
        return output
    }
}
