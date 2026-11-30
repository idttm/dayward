// NegotiationTests.swift
// DaywardKitTests
//
// Swift Testing suite for the negotiation types: the DaywardIntentType
// registry, TimeSlot/Proposal/CounterProposal wire types,
// NegotiationOutcome, NegotiationTimeoutPolicy, and
// NegotiationStateMachine. All fixtures use fixed, hand-constructed dates
// (no Date()/UUID()) so encodings and TTL math are reproducible.
//
// Covers, among others: stale confirms surviving a counter,
// finalize with no proposal ever exchanged, role-bound opening direction,
// round-checked counterSent, decline/cancel provenance,
// Proposal/CounterProposal field validation, and the FinalizeNonce-typed
// finalize payload.

import Foundation
import Testing
@testable import DaywardKit

/// Builds a fixed UTC instant on 2026-08-02 (or `day`), whole-second
/// precision, so golden JSON stays byte-identical across runs.
private func fixedDate(day: Int = 2, hour: Int, minute: Int = 0, second: Int = 0) -> Date {
    var components = DateComponents()
    components.year = 2026
    components.month = 8
    components.day = day
    components.hour = hour
    components.minute = minute
    components.second = second
    var calendar = Calendar(identifier: .gregorian)
    calendar.timeZone = TimeZone(identifier: "UTC")!
    return calendar.date(from: components)!
}

/// A 12:00–13:00 UTC slot on the fixed fixture day.
private func fixedSlot() throws -> TimeSlot {
    try TimeSlot(start: fixedDate(hour: 12), end: fixedDate(hour: 13))
}

@Suite("DaywardIntentType")
struct DaywardIntentTypeTests {
    @Test("meetInvite round-trips to the pinned wire string")
    func meetInviteRoundTrips() throws {
        let data = try DaywardWireCoding.encoder().encode(DaywardIntentType.meetInvite)
        #expect(String(decoding: data, as: UTF8.self) == "\"meet.invite.v1\"")
        let decoded = try DaywardWireCoding.decoder().decode(DaywardIntentType.self, from: data)
        #expect(decoded == .meetInvite)
    }

    @Test("decoding an unrecognized intent string throws unknownIntent")
    func decodingUnknownIntentThrows() throws {
        let json = try JSONEncoder().encode("meet.group.v1")
        do {
            _ = try DaywardWireCoding.decoder().decode(DaywardIntentType.self, from: json)
            Issue.record("expected DaywardIntentTypeError.unknownIntent but decode succeeded")
        } catch let error as DaywardIntentTypeError {
            #expect(error == .unknownIntent("meet.group.v1"))
        } catch {
            Issue.record("expected DaywardIntentTypeError, got \(error)")
        }
    }
}

@Suite("TimeSlot")
struct TimeSlotTests {
    @Test("encodes to the exact pinned golden JSON")
    func encodesGoldenFixture() throws {
        let slot = try fixedSlot()
        let data = try DaywardWireCoding.encoder().encode(slot)
        let golden = "{\"end\":\"2026-08-02T13:00:00Z\",\"start\":\"2026-08-02T12:00:00Z\"}"
        #expect(String(decoding: data, as: UTF8.self) == golden)
    }

    @Test("round-trips through Codable to an equal value")
    func roundTrips() throws {
        let slot = try fixedSlot()
        let data = try DaywardWireCoding.encoder().encode(slot)
        let decoded = try DaywardWireCoding.decoder().decode(TimeSlot.self, from: data)
        #expect(decoded == slot)
    }

    @Test(
        "end not strictly after start throws invalidTimeSlot",
        arguments: [
            (fixedDate(hour: 12), fixedDate(hour: 12)),  // equal
            (fixedDate(hour: 13), fixedDate(hour: 12))   // end before start
        ]
    )
    func endNotAfterStartThrows(start: Date, end: Date) throws {
        do {
            _ = try TimeSlot(start: start, end: end)
            Issue.record("expected NegotiationError.invalidTimeSlot but init succeeded")
        } catch let error as NegotiationError {
            #expect(error == .invalidTimeSlot(start: start, end: end))
        } catch {
            Issue.record("expected NegotiationError, got \(error)")
        }
    }

    @Test("fractional-second inputs are canonicalized to the whole second")
    func canonicalizesSubseconds() throws {
        let slot = try TimeSlot(
            start: fixedDate(hour: 12).addingTimeInterval(0.9),
            end: fixedDate(hour: 13).addingTimeInterval(0.1)
        )
        #expect(slot.start == fixedDate(hour: 12))
        #expect(slot.end == fixedDate(hour: 13))
    }

    @Test("a sub-second-duration slot (positive pre-floor, zero post-floor) throws invalidTimeSlot")
    func subSecondDurationSlotThrows() throws {
        let start = fixedDate(hour: 12)
        let end = start.addingTimeInterval(0.5)
        do {
            _ = try TimeSlot(start: start, end: end)
            Issue.record("expected NegotiationError.invalidTimeSlot but init succeeded")
        } catch let error as NegotiationError {
            #expect(error == .invalidTimeSlot(start: start, end: start))
        } catch {
            Issue.record("expected NegotiationError, got \(error)")
        }
    }
}

@Suite("Proposal")
struct ProposalTests {
    @Test("encodes to the exact pinned golden JSON with optionals present")
    func encodesGoldenFixtureWithOptionals() throws {
        let proposal = try Proposal(
            proposalId: "prop-1", slots: [try fixedSlot()], title: "Coffee catch-up",
            location: "Blue Bottle", note: "flexible after 2pm"
        )
        let data = try DaywardWireCoding.encoder().encode(proposal)
        let golden = "{\"location\":\"Blue Bottle\",\"note\":\"flexible after 2pm\"," +
            "\"proposal_id\":\"prop-1\",\"slots\":[{\"end\":\"2026-08-02T13:00:00Z\"," +
            "\"start\":\"2026-08-02T12:00:00Z\"}],\"title\":\"Coffee catch-up\"}"
        #expect(String(decoding: data, as: UTF8.self) == golden)
    }

    @Test("omits location and note from the wire when nil (not encoded as null)")
    func omitsOptionalsWhenNil() throws {
        let proposal = try Proposal(proposalId: "prop-2", slots: [try fixedSlot()], title: "Standup")
        let data = try DaywardWireCoding.encoder().encode(proposal)
        let encoded = String(decoding: data, as: UTF8.self)
        let golden = "{\"proposal_id\":\"prop-2\",\"slots\":[{\"end\":\"2026-08-02T13:00:00Z\"," +
            "\"start\":\"2026-08-02T12:00:00Z\"}],\"title\":\"Standup\"}"
        #expect(encoded == golden)
        #expect(!encoded.contains("null"))

        let decoded = try DaywardWireCoding.decoder().decode(Proposal.self, from: data)
        #expect(decoded.location == nil)
        #expect(decoded.note == nil)
    }

    @Test("slot count outside 1...5 throws invalidSlotCount", arguments: [0, 6])
    func invalidSlotCountThrows(count: Int) throws {
        let slots = try (0..<count).map { offset in
            try TimeSlot(start: fixedDate(hour: 12 + offset), end: fixedDate(hour: 13 + offset))
        }
        do {
            _ = try Proposal(proposalId: "prop-1", slots: slots, title: "Standup")
            Issue.record("expected NegotiationError.invalidSlotCount(\(count)) but init succeeded")
        } catch let error as NegotiationError {
            #expect(error == .invalidSlotCount(count))
        } catch {
            Issue.record("expected NegotiationError, got \(error)")
        }
    }

    @Test("empty or whitespace-only title throws emptyTitle", arguments: ["", "   ", "\n\t"])
    func emptyOrWhitespaceTitleThrows(title: String) throws {
        do {
            _ = try Proposal(proposalId: "prop-1", slots: [try fixedSlot()], title: title)
            Issue.record("expected NegotiationError.emptyTitle but init succeeded")
        } catch let error as NegotiationError {
            #expect(error == .emptyTitle)
        } catch {
            Issue.record("expected NegotiationError, got \(error)")
        }
    }

    @Test("empty proposalId throws emptyProposalId")
    func emptyProposalIdThrows() throws {
        do {
            _ = try Proposal(proposalId: "", slots: [try fixedSlot()], title: "Standup")
            Issue.record("expected NegotiationError.emptyProposalId but init succeeded")
        } catch let error as NegotiationError {
            #expect(error == .emptyProposalId)
        } catch {
            Issue.record("expected NegotiationError, got \(error)")
        }
    }

    @Test("duplicate slots (equal after canonicalization) throws duplicateSlots")
    func duplicateSlotsThrows() throws {
        let slot = try fixedSlot()
        do {
            _ = try Proposal(proposalId: "prop-1", slots: [slot, slot], title: "Standup")
            Issue.record("expected NegotiationError.duplicateSlots but init succeeded")
        } catch let error as NegotiationError {
            #expect(error == .duplicateSlots)
        } catch {
            Issue.record("expected NegotiationError, got \(error)")
        }
    }

    @Test("decoding raw JSON with zero slots throws invalidSlotCount via the decode path")
    func decodingZeroSlotsThrows() {
        let json = Data("{\"proposal_id\":\"prop-1\",\"slots\":[],\"title\":\"Standup\"}".utf8)
        do {
            _ = try DaywardWireCoding.decoder().decode(Proposal.self, from: json)
            Issue.record("expected NegotiationError.invalidSlotCount(0) but decode succeeded")
        } catch let error as NegotiationError {
            #expect(error == .invalidSlotCount(0))
        } catch {
            Issue.record("expected NegotiationError, got \(error)")
        }
    }

    @Test("decoding raw JSON with an empty title throws emptyTitle via the decode path")
    func decodingEmptyTitleThrows() {
        let json = Data("""
        {"proposal_id":"prop-1","slots":[{"end":"2026-08-02T13:00:00Z",\
        "start":"2026-08-02T12:00:00Z"}],"title":""}
        """.utf8)
        do {
            _ = try DaywardWireCoding.decoder().decode(Proposal.self, from: json)
            Issue.record("expected NegotiationError.emptyTitle but decode succeeded")
        } catch let error as NegotiationError {
            #expect(error == .emptyTitle)
        } catch {
            Issue.record("expected NegotiationError, got \(error)")
        }
    }

    @Test("decoding raw JSON with duplicate slots throws duplicateSlots via the decode path")
    func decodingDuplicateSlotsThrows() {
        let json = Data("""
        {"proposal_id":"prop-1","slots":[{"end":"2026-08-02T13:00:00Z",\
        "start":"2026-08-02T12:00:00Z"},{"end":"2026-08-02T13:00:00Z",\
        "start":"2026-08-02T12:00:00Z"}],"title":"Standup"}
        """.utf8)
        do {
            _ = try DaywardWireCoding.decoder().decode(Proposal.self, from: json)
            Issue.record("expected NegotiationError.duplicateSlots but decode succeeded")
        } catch let error as NegotiationError {
            #expect(error == .duplicateSlots)
        } catch {
            Issue.record("expected NegotiationError, got \(error)")
        }
    }

    // MARK: - Title/location/note control-character rejection + length caps

    @Test("a title containing a control character (surviving trim) throws invalidField(name: \"title\")")
    func titleWithControlCharacterThrows() throws {
        do {
            _ = try Proposal(proposalId: "prop-1", slots: [try fixedSlot()], title: "Coffee\u{07}chat")
            Issue.record("expected NegotiationError.invalidField(name: \"title\") but init succeeded")
        } catch let error as NegotiationError {
            #expect(error == .invalidField(name: "title"))
        } catch {
            Issue.record("expected NegotiationError, got \(error)")
        }
    }

    @Test("a location containing a control character throws invalidField(name: \"location\")")
    func locationWithControlCharacterThrows() throws {
        do {
            _ = try Proposal(
                proposalId: "prop-1", slots: [try fixedSlot()], title: "Coffee",
                location: "Cafe\r\nX-INJECTED:true"
            )
            Issue.record("expected NegotiationError.invalidField(name: \"location\") but init succeeded")
        } catch let error as NegotiationError {
            #expect(error == .invalidField(name: "location"))
        } catch {
            Issue.record("expected NegotiationError, got \(error)")
        }
    }

    @Test("a note containing a control character throws invalidField(name: \"note\")")
    func noteWithControlCharacterThrows() throws {
        do {
            _ = try Proposal(
                proposalId: "prop-1", slots: [try fixedSlot()], title: "Coffee",
                note: "flexible\u{0007}after 2pm"
            )
            Issue.record("expected NegotiationError.invalidField(name: \"note\") but init succeeded")
        } catch let error as NegotiationError {
            #expect(error == .invalidField(name: "note"))
        } catch {
            Issue.record("expected NegotiationError, got \(error)")
        }
    }

    // MARK: - SECURITY.md §15.4 — bidi controls in title/location/note

    /// §15.4 names `title`, `location` and `note` alongside
    /// `display_name`: all four arrive from a not-yet-fully-trusted peer
    /// and reach a human deciding whether to accept. The reason string is
    /// `invalidField(name:)` (`invalid_text` on the wire) — see `ProposalFieldValidation.validateField`'s doc.
    @Test(
        "every one of the twelve Bidi_Control=Yes scalars is refused in title, location and note (§15.4)",
        arguments: [
            0x061C, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
            0x2066, 0x2067, 0x2068, 0x2069
        ] as [UInt32]
    )
    func everyBidiControlScalarIsRefusedInProposalFields(scalar: UInt32) throws {
        let tainted = "Coffee\(Unicode.Scalar(scalar)!)chat"
        let label = "U+\(String(format: "%04X", scalar))"
        #expect(throws: NegotiationError.invalidField(name: "title"), "\(label) in title") {
            _ = try Proposal(proposalId: "prop-1", slots: [try fixedSlot()], title: tainted)
        }
        #expect(throws: NegotiationError.invalidField(name: "location"), "\(label) in location") {
            _ = try Proposal(
                proposalId: "prop-1", slots: [try fixedSlot()], title: "Coffee", location: tainted
            )
        }
        #expect(throws: NegotiationError.invalidField(name: "note"), "\(label) in note") {
            _ = try Proposal(
                proposalId: "prop-1", slots: [try fixedSlot()], title: "Coffee", note: tainted
            )
        }
    }

    /// THE LINE THE VECTOR HOLDS. `wire_encoding.json`'s
    /// `accept_title_line_separator_not_escaped` pins a mid-string U+2028
    /// in a proposal title as ACCEPTED, and every port conforms to it. If
    /// this test starts failing, the §15.4 rule was widened past the
    /// twelve bidi controls into `Zl`/`Zp` or the whole `Cf` category and
    /// a shipped conformance vector has been broken.
    @Test("U+2028/U+2029 and the non-bidi format characters stay ACCEPTED in a title (the vector's line)")
    func separatorsAndNonBidiFormatCharactersStayAccepted() throws {
        for title in ["Meet\u{2028}Us", "Meet\u{2029}Us", "👩‍👩‍👧 lunch", "بی\u{200C}نظیر", "Meet\u{FEFF}Us"] {
            _ = try Proposal(proposalId: "prop-1", slots: [try fixedSlot()], title: title)
        }
    }

    /// The bidi scan sits with the ASCII-control scan, AFTER the emptiness
    /// check, so a title of nothing but whitespace reports `.emptyTitle`.
    /// This ordering is deliberately the
    /// REVERSE of `ThreadMessageFieldValidation.validateText`'s; the
    /// shared thing is the set, not the order.
    @Test("emptiness is checked before the bidi scan (a blank title reports emptyTitle)")
    func emptinessPrecedesTheBidiScanForTitle() throws {
        #expect(throws: NegotiationError.emptyTitle) {
            _ = try Proposal(proposalId: "prop-1", slots: [try fixedSlot()], title: "  \u{2028} ")
        }
        // A lone bidi control does NOT trim, so it survives to the field
        // check and is reported as an invalid field rather than emptiness.
        #expect(throws: NegotiationError.invalidField(name: "title")) {
            _ = try Proposal(proposalId: "prop-1", slots: [try fixedSlot()], title: "\u{202E}")
        }
    }

    @Test("a title over 200 Unicode scalars throws invalidField(name: \"title\")")
    func overlongTitleThrows() throws {
        let tooLong = String(repeating: "a", count: 201)
        #expect(throws: NegotiationError.invalidField(name: "title")) {
            _ = try Proposal(proposalId: "prop-1", slots: [try fixedSlot()], title: tooLong)
        }
    }

    @Test("a title at exactly 200 Unicode scalars is accepted")
    func exactly200CharacterTitleSucceeds() throws {
        let atLimit = String(repeating: "a", count: 200)
        let proposal = try Proposal(proposalId: "prop-1", slots: [try fixedSlot()], title: atLimit)
        #expect(proposal.title == atLimit)
    }

    @Test("a location over 500 Unicode scalars throws invalidField(name: \"location\")")
    func overlongLocationThrows() throws {
        let tooLong = String(repeating: "a", count: 501)
        #expect(throws: NegotiationError.invalidField(name: "location")) {
            _ = try Proposal(proposalId: "prop-1", slots: [try fixedSlot()], title: "Coffee", location: tooLong)
        }
    }

    @Test("a note over 2000 Unicode scalars throws invalidField(name: \"note\")")
    func overlongNoteThrows() throws {
        let tooLong = String(repeating: "a", count: 2001)
        #expect(throws: NegotiationError.invalidField(name: "note")) {
            _ = try Proposal(proposalId: "prop-1", slots: [try fixedSlot()], title: "Coffee", note: tooLong)
        }
    }

    @Test("decoding raw JSON with an overlong title throws invalidField via the decode path")
    func decodingOverlongTitleThrows() {
        let tooLong = String(repeating: "a", count: 201)
        let json = Data("""
        {"proposal_id":"prop-1","slots":[{"end":"2026-08-02T13:00:00Z",\
        "start":"2026-08-02T12:00:00Z"}],"title":"\(tooLong)"}
        """.utf8)
        do {
            _ = try DaywardWireCoding.decoder().decode(Proposal.self, from: json)
            Issue.record("expected NegotiationError.invalidField(name: \"title\") but decode succeeded")
        } catch let error as NegotiationError {
            #expect(error == .invalidField(name: "title"))
        } catch {
            Issue.record("expected NegotiationError, got \(error)")
        }
    }
}

@Suite("CounterProposal")
struct CounterProposalTests {
    @Test("encodes to the exact pinned golden JSON")
    func encodesGoldenFixture() throws {
        let counter = try CounterProposal(
            proposalId: "prop-1", slots: [try fixedSlot()], title: "Coffee catch-up", round: 1
        )
        let data = try DaywardWireCoding.encoder().encode(counter)
        let golden = "{\"proposal_id\":\"prop-1\",\"round\":1,\"slots\":[{\"end\":\"2026-08-02T13:00:00Z\"," +
            "\"start\":\"2026-08-02T12:00:00Z\"}],\"title\":\"Coffee catch-up\"}"
        #expect(String(decoding: data, as: UTF8.self) == golden)
    }

    @Test("round outside 1...2 throws roundLimitExceeded", arguments: [0, 3])
    func invalidRoundThrows(round: Int) throws {
        do {
            _ = try CounterProposal(
                proposalId: "prop-1", slots: [try fixedSlot()], title: "Coffee catch-up", round: round
            )
            Issue.record("expected NegotiationError.roundLimitExceeded(\(round)) but init succeeded")
        } catch let error as NegotiationError {
            #expect(error == .roundLimitExceeded(round))
        } catch {
            Issue.record("expected NegotiationError, got \(error)")
        }
    }

    @Test("duplicate slots (equal after canonicalization) throws duplicateSlots")
    func duplicateSlotsThrows() throws {
        let slot = try fixedSlot()
        do {
            _ = try CounterProposal(proposalId: "prop-1", slots: [slot, slot], title: "Coffee catch-up", round: 1)
            Issue.record("expected NegotiationError.duplicateSlots but init succeeded")
        } catch let error as NegotiationError {
            #expect(error == .duplicateSlots)
        } catch {
            Issue.record("expected NegotiationError, got \(error)")
        }
    }

    @Test("decoding raw JSON with round 3 throws roundLimitExceeded via the decode path")
    func decodingRoundThreeThrows() {
        let json = Data("""
        {"proposal_id":"prop-1","round":3,"slots":[{"end":"2026-08-02T13:00:00Z",\
        "start":"2026-08-02T12:00:00Z"}],"title":"Coffee catch-up"}
        """.utf8)
        do {
            _ = try DaywardWireCoding.decoder().decode(CounterProposal.self, from: json)
            Issue.record("expected NegotiationError.roundLimitExceeded(3) but decode succeeded")
        } catch let error as NegotiationError {
            #expect(error == .roundLimitExceeded(3))
        } catch {
            Issue.record("expected NegotiationError, got \(error)")
        }
    }

    // MARK: - Shares Proposal's field hygiene (same ProposalFieldValidation)

    @Test("a title containing a control character throws invalidField(name: \"title\")")
    func titleWithControlCharacterThrows() throws {
        #expect(throws: NegotiationError.invalidField(name: "title")) {
            _ = try CounterProposal(
                proposalId: "prop-1", slots: [try fixedSlot()], title: "Coffee\u{07}chat", round: 1
            )
        }
    }

    @Test("a note over 2000 Unicode scalars throws invalidField(name: \"note\")")
    func overlongNoteThrows() throws {
        let tooLong = String(repeating: "a", count: 2001)
        #expect(throws: NegotiationError.invalidField(name: "note")) {
            _ = try CounterProposal(
                proposalId: "prop-1", slots: [try fixedSlot()], title: "Coffee catch-up", note: tooLong, round: 1
            )
        }
    }
}

@Suite("NegotiationOutcome")
struct NegotiationOutcomeTests {
    private static let fixedNonceBytes: [UInt8] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]

    @Test("finalized (FinalizeNonce-typed) encodes to the exact pinned golden JSON")
    func finalizedEncodesGoldenFixture() throws {
        let nonce = try FinalizeNonce(bytes: Self.fixedNonceBytes)
        let outcome = NegotiationOutcome.finalized(slot: try fixedSlot(), nonce: nonce)
        let data = try DaywardWireCoding.encoder().encode(outcome)
        let golden = "{\"nonce\":\"000102030405060708090a0b0c0d0e0f\",\"outcome\":\"finalized\"," +
            "\"slot\":{\"end\":\"2026-08-02T13:00:00Z\",\"start\":\"2026-08-02T12:00:00Z\"}}"
        #expect(String(decoding: data, as: UTF8.self) == golden)

        let decoded = try DaywardWireCoding.decoder().decode(NegotiationOutcome.self, from: data)
        #expect(decoded == outcome)
    }

    @Test(
        "each terminal-only case encodes to its exact pinned golden JSON",
        arguments: [
            (NegotiationOutcome.declined, "{\"outcome\":\"declined\"}"),
            (NegotiationOutcome.expired, "{\"outcome\":\"expired\"}"),
            (NegotiationOutcome.cancelled, "{\"outcome\":\"cancelled\"}")
        ]
    )
    func terminalOnlyCasesEncodeGoldenFixture(outcome: NegotiationOutcome, golden: String) throws {
        let data = try DaywardWireCoding.encoder().encode(outcome)
        #expect(String(decoding: data, as: UTF8.self) == golden)
        let decoded = try DaywardWireCoding.decoder().decode(NegotiationOutcome.self, from: data)
        #expect(decoded == outcome)
    }

    @Test("decoding declined with an unrecognized extra key ignores it and stores nothing (lenient-read superset)")
    func decodingDeclinedIgnoresExtraKey() throws {
        let json = Data("{\"outcome\":\"declined\",\"reason\":\"just because\"}".utf8)
        let decoded = try DaywardWireCoding.decoder().decode(NegotiationOutcome.self, from: json)
        #expect(decoded == .declined)
    }

    @Test("decoding an unrecognized outcome discriminator throws")
    func decodingUnknownDiscriminatorThrows() {
        let json = Data("{\"outcome\":\"bogus\"}".utf8)
        #expect(throws: (any Error).self) {
            try DaywardWireCoding.decoder().decode(NegotiationOutcome.self, from: json)
        }
    }
}

@Suite("NegotiationTimeoutPolicy")
struct NegotiationTimeoutPolicyTests {
    @Test("proposal TTL boundary: exactly 48h is not yet expired, 48h+1s is expired")
    func proposalTTLBoundary() {
        let sentAt = fixedDate(hour: 0)
        #expect(!NegotiationTimeoutPolicy.isProposalExpired(
            sentAt: sentAt, now: sentAt.addingTimeInterval(NegotiationTimeoutPolicy.proposalTTL)
        ))
        #expect(NegotiationTimeoutPolicy.isProposalExpired(
            sentAt: sentAt, now: sentAt.addingTimeInterval(NegotiationTimeoutPolicy.proposalTTL + 1)
        ))
    }

    @Test("negotiation TTL boundary: exactly 72h is not yet expired, 72h+1s is expired")
    func negotiationTTLBoundary() {
        let openedAt = fixedDate(hour: 0)
        #expect(!NegotiationTimeoutPolicy.isNegotiationExpired(
            openedAt: openedAt, now: openedAt.addingTimeInterval(NegotiationTimeoutPolicy.negotiationTTL)
        ))
        #expect(NegotiationTimeoutPolicy.isNegotiationExpired(
            openedAt: openedAt, now: openedAt.addingTimeInterval(NegotiationTimeoutPolicy.negotiationTTL + 1)
        ))
    }
}

@Suite("NegotiationStateMachine")
struct NegotiationStateMachineTests {
    @Test("full happy path: proposal, 2 counter rounds (each resetting confirms), re-confirm, finalize")
    func happyPathToFinalize() throws {
        var machine = NegotiationStateMachine(role: .initiator)
        machine = try machine.receiving(.proposalSent(id: "prop-1"))
        #expect(machine.hasActiveProposal)
        #expect(machine.state == .working)
        #expect(machine.currentProposalId == "prop-1")

        machine = try machine.receiving(.counterReceived(round: 1, id: "prop-1-c1"))
        #expect(machine.counterRoundsUsed == 1)
        #expect(machine.state == .working)
        #expect(machine.currentProposalId == "prop-1-c1")

        machine = try machine.receiving(.counterSent(round: 2, id: "prop-1-c2"))
        #expect(machine.counterRoundsUsed == 2)
        #expect(machine.state == .working)
        #expect(machine.currentProposalId == "prop-1-c2")

        machine = try machine.receiving(.humanConfirmed(side: .initiator))
        #expect(machine.initiatorConfirmed)
        #expect(machine.state == .inputRequired)

        machine = try machine.receiving(.humanConfirmed(side: .responder))
        #expect(machine.responderConfirmed)
        #expect(machine.state == .inputRequired)

        machine = try machine.receiving(.finalizeReceived(proposalId: "prop-1-c2"))
        #expect(machine.state == .completed)
        #expect(machine.terminalCause == .finalized)
    }

    @Test("a third counter round throws illegalTransition")
    func thirdCounterThrows() throws {
        var machine = NegotiationStateMachine(role: .initiator)
        machine = try machine.receiving(.proposalSent(id: "prop-1"))
        machine = try machine.receiving(.counterReceived(round: 1, id: "prop-1-c1"))
        machine = try machine.receiving(.counterSent(round: 2, id: "prop-1-c2"))
        #expect(machine.counterRoundsUsed == 2)

        do {
            _ = try machine.receiving(.counterSent(round: 3, id: "prop-1-c3"))
            Issue.record("expected illegalTransition but receiving(_:) succeeded")
        } catch let error as NegotiationError {
            #expect(error == .illegalTransition(from: .working, event: .counterSent(round: 3, id: "prop-1-c3")))
        } catch {
            Issue.record("expected NegotiationError, got \(error)")
        }
    }

    @Test("counterSent with a non-monotonic round throws illegalTransition")
    func counterSentWrongRoundThrows() throws {
        let machine = NegotiationStateMachine(role: .initiator)
        do {
            _ = try machine.receiving(.counterSent(round: 2, id: "prop-1-c2"))
            Issue.record("expected illegalTransition but receiving(_:) succeeded")
        } catch let error as NegotiationError {
            #expect(error == .illegalTransition(from: .working, event: .counterSent(round: 2, id: "prop-1-c2")))
        } catch {
            Issue.record("expected NegotiationError, got \(error)")
        }
    }

    @Test("finalize without both confirms throws illegalTransition")
    func finalizeWithoutBothConfirmsThrows() throws {
        var machine = NegotiationStateMachine(role: .initiator)
        machine = try machine.receiving(.proposalSent(id: "prop-1"))
        do {
            _ = try machine.receiving(.finalizeReceived(proposalId: "prop-1"))
            Issue.record("expected illegalTransition but receiving(_:) succeeded")
        } catch let error as NegotiationError {
            #expect(error == .illegalTransition(from: .working, event: .finalizeReceived(proposalId: "prop-1")))
        } catch {
            Issue.record("expected NegotiationError, got \(error)")
        }
    }

    @Test("humanConfirmed before any proposal throws illegalTransition")
    func confirmBeforeProposalThrows() throws {
        let machine = NegotiationStateMachine(role: .initiator)
        do {
            _ = try machine.receiving(.humanConfirmed(side: .initiator))
            Issue.record("expected illegalTransition but receiving(_:) succeeded")
        } catch let error as NegotiationError {
            #expect(error == .illegalTransition(from: .working, event: .humanConfirmed(side: .initiator)))
        } catch {
            Issue.record("expected NegotiationError, got \(error)")
        }
    }

    @Test("finalizeReceived before any proposal throws illegalTransition")
    func finalizeBeforeProposalThrows() throws {
        let machine = NegotiationStateMachine(role: .initiator)
        #expect(machine.currentProposalId == nil)
        do {
            _ = try machine.receiving(.finalizeReceived(proposalId: "prop-1"))
            Issue.record("expected illegalTransition but receiving(_:) succeeded")
        } catch let error as NegotiationError {
            #expect(error == .illegalTransition(from: .working, event: .finalizeReceived(proposalId: "prop-1")))
        } catch {
            Issue.record("expected NegotiationError, got \(error)")
        }
    }

    @Test("a successful counter resets both confirm flags: both-confirm-then-counter-then-finalize throws")
    func bothConfirmThenCounterThenFinalizeThrows() throws {
        var machine = NegotiationStateMachine(role: .initiator)
        machine = try machine.receiving(.proposalSent(id: "prop-1"))
        machine = try machine.receiving(.humanConfirmed(side: .initiator))
        machine = try machine.receiving(.humanConfirmed(side: .responder))
        #expect(machine.initiatorConfirmed && machine.responderConfirmed)

        machine = try machine.receiving(.counterReceived(round: 1, id: "prop-1-c1"))
        #expect(!machine.initiatorConfirmed && !machine.responderConfirmed)
        #expect(machine.state == .working)

        do {
            _ = try machine.receiving(.finalizeReceived(proposalId: "prop-1-c1"))
            Issue.record("expected illegalTransition but receiving(_:) succeeded")
        } catch let error as NegotiationError {
            #expect(error == .illegalTransition(from: .working, event: .finalizeReceived(proposalId: "prop-1-c1")))
        } catch {
            Issue.record("expected NegotiationError, got \(error)")
        }
    }

    @Test("one confirm, a counter, then the other confirms: finalize still throws (first side must re-confirm)")
    func oneConfirmThenCounterThenOtherConfirmThrows() throws {
        var machine = NegotiationStateMachine(role: .initiator)
        machine = try machine.receiving(.proposalSent(id: "prop-1"))
        machine = try machine.receiving(.humanConfirmed(side: .initiator))
        #expect(machine.initiatorConfirmed)

        machine = try machine.receiving(.counterReceived(round: 1, id: "prop-1-c1"))
        #expect(!machine.initiatorConfirmed)

        machine = try machine.receiving(.humanConfirmed(side: .responder))
        #expect(machine.responderConfirmed)
        #expect(!machine.initiatorConfirmed)

        do {
            _ = try machine.receiving(.finalizeReceived(proposalId: "prop-1-c1"))
            Issue.record("expected illegalTransition but receiving(_:) succeeded")
        } catch let error as NegotiationError {
            #expect(error == .illegalTransition(from: .inputRequired, event: .finalizeReceived(proposalId: "prop-1-c1")))
        } catch {
            Issue.record("expected NegotiationError, got \(error)")
        }
    }

    @Test("any event after a terminal state throws illegalTransition")
    func eventAfterTerminalThrows() throws {
        var machine = NegotiationStateMachine(role: .responder)
        machine = try machine.receiving(.proposalReceived(id: "prop-1"))
        let declined = try machine.receiving(.declineReceived)
        #expect(declined.state == .cancelled)
        #expect(declined.terminalCause == .declined)

        do {
            _ = try declined.receiving(.declineReceived)
            Issue.record("expected illegalTransition but receiving(_:) succeeded")
        } catch let error as NegotiationError {
            #expect(error == .illegalTransition(from: .cancelled, event: .declineReceived))
        } catch {
            Issue.record("expected NegotiationError, got \(error)")
        }
    }

    @Test("decline and cancel both land on .cancelled but yield distinct terminalCause")
    func declineAndCancelYieldDistinctCauses() throws {
        var declinedMachine = NegotiationStateMachine(role: .responder)
        declinedMachine = try declinedMachine.receiving(.proposalReceived(id: "prop-1"))
        declinedMachine = try declinedMachine.receiving(.declineReceived)
        #expect(declinedMachine.state == .cancelled)
        #expect(declinedMachine.terminalCause == .declined)

        var cancelledMachine = NegotiationStateMachine(role: .responder)
        cancelledMachine = try cancelledMachine.receiving(.proposalReceived(id: "prop-1"))
        cancelledMachine = try cancelledMachine.receiving(.cancelReceived)
        #expect(cancelledMachine.state == .cancelled)
        #expect(cancelledMachine.terminalCause == .cancelled)
    }

    @Test("expireFired yields terminalCause .expired, distinct from decline/cancel")
    func expireYieldsDistinctCause() throws {
        var machine = NegotiationStateMachine(role: .initiator)
        machine = try machine.receiving(.proposalSent(id: "prop-1"))
        machine = try machine.receiving(.expireFired)
        #expect(machine.state == .failed)
        #expect(machine.terminalCause == .expired)
    }

    @Test("an initiator machine rejects proposalReceived (opening direction is role-bound)")
    func initiatorRejectsProposalReceived() throws {
        let machine = NegotiationStateMachine(role: .initiator)
        do {
            _ = try machine.receiving(.proposalReceived(id: "prop-1"))
            Issue.record("expected illegalTransition but receiving(_:) succeeded")
        } catch let error as NegotiationError {
            #expect(error == .illegalTransition(from: .working, event: .proposalReceived(id: "prop-1")))
        } catch {
            Issue.record("expected NegotiationError, got \(error)")
        }
    }

    @Test("a responder machine rejects proposalSent (opening direction is role-bound)")
    func responderRejectsProposalSent() throws {
        let machine = NegotiationStateMachine(role: .responder)
        do {
            _ = try machine.receiving(.proposalSent(id: "prop-1"))
            Issue.record("expected illegalTransition but receiving(_:) succeeded")
        } catch let error as NegotiationError {
            #expect(error == .illegalTransition(from: .working, event: .proposalSent(id: "prop-1")))
        } catch {
            Issue.record("expected NegotiationError, got \(error)")
        }
    }

    // MARK: - A counter requires an active proposal; opening is
    // single-shot

    /// A BARE `counterSent(1)`/`counterReceived(1)` on a fresh machine must
    /// not set `hasActiveProposal`: otherwise `counterSent(2)` + two
    /// `humanConfirmed` + `finalizeReceived` would reach `.completed` with
    /// ZERO PROPOSAL ever exchanged. A counter amends an open offer, it
    /// never opens one.
    @Test("counterSent on a machine with no active proposal throws illegalTransition")
    func counterSentWithoutProposalThrows() throws {
        let machine = NegotiationStateMachine(role: .initiator)
        #expect(!machine.hasActiveProposal)
        do {
            _ = try machine.receiving(.counterSent(round: 1, id: "prop-1-c1"))
            Issue.record("expected illegalTransition but receiving(_:) succeeded")
        } catch let error as NegotiationError {
            #expect(error == .illegalTransition(from: .working, event: .counterSent(round: 1, id: "prop-1-c1")))
        } catch {
            Issue.record("expected NegotiationError, got \(error)")
        }
    }

    @Test("counterReceived on a machine with no active proposal throws illegalTransition")
    func counterReceivedWithoutProposalThrows() throws {
        let machine = NegotiationStateMachine(role: .responder)
        #expect(!machine.hasActiveProposal)
        do {
            _ = try machine.receiving(.counterReceived(round: 1, id: "prop-1-c1"))
            Issue.record("expected illegalTransition but receiving(_:) succeeded")
        } catch let error as NegotiationError {
            #expect(error == .illegalTransition(from: .working, event: .counterReceived(round: 1, id: "prop-1-c1")))
        } catch {
            Issue.record("expected NegotiationError, got \(error)")
        }
    }

    /// The full attack sequence: bare counter → two confirms → finalize,
    /// with no proposal ever sent or received. Must be blocked at the very
    /// first step.
    @Test("the zero-proposal exploit (counter, confirm x2, finalize) is blocked at the first counter")
    func zeroProposalExploitBlockedAtFirstCounter() throws {
        let machine = NegotiationStateMachine(role: .initiator)
        #expect(throws: NegotiationError.illegalTransition(from: .working, event: .counterSent(round: 1, id: "prop-1-c1"))) {
            _ = try machine.receiving(.counterSent(round: 1, id: "prop-1-c1"))
        }
    }

    @Test("an initiator machine rejects a second proposalSent once a proposal is already active (single-shot opening)")
    func doubleProposalSentThrows() throws {
        var machine = NegotiationStateMachine(role: .initiator)
        machine = try machine.receiving(.proposalSent(id: "prop-1"))
        #expect(machine.hasActiveProposal)
        do {
            _ = try machine.receiving(.proposalSent(id: "prop-2"))
            Issue.record("expected illegalTransition but receiving(_:) succeeded")
        } catch let error as NegotiationError {
            #expect(error == .illegalTransition(from: .working, event: .proposalSent(id: "prop-2")))
        } catch {
            Issue.record("expected NegotiationError, got \(error)")
        }
        // The rejected re-proposal must not have clobbered the original
        // revision binding.
        #expect(machine.currentProposalId == "prop-1")
    }

    @Test("a responder machine rejects a second proposalReceived once a proposal is already active (single-shot opening)")
    func doubleProposalReceivedThrows() throws {
        var machine = NegotiationStateMachine(role: .responder)
        machine = try machine.receiving(.proposalReceived(id: "prop-1"))
        #expect(machine.hasActiveProposal)
        do {
            _ = try machine.receiving(.proposalReceived(id: "prop-2"))
            Issue.record("expected illegalTransition but receiving(_:) succeeded")
        } catch let error as NegotiationError {
            #expect(error == .illegalTransition(from: .working, event: .proposalReceived(id: "prop-2")))
        } catch {
            Issue.record("expected NegotiationError, got \(error)")
        }
        #expect(machine.currentProposalId == "prop-1")
    }

    /// The full happy path from `happyPathToFinalize` above, restated beside
    /// the opening and counter rules.
    @Test("full happy path (proposal, 2 counters, re-confirm, finalize) reaches completed")
    func fullHappyPathReachesCompleted() throws {
        var machine = NegotiationStateMachine(role: .initiator)
        machine = try machine.receiving(.proposalSent(id: "prop-1"))
        machine = try machine.receiving(.counterReceived(round: 1, id: "prop-1-c1"))
        machine = try machine.receiving(.counterSent(round: 2, id: "prop-1-c2"))
        machine = try machine.receiving(.humanConfirmed(side: .initiator))
        machine = try machine.receiving(.humanConfirmed(side: .responder))
        machine = try machine.receiving(.finalizeReceived(proposalId: "prop-1-c2"))
        #expect(machine.state == .completed)
        #expect(machine.terminalCause == .finalized)
    }

    // MARK: - Revision binding (currentProposalId + proposalIdMismatch)

    @Test("currentProposalId is nil on a fresh machine")
    func currentProposalIdStartsNil() {
        let machine = NegotiationStateMachine(role: .initiator)
        #expect(machine.currentProposalId == nil)
    }

    @Test("currentProposalId is set to the opening event's id")
    func currentProposalIdSetByOpen() throws {
        var machine = NegotiationStateMachine(role: .responder)
        machine = try machine.receiving(.proposalReceived(id: "prop-42"))
        #expect(machine.currentProposalId == "prop-42")
    }

    @Test("currentProposalId is updated to each successive counter's id")
    func currentProposalIdUpdatedByEachCounter() throws {
        var machine = NegotiationStateMachine(role: .initiator)
        machine = try machine.receiving(.proposalSent(id: "prop-1"))
        #expect(machine.currentProposalId == "prop-1")
        machine = try machine.receiving(.counterReceived(round: 1, id: "prop-1-c1"))
        #expect(machine.currentProposalId == "prop-1-c1")
        machine = try machine.receiving(.counterSent(round: 2, id: "prop-1-c2"))
        #expect(machine.currentProposalId == "prop-1-c2")
    }

    /// Finalize with a STALE proposalId (naming the ORIGINAL revision after
    /// it's been superseded by a counter) is rejected — even though both
    /// sides have confirmed and the state machine is otherwise perfectly
    /// positioned to finalize.
    @Test("finalize with a stale proposalId (the superseded original, not the counter) throws proposalIdMismatch")
    func finalizeWithStaleProposalIdThrows() throws {
        var machine = NegotiationStateMachine(role: .initiator)
        machine = try machine.receiving(.proposalSent(id: "prop-1"))
        machine = try machine.receiving(.counterReceived(round: 1, id: "prop-1-c1"))
        #expect(machine.currentProposalId == "prop-1-c1")
        machine = try machine.receiving(.humanConfirmed(side: .initiator))
        machine = try machine.receiving(.humanConfirmed(side: .responder))

        // Finalize names the ORIGINAL "prop-1", but the current revision
        // is "prop-1-c1" (the counter superseded it).
        do {
            _ = try machine.receiving(.finalizeReceived(proposalId: "prop-1"))
            Issue.record("expected proposalIdMismatch but receiving(_:) succeeded")
        } catch let error as NegotiationError {
            #expect(error == .proposalIdMismatch(expected: "prop-1-c1", got: "prop-1"))
        } catch {
            Issue.record("expected NegotiationError, got \(error)")
        }
        // The state machine must remain live, not silently completed.
        #expect(machine.state == .inputRequired)
    }

    @Test("finalize with a proposalId from a totally unrelated negotiation throws proposalIdMismatch")
    func finalizeWithUnrelatedProposalIdThrows() throws {
        var machine = NegotiationStateMachine(role: .responder)
        machine = try machine.receiving(.proposalReceived(id: "prop-1"))
        machine = try machine.receiving(.humanConfirmed(side: .initiator))
        machine = try machine.receiving(.humanConfirmed(side: .responder))

        #expect(throws: NegotiationError.proposalIdMismatch(expected: "prop-1", got: "some-other-negotiations-id")) {
            _ = try machine.receiving(.finalizeReceived(proposalId: "some-other-negotiations-id"))
        }
    }

    @Test("finalize with the matching (current) proposalId succeeds even when it isn't the ORIGINAL opening id")
    func finalizeWithMatchingCurrentProposalIdSucceeds() throws {
        var machine = NegotiationStateMachine(role: .responder)
        machine = try machine.receiving(.proposalReceived(id: "prop-1"))
        machine = try machine.receiving(.counterSent(round: 1, id: "prop-1-c1"))
        machine = try machine.receiving(.humanConfirmed(side: .initiator))
        machine = try machine.receiving(.humanConfirmed(side: .responder))
        machine = try machine.receiving(.finalizeReceived(proposalId: "prop-1-c1"))
        #expect(machine.state == .completed)
        #expect(machine.terminalCause == .finalized)
    }
}
