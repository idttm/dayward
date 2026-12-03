// Negotiation.swift
// DaywardKit
//
// Negotiation semantics. "Intent → CapabilityQuery → Proposal(s) →
// CounterProposal (≤2) → HumanConfirm ×2 → Finalize | Decline | Expire |
// Cancel"; terminal artifact = iCalendar/iTIP .ics; "Timeouts ~48h/~72h;
// Expired ≠ Declined; no synthesized reasons." iTIP-shaped (RFC 5546), not
// a verbatim implementation of it.
//
// Principles shaping this file:
//   - Humans decide. Both sides MUST confirm before any commitment
//     materializes; the autonomy dial never removes the gates.
//   - Logistics only. Structured fields, never free-form prose as the user;
//     no auto-decline; no decline reasons synthesized.
//
// WIRE CONTRACT: JSON keys and the `NegotiationOutcome` discriminator
// strings here are PINNED FOREVER once shipped.

import Foundation

/// Errors from constructing or transitioning the L3 types below.
/// Construction-time validation and state-machine rejection
/// (`illegalTransition`) share one enum so callers can catch "this
/// negotiation is invalid" as a single case.
public enum NegotiationError: Error, Equatable, Sendable {
    /// `TimeSlot.init` was given an `end` not strictly after `start`
    /// (evaluated on the whole-second-canonicalized values).
    case invalidTimeSlot(start: Date, end: Date)
    /// `slots.count` was outside `1...5`.
    case invalidSlotCount(Int)
    /// `slots` contained two entries equal after canonicalization.
    case duplicateSlots
    /// `proposalId` was empty.
    case emptyProposalId
    /// `title` was empty (or whitespace-only after trimming).
    case emptyTitle
    /// `CounterProposal.round` was outside `1...2` — the ≤2-rounds
    /// rule, enforced at construction so an out-of-range counter can
    /// never exist as a value.
    case roundLimitExceeded(Int)
    /// A `Proposal`/`CounterProposal` `title`, `location`, or `note`
    /// contained an ASCII control character, or exceeded its length cap
    /// (Anti-DoS wire hygiene: `title` ≤200, `location` ≤500, `note` ≤2000
    /// Unicode scalars; see `ProposalFieldValidation.validateField`).
    /// `name` is the Swift property name of the offending field.
    case invalidField(name: String)
    /// `NegotiationStateMachine.receiving(_:)` rejected `event` from
    /// `from`. See that type's doc for the full rule set.
    case illegalTransition(from: DaywardTaskState, event: NegotiationEvent)
    /// `NegotiationEvent.finalizeReceived(proposalId:)`'s `proposalId` did
    /// not equal `NegotiationStateMachine.currentProposalId` — the finalize
    /// doesn't name the revision actually on the table (a stale/superseded
    /// `proposalId`, one from an unrelated negotiation, or one sent before
    /// any proposal was ever active). Distinct from `.illegalTransition`:
    /// this is a REVISION-BINDING failure, not a state-sequencing failure —
    /// the event can be perfectly legal timing-wise (both confirmed, state
    /// transitionable) and still be rejected here for naming the wrong
    /// revision. `expected` is `currentProposalId` at the time of the check
    /// (`nil` if no proposal/counter was ever active); `got` is the event's
    /// own `proposalId`.
    case proposalIdMismatch(expected: String?, got: String)
}

/// A single candidate meeting window.
///
/// `start`/`end` are canonicalized to whole seconds at construction —
/// the same `timeIntervalSince1970.rounded(.down)` move
/// `DaywardMessageHeader.init` applies to `sentAt`. Two `TimeSlot`s
/// differing only in fractional seconds compare `Equatable`-equal, and
/// that equality coincides with wire-byte equality. A consequence: a
/// sub-second-duration slot (positive before flooring, zero after) is
/// rejected — see `init`.
///
/// WIRE CONTRACT: keys `"start"`/`"end"`, PINNED FOREVER, via
/// `DaywardWireCoding`'s canonical ISO-8601 whole-second UTC strings.
public struct TimeSlot: Codable, Sendable, Equatable, Hashable {
    public let start: Date
    public let end: Date

    /// - Throws: `NegotiationError.invalidTimeSlot` if, after
    ///   canonicalization, `end` is not strictly after `start` (a
    ///   canonicalized `start == end` is rejected too — this is the
    ///   sub-second-slot case: validation runs on the floored values,
    ///   not the raw inputs).
    public init(start: Date, end: Date) throws {
        let canonicalStart = Date(timeIntervalSince1970: start.timeIntervalSince1970.rounded(.down))
        let canonicalEnd = Date(timeIntervalSince1970: end.timeIntervalSince1970.rounded(.down))
        guard canonicalEnd > canonicalStart else {
            throw NegotiationError.invalidTimeSlot(start: canonicalStart, end: canonicalEnd)
        }
        self.start = canonicalStart
        self.end = canonicalEnd
    }

    private enum CodingKeys: String, CodingKey {
        case start, end
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(
            start: try container.decode(Date.self, forKey: .start),
            end: try container.decode(Date.self, forKey: .end)
        )
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(start, forKey: .start)
        try container.encode(end, forKey: .end)
    }
}

/// Shared field validation for `Proposal`/`CounterProposal` — both carry
/// the same logistics shape, so both route through the same checks.
private enum ProposalFieldValidation {
    /// 1...5 candidate windows: real choice, not a questionnaire.
    static let slotCountRange = 1...5

    /// Anti-DoS length caps — `title`/`location`/`note` are unauthenticated
    /// peer-provided wire text (a `Proposal`/ `CounterProposal` can arrive
    /// from a not-yet-fully-trusted counterpart before a human ever reviews
    /// it), so each is capped well below anything a legitimate proposal
    /// needs, mirroring `ConnectValidation.maxDisplayNameUTF8Bytes`'s posture
    /// in `Identity/Envelope.swift`. Counted in Unicode scalars, like every
    /// other text cap in this package except `display_name` (UTF-8 bytes
    /// since wire 0.2, for the link size).
    static let titleMaxLength = 200
    static let locationMaxLength = 500
    static let noteMaxLength = 2000

    static func validate(
        proposalId: String, slots: [TimeSlot], title: String,
        location: String?, note: String?
    ) throws {
        guard !proposalId.isEmpty else {
            throw NegotiationError.emptyProposalId
        }
        guard slotCountRange.contains(slots.count) else {
            throw NegotiationError.invalidSlotCount(slots.count)
        }
        guard Set(slots).count == slots.count else {
            throw NegotiationError.duplicateSlots
        }
        guard !title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw NegotiationError.emptyTitle
        }
        try validateField(title, name: "title", maxLength: titleMaxLength)
        if let location {
            try validateField(location, name: "location", maxLength: locationMaxLength)
        }
        if let note {
            try validateField(note, name: "note", maxLength: noteMaxLength)
        }
    }

    /// Rejects an ASCII control character or a `Bidi_Control=Yes` scalar
    /// anywhere in `value` (mirrors
    /// `ConnectValidation.validateDisplayName`'s check, through the same
    /// `WireTextValidation` predicate), or a Unicode-scalar count over
    /// `maxLength`. Runs AFTER the `emptyTitle` check in `validate` above,
    /// so an all-whitespace title (which includes control-character
    /// whitespace like tab/newline) is still reported as `.emptyTitle`, not
    /// `.invalidField` — this only catches a character that survives
    /// trimming (e.g. embedded mid-string). THAT ORDER IS DELIBERATE AND IS
    /// THE OPPOSITE OF `ThreadMessageFieldValidation.validateText`'s; see
    /// that function's doc, and `ports/go/validate.go`'s matching warning,
    /// for why the two must not be unified.
    ///
    /// PEER-VISIBLE TEXT — all three fields this guards (`title`,
    /// `location`, `note`) are `Spec/SECURITY.md` §15.4's named set
    /// alongside `display_name`: a `Proposal`/`CounterProposal` arrives
    /// from a not-yet-fully-trusted counterpart and its title is rendered
    /// to a human deciding whether to accept. `note` is agent-visible
    /// rather than human-rendered, and is screened identically anyway — the
    /// rule is about what a stranger's agent may put on the wire, not about
    /// which of this device's surfaces happens to render it today.
    ///
    /// BOTH HALVES REPORT `invalidField(name:)` — one class of rejection
    /// ("there is an invisible character in this text"), whose membership
    /// is what changed. `wire_encoding.json` maps it to `invalid_text`.
    private static func validateField(_ value: String, name: String, maxLength: Int) throws {
        guard !WireTextValidation.hasDisallowedControl(value),
              value.unicodeScalars.count <= maxLength else {
            throw NegotiationError.invalidField(name: name)
        }
    }
}

/// The initial offer in a negotiation: one or more candidate `TimeSlot`s
/// plus the logistics describing what's being proposed.
///
/// Logistics only: every field is structured data. `note` is agent-visible
/// metadata for the receiving agent (e.g. a scheduling hint) and MUST NOT
/// be rendered to the human as the counterpart's own prose — it did not
/// come from the counterpart's human.
///
/// WIRE CONTRACT: snake_case keys PINNED FOREVER — `proposal_id`,
/// `slots`, `title`, `location`, `note`; `location`/`note` omitted from
/// the JSON entirely when `nil` (never encoded as `null`).
public struct Proposal: Codable, Sendable, Equatable {
    public static let slotCountRange = ProposalFieldValidation.slotCountRange

    public let proposalId: String
    public let slots: [TimeSlot]
    public let title: String
    public let location: String?
    public let note: String?

    /// - Throws: `NegotiationError.emptyProposalId`, `.invalidSlotCount`,
    ///   `.duplicateSlots`, or `.emptyTitle`.
    public init(
        proposalId: String, slots: [TimeSlot], title: String,
        location: String? = nil, note: String? = nil
    ) throws {
        try ProposalFieldValidation.validate(
            proposalId: proposalId, slots: slots, title: title, location: location, note: note
        )
        self.proposalId = proposalId
        self.slots = slots
        self.title = title
        self.location = location
        self.note = note
    }

    private enum CodingKeys: String, CodingKey {
        case proposalId = "proposal_id"
        case slots, title, location, note
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(
            proposalId: try container.decode(String.self, forKey: .proposalId),
            slots: try container.decode([TimeSlot].self, forKey: .slots),
            title: try container.decode(String.self, forKey: .title),
            location: try container.decodeIfPresent(String.self, forKey: .location),
            note: try container.decodeIfPresent(String.self, forKey: .note)
        )
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(proposalId, forKey: .proposalId)
        try container.encode(slots, forKey: .slots)
        try container.encode(title, forKey: .title)
        try container.encodeIfPresent(location, forKey: .location)
        try container.encodeIfPresent(note, forKey: .note)
    }
}

/// A counter-offer to a `Proposal` (or a prior `CounterProposal`): same
/// logistics shape (and the same field validation — see
/// `ProposalFieldValidation`), plus the `round` it occupies.
///
/// The "≤2 rounds" rule is TYPE-enforced here: a `round` outside `1...2`
/// cannot exist as a constructed value. `NegotiationStateMachine` enforces
/// the limit again at the event-sequencing level — this guards a single
/// message's shape, the state machine guards the running total.
///
/// WIRE CONTRACT: snake_case keys PINNED FOREVER — `proposal_id`,
/// `slots`, `title`, `location`, `note`, `round`.
public struct CounterProposal: Codable, Sendable, Equatable {
    /// Valid `round` values — round 1 and round 2 only.
    public static let roundRange = 1...2

    public let proposalId: String
    public let slots: [TimeSlot]
    public let title: String
    public let location: String?
    public let note: String?
    public let round: Int

    /// - Throws: `NegotiationError.emptyProposalId`, `.invalidSlotCount`,
    ///   `.duplicateSlots`, `.emptyTitle` (see `Proposal.init`), or
    ///   `.roundLimitExceeded` if `round` is outside `1...2`.
    public init(
        proposalId: String, slots: [TimeSlot], title: String,
        location: String? = nil, note: String? = nil, round: Int
    ) throws {
        try ProposalFieldValidation.validate(
            proposalId: proposalId, slots: slots, title: title, location: location, note: note
        )
        guard CounterProposal.roundRange.contains(round) else {
            throw NegotiationError.roundLimitExceeded(round)
        }
        self.proposalId = proposalId
        self.slots = slots
        self.title = title
        self.location = location
        self.note = note
        self.round = round
    }

    private enum CodingKeys: String, CodingKey {
        case proposalId = "proposal_id"
        case slots, title, location, note, round
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(
            proposalId: try container.decode(String.self, forKey: .proposalId),
            slots: try container.decode([TimeSlot].self, forKey: .slots),
            title: try container.decode(String.self, forKey: .title),
            location: try container.decodeIfPresent(String.self, forKey: .location),
            note: try container.decodeIfPresent(String.self, forKey: .note),
            round: try container.decode(Int.self, forKey: .round)
        )
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(proposalId, forKey: .proposalId)
        try container.encode(slots, forKey: .slots)
        try container.encode(title, forKey: .title)
        try container.encodeIfPresent(location, forKey: .location)
        try container.encodeIfPresent(note, forKey: .note)
        try container.encode(round, forKey: .round)
    }
}

/// The wire body of a `finalize` protocol message: binds a Finalize action
/// to the SPECIFIC proposal/counter revision it applies to, carrying the
/// slot and nonce being finalized alongside the `proposalId` that revision
/// was tagged with.
///
/// WHY THE REVISION IS NAMED: a finalize that carried no data could reach
/// `.completed` without naming WHICH proposal/counter revision it
/// finalizes, so a stale finalize (referencing a revision already
/// superseded by a counter) could silently complete the negotiation on the
/// wrong terms. `FinalizeBody.proposalId` is that
/// binding at the WIRE level; `NegotiationStateMachine.currentProposalId`
/// (see its doc) is the LOCAL enforcement that a finalize's `proposalId`
/// must match the revision actually on the table.
///
/// Distinct from `NegotiationOutcome.finalized`: that type is the
/// OUTCOME ANNOUNCEMENT after both humans have already confirmed and the
/// state machine has already reached `.completed`; `FinalizeBody` is the
/// wire-level Finalize REQUEST that DRIVES the state machine there, via
/// `NegotiationEvent.finalizeReceived(proposalId:)`.
///
/// WIRE CONTRACT: snake_case keys PINNED FOREVER — `proposal_id`,
/// `slot`, `nonce`.
public struct FinalizeBody: Codable, Sendable, Equatable {
    public let proposalId: String
    public let slot: TimeSlot
    public let nonce: FinalizeNonce

    /// - Throws: `NegotiationError.emptyProposalId` if `proposalId` is
    ///   empty.
    public init(proposalId: String, slot: TimeSlot, nonce: FinalizeNonce) throws {
        guard !proposalId.isEmpty else {
            throw NegotiationError.emptyProposalId
        }
        self.proposalId = proposalId
        self.slot = slot
        self.nonce = nonce
    }

    private enum CodingKeys: String, CodingKey {
        case proposalId = "proposal_id"
        case slot, nonce
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(
            proposalId: try container.decode(String.self, forKey: .proposalId),
            slot: try container.decode(TimeSlot.self, forKey: .slot),
            nonce: try container.decode(FinalizeNonce.self, forKey: .nonce)
        )
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(proposalId, forKey: .proposalId)
        try container.encode(slot, forKey: .slot)
        try container.encode(nonce, forKey: .nonce)
    }
}

/// How a negotiation ends.
///
/// `declined` carries no reason payload: any reason string here would
/// necessarily be agent-invented. `expired` is a distinct case, not a
/// fallback into `declined` : a timed-out negotiation never got a human
/// decision at all.
///
/// WIRE CONTRACT: discriminator key `"outcome"`, values `"finalized"` /
/// `"declined"` / `"expired"` / `"cancelled"`, PINNED FOREVER. `finalized`
/// additionally carries `"slot"` and `"nonce"` (the latter via the
/// committed `FinalizeNonce` type from `MessageHeader.swift` — its wire
/// form is already a bare hex string, so reusing it here changes nothing on
/// the wire, it only stops this field from accepting an arbitrary,
/// unvalidated string). Decode is a lenient superset of what this library
/// writes: unrecognized extra JSON keys (e.g. a sender-added `"reason"`
/// alongside `"declined"`) are silently ignored and never stored — a
/// receiver must not choke on a newer, additive sender field, but a
/// conformant sender must never actually emit one here.
public enum NegotiationOutcome: Sendable, Equatable {
    /// Both humans confirmed; the negotiation settled on `slot`.
    case finalized(slot: TimeSlot, nonce: FinalizeNonce)
    /// A human declined. No reason carried — see the type doc.
    case declined
    /// A timeout policy fired before both humans confirmed.
    case expired
    /// Either side withdrew before finalizing.
    case cancelled

    private enum CodingKeys: String, CodingKey {
        case outcome, slot, nonce
    }

    private enum Discriminator: String, Codable {
        case finalized, declined, expired, cancelled
    }
}

extension NegotiationOutcome: Codable {
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        switch try container.decode(Discriminator.self, forKey: .outcome) {
        case .finalized:
            self = .finalized(
                slot: try container.decode(TimeSlot.self, forKey: .slot),
                nonce: try container.decode(FinalizeNonce.self, forKey: .nonce)
            )
        case .declined: self = .declined
        case .expired: self = .expired
        case .cancelled: self = .cancelled
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .finalized(let slot, let nonce):
            try container.encode(Discriminator.finalized, forKey: .outcome)
            try container.encode(slot, forKey: .slot)
            try container.encode(nonce, forKey: .nonce)
        case .declined: try container.encode(Discriminator.declined, forKey: .outcome)
        case .expired: try container.encode(Discriminator.expired, forKey: .outcome)
        case .cancelled: try container.encode(Discriminator.cancelled, forKey: .outcome)
        }
    }
}

/// The ~48h/~72h negotiation timeouts, as pure functions over
/// caller-supplied instants. Never calls `Date()` — `now` is always a
/// parameter — so the real clock read happens exactly once, at whatever
/// call site owns it.
public enum NegotiationTimeoutPolicy {
    /// How long a single `Proposal`/`CounterProposal` stays live: 48h.
    public static let proposalTTL: TimeInterval = 48 * 3600
    /// How long a whole negotiation stays live from its opening: 72h.
    public static let negotiationTTL: TimeInterval = 72 * 3600

    /// `true` only once `now` is strictly past `sentAt + proposalTTL` —
    /// exactly at the boundary is NOT yet expired.
    public static func isProposalExpired(sentAt: Date, now: Date) -> Bool {
        now.timeIntervalSince(sentAt) > proposalTTL
    }

    /// `true` only once `now` is strictly past `openedAt +
    /// negotiationTTL`. Same boundary rule as `isProposalExpired`.
    public static func isNegotiationExpired(openedAt: Date, now: Date) -> Bool {
        now.timeIntervalSince(openedAt) > negotiationTTL
    }
}

/// Which side of a negotiation a `NegotiationStateMachine` (or a
/// `humanConfirmed` event) refers to. Also binds who may legally open a
/// negotiation — see `NegotiationStateMachine`.
public enum NegotiationRole: Sendable, Equatable {
    /// Sends the opening `Proposal`.
    case initiator
    /// Receives the opening `Proposal`.
    case responder
}

/// Why a negotiation reached a terminal `DaywardTaskState`, tracked
/// SM-locally. `DaywardTaskState` has only three terminal values
/// (`completed`/`failed`/`cancelled`), which collapses `declined` and
/// `cancelled` onto the same task state; `TerminalCause` is what keeps
/// those two distinguishable for a caller that needs to know which one
/// actually happened (human-facing copy differs: "declined" vs.
/// "withdrawn"). The MCP-Tasks-compatible `state` field is unchanged — this
/// is additional, protocol-local provenance, not a new task state. `nil`
/// while the negotiation is still live.
public enum TerminalCause: Sendable, Equatable {
    case finalized, declined, expired, cancelled
}

/// An input to `NegotiationStateMachine.receiving(_:)` — the local view
/// of "something happened" (a message sent/received, a human tapping
/// confirm). Not itself a wire type.
///
/// `proposalSent`/`proposalReceived`/`counterSent`/`counterReceived`
/// carry the `id` of the `Proposal`/`CounterProposal` they correspond to
/// (its `proposalId`), and `finalizeReceived` carries the `proposalId` the
/// finalize claims to be finalizing.
/// `NegotiationStateMachine.currentProposalId` tracks whichever `id` the
/// most recent opening/counter event carried, and `finalizeReceived`'s
/// `proposalId` must match it — see that type's doc.
/// `humanConfirmed`/`declineReceived`/`expireFired`/`cancelReceived` carry
/// no id: they act on "the current offer, whatever it is," and the existing
/// reset-on-counter rule (a successful counter resets both confirm flags)
/// already prevents a confirm from silently carrying forward across a
/// revision change.
public enum NegotiationEvent: Sendable, Equatable {
    case proposalSent(id: String)
    case proposalReceived(id: String)
    case counterSent(round: Int, id: String)
    case counterReceived(round: Int, id: String)
    case humanConfirmed(side: NegotiationRole)
    case finalizeReceived(proposalId: String)
    case declineReceived
    case expireFired
    case cancelReceived
}

/// A pure, value-semantics guard rail over one negotiation's progress.
///
/// Tracks counter-rounds used, whether a proposal has ever been put on
/// the table, and each side's human-confirm flag, mapped onto
/// `DaywardTaskState`: `.working` while proposals/counters are
/// exchanged, `.inputRequired` once at least one human has confirmed and
/// the negotiation is blocked on the other side, then one of the three
/// terminal states (with `terminalCause` recording which of the four
/// protocol outcomes actually produced it).
///
/// Every method is a pure `(self, event) -> new machine | throws` — no
/// stored mutable state, no I/O, no clock reads. HONESTY ABOUT SCOPE:
/// this is the LOCAL guard-rail shape only, and this type intentionally
/// does NOT do several things a shipping finalize flow still needs — all
/// of them belong to the transport/application layers built on top of
/// this one, not to this pure value type:
/// - **Sender authentication**: this type enforces the *opening direction*
///   (an `.initiator` machine never accepts a `.proposalSent` it should
///   have sent itself being modeled as a receive, and vice versa) and round
///   monotonicity, but it does NOT authenticate that an event's claimed
///   sender really is who they say — that is the envelope's job
///   (`SignedEnvelope.verifyAndExtract`, `Identity/Envelope.swift`): a
///   caller must have already verified who sent a message BEFORE turning it
///   into a `NegotiationEvent` and calling `receiving(_:)`.
/// - **Revision binding is LOCAL, not cryptographic**: `currentProposalId`
///   (below) stops a stale `proposalId` from finalizing a
///   already-superseded offer, but it is a plain string comparison — it
///   does not itself prove the finalize's `slot`/`nonce` (carried on the
///   wire in `FinalizeBody`, not as part of a `NegotiationEvent`) came from
///   the same party who was actually negotiating. That binding is the
///   combination of this check PLUS the sender authentication above.
/// - **Fresh free-busy recheck**: finalize has TWO guards, `finalizeNonce`
///   and a fresh free-busy recheck (see `FinalizeNonce`'s doc); this type
///   only ever enforces the STATE-SEQUENCING half. A fresh calendar
///   availability recheck immediately before honoring a finalize is an
///   application duty this type has no way to perform (it has no calendar
///   access, no I/O of any kind).
/// - **Nonce seen-set / replay rejection**: `FinalizeNonce`'s doc already
///   says this plainly — "actually rejecting a reused nonce is the
///   finalize handler's job," a per-context seen-set this pure value
///   type has no state to hold. This type does not even see a
///   `FinalizeNonce`; only `proposalId` crosses into `NegotiationEvent`.
///
/// This type also does not verify a peer actually agrees or enforce
/// anything across the wire in general; all of the above are instances
/// of that same general boundary.
///
/// Rules enforced (violations throw
/// `NegotiationError.illegalTransition(from:event:)` unless noted
/// otherwise):
/// - No event is legal once `state.isTerminal` — including `decline`/
///   `expire`/`cancel`, which are legal from any *non*-terminal state,
///   not from every state.
/// - `.proposalSent(id:)` is legal only for an `.initiator` machine;
///   `.proposalReceived(id:)` only for a `.responder` machine. Opening is
///   SINGLE-SHOT: either event ALSO requires `hasActiveProposal ==
///   false` — a second `.proposalSent`/`.proposalReceived` on a
///   negotiation that already has an active proposal is illegal.
///   Re-proposing is not a protocol move; amending an already-open offer
///   is what a COUNTER is for (see the next rule). A successful open
///   sets `currentProposalId` to the event's `id`.
/// - `counterSent(round:id:)`/`counterReceived(round:id:)` REQUIRE
///   `hasActiveProposal == true` — a counter AMENDS an already-open
///   offer, it never opens one. Without this, a machine could receive a
///   bare `counterSent(round: 1, id:)` before any
///   `proposalSent`/`proposalReceived` ever ran, letting a negotiation
///   reach `.completed` (via `humanConfirmed` ×2 + `finalizeReceived`,
///   which only gate on `hasActiveProposal` — see below) despite
///   `.proposalSent`/`.proposalReceived` never having fired.
///   `applyingCounter` closes that hole. Beyond the 2nd round, or out of
///   monotonic sequence, a counter is also rejected. A successful
///   counter sets `currentProposalId` to the event's `id` — the counter
///   becomes the new current revision.
/// - **A successful counter resets both confirm flags to `false`** and, if
///   the negotiation had already moved to `.inputRequired`, returns it to
///   `.working`. A counter replaces the offer on the table; a confirmation
///   binds to the CURRENT offer, so a confirm given to a now-superseded
///   offer cannot silently carry forward to the new one — each side must
///   re-confirm after every counter. `humanConfirmed` itself carries no id
///   (see `NegotiationEvent`'s doc): this reset-on-counter rule is what
///   makes "confirms attest the CURRENT id" true without `humanConfirmed`
///   needing to carry one.
/// - `humanConfirmed` and `finalizeReceived` both require
///   `hasActiveProposal` — an empty negotiation (no proposal was ever
///   sent or received) can never reach `.completed`.
/// - `finalizeReceived(proposalId:)` additionally requires both
///   `initiatorConfirmed` and `responderConfirmed` already `true` — both
///   sides MUST confirm before any commitment materializes. No path here
///   reaches `.completed` with only one confirmation, or with a
///   confirmation left over from a superseded counter. THEN, separately,
///   `proposalId` must equal `currentProposalId` — otherwise this throws
///   `NegotiationError.proposalIdMismatch(expected:got:)`, not
///   `.illegalTransition`: a finalize can be perfectly legal timing-wise
///   and still name the wrong revision.
/// - Terminal transitions route through the committed
///   `DaywardTaskState.canTransition(to:)` table (`TaskLifecycle.swift`)
///   rather than re-deciding legality here, so the two files can't drift.
public struct NegotiationStateMachine: Sendable, Equatable {
    /// The maximum number of counter-rounds a negotiation may use.
    public static let maxCounterRounds = 2

    public let role: NegotiationRole
    public let state: DaywardTaskState
    public let counterRoundsUsed: Int
    public let initiatorConfirmed: Bool
    public let responderConfirmed: Bool
    /// Whether a `Proposal` has ever been sent or received (or a
    /// counter exchanged) in this negotiation. `humanConfirmed` and
    /// `finalizeReceived` both require this — see the type doc.
    public let hasActiveProposal: Bool
    /// The `proposalId` (a `Proposal`/`CounterProposal.proposalId`) of the
    /// most recently opened/countered revision — `nil` until the first
    /// `proposalSent`/`proposalReceived`, then updated by every subsequent
    /// `counterSent`/`counterReceived`. `finalizeReceived(proposalId:)`
    /// requires its `proposalId` to equal this value exactly — see the type
    /// doc's revision-binding rule.
    public let currentProposalId: String?
    /// Which of the four protocol outcomes produced `state` once
    /// `state.isTerminal`; `nil` while the negotiation is still live.
    public let terminalCause: TerminalCause?

    /// A fresh negotiation: `.working`, nothing exchanged yet.
    public init(role: NegotiationRole) {
        self.role = role
        self.state = .working
        self.counterRoundsUsed = 0
        self.initiatorConfirmed = false
        self.responderConfirmed = false
        self.hasActiveProposal = false
        self.currentProposalId = nil
        self.terminalCause = nil
    }

    private init(
        role: NegotiationRole, state: DaywardTaskState, counterRoundsUsed: Int,
        initiatorConfirmed: Bool, responderConfirmed: Bool,
        hasActiveProposal: Bool, currentProposalId: String?, terminalCause: TerminalCause?
    ) {
        self.role = role
        self.state = state
        self.counterRoundsUsed = counterRoundsUsed
        self.initiatorConfirmed = initiatorConfirmed
        self.responderConfirmed = responderConfirmed
        self.hasActiveProposal = hasActiveProposal
        self.currentProposalId = currentProposalId
        self.terminalCause = terminalCause
    }

    /// Applies `event`, returning the resulting state.
    ///
    /// - Throws: `NegotiationError.illegalTransition` if `event` isn't
    ///   legal from `self.state` right now, or
    ///   `NegotiationError.proposalIdMismatch` if a `finalizeReceived`'s
    ///   `proposalId` doesn't match `currentProposalId`. See the type
    ///   doc for rules.
    public func receiving(_ event: NegotiationEvent) throws -> NegotiationStateMachine {
        guard !state.isTerminal else {
            throw NegotiationError.illegalTransition(from: state, event: event)
        }

        switch event {
        case .proposalSent(let id):
            guard role == .initiator, !hasActiveProposal else {
                throw NegotiationError.illegalTransition(from: state, event: event)
            }
            return withActiveProposal(id: id)

        case .proposalReceived(let id):
            guard role == .responder, !hasActiveProposal else {
                throw NegotiationError.illegalTransition(from: state, event: event)
            }
            return withActiveProposal(id: id)

        case .counterSent(let round, let id), .counterReceived(let round, let id):
            return try applyingCounter(round: round, id: id, event: event)

        case .humanConfirmed(let side):
            guard hasActiveProposal else {
                throw NegotiationError.illegalTransition(from: state, event: event)
            }
            var nextState = state
            if state == .working {
                guard state.canTransition(to: .inputRequired) else {
                    throw NegotiationError.illegalTransition(from: state, event: event)
                }
                nextState = .inputRequired
            }
            return NegotiationStateMachine(
                role: role, state: nextState, counterRoundsUsed: counterRoundsUsed,
                initiatorConfirmed: side == .initiator ? true : initiatorConfirmed,
                responderConfirmed: side == .responder ? true : responderConfirmed,
                hasActiveProposal: hasActiveProposal, currentProposalId: currentProposalId,
                terminalCause: terminalCause
            )

        case .finalizeReceived(let proposalId):
            guard hasActiveProposal, initiatorConfirmed, responderConfirmed,
                  state.canTransition(to: .completed) else {
                throw NegotiationError.illegalTransition(from: state, event: event)
            }
            guard let current = currentProposalId, WireIdentifier.equal(proposalId, current) else {
                throw NegotiationError.proposalIdMismatch(expected: currentProposalId, got: proposalId)
            }
            return withTerminal(.completed, cause: .finalized)

        case .declineReceived:
            guard state.canTransition(to: .cancelled) else {
                throw NegotiationError.illegalTransition(from: state, event: event)
            }
            return withTerminal(.cancelled, cause: .declined)

        case .cancelReceived:
            guard state.canTransition(to: .cancelled) else {
                throw NegotiationError.illegalTransition(from: state, event: event)
            }
            return withTerminal(.cancelled, cause: .cancelled)

        case .expireFired:
            guard state.canTransition(to: .failed) else {
                throw NegotiationError.illegalTransition(from: state, event: event)
            }
            return withTerminal(.failed, cause: .expired)
        }
    }

    /// Shared logic for `counterSent`/`counterReceived`: both REQUIRE
    /// `hasActiveProposal` (a counter amends an open offer, it never opens
    /// one — see the type doc), must land on the next sequential round
    /// (`counterRoundsUsed + 1`), within `maxCounterRounds`, both reset the
    /// confirm flags — see the type doc's "successful counter resets both
    /// confirm flags" rule — and both set `currentProposalId` to `id` (The
    /// counter becomes the new current revision).
    private func applyingCounter(round: Int, id: String, event: NegotiationEvent) throws -> NegotiationStateMachine {
        guard hasActiveProposal,
              counterRoundsUsed < NegotiationStateMachine.maxCounterRounds,
              round == counterRoundsUsed + 1 else {
            throw NegotiationError.illegalTransition(from: state, event: event)
        }
        var nextState = state
        if state == .inputRequired {
            guard state.canTransition(to: .working) else {
                throw NegotiationError.illegalTransition(from: state, event: event)
            }
            nextState = .working
        }
        return NegotiationStateMachine(
            role: role, state: nextState, counterRoundsUsed: counterRoundsUsed + 1,
            initiatorConfirmed: false, responderConfirmed: false,
            hasActiveProposal: true, currentProposalId: id, terminalCause: terminalCause
        )
    }

    /// Sets `hasActiveProposal = true` and `currentProposalId = id` —
    /// shared by the two opening events (`proposalSent`/`proposalReceived`).
    private func withActiveProposal(id: String) -> NegotiationStateMachine {
        NegotiationStateMachine(
            role: role, state: state, counterRoundsUsed: counterRoundsUsed,
            initiatorConfirmed: initiatorConfirmed, responderConfirmed: responderConfirmed,
            hasActiveProposal: true, currentProposalId: id, terminalCause: terminalCause
        )
    }

    private func withTerminal(_ newState: DaywardTaskState, cause: TerminalCause) -> NegotiationStateMachine {
        NegotiationStateMachine(
            role: role, state: newState, counterRoundsUsed: counterRoundsUsed,
            initiatorConfirmed: initiatorConfirmed, responderConfirmed: responderConfirmed,
            hasActiveProposal: hasActiveProposal, currentProposalId: currentProposalId,
            terminalCause: cause
        )
    }
}
