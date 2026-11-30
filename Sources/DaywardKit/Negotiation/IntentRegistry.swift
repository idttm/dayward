// IntentRegistry.swift
// DaywardKit
//
// The negotiation intent registry. "Intent registry (meet.invite.v1,
// meet.group.v1 (fan-out-and-merge; VPOLL), later task.handoff.v1…)".
//
// WIRE CONTRACT: intent wire strings are PINNED FOREVER once shipped.
// A changed meaning gets a new `.vN` suffix, never a redefinition.

/// The closed set of negotiation intents this build of DaywardKit can
/// originate or interpret.
///
/// Closed on purpose: an exhaustive `switch` over `DaywardIntentType`
/// statically catches a missing case, rather than a receiver silently
/// falling through at runtime.
///
/// Registry note — reserved, deliberately NOT cases yet: `meet.group.v1`
/// (fan-out-and-merge group scheduling; VPOLL-shaped) and `task.handoff.v1`
/// (delegating a task between agents). Adding a case is a protocol-version
/// event — it changes what every conformant receiver must parse — not a
/// routine code change alongside unrelated work. Each case's doc has the
/// reasoning for it. A closed-set addition changes this file,
/// `Schemas/protocol_message.schema.json`, `Spec/MESSAGES.md` §9.4, the
/// vectors and every port.
public enum DaywardIntentType: Sendable, Equatable, Hashable {
    /// The v1 one-on-one meeting-invite negotiation intent.
    case meetInvite

    /// The v1 pair-lifecycle intent: "my copy of this relationship is
    /// gone." Carried by exactly one body — `MessageBody.unpairNotice`
    /// (`Message/ProtocolMessage.swift`) — and by nothing in the
    /// negotiation flow.
    ///
    /// WHY ITS OWN CASE RATHER THAN `.meetInvite`, stated here because
    /// this registry is closed and the choice is permanent.
    /// `DaywardProtocolMessage` requires an `intent` on every message, so
    /// there is no "no intent" answer available. Three reasons:
    ///
    /// 1. `meet.invite.v1` names ONE negotiation — "one-to-one
    ///    meeting-invite negotiation" (`Spec/MESSAGES.md` §9.4). An
    ///    unpair notice belongs to no negotiation thread: it answers
    ///    nothing (its `causation_id` is always absent), it is not a step
    ///    of Proposal → Counter → Finalize, and it can arrive for a pair
    ///    that never negotiated anything. A receiver that routes on
    ///    `intent` — which §9.4 requires it to be able to do — would be
    ///    handing a trust-revocation message to a meeting negotiator.
    /// 2. These wire strings are PINNED FOREVER. A wrong intent is not a
    ///    mislabel that gets corrected later; it is one every future
    ///    conformant implementation has to reproduce.
    /// 3. A new intent's forward-compat behaviour is the one this message
    ///    wants. An older build refuses `pair.unpair.v1` outright with
    ///    `DaywardIntentTypeError.unknownIntent`, before it reaches
    ///    `body_type` at all (`DaywardProtocolMessage.init(from:)`
    ///    decodes `intent` BEFORE `body_type`) — and that older build
    ///    refuses the `unpair_notice` body anyway. Reuse would gain no
    ///    compatibility and cost the honest label.
    case pairUnpair

    /// The v1 free-form thread intent: one device asks the other a
    /// question, and the other answers — or volunteers something nobody
    /// asked for. Carried by exactly TWO bodies, `MessageBody.ask` and
    /// `MessageBody.tell` (`Message/ProtocolMessage.swift`,
    /// `Lifecycle/ThreadMessage.swift`).
    ///
    /// WHY ONE INTENT FOR TWO BODIES, stated here because this registry
    /// is closed and the choice is permanent. `meet.invite.v1` already
    /// carries FOUR body types (`proposal`, `counter`, `finalize`,
    /// `outcome`), so "one intent, several bodies" is this registry's
    /// established shape and not a shortcut taken here. On top of that,
    /// ask and tell are two halves of ONE exchange rather than two
    /// exchanges: a `tell` names the `ask` it answers in
    /// `header.causation_id`, and both live in the same
    /// `header.context_id` thread. Two intents would split one
    /// conversation across two intent-level routes for no gain, and the
    /// wire strings are pinned forever, so the split could not be undone.
    ///
    /// WHY NOT `.meetInvite`, for the reader who notices that intent is
    /// already plural. Because it names ONE negotiation — "one-to-one
    /// meeting-invite negotiation" (`Spec/MESSAGES.md` §9.4) — and a
    /// free-form question is not a step of Proposal → Counter →
    /// Finalize. The same three reasons `.pairUnpair`'s doc gives apply
    /// unchanged, including the third: an older build refuses
    /// `thread.message.v1` outright with
    /// `DaywardIntentTypeError.unknownIntent` before it reaches
    /// `body_type`, and it would refuse an `ask`/`tell` body anyway, so
    /// reuse would gain no compatibility and cost the honest label.
    case threadMessage

    /// WIRE CONTRACT: PINNED FOREVER — `"meet.invite.v1"`,
    /// `"pair.unpair.v1"`, `"thread.message.v1"`.
    public var wireValue: String {
        switch self {
        case .meetInvite:
            return "meet.invite.v1"
        case .pairUnpair:
            return "pair.unpair.v1"
        case .threadMessage:
            return "thread.message.v1"
        }
    }
}

/// Thrown when decoding an intent wire string this build doesn't
/// recognize — the expected shape of forward-compat failure when an
/// older build receives a message naming a newer protocol's intent.
public enum DaywardIntentTypeError: Error, Equatable, Sendable {
    case unknownIntent(String)
}

extension DaywardIntentType: Codable {
    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let raw = try container.decode(String.self)
        switch raw {
        case "meet.invite.v1":
            self = .meetInvite
        case "pair.unpair.v1":
            self = .pairUnpair
        case "thread.message.v1":
            self = .threadMessage
        default:
            throw DaywardIntentTypeError.unknownIntent(raw)
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(wireValue)
    }
}
