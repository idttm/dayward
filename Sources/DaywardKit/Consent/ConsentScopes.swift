// ConsentScopes.swift
// DaywardKit
//
// Consent scope vocabulary: what an agent may READ from the responder's
// calendar, and what it may DISCLOSE to the requester's human once read.
// READ scopes: free_busy, rough_location, preferences. DISCLOSE scopes:
// slots_only, coarse_reason, never_reason — a strict subset of READ.
// Enforces local evaluation and disclosure minimization mechanically. See
// `Spec/MESSAGES.md` §12.
//
// WIRE CONTRACT: JSON string values here are part of the public
// Dayward wire format, PINNED FOREVER once shipped. Do not rename,
// recase, or repurpose an existing wire string. New scopes are additive.

import Foundation

/// What an agent is permitted to read from the responder's calendar and
/// related signals, before any disclosure decision is made.
///
/// Reading and disclosing are deliberately separate — see `DiscloseScope`
/// — because an agent may need to *read* more than it is ever allowed to
/// *say out loud* (e.g. reading `preferences` to phrase a coarse reason
/// still discloses only `coarse_reason`, never the preference itself).
///
/// Mood is PERMANENTLY excluded as a scope — user-authored availability
/// states exist instead; this is a protocol invariant, not a v1 gap.
///
/// `Comparable` orders scopes by their wire string (not declaration
/// order), giving `ConsentGrant`'s Codable arrays a stable, deterministic
/// sort independent of enum case or Set iteration order.
public enum ReadScope: String, Codable, Sendable, CaseIterable {
    /// Whether time ranges are free or busy. No event content.
    case freeBusy = "free_busy"

    /// A coarse, imprecise location signal (e.g. "downtown", a city),
    /// never a precise address or coordinate.
    case roughLocation = "rough_location"

    /// Non-calendar preference signals relevant to scheduling (e.g.
    /// "prefers mornings"). Never mood — see the type doc above.
    case preferences = "preferences"
}

extension ReadScope: Comparable {
    public static func < (lhs: ReadScope, rhs: ReadScope) -> Bool {
        lhs.rawValue < rhs.rawValue
    }
}

/// What an agent is permitted to disclose to the requester's human, once
/// it has read whatever `ReadScope`s a `ConsentGrant` allows.
///
/// Every case names the `ReadScope`s it requires via `requiredReadScopes`
/// — disclosure minimization is constructor- and decoder-enforced
/// (runtime): every public construction path validates at `ConsentGrant`
/// construction and decode, not left to an agent's prompt to self-police
/// (see `ConsentGrant.init` / `ConsentError`).
public enum DiscloseScope: String, Codable, Sendable, CaseIterable {
    /// Disclose only which time slots are open, with no accompanying
    /// reason or context.
    case slotsOnly = "slots_only"

    /// Disclose open slots plus a coarse, non-specific reason (e.g. "has
    /// a conflict") derived from why a slot is unavailable.
    case coarseReason = "coarse_reason"

    /// Disclose open slots but explicitly never a reason, even a coarse
    /// one — the strictest non-empty disclosure posture.
    case neverReason = "never_reason"
}

extension DiscloseScope: Comparable {
    public static func < (lhs: DiscloseScope, rhs: DiscloseScope) -> Bool {
        lhs.rawValue < rhs.rawValue
    }
}

extension DiscloseScope {
    /// The `ReadScope`s a grant MUST include in order to permit this
    /// disclosure. `ConsentGrant.init` enforces
    /// `disclose.requiredReadScopes ⊆ read` for every disclosed scope.
    public var requiredReadScopes: Set<ReadScope> {
        switch self {
        case .slotsOnly:
            // "Tuesday 2-3pm is open" needs only free/busy — no location,
            // no preference signal.
            return [.freeBusy]

        case .coarseReason:
            // A coarse reason (e.g. "prefers not to meet before 10am") is
            // synthesized from free/busy plus preferences; never location.
            return [.freeBusy, .preferences]

        case .neverReason:
            // Still discloses which slots are open (derived from
            // free/busy) — it just additionally promises no reason ever
            // accompanies that.
            return [.freeBusy]
        }
    }
}

/// Per-contact trust tier: how much an agent is allowed to *read* about
/// this specific relationship. Orthogonal to `AutonomyDial` — see its doc.
public enum ContactTier: String, Codable, Sendable, CaseIterable {
    case acquaintance
    case friend
    case close
}

/// How much initiative an agent is allowed to take on this relationship's
/// behalf, once it has read whatever `ContactTier` and `ConsentGrant`
/// permit.
///
/// Data trust ≠ action trust — the tier grants reads, the dial grants
/// initiative; the dial NEVER removes the human-confirm gates.
public enum AutonomyDial: String, Codable, Sendable, CaseIterable {
    /// The agent may only surface suggestions; it drafts nothing and
    /// sends nothing.
    case suggestOnly = "suggest_only"

    /// The agent may prepare drafts (e.g. a proposal) for human review,
    /// but never sends without a human confirming first.
    case prepareDrafts = "prepare_drafts"

    /// The agent may drive negotiation autonomously (proposals, counters)
    /// up to — but never through — the human-confirm gates that finalize
    /// any commitment. Both humans MUST confirm before any commitment
    /// materializes, regardless of this dial.
    case autoNegotiate = "auto_negotiate"
}
