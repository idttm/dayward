// TaskLifecycle.swift
// DaywardKit
//
// Task lifecycle vocabulary. This is intentionally the first real protocol
// type in the package: everything else in Dayward (proposals, negotiation,
// delegation) ultimately resolves into a task moving through this state
// machine. Kept minimal on purpose — no other protocol types belong in this
// file.

/// The lifecycle state of a Dayward task.
///
/// Wire values are MCP Tasks-compatible (see the Model Context Protocol
/// "Tasks" primitive, 2026 revision): a Dayward task can be surfaced
/// as an MCP task without translation, since the state names and their
/// JSON string values match MCP's own vocabulary.
public enum DaywardTaskState: String, Codable, Sendable, CaseIterable {
    /// The task has been accepted and an agent is actively working on it.
    case working

    /// The task is blocked pending additional input, most commonly a
    /// human confirmation (Dayward's "both-humans-confirm" gate).
    case inputRequired = "input_required"

    /// The task finished successfully. Terminal.
    case completed

    /// The task ended in an unrecoverable error. Terminal.
    case failed

    /// The task was withdrawn or declined before completion. Terminal.
    case cancelled

    /// Whether this state is terminal, i.e. no further transitions are
    /// expected once a task reaches it.
    public var isTerminal: Bool {
        switch self {
        case .completed, .failed, .cancelled:
            return true
        case .working, .inputRequired:
            return false
        }
    }
}

extension DaywardTaskState {
    /// Whether a transition from `self` to `next` is valid under the
    /// MCP-Tasks-aligned Dayward task lifecycle.
    ///
    /// The table is intentionally exhaustive over all 5×5 state pairs:
    /// - `working` → `inputRequired`, `completed`, `failed`, `cancelled`.
    /// - `inputRequired` → `working` (input satisfied, work resumes),
    ///   `completed`, `failed`, `cancelled`.
    /// - Any terminal state (`completed`, `failed`, `cancelled`) → no
    ///   valid transitions at all, including back to itself: once a task
    ///   reaches a terminal state it is done.
    /// - A state "transitioning" to itself is valid only where listed
    ///   above (there is no such case for `working` or `inputRequired`
    ///   either) — re-delivery of the same update is a dedupe concern
    ///   (see `MessageDedupeKey`), not a state transition.
    ///
    /// This is a pure classification of whether the edge is legal; it
    /// does not mutate any state or check message provenance.
    public func canTransition(to next: DaywardTaskState) -> Bool {
        switch (self, next) {
        case (.working, .inputRequired),
             (.working, .completed),
             (.working, .failed),
             (.working, .cancelled),
             (.inputRequired, .working),
             (.inputRequired, .completed),
             (.inputRequired, .failed),
             (.inputRequired, .cancelled):
            return true
        default:
            return false
        }
    }
}
