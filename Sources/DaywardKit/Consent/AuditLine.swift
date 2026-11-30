// AuditLine.swift
// DaywardKit
//
// The normative audit line: the one human-facing sentence a Dayward client
// renders to explain what a peer's agent actually saw and didn't see.
// Example: "They saw: 3 available windows. They did NOT see: event titles,
// locations, reasons." Exists so disclosure minimization is legible to the
// human, not just true in the wire bytes.
//
// WIRE CONTRACT: the rendered string's grammar/word choices are the
// canonical form, PINNED FOREVER — changing punctuation, pluralization, or
// withheld-kind display names is a protocol-level change, not a copy edit.

/// What kind of information was withheld from disclosure, for rendering
/// in an `AuditLine`.
///
/// English canonical only: this protocol pins ONE unambiguous audit string,
/// in English, as the wire/audit-trail form every Dayward client can point
/// back to as "what actually happened." Presentation localization is the
/// application's job, not the protocol's — an audit trail that varied by
/// locale would no longer be one artifact two peers (or a later dispute)
/// could agree on.
public enum WithheldKind: String, Sendable, Hashable, CaseIterable {
    case eventTitles
    case locations
    case reasons

    /// The exact English phrase this kind renders as inside an
    /// `AuditLine`. PINNED — see the wire-contract note at the top of
    /// this file.
    fileprivate var displayName: String {
        switch self {
        case .eventTitles: return "event titles"
        case .locations: return "locations"
        case .reasons: return "reasons"
        }
    }
}

/// Pure rendering namespace for the normative Dayward audit line.
/// Not a type anyone constructs — every member is `static`.
public enum AuditLine {
    /// The canonical display order withheld kinds appear in, independent
    /// of the order the caller passes them in. Fixed so the same set of
    /// withheld kinds always renders to the same sentence, regardless of
    /// which order upstream code happened to collect them in.
    private static let canonicalOrder: [WithheldKind] = [.eventTitles, .locations, .reasons]

    /// Renders the normative audit sentence(s) for one disclosure.
    ///
    /// `disclosedWindowCount` pluralizes "window"/"windows" correctly
    /// (`1` is singular; every other value, including `0`, is plural). A
    /// negative count is clamped to `0` before rendering — there is no
    /// such thing as a negative number of disclosed windows, so a
    /// caller's arithmetic bug renders "0 available windows" rather than
    /// leaking a nonsensical negative number into a human-facing audit
    /// sentence. `withheld`'s order and duplicates don't affect the
    /// output — the rendered list always follows `canonicalOrder`,
    /// deduplicated.
    ///
    /// Returns `"They saw: N available window(s)."` alone when `withheld`
    /// is empty, otherwise followed by `" They did NOT see: <kinds>."`.
    /// Exact normative shape (three withheld kinds): `"They saw: 3
    /// available windows. They did NOT see: event titles, locations,
    /// reasons."`
    public static func render(disclosedWindowCount: Int, withheld: [WithheldKind]) -> String {
        let count = max(0, disclosedWindowCount)
        let windowWord = count == 1 ? "window" : "windows"
        let saw = "They saw: \(count) available \(windowWord)."

        let present = Set(withheld)
        let ordered = canonicalOrder.filter { present.contains($0) }
        guard !ordered.isEmpty else {
            return saw
        }

        let kindsList = ordered.map(\.displayName).joined(separator: ", ")
        return "\(saw) They did NOT see: \(kindsList)."
    }
}
