// ThreadMessage.swift
// DaywardKit
//
// Lifecycle — the two free-form halves of one exchange between paired
// devices: a QUESTION (`Ask`) and an ANSWER OR OFFER (`Tell`). Both ride
// the single intent `thread.message.v1`
// (`DaywardIntentType.threadMessage`), as `MessageBody.ask` /
// `MessageBody.tell`, `body_type` `"ask"` / `"tell"`.
//
// WHY ONE INTENT AND NOT TWO. `meet.invite.v1` already carries FOUR body
// types (`proposal`, `counter`, `finalize`, `outcome`) — one intent
// carrying several bodies is the established shape in this registry, not
// a concession made here. And ask and tell are two halves of ONE
// exchange, not two exchanges: the answer is the question's own reply,
// bound to it by `header.causation_id`. Splitting them across two intents
// would put a receiver's intent-level router in the position of
// dispatching one conversation to two places.
//
// SCOPING AND ANSWERING LIVE IN THE HEADER, NOT IN THESE BODIES.
// `header.context_id` scopes the thread (§9.2) and `header.causation_id`
// names the `message_id` being answered. Neither body carries an id of
// its own, on purpose: a body-level copy of either would be a second,
// independent claim about the same fact — see the `MessageBody` type doc on
// `UnpairNotice.kind` for what that shape costs. A `tell` that answers an `ask` sets `causation_id` to that
// ask's `message_id`; a `tell` that answers nothing (an unsolicited
// offer of information) omits `causation_id` entirely, exactly as §6.1
// omits every absent optional rather than writing `null`.
//
// NO SELF-DECLARED DISCRIMINATOR IN EITHER BODY. Routing is on
// `body_type` and nothing else. `UnpairNotice.kind` is the ONE body in
// this package that carries an identity claim of its own, and its own doc
// records what makes that safe (a decode-time refusal, a dedicated vector,
// a dedicated reason string). These two are deliberately NOT that: an `ask` is an `ask` because the envelope says
// `"body_type":"ask"`, full stop, and there is no second sentence in the
// document that can disagree with the first.
//
// WIRE CONTRACT: `text` (both bodies) and `expires_at` (`Ask` only,
// OMITTED ENTIRELY when absent — never `null`, the same rule
// `DaywardMessageHeader.causationId` and `Proposal.location`/`note`
// already follow). PINNED FOREVER once shipped, exactly like every other
// wire type in this package. Canonical key order inside `Ask` is
// therefore `expires_at`, `text` — lexicographic, like everywhere else.
//
// THIS FILE DEFINES A PAYLOAD SHAPE AND ITS OWN HYGIENE. It re-implements
// no crypto and no transport: riding the shared
// `SealedEnvelope`/`SignedEnvelope`/`DaywardProtocolMessage` path is
// what gives these bodies their AAD/pair binding, their signature, §6.1
// rule 16's duplicate-key refusal, the 24 576-byte link cap and the
// `protocol_version` pin, and none of that appears anywhere below on
// purpose.

import Foundation

// MARK: - Reason strings

/// The stable, port-facing reason strings for every way an `Ask` or a
/// `Tell` can be refused — defined ONCE, here, and reused by
/// `ThreadMessageError.wireReason`, by `Spec/vectors/wire_encoding.json`
/// and by every port that has to reproduce them.
///
/// WHY THESE LIVE IN `Sources/` AND NOT ONLY IN THE VECTOR GENERATOR.
/// `unpair_kind_mismatch` — the naming precedent these follow — exists as
/// a bare string literal inside `ConformanceVectorsTests.wireRejectReason`
/// and nowhere else in the package, so a port author reading the
/// reference for the constant they must match has to read the test suite
/// to find it. Here the constants are part of the package.
///
/// NAMED FOR THE FAILURE, NOT FOR THE BODY. `ask` and `tell` share these
/// four strings rather than carrying eight between them: which body was
/// refused is already stated by `body_type`, and a port that has to
/// discriminate `ask_text_empty` from `tell_text_empty` is being told
/// twice. The distinctions that ARE drawn — empty vs. control character
/// vs. over cap — are the ones a caller can actually act on differently,
/// the same reasoning `UnpairNoticeVerificationError`'s own doc gives for
/// refusing to collapse its cases into a bare `Bool`.
///
/// WIRE CONTRACT: PINNED FOREVER once shipped, exactly like a `body_type`
/// or an intent string.
public enum ThreadMessageWireReason {
    /// `text` was empty, or became empty once the trim set was stripped
    /// from both ends. THE TRIM SET IS ENUMERATED, NOT NAMED — see
    /// `ThreadMessageFieldValidation.validateText` and
    /// [MESSAGES.md §9.8](../../../Spec/MESSAGES.md). It is NOT any
    /// language's built-in `trim` and NOT Unicode `White_Space=Yes`.
    public static let emptyText = "thread_text_empty"
    /// `text` contained an ASCII control character (`< 0x20` or `0x7F`) or
    /// a `Bidi_Control=Yes` scalar (SECURITY.md §15.4) somewhere in the
    /// UNTRIMMED value. ONE STRING FOR BOTH, deliberately: the reason is a
    /// port-observable CLASS of rejection — "there is an invisible
    /// character in this text, remove it".
    public static let controlCharacterInText = "thread_text_control_character"
    /// `text` exceeded its body's Unicode-scalar cap.
    public static let textTooLong = "thread_text_too_long"
    /// `Ask.expires_at` was present and fell outside the protocol's own
    /// sane absolute range.
    public static let expiresAtOutOfRange = "thread_expires_at_out_of_range"
}

// MARK: - ThreadMessageError

/// Errors thrown while constructing or decoding an `Ask` or a `Tell`.
///
/// One case per rejection reason, never collapsed — a caller deciding
/// what to log, or whether a rejection is worth surfacing to a human,
/// needs to know WHICH check failed (the posture
/// `UnpairNoticeVerificationError` and `ConnectFreshnessError` already
/// take).
///
/// Every case carries the `field` it is about (`"ask.text"`,
/// `"tell.text"`, `"ask.expires_at"`) so one error type can serve two
/// bodies without the caller having to infer which one threw. `text`
/// ITSELF IS NEVER CARRIED in an associated value: it is free-form,
/// peer-authored, potentially human-written prose, and errors reach logs
/// — the same reason `UnpairNoticeVerificationError.pairIdMismatch`
/// carries nothing. The scalar COUNT is carried instead, because a count
/// is what a diagnosis actually needs and a count discloses nothing.
public enum ThreadMessageError: Error, Equatable, Sendable {
    /// `text` was empty, or was nothing but whitespace.
    case emptyText(field: String)
    /// `text` carried an ASCII control character (`< 0x20` or `0x7F`)
    /// or a `Bidi_Control=Yes` scalar (SECURITY.md §15.4) somewhere in
    /// the untrimmed value — see `ThreadMessageWireReason
    /// .controlCharacterInText` for why the two share one case.
    case controlCharacterInText(field: String)
    /// `text` was longer than its body's cap, counted in Unicode scalars.
    case textTooLong(field: String, scalarCount: Int, maxLength: Int)
    /// `Ask.expiresAt` was present and outside `Ask.saneExpiresAtRange`.
    /// Carries the rejected value — a timestamp is not sensitive (same
    /// judgment `UnpairNoticeVerificationError.sentAtOutOfRange` makes).
    case expiresAtOutOfRange(Date)

    /// The pinned wire reason string for this failure — see
    /// `ThreadMessageWireReason`.
    public var wireReason: String {
        switch self {
        case .emptyText: return ThreadMessageWireReason.emptyText
        case .controlCharacterInText: return ThreadMessageWireReason.controlCharacterInText
        case .textTooLong: return ThreadMessageWireReason.textTooLong
        case .expiresAtOutOfRange: return ThreadMessageWireReason.expiresAtOutOfRange
        }
    }
}

// MARK: - Shared field validation

/// Shared field validation for `Ask`/`Tell` — both carry the same
/// free-form `text` shape, so both route through the same checks, exactly
/// as `Proposal`/`CounterProposal` route through
/// `ProposalFieldValidation` (`Negotiation/Negotiation.swift`). The caps
/// differ per body; nothing else does.
private enum ThreadMessageFieldValidation {
    /// Anti-DoS length caps. `text` in both bodies is unauthenticated
    /// peer-provided wire text that can arrive before a human ever reviews
    /// it, so each is capped well below anything a legitimate message needs
    /// — the same posture `ProposalFieldValidation.noteMaxLength` and
    /// `ConnectValidation.maxDisplayNameUTF8Bytes` take. Counted in Unicode
    /// scalars, like every other text cap in this package except
    /// `display_name` (UTF-8 bytes since wire 0.2, for the link size).
    ///
    /// `Tell` is capped at twice `Ask`'s because the shapes are not
    /// symmetric: a question is a question, an answer can legitimately
    /// carry the information the question asked for.
    static let askTextMaxLength = 2000
    static let tellTextMaxLength = 4000

    /// Rejects an empty-after-trimming value, an ASCII control character
    /// or a `Bidi_Control=Yes` scalar anywhere in the UNTRIMMED value, or
    /// a Unicode-scalar count over `maxLength`.
    ///
    /// PEER-VISIBLE TEXT. `Ask.text`/`Tell.text` are the counterpart's
    /// own words, shown to a human as prose, so `Spec/SECURITY.md`
    /// §15.4's bidi rule applies for the same reason it applies to
    /// `display_name`. BOTH halves of the first check report
    /// `controlCharacterInText` — `thread_text_control_character` on the
    /// wire, the reason §9.8 already pins. That is deliberate: the reason
    /// is a CLASS of rejection ("there is an invisible character in this
    /// text, remove it"), and the one-input-one-answer guarantee below
    /// holds trivially because the two halves share it.
    ///
    /// NONE OF THE TWELVE BIDI SCALARS IS IN THE 26-SCALAR TRIM SET
    /// below, so check 1 never takes an input that check 2 would otherwise
    /// answer.
    ///
    /// THE TRIM SET IS EXACTLY 26 SCALARS, AND IT IS NOT ANY OTHER
    /// LANGUAGE'S `trim`. `CharacterSet.whitespacesAndNewlines` denotes
    /// Unicode `White_Space=Yes` **plus `U+200B` ZERO WIDTH SPACE**,
    /// which was REMOVED from the `White_Space` property in Unicode
    /// 4.0.1 and is not in it today. That one scalar is the whole
    /// divergence: Go's `strings.TrimSpace` and Python's `str.strip()`
    /// both omit it, and JavaScript's `String.prototype.trim()` omits it
    /// AND `U+0085` while wrongly stripping `U+FEFF` — so a `text` of
    /// nothing but zero-width spaces is empty here and a valid message
    /// to all three. `Spec/MESSAGES.md` §9.8 enumerates the set scalar
    /// by scalar for exactly this reason; `ThreadMessageTrimSetTests`
    /// pins it exhaustively over `U+0000...U+10FFFF`; and
    /// `wire_encoding.json` carries five cases that fail a port using a
    /// built-in trim. DO NOT swap this call for a `White_Space` property
    /// lookup — that is a silent 25-scalar behaviour change.
    ///
    /// THE TRIM IS VALIDATION-ONLY: `value` is stored and encoded
    /// UNTRIMMED, and the scalar cap below is measured on the untrimmed
    /// value. Normalising to the trimmed form would change the signed
    /// bytes for the identical logical input.
    ///
    /// ORDER MATTERS AND IS DELIBERATE, and it is the opposite of
    /// `ProposalFieldValidation`'s. There, the emptiness check runs first
    /// and swallows an all-whitespace title into `.emptyTitle` even when
    /// that whitespace is a tab or a newline — a control character
    /// reported as emptiness. That is defensible for a `title`, where
    /// "you left it blank" is the more useful thing to tell a human. It
    /// is the wrong report here: these reason strings are what a PORT
    /// reproduces, so `"\n\n"` must get one answer and not two depending
    /// on which implementation read it. The control-character scan
    /// therefore runs FIRST, over the untrimmed value, and an
    /// all-whitespace-but-control-character-free value (`"   "`) still
    /// reports `.emptyText`.
    static func validateText(_ value: String, field: String, maxLength: Int) throws {
        guard !WireTextValidation.hasDisallowedControl(value) else {
            throw ThreadMessageError.controlCharacterInText(field: field)
        }
        guard !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw ThreadMessageError.emptyText(field: field)
        }
        let scalarCount = value.unicodeScalars.count
        guard scalarCount <= maxLength else {
            throw ThreadMessageError.textTooLong(
                field: field, scalarCount: scalarCount, maxLength: maxLength
            )
        }
    }
}

// MARK: - Ask

/// A free-form QUESTION one paired device puts to the other, scoped to a
/// thread by `header.context_id`.
///
/// Carries no cryptographic material and no identifiers of its own — it
/// travels inside a `SealedEnvelope` as the `body` of a
/// `DaywardProtocolMessage` (`MessageBody.ask`, `body_type` `"ask"`),
/// and that envelope is what proves who sent it. This type is the payload
/// shape and its own internal hygiene only.
public struct Ask: Codable, Sendable, Equatable {
    /// The scalar cap `text` is validated against — exposed so a caller
    /// composing an `ask` can refuse over-long input at the keyboard
    /// rather than at `init`, the same way `Proposal.slotCountRange` is
    /// exposed.
    public static let textMaxLength = ThreadMessageFieldValidation.askTextMaxLength

    /// The sane absolute range `expiresAt` is checked against.
    ///
    /// DELIBERATELY THE SAME RANGE `UnpairNotice` USES, not a second one
    /// that happens to hold the same two instants. The question both ask
    /// is identical — "is this even a plausible timestamp", never "is this
    /// current" — and the floor's reasoning (the PROTOCOL's own epoch, so
    /// that `0`, the value a writer emits for a field it never set, is
    /// refused rather than waved through) is stated once, on
    /// `UnpairNoticeVerification.saneSentAtRange`. A second constant here
    /// would be a second place for that floor to drift.
    ///
    /// What this is NOT: a freshness check. Nothing in this file calls
    /// `Date()`, and an `expires_at` in the past is not refused — it is
    /// EXPIRED, which is a fact the application acts on, not a reason the
    /// bytes fail to parse. Deciding what an expired ask means (hide it,
    /// grey it out, answer it anyway) is the application's decision — the
    /// same division `ConnectFreshness`'s own doc draws.
    public static let saneExpiresAtRange = UnpairNoticeVerification.saneSentAtRange

    /// The question itself, as free-form text.
    ///
    /// Validated at construction AND at decode: non-empty after
    /// trimming, no ASCII control character anywhere in the untrimmed
    /// value, at most `Ask.textMaxLength` Unicode scalars. See
    /// `ThreadMessageFieldValidation.validateText` for the order the
    /// three checks run in and why it is not
    /// `ProposalFieldValidation`'s.
    public let text: String

    /// When this question stops being worth answering, if the sender said
    /// so at all.
    ///
    /// OPTIONAL, AND OMITTED ENTIRELY FROM THE JSON WHEN ABSENT — never
    /// encoded as `null`. Exactly the rule
    /// `DaywardMessageHeader.causationId` follows (§6.1), and for the
    /// same reason: a reader that does not special-case `null` still
    /// parses a no-expiry ask correctly, and two encodings of the same
    /// value stay byte-identical for whatever signs them.
    ///
    /// Whole-second, floored at construction AND at decode ([§6.1 rule
    /// 6](../../../Spec/PROTOCOL.md)), like every other `Date` in this
    /// package — so the in-memory value always equals the wire value and
    /// `Equatable` equality coincides with wire-byte equality.
    ///
    /// Checked against `Ask.saneExpiresAtRange` at construction and at
    /// decode. THAT IS A DIFFERENT PLACEMENT FROM `UnpairNotice.sentAt`,
    /// whose range check lives in a separate verification pass, and the
    /// difference is not an inconsistency: `UnpairNoticeVerification`
    /// exists because that check needs an `expectedPairId` the decoder
    /// does not have, so it could not run at decode even in principle.
    /// This one needs nothing but the value itself, and `Ask` has no
    /// verification pass for it to hide in — leaving it unchecked would
    /// hand every consumer an expiry stamped `1970-01-01`, which is
    /// precisely the garbage the range exists to refuse.
    public let expiresAt: Date?

    /// Constructs an `Ask` this device is about to SEND.
    ///
    /// - Throws: `ThreadMessageError.controlCharacterInText`,
    ///   `.emptyText`, `.textTooLong` (in that order, see
    ///   `ThreadMessageFieldValidation.validateText`), or
    ///   `.expiresAtOutOfRange`.
    public init(text: String, expiresAt: Date? = nil) throws {
        try ThreadMessageFieldValidation.validateText(
            text, field: "ask.text", maxLength: Ask.textMaxLength
        )
        let floored = expiresAt.map {
            Date(timeIntervalSince1970: $0.timeIntervalSince1970.rounded(.down))
        }
        if let floored, !Ask.saneExpiresAtRange.contains(floored) {
            throw ThreadMessageError.expiresAtOutOfRange(floored)
        }
        self.text = text
        self.expiresAt = floored
    }

    private enum CodingKeys: String, CodingKey {
        case expiresAt = "expires_at"
        case text
    }

    /// Custom decode routing through `init` — so a peer's bytes get the
    /// identical validation an outgoing `Ask` gets, including the
    /// whole-second floor on `expires_at`. This is the package pattern
    /// (`TimeSlot.init(from:)`, `DaywardMessageHeader.init(from:)`),
    /// and it is what lets `MessageBody`'s "every associated value
    /// already validates itself at construction/decode" guarantee stay
    /// true for this case without the router learning anything about it.
    ///
    /// `decodeIfPresent` for `expires_at` and `decode` for `text`: the
    /// first is genuinely optional, the second is not, and a body missing
    /// `text` is not an `Ask` at all.
    ///
    /// AN EXPLICIT `"expires_at": null` DECODES AS ABSENT rather than as
    /// a rejection. That is `decodeIfPresent`'s behaviour and it is the
    /// one this package pins in a committed vector —
    /// `accept_header_with_explicit_null_causation` in
    /// `wire_encoding.json` accepts a `null` `causation_id` on the way IN
    /// and collapses it to omission on the way OUT. Lenient read, strict
    /// write; this field follows the same rule rather than inventing a
    /// second one.
    ///
    /// `encode(to:)` stays SYNTHESIZED: `CodingKeys` lines up 1:1 with
    /// the stored properties, and Swift's synthesized encoder already
    /// omits a `nil` `Optional` rather than writing `null`.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(
            text: try container.decode(String.self, forKey: .text),
            expiresAt: try container.decodeIfPresent(Date.self, forKey: .expiresAt)
        )
    }
}

// MARK: - Tell

/// A free-form ANSWER, or an unsolicited OFFER of information, from one
/// paired device to the other, scoped to a thread by
/// `header.context_id`.
///
/// WHETHER IT ANSWERS ANYTHING IS SAID BY THE HEADER, NOT BY THIS TYPE. A
/// `tell` that replies to an `ask` sets `header.causation_id` to that
/// ask's `message_id`; a `tell` that volunteers information nobody asked
/// for omits `causation_id` entirely. Both are valid, and this body is
/// byte-identical in the two cases — which is exactly why the fact lives
/// in the header: one statement, in the one place a receiver already
/// reads it, rather than a body-level copy that could contradict it.
///
/// Carries no cryptographic material and no identifiers of its own — see
/// `Ask`'s doc.
public struct Tell: Codable, Sendable, Equatable {
    /// The scalar cap `text` is validated against — twice `Ask`'s, see
    /// `ThreadMessageFieldValidation.tellTextMaxLength` for why the two
    /// are not symmetric.
    public static let textMaxLength = ThreadMessageFieldValidation.tellTextMaxLength

    /// The answer, or the offered information, as free-form text.
    ///
    /// Validated at construction AND at decode, identically to
    /// `Ask.text` but against `Tell.textMaxLength`.
    public let text: String

    /// Constructs a `Tell` this device is about to SEND.
    ///
    /// - Throws: `ThreadMessageError.controlCharacterInText`,
    ///   `.emptyText`, or `.textTooLong`.
    public init(text: String) throws {
        try ThreadMessageFieldValidation.validateText(
            text, field: "tell.text", maxLength: Tell.textMaxLength
        )
        self.text = text
    }

    private enum CodingKeys: String, CodingKey {
        case text
    }

    /// Custom decode routing through `init`, for the same reason
    /// `Ask.init(from:)` does — see that initializer's doc.
    /// `encode(to:)` stays synthesized.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(text: try container.decode(String.self, forKey: .text))
    }
}
