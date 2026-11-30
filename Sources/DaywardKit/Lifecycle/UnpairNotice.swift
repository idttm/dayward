// UnpairNotice.swift
// DaywardKit
//
// Lifecycle — the wire primitive for "the peer unpaired locally; tell the
// OTHER device." Without it, after one device unpairs the OTHER device
// keeps showing the connection as live. This file defines
// the payload and its fail-closed verification; it does NOT send or
// receive, and it re-implements no crypto — the signature/encryption half
// belongs to the existing envelope machinery (`Identity/Envelope.swift`).
//
// `MessageBody.unpairNotice` carries this type, its `body_type` is
// `"unpair_notice"`, and it rides `DaywardIntentType.pairUnpair`
// (`"pair.unpair.v1"`, because an unpair notice belongs to no negotiation;
// see that case's doc). Riding the shared `SealedEnvelope`/`SignedEnvelope`
// path is what gives this payload its AAD/pair binding, its signature, §6.1
// rule 16's duplicate-key refusal, the 24 576-byte link cap and the
// `protocol_version` pin.
//
// WIRE CONTRACT: `kind` (`"rdv-unpair-v1"`), `pair_id`, `sent_at` (an
// ISO-8601 string, spelled EXACTLY as `DaywardMessageHeader.sentAt` is
// — see `sentAt`'s own doc), `reason`. PINNED FOREVER once shipped,
// exactly like every other wire type in this package.
//
// `Schemas/unpair_notice.schema.json` and the
// `accept_protocol_message_unpair_notice` vector pin the string form.
//
// SELF-DESCRIBING, UNLIKE THIS PACKAGE'S OTHER SMALL LIFECYCLE MESSAGES.
// `OneScanDecline`/`OneScanConfirm`/`OneScanLockReceipt`
// (`Identity/OneScanPairing.swift`) deliberately carry NO type tag and
// rely on decode-disambiguation (each has a required field the others
// lack) and on their leg-labelled tags — see `OneScanDecline`'s own doc. `UnpairNotice` takes the opposite
// approach on purpose: it is not scoped to one closed three-message
// exchange the way the one-scan legs are, it rides the SAME general
// `SealedEnvelope`/`DaywardProtocolMessage` plumbing every other
// lifecycle message uses, and — being a message that revokes trust — it
// is exactly the shape of thing worth being explicit about rather than
// inferring from which required fields happened to decode. `kind` costs
// one field and buys a refusal — `init(from:)`'s, not
// `UnpairNoticeVerification.validate`'s — of "this wasn't actually meant
// to be an unpair notice", BEFORE anything else in the payload is
// reasoned about and before the value can reach a `case .unpairNotice`
// consumer at all.

import Foundation

// MARK: - UnpairReason

/// Why a pair was unpaired, as the ORIGINATING device reports it to its
/// peer. Closed on purpose (`CaseIterable`, no `.unrecognized`/`.unknown`
/// fallback case) — see this type's own `Codable` conformance note for
/// why an unrecognized wire value must be REJECTED at decode rather than
/// silently mapped to `.userUnpaired`.
///
/// WIRE CONTRACT: `"user_unpaired"`. Exactly one case today — start small,
/// widen later. A future second case (e.g. an automated/administrative
/// unpair) is additive; nothing here forecloses it.
public enum UnpairReason: String, Codable, Sendable, Equatable, CaseIterable {
    /// A human, on the sending device, took the explicit "unpair" action.
    /// The only reason this version of the protocol can express.
    case userUnpaired = "user_unpaired"
}

// MARK: - UnpairNotice

/// The signal one device sends its peer when a human unpairs locally:
/// "my copy of this relationship is gone; yours should stop treating it
/// as live." Carries no cryptographic material of its own — it travels
/// inside a `SealedEnvelope` as the `body` of a
/// `DaywardProtocolMessage` (`MessageBody.unpairNotice`, `body_type`
/// `"unpair_notice"`), and that envelope is what actually proves who sent
/// it. This type is the payload shape and its OWN internal sanity checks
/// only.
public struct UnpairNotice: Codable, Sendable, Equatable {
    /// The wire discriminator every `UnpairNotice` carries, outgoing and
    /// incoming alike — `init(from:)` refuses any other value, so a decoded
    /// notice's `kind` is forced to equal this too. See the `kind`
    /// property's doc for why the check is at decode.
    public static let wireKind = "rdv-unpair-v1"

    /// The wire discriminator this notice claims to be. Always
    /// `UnpairNotice.wireKind` — on BOTH paths. `init(pairId:sentAt:
    /// reason:)` stamps it, and `init(from:)` REJECTS any other value.
    ///
    /// The `kind` check runs at DECODE, not in
    /// `UnpairNoticeVerification.validate`:
    /// `DaywardProtocolMessage.init(from:)` routes on `body_type` and
    /// NOTHING else, and the closed set's contract
    /// (`Message/ProtocolMessage.swift`) is that every associated value
    /// ALREADY validates itself at construction/decode. `validate` needs an
    /// `expectedPairId` the router does not have. Otherwise a body
    /// declaring `body_type: "unpair_notice"` and `kind: "rdv-anything"`
    /// would decode cleanly and reach every `case .unpairNotice(let notice)`
    /// with its self-declared identity unchecked. The property is still
    /// STORED rather than computed, so `encode(to:)` round-trips the field
    /// and the byte-level golden fixtures stay meaningful.
    public let kind: String

    /// The pair this notice is about. NOT validated against
    /// `RelayPreflight.validate(pairId:)` on the decode path — a
    /// malformed `pairId` here is exactly what
    /// `UnpairNoticeVerification.validate`'s `pairIdMismatch` case is for
    /// (it can never equal a caller's `expectedPairId`, which IS a valid
    /// 64-hex-character id by construction), so decode stays structural
    /// and the one place that actually judges `pairId` is verification,
    /// not parsing.
    public let pairId: String

    /// When the SENDER produced this notice.
    ///
    /// AN ISO-8601 `Date`, ENCODED BY THE SHARED CODER, as `PROTOCOL.md`
    /// §6.1 rules 5 and 10 and `Schemas/message_header.schema.json` require
    /// of every `sent_at`. The relay's `RelayStoredMessage.receivedAt` is
    /// an integer, but it belongs to the relay's SEPARATE camelCase binding
    /// (`TRANSPORT.md` §13.2).
    ///
    /// Verified against a SANE ABSOLUTE RANGE, not a freshness/TTL window
    /// — see `UnpairNoticeVerification.saneSentAtRange`'s doc for exactly
    /// what that means and why this is deliberately NOT another
    /// `ConnectFreshness`.
    public let sentAt: Date

    /// Why the sender unpaired. See `UnpairReason`'s own doc — an
    /// unrecognized wire string here is rejected AT DECODE (Swift's
    /// synthesized `Decodable` for a `String`-backed `enum` throws on an
    /// unrecognized raw value; there is no `?? .userUnpaired` fallback
    /// anywhere in this file), before this property could ever hold a
    /// value that isn't a real, closed-set `UnpairReason` case.
    public let reason: UnpairReason

    /// Constructs a notice THIS device is about to SEND.
    ///
    /// - Throws: `RelayPreflightError.badPairId` if `pairId` isn't
    ///   `RelayPreflight`'s 64-lowercase-hex shape — an outgoing notice
    ///   should never be buildable with a malformed `pairId` in the first
    ///   place, unlike a DECODED one (see `pairId`'s own doc for why
    ///   decode does not apply this same check).
    public init(pairId: String, sentAt: Date, reason: UnpairReason) throws {
        try RelayPreflight.validate(pairId: pairId)
        self.kind = UnpairNotice.wireKind
        self.pairId = pairId
        self.sentAt = sentAt
        self.reason = reason
    }

    private enum CodingKeys: String, CodingKey {
        case kind
        case pairId = "pair_id"
        case sentAt = "sent_at"
        case reason
    }

    /// Structural decode only — see `kind`'s and `pairId`'s own docs for
    /// exactly what is and isn't checked here. `decode`, never
    /// `decodeIfPresent`, for every field: a body missing any one of them
    /// is not a valid `UnpairNotice`, full stop, matching this package's
    /// existing convention (`OneScanDecline.init(from:)`'s own note).
    /// `encode(to:)` stays SYNTHESIZED — this struct's `CodingKeys`
    /// already line up 1:1 with its stored properties, so there is
    /// nothing a hand-written encoder would do differently (same
    /// "only the decode side needed an override" posture
    /// `DaywardMessageHeader.init(from:)`'s doc states directly).
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let declaredKind = try container.decode(String.self, forKey: .kind)
        // SETTLED HERE, not in `validate` — see `kind`'s own doc for the
        // fold-in hazard this closes. A body that is not an
        // `UnpairNotice` must not become one just because something
        // routed it here.
        guard declaredKind == UnpairNotice.wireKind else {
            throw UnpairNoticeDecodingError.kindMismatch(got: declaredKind)
        }
        kind = declaredKind
        pairId = try container.decode(String.self, forKey: .pairId)
        sentAt = try container.decode(Date.self, forKey: .sentAt)
        reason = try container.decode(UnpairReason.self, forKey: .reason)
    }
}

// MARK: - UnpairNoticeVerification

/// Thrown by `UnpairNotice.init(from:)` — the decode-time half, distinct
/// from `UnpairNoticeVerificationError` because the two answer different
/// questions and a caller treats them differently. A decoding error says
/// "these bytes are not an `UnpairNotice` at all"; a verification error
/// says "this IS a notice, and it is not the one you asked about."
public enum UnpairNoticeDecodingError: Error, Equatable, Sendable {
    /// The `kind` member was present and well-formed but did not equal
    /// `UnpairNotice.wireKind`. Carries the actual value — `kind` is a
    /// small, fixed-vocabulary discriminator, not a bearer capability, so
    /// there is nothing here to redact (unlike `pairId`, see
    /// `UnpairNoticeVerificationError.pairIdMismatch`).
    case kindMismatch(got: String)
}

/// Errors from `UnpairNoticeVerification.validate` — one typed case per
/// rejection reason, deliberately never collapsed into a bare `Bool`: a
/// caller deciding what to log, or whether a rejection is worth surfacing
/// to a human, needs to know WHICH check failed, the same reasoning
/// `ConnectFreshnessError`'s own doc gives for keeping
/// `.expired`/`.sentInFuture` distinct rather than one merged "not fresh"
/// case.
public enum UnpairNoticeVerificationError: Error, Equatable, Sendable {
    // NO `kindMismatch` CASE: `kind` is settled at decode
    // (`UnpairNoticeDecodingError.kindMismatch`).
    /// `notice.pairId` did not equal the caller's `expectedPairId`.
    /// Carries NO associated value, on purpose: errors flow into logs, and
    /// this package does not put a pair identifier into one
    /// (`EnvelopeError.pairIdMismatch` does the same).
    case pairIdMismatch
    /// `notice.sentAt` fell outside `UnpairNoticeVerification
    /// .saneSentAtRange`. Carries the rejected value — a timestamp is not
    /// sensitive.
    case sentAtOutOfRange(Date)
    /// `notice.reason` was not a case this build recognizes as valid to
    /// act on.
    ///
    /// UNREACHABLE TODAY, DELIBERATELY KEPT ANYWAY. `UnpairReason` is a
    /// closed, single-case enum whose `Decodable` conformance already
    /// rejects any wire string that isn't `"user_unpaired"` BEFORE a
    /// `UnpairNotice` value can even exist to be verified — so as of this
    /// case's introduction, `validate` can never actually throw it. It
    /// stays in this error type, and `validate`'s own `switch` stays
    /// EXHAUSTIVE (no `default:`), specifically so that the day a second
    /// `UnpairReason` case is added, the compiler forces a decision at
    /// THIS call site too, rather than an unrelated new case silently
    /// falling through a `default:` as "verified." Belt-and-suspenders
    /// with the decode-time rejection: one guards the wire bytes, this
    /// one guards the business logic that acts on an already-decoded
    /// value, and each is checked at a different point an attacker or a
    /// version-skewed peer could target.
    case unrecognizedReason
}

/// Pure, fail-closed verification of an already-DECODED `UnpairNotice`
/// against what the caller expects. This is the "is this the specific
/// notice this call site should act on" half — `UnpairNotice.init(from:)`
/// already answered "is this SOME structurally valid notice." Neither
/// half performs signature verification or decryption: this type never
/// even sees a `SealedEnvelope` — the caller is expected
/// to open/verify the envelope with the existing machinery
/// (`Envelope.open`/`Envelope.openMessage`) FIRST, and only then decode
/// and pass the plaintext payload here. Re-implementing that machinery is
/// explicitly out of scope for this file.
///
/// NEVER CALLS `Date()` and takes no `now` parameter — deliberately NOT
/// another `ConnectFreshness` (`Identity/Envelope.swift`). `sentAt` here is
/// checked against a fixed, absolute sanity range (`saneSentAtRange`),
/// never against the caller's current clock. An unpair notice is not a
/// human-carried link that might sit unopened for days (the case
/// `ConnectFreshness`'s `maxAge`/`futureTolerance` split exists for) — it
/// is expected to travel over the SAME live relay path every other Dayward
/// protocol message does, so this file has no basis for picking a
/// meaningful `maxAge`/clock-skew tolerance, and inventing one would be an
/// application decision (the exact reasoning `ConnectFreshness`'s own doc
/// gives for leaving ITS numbers to the application). `saneSentAtRange`
/// answers a narrower question than freshness ever could: "is this even a
/// plausible timestamp," not "is this current."
public enum UnpairNoticeVerification {
    /// The protocol's own epoch (`2026-01-01T00:00:00Z`) through
    /// `2100-01-01T00:00:00Z`, inclusive.
    ///
    /// THE FLOOR IS NOT THE UNIX EPOCH: `0` is the default value of an
    /// integer, the value a writer emits for something it never set. No
    /// genuine sender's clock can predate the protocol's own existence.
    ///
    /// Still NOT a freshness check, and deliberately still takes no `now`:
    /// this answers "is this even a plausible timestamp", never "is this
    /// current". A revocation that sat in a mailbox for a month is late,
    /// not invalid, and deciding what to do about that is the application's
    /// call — the exact division `ConnectFreshness`'s own doc draws.
    ///
    /// Why it matters here specifically: this message REVOKES TRUST. A
    /// consumer ordering it against a re-pair ("honour the unpair only if
    /// it is newer") would read 1970 and drop a genuine revocation; one
    /// ordering the other way would accept a revocation stamped before the
    /// pair existed. Both directions are bad, so a value that cannot be
    /// true is refused.
    public static let saneSentAtRange: ClosedRange<Date> =
        Date(timeIntervalSince1970: 1_767_225_600)...Date(timeIntervalSince1970: 4_102_444_800)

    /// - Parameters:
    ///   - notice: an already envelope-verified, already-decoded notice.
    ///   - expectedPairId: the `pairId` the CALLER already knows this
    ///     notice should be about (e.g. the pair whose mailbox it arrived
    ///     on) — never read from the notice itself for this comparison,
    ///     the same "never trust the wire's own claim over the caller's
    ///     independently-known context" posture `Envelope.open`'s
    ///     `pairId` parameter already takes for `EnvelopeError
    ///     .pairIdMismatch`.
    /// - Throws: `UnpairNoticeVerificationError` — `.pairIdMismatch`
    ///   first, then `.sentAtOutOfRange`, then `.unrecognizedReason` —
    ///   cheapest/most-fundamental check first,
    ///   stopping at the first failure rather than collecting all of
    ///   them.
    public static func validate(_ notice: UnpairNotice, expectedPairId: String) throws {
        // NO `kind` CHECK HERE — `UnpairNotice.init(from:)` already
        // refused anything whose `kind` is not `wireKind`, so a value that
        // reaches this function cannot fail that test. See `kind`'s own
        // doc for why the check moved.
        guard WireIdentifier.equal(notice.pairId, expectedPairId) else {
            throw UnpairNoticeVerificationError.pairIdMismatch
        }
        guard saneSentAtRange.contains(notice.sentAt) else {
            throw UnpairNoticeVerificationError.sentAtOutOfRange(notice.sentAt)
        }
        // Exhaustive on purpose, no `default:` — see
        // `UnpairNoticeVerificationError.unrecognizedReason`'s own doc.
        switch notice.reason {
        case .userUnpaired:
            break
        }
    }
}
