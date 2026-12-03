// Mandate.swift
// DaywardKit
//
// The consent grant itself, and the VC-shaped delegation mandate that
// carries it between a pair: a signed, scoped, revocable grant bound to
// that pair. Revocation is unilateral and instant. No wire message carries
// either type (`Spec/MESSAGES.md` §12). Signing lives in `MandateSigner`
// (`Identity/Envelope.swift`): it signs a `Mandate`'s canonical
// `DaywardWireCoding` bytes as a compact JWS (RFC 7515, EdDSA/Ed25519) and
// verifies it against an expected issuer `did:key` — see that type's doc
// for the full self-binding contract.
//
// WIRE CONTRACT: JSON key names/formats here are part of the public
// Dayward wire format, PINNED FOREVER once shipped. Do not rename
// keys, change casing, or change array-sort order. New fields must be
// additive and optional.

import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

/// Errors thrown while constructing or decoding a `ConsentGrant` or a
/// `Mandate`.
public enum ConsentError: Error, Equatable, Sendable {
    /// A `disclose` scope's `requiredReadScopes` were not fully covered
    /// by `read`. `missing` is exactly
    /// `disclose.requiredReadScopes.subtracting(read)`.
    case discloseExceedsRead(disclose: DiscloseScope, missing: Set<ReadScope>)

    /// `disclose` contained both `.coarseReason` and `.neverReason` at
    /// once — a contradictory posture (see `ConsentGrant`'s `validate`).
    case contradictoryDisclosure

    /// A `Mandate` identity field (`id` or `revocationId`) was empty or
    /// contained an ASCII control character. `name` is the Swift property
    /// name of the offending field. `issuerDID`/`subjectDID` are NOT
    /// covered by this case — see `.invalidIssuerDID`/`.invalidSubjectDID`
    /// below.
    case invalidIdentityField(name: String)

    /// `Mandate.issuerDID` didn't decode as a well-formed `did:key` (via
    /// `DIDKey.decode`) — full DID validation, not just hygiene, the same
    /// rule `SealedEnvelope`/`ConnectRequest`/`ConnectAccept`
    /// (`Identity/Envelope.swift`) apply to every DID field they carry.
    case invalidIssuerDID

    /// `Mandate.subjectDID` didn't decode as a well-formed `did:key` — same
    /// posture as `.invalidIssuerDID`.
    case invalidSubjectDID

    /// `ConsentGrant.pairId` was empty or contained an ASCII control
    /// character — the same shape check `SealedEnvelope.pairId` already
    /// enforces (`SealedEnvelopeError.invalidPairId`,
    /// `Identity/Envelope.swift`).
    case invalidPairId

    /// A `Mandate` had `expiresAt` earlier than `issuedAt` (after both
    /// are canonicalized to the whole second).
    case expiryBeforeIssue
}

/// What one side of a pair has consented to let the other side's agent
/// read and disclose, at what trust tier and autonomy level.
///
/// Disclosure minimization is constructor- and decoder-enforced (runtime):
/// every public construction path — `init` and `init(from:)` alike —
/// validates before a `ConsentGrant` value can exist, refusing one whose
/// `disclose` set claims more than `read` actually permits, or whose
/// `disclose` set is internally contradictory (see `validate` below).
///
/// WIRE CONTRACT: encodes to snake_case JSON keys, PINNED FOREVER —
/// `pair_id`, `read`, `disclose`, `tier`, `dial`. `read`/`disclose` encode
/// as JSON arrays SORTED by wire string (via `Comparable`), never Set
/// iteration order — same members always produce byte-identical JSON.
public struct ConsentGrant: Codable, Sendable, Equatable {
    /// The pairwise relationship this grant applies to. Opaque, matching
    /// `MessageDedupeKey.pairId` (`Lifecycle/MessageHeader.swift`) and
    /// `SealedEnvelope.pairId` (`Identity/Envelope.swift`) — `pairId` stays
    /// a plain `String` everywhere in this package BY DESIGN, not because
    /// L1 identity is missing (it isn't: see
    /// `Identity/PairIdentity.swift`/`Identity/Envelope.swift`). A pair
    /// relationship is identified by an opaque, transport-chosen string;
    /// the pairwise identity itself (signing/agreement keypairs, `did:key`)
    /// is a separate concern one layer down. Validated non-empty and
    /// control-character-free at construction AND decode, the same shape
    /// check `SealedEnvelope.pairId` already enforces.
    public let pairId: String

    /// What the holder's agent may read. See `ReadScope`.
    public let read: Set<ReadScope>

    /// What the holder's agent may disclose, once read. Every member's
    /// `requiredReadScopes` is guaranteed `⊆ read`.
    public let disclose: Set<DiscloseScope>

    /// The per-contact trust tier this grant was issued under.
    public let tier: ContactTier

    /// The autonomy level this grant was issued under — never bypasses
    /// the human-confirm gates (see `AutonomyDial`'s doc).
    public let dial: AutonomyDial

    /// Creates a grant, enforcing disclosure minimization at construction.
    ///
    /// - Throws: `ConsentError.invalidPairId` if `pairId` is empty or
    ///   contains an ASCII control character;
    ///   `ConsentError.discloseExceedsRead` if any member of `disclose`
    ///   requires a `ReadScope` not present in `read`, or
    ///   `ConsentError.contradictoryDisclosure` if `disclose` contains both
    ///   `.coarseReason` and `.neverReason`.
    public init(
        pairId: String,
        read: Set<ReadScope>,
        disclose: Set<DiscloseScope>,
        tier: ContactTier,
        dial: AutonomyDial
    ) throws {
        try ConsentGrant.validatePairId(pairId)
        try ConsentGrant.validate(read: read, disclose: disclose)
        self.pairId = pairId
        self.read = read
        self.disclose = disclose
        self.tier = tier
        self.dial = dial
    }

    /// Non-empty and free of ASCII control characters and
    /// `Bidi_Control=Yes` scalars — the same check `SealedEnvelope`'s
    /// `pairId` validation applies (`Identity/Envelope.swift`), through the
    /// same `WireTextValidation` predicate, so the two cannot drift. Shared
    /// by `init` and `init(from:)` so a hand-crafted JSON payload can't
    /// smuggle an empty or control-character `pair_id` past decode.
    ///
    /// IDENTIFIER, not peer-visible prose — same reasoning as
    /// `SealedEnvelope.validate`'s `pairId`: nothing renders it, but
    /// nothing legitimate puts a bidi control in it either.
    private static func validatePairId(_ pairId: String) throws {
        guard !pairId.isEmpty, !WireTextValidation.hasDisallowedControl(pairId) else {
            throw ConsentError.invalidPairId
        }
    }

    /// Checks `disclose.requiredReadScopes ⊆ read` and that `disclose`
    /// isn't internally contradictory. Shared by `init` and `init(from:)`
    /// so a hand-crafted JSON payload can't decode past either invariant.
    private static func validate(read: Set<ReadScope>, disclose: Set<DiscloseScope>) throws {
        // `.coarseReason` promises to explain (coarsely) why a slot is
        // unavailable; `.neverReason` promises to never explain. Holding
        // both at once is a contradictory posture, not a stricter one.
        if disclose.contains(.coarseReason), disclose.contains(.neverReason) {
            throw ConsentError.contradictoryDisclosure
        }
        for scope in disclose {
            let missing = scope.requiredReadScopes.subtracting(read)
            if !missing.isEmpty {
                throw ConsentError.discloseExceedsRead(disclose: scope, missing: missing)
            }
        }
    }

    private enum CodingKeys: String, CodingKey {
        case pairId = "pair_id"
        case read
        case disclose
        case tier
        case dial
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let pairId = try container.decode(String.self, forKey: .pairId)
        let read = Set(try container.decode([ReadScope].self, forKey: .read))
        let disclose = Set(try container.decode([DiscloseScope].self, forKey: .disclose))
        let tier = try container.decode(ContactTier.self, forKey: .tier)
        let dial = try container.decode(AutonomyDial.self, forKey: .dial)
        try ConsentGrant.validatePairId(pairId)
        try ConsentGrant.validate(read: read, disclose: disclose)
        self.pairId = pairId
        self.read = read
        self.disclose = disclose
        self.tier = tier
        self.dial = dial
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(pairId, forKey: .pairId)
        // Sort by wire string: Sets have no defined iteration order.
        try container.encode(read.sorted(), forKey: .read)
        try container.encode(disclose.sorted(), forKey: .disclose)
        try container.encode(tier, forKey: .tier)
        try container.encode(dial, forKey: .dial)
    }
}

/// A signed, scoped, revocable delegation grant bound to one pair — the
/// wire object one side hands the other's agent as proof of what
/// `ConsentGrant` it holds.
///
/// **Positioning:** `Mandate` is deliberately shaped like a W3C
/// Verifiable Credential-style delegation object — the same object family
/// x401 and AP2 mandates speak (signed, scoped, revocable, bound to a
/// specific relationship) — so a later x401 challenge could in principle
/// be answered with the same grant shape. Dayward itself stays
/// peer-to-peer and contacts-trust: no mandate registry, no
/// identity-proofing (IAL2) dependency, no requirement that a `Mandate`
/// be verifiable outside the pair it's bound to. Interop is left open,
/// not taken on as a dependency.
///
/// UNSIGNED shape: `Mandate` itself carries no proof/signature field —
/// signing is an ADDITIVE wrapper, not a field on this type. Ed25519
/// signing over this shape's canonical `DaywardWireCoding` bytes
/// already exists as `MandateSigner` (`Identity/Envelope.swift`):
/// `MandateSigner.sign` produces a compact JWS (RFC 7515, EdDSA/Ed25519)
/// over a `Mandate` value, and `MandateSigner.verify` checks that JWS
/// against an expected issuer `did:key`, decoding the `Mandate` it
/// carries only once the signature checks out.
///
/// WIRE CONTRACT: snake_case JSON keys, PINNED FOREVER — `id`,
/// `issuer_did`, `subject_did`, `grant`, `issued_at`, `expires_at`,
/// `revocation_id`. `expires_at` is omitted (never `null`) when `nil`,
/// matching `DaywardMessageHeader.causationId`'s convention.
public struct Mandate: Codable, Sendable, Equatable {
    /// This mandate's own identity.
    public let id: String

    /// The DID of the party issuing (granting) this mandate.
    public let issuerDID: String

    /// The DID of the party the mandate is issued to (whose agent may
    /// act on it).
    public let subjectDID: String

    /// The consent grant this mandate carries.
    public let grant: ConsentGrant

    /// When this mandate was issued. Caller-injected, never `Date()`
    /// internally — mirrors `DaywardMessageHeader.sentAt`; canonicalized
    /// to a whole second at construction, same as `expiresAt` below.
    public let issuedAt: Date

    /// This mandate is valid THROUGH `expiresAt` INCLUSIVE — the exact
    /// `expiresAt` instant itself is still valid; it becomes invalid only
    /// STRICTLY AFTER (see `MandateRevocationList.isValid`'s `>` check,
    /// and `MandateValidity.expired`'s doc). `nil` means no expiry at all
    /// (revocation via `MandateRevocationList` is still possible).
    public let expiresAt: Date?

    /// The identifier checked against a `MandateRevocationList`. Distinct
    /// from `id`: a future re-issuance could rotate one, keeping the other.
    /// THE CRL KEYS ON `revocationId`, NEVER ON `id`.
    public let revocationId: String

    /// Creates a mandate, validating `id`/`revocationId` shape hygiene,
    /// `issuerDID`/`subjectDID` `did:key` well-formedness, and
    /// issued/expiry ordering.
    ///
    /// `issuerDID`/`subjectDID` are FULL `did:key` parses (via
    /// `DIDKey.decode`), not just emptiness/control-character hygiene —
    /// the same posture `SealedEnvelope`/`ConnectRequest`/`ConnectAccept`
    /// (`Identity/Envelope.swift`) enforce on every DID field they carry.
    /// `MandateSigner.verify` (`Identity/Envelope.swift`) requires
    /// `expectedIssuerDID` to be a well-formed `did:key`, so a `Mandate`
    /// whose own `issuerDID` does not parse could never verify; refusing it
    /// at construction/decode reports that where it happens.
    /// `id`/`revocationId` have an emptiness/control-character-only
    /// hygiene check (`ConsentError.invalidIdentityField`): they are opaque
    /// local identifiers, not DIDs, so `did:key` parsing doesn't apply to
    /// them.
    ///
    /// - Throws: `ConsentError.invalidIdentityField` if `id` or
    ///   `revocationId` is empty or contains an ASCII control character;
    ///   `ConsentError.invalidIssuerDID`/`.invalidSubjectDID` if
    ///   `issuerDID`/`subjectDID` doesn't decode as a well-formed
    ///   `did:key`; `ConsentError.expiryBeforeIssue` if `expiresAt`
    ///   (once canonicalized) is earlier than `issuedAt` (once
    ///   canonicalized).
    public init(
        id: String,
        issuerDID: String,
        subjectDID: String,
        grant: ConsentGrant,
        issuedAt: Date,
        expiresAt: Date? = nil,
        revocationId: String
    ) throws {
        try Mandate.validateIdentityField(id, name: "id")
        try Mandate.validateDID(issuerDID, invalidError: .invalidIssuerDID)
        try Mandate.validateDID(subjectDID, invalidError: .invalidSubjectDID)
        try Mandate.validateIdentityField(revocationId, name: "revocationId")

        let canonicalIssuedAt = Date(timeIntervalSince1970: issuedAt.timeIntervalSince1970.rounded(.down))
        let canonicalExpiresAt = expiresAt.map { Date(timeIntervalSince1970: $0.timeIntervalSince1970.rounded(.down)) }
        if let canonicalExpiresAt, canonicalExpiresAt < canonicalIssuedAt {
            throw ConsentError.expiryBeforeIssue
        }

        self.id = id
        self.issuerDID = issuerDID
        self.subjectDID = subjectDID
        self.grant = grant
        self.issuedAt = canonicalIssuedAt
        self.expiresAt = canonicalExpiresAt
        self.revocationId = revocationId
    }

    /// Shared by `init` and `init(from:)`: non-empty, no ASCII control
    /// characters (`0x00`-`0x1F`, `0x7F`), no `Bidi_Control=Yes` scalar.
    /// Used for `id`/`revocationId` only — see `validateDID` for
    /// `issuerDID`/`subjectDID`.
    ///
    /// IDENTIFIERS, not peer-visible prose. A mandate `id` and a
    /// `revocationId` are opaque handles compared for equality against a
    /// revocation list; §15.4's reordering attack does not reach them.
    /// The bidi half is here because an identifier carrying one has no
    /// legitimate reading, and because a rule that holds at eight sites
    /// and not the ninth is the rule that gets forgotten.
    private static func validateIdentityField(_ value: String, name: String) throws {
        guard !value.isEmpty, !WireTextValidation.hasDisallowedControl(value) else {
            throw ConsentError.invalidIdentityField(name: name)
        }
    }

    /// Confirms `value` parses as a well-formed `did:key` (via
    /// `DIDKey.decode`) — SHAPE validation only, mirroring
    /// `ConnectValidation.validateSigningDID`'s posture
    /// (`Identity/Envelope.swift`); it does NOT confirm `value` is actually
    /// the DID of whoever this mandate claims issued/received it (that
    /// trust comes from `MandateSigner.verify`, one layer up). Shared by
    /// `init` and `init(from:)` so a hand-crafted JSON payload can't
    /// smuggle a malformed DID past decode.
    private static func validateDID(_ value: String, invalidError: ConsentError) throws {
        do {
            _ = try DIDKey.decode(value)
        } catch {
            throw invalidError
        }
    }

    private enum CodingKeys: String, CodingKey {
        case id
        case issuerDID = "issuer_did"
        case subjectDID = "subject_did"
        case grant
        case issuedAt = "issued_at"
        case expiresAt = "expires_at"
        case revocationId = "revocation_id"
    }

    /// Custom decode (rather than synthesized): routes through `init`,
    /// which both canonicalizes `issuedAt`/`expiresAt` to the whole
    /// second and re-validates identity fields and issued/expiry
    /// ordering — a wire payload assembled by hand must not smuggle a
    /// fractional-second `Date` or an invalid identity field past decode.
    /// A `Date` held by any Dayward wire type is ALWAYS whole-second —
    /// floored at construction AND at decode.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(
            id: try container.decode(String.self, forKey: .id),
            issuerDID: try container.decode(String.self, forKey: .issuerDID),
            subjectDID: try container.decode(String.self, forKey: .subjectDID),
            grant: try container.decode(ConsentGrant.self, forKey: .grant),
            issuedAt: try container.decode(Date.self, forKey: .issuedAt),
            expiresAt: try container.decodeIfPresent(Date.self, forKey: .expiresAt),
            revocationId: try container.decode(String.self, forKey: .revocationId)
        )
    }
}

/// The outcome of checking a `Mandate` against a `MandateRevocationList`
/// at a point in time.
///
/// This is ONLY "not revoked, not expired" — never "well-formed credential"
/// and never "actually signed by who it claims." Identity-field shape AND
/// `issuerDID`/`subjectDID` `did:key` well-formedness are both already
/// checked once, at `Mandate` construction/decode (see `Mandate.init`'s
/// doc) — `isValid` does not re-check either. What `isValid` (and this
/// whole type) never checks, at any point, is the cryptographic signature
/// over the mandate: that's `MandateSigner.verify`'s job
/// (`Identity/Envelope.swift`), one layer up — a caller MUST verify a
/// `Mandate` via `MandateSigner` before ever asking this type whether it's
/// still valid, or "valid" here just means "well-shaped and unexpired," not
/// "genuinely issued."
public enum MandateValidity: Sendable, Equatable {
    /// Neither revoked nor expired as of `now`.
    case valid

    /// The mandate's `revocationId` is on the checked list.
    case revoked

    /// `expiresAt` is set and `now` is strictly after it. A mandate is
    /// valid THROUGH `expires_at` INCLUSIVE — `now == expiresAt` exactly
    /// is still `.valid` (`>`, not `>=`); only STRICTLY past that instant
    /// does this case apply.
    case expired
}

/// A local, per-pair certificate revocation list for `Mandate`s.
///
/// Revocation is unilateral and instant: a local CRL per pair, no round
/// trip. Either side can add a `revocationId` to their own copy of this
/// list at any time — no central registry, no peer acknowledgment required
/// for the revoking side's own enforcement to take effect.
///
/// THE CRL KEYS ON `Mandate.revocationId`, NEVER ON `Mandate.id`. The two
/// are intentionally distinct fields (see `Mandate.revocationId`'s doc);
/// adding a mandate's `id` to this list does nothing.
public struct MandateRevocationList: Sendable, Equatable {
    /// UTF-8 bytes, so membership is byte-exact (§6.1 rule 15).
    private let revokedIds: Set<[UInt8]>

    /// Creates a revocation list wrapping the given revoked ids (e.g.
    /// restored from local storage).
    public init(revokedIds: Set<String> = []) {
        self.revokedIds = Set(revokedIds.map { Array($0.utf8) })
    }

    /// The same, from any sequence. Prefer this when ids may be non-ASCII:
    /// a `Set<String>` already merges canonically equivalent spellings.
    public init(revokedIds: some Sequence<String>) {
        self.revokedIds = Set(revokedIds.map { Array($0.utf8) })
    }

    /// Checks `mandate` against this revocation list as of `now`. When a
    /// mandate is BOTH revoked and expired, `.revoked` wins: revocation is
    /// a deliberate, human-driven decision, while expiry is just the
    /// mandate reaching a previously-agreed natural end — the deliberate
    /// decision is the more informative thing to report back.
    public func isValid(_ mandate: Mandate, now: Date) -> MandateValidity {
        if revokedIds.contains(Array(mandate.revocationId.utf8)) {
            return .revoked
        }
        if let expiresAt = mandate.expiresAt, now > expiresAt {
            return .expired
        }
        return .valid
    }
}

// MARK: - MandateAuthorizer

/// Errors from `MandateAuthorizer.authorize` — the checks THIS type
/// layers on top of `MandateSigner.verify` (see `authorize`'s doc for
/// exactly which checks those are).
public enum MandateAuthorizationError: Error, Equatable, Sendable {
    /// The verified mandate's `subjectDID` didn't equal
    /// `expectedSubjectDID`.
    case subjectMismatch(expected: String, got: String)
    /// The verified mandate's `grant.pairId` didn't equal the `pairId`
    /// argument. The associated values are always the literal
    /// `"<redacted>"`: errors flow into logs, and this package does not put
    /// a pair identifier into one.
    case pairIdMismatch(expected: String, got: String)
    /// `MandateRevocationList.isValid` returned `.revoked` for this
    /// mandate as of `now`.
    case revoked
    /// `MandateRevocationList.isValid` returned `.expired` for this
    /// mandate as of `now` — see `MandateValidity.expired`'s doc for the
    /// exact (strict `>`, valid-through-`expires_at`-inclusive) boundary.
    case expired
}

/// One-call authorization for a `Mandate` presented as a signed JWS: a
/// composed convenience over `MandateSigner.verify` (signature +
/// `JWSPurpose.mandate` + issuer match) plus every OTHER check a caller
/// MUST also perform before actually acting on a mandate — subject
/// match, pairId match, and CRL/expiry — in the required order.
/// `MandateSigner.verify` is the low-level API, for a caller
/// that genuinely only needs the signature+issuer check, e.g. re-
/// verifying a mandate already known-valid from local storage. A pure
/// namespace — no stored state, no instances.
public enum MandateAuthorizer {
    private static let redactedPairID = "<redacted>"

    /// Verifies `jws` under `expectedIssuerDID` and the issuer's pinned
    /// ML-DSA-65 key `issuerPQSigningPublicKey` (via `MandateSigner
    /// .verify` — signature, `JWSPurpose.mandate`, and issuer agreement
    /// all happen inside that call, in that order), THEN checks the
    /// decoded `Mandate`'s `subjectDID` against `expectedSubjectDID`,
    /// its `grant.pairId` against `pairId`, and finally its revocation/
    /// expiry status against `crl` as of `now`. Returns the `Mandate`
    /// only if every check passes.
    ///
    /// - Throws: whatever `MandateSigner.verify` throws
    ///   (`MandateSignerError.didMismatch`/`.issuerMismatch`, `JWSError`,
    ///   or a `DecodingError`) for a signature/purpose/issuer failure —
    ///   checked FIRST, before any of this function's own checks run, so
    ///   an attacker-controlled, not-yet-authenticated `Mandate` is never
    ///   inspected; `MandateAuthorizationError.subjectMismatch` if the
    ///   decoded `subjectDID` doesn't equal `expectedSubjectDID`;
    ///   `.pairIdMismatch` if the decoded `grant.pairId` doesn't equal
    ///   `pairId`; `.revoked`/`.expired` if `crl.isValid(mandate, now:)`
    ///   returns that.
    public static func authorize(
        jws: String,
        expectedIssuerDID: String,
        issuerPQSigningPublicKey: Data,
        expectedSubjectDID: String,
        pairId: String,
        now: Date,
        crl: MandateRevocationList
    ) throws -> Mandate {
        let mandate = try MandateSigner.verify(
            jws, expectedIssuerDID: expectedIssuerDID, issuerPQSigningPublicKey: issuerPQSigningPublicKey
        )

        guard mandate.subjectDID == expectedSubjectDID else {
            throw MandateAuthorizationError.subjectMismatch(expected: expectedSubjectDID, got: mandate.subjectDID)
        }
        guard WireIdentifier.equal(mandate.grant.pairId, pairId) else {
            throw MandateAuthorizationError.pairIdMismatch(
                expected: Self.redactedPairID,
                got: Self.redactedPairID
            )
        }
        switch crl.isValid(mandate, now: now) {
        case .valid:
            return mandate
        case .revoked:
            throw MandateAuthorizationError.revoked
        case .expired:
            throw MandateAuthorizationError.expired
        }
    }
}
