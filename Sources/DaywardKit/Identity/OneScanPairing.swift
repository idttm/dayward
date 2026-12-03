// OneScanPairing.swift
// DaywardKit
//
// The ONE-SCAN pairing protocol: A shows a QR, B scans it, both confirm,
// connected — no second QR, ever. ADDITIVE to the three-leg connect
// handshake (`Envelope.swift`, `ConnectProofOfPossession.swift`): this file
// defines a second, parallel bootstrap path that reuses every primitive it
// can (`ConnectKeyConfirmation`, `DaywardWireCoding`, `ConnectValidation`)
// rather than re-deriving them, and touches nothing about the existing
// `ConnectRequest`/`ConnectAccept`/`ConnectAck` flow.
//
// ============================================================
// WHY THE THREE-LEG FLOW NEEDED THIS: EVERY LEG WAS A QR A HUMAN CARRIED
// ============================================================
//
// The existing handshake is Noise-XX-shaped and needs three signed messages
// to reach mutual key confirmation — sound cryptography, but every leg
// travels over a human-carried channel (a link a person taps, AirDrops, or
// re-scans), which in practice means A shows a QR, B scans it and is handed
// a SECOND QR to carry back, A scans THAT and is handed a THIRD QR, B scans
// that. Three scans for one pairing. The fix is not to weaken the
// cryptography — it is to move legs 2 and 3 onto a network the two devices
// already share once leg 1 gives them an address to talk to, exactly as
// Matrix's QR sign-in, Signal's device provisioning and FIDO caBLE all do.
//
// ============================================================
// THE MAILBOX: A CAPABILITY, NOT A PAIRWISE ID
// ============================================================
//
// `PairID.derive(didA, didB)` (`ConnectProofOfPossession.swift`) cannot
// address the bootstrap mailbox: it needs BOTH DIDs, and A does not know
// B's DID until AFTER the QR is scanned — that dependency is exactly why
// the three-leg flow needs a human round trip. Instead, A mints a fresh,
// random `OneScanCapability` (`cap`, 128 bits) and derives the mailbox
// address `mid = lowercase-hex(SHA256("rdv-mbox-v1" ‖ cap))`
// (`OneScanMailbox.derive`). Only someone who has SEEN `cap` — i.e. scanned
// the QR — can compute `mid` and address the mailbox; this is the identical
// capability pattern Signal's provisioning UUID, Matrix's mailbox id and
// caBLE's tunnel id all use, and it is what lets legs 2 and 3 travel over
// the SAME relay binding (`Transport/RelayPreflight.swift`,
// `Transport/RelayDTOs.swift`) with NO server-side change:
// `RelayPreflight.validate(pairId:)` only checks "64 lowercase hex
// characters," which a SHA-256 digest satisfies exactly, so `mid` is handed
// to `MailboxTransport.append`/`.list` as if it were an ordinary `pairId` —
// the relay treats it as opaque and learns nothing but timing and
// ciphertext size.
//
// `cap` is carried in the QR (never `mid` alone) so the capability itself —
// not merely its hash — only ever exists on the two devices that actually
// meet in person; deriving `mid` independently on both sides, rather than
// putting `mid` on the wire, means there is no place a captured invite
// could disagree with itself about which mailbox it names. 128 bits (not
// 256) keeps the QR small; hashing through SHA-256 to get `mid` is what
// actually produces the 64-hex-character shape the relay's `pairId` format
// requires, so no relay change and no new endpoint are needed.
//
// ============================================================
// KEY CONFIRMATION: THE SAME CONSTRUCTION, TWO NEW LEGS
// ============================================================
//
// `ConnectKeyConfirmation`/`ConnectConfirmationTranscript` are REUSED
// UNCHANGED IN SUBSTANCE — this file only widens `ConnectConfirmationLeg`
// with `.oneScanDeposit`/`.oneScanClaim` (see that enum's own doc). The
// HKDF derivation, the length-prefixed transcript encoding, the
// role-keyed (never sender/receiver-keyed) slot-filling rule — all of it
// is the identical `rdv-kc-v1` mechanism that already closes the
// unknown-key-share attack on the three-leg flow. What differs is only
// WHAT `bindingHash` names: leg 1 here is an UNSIGNED QR payload, not a
// `SignedConnectRequest` JWS, so `.oneScanDeposit`'s bindingHash is the
// hash of the QR's own canonical bytes (`OneScanInvite.canonicalEncoded()`
// — computed by A from what it displayed, and by B from the RAW bytes it
// scanned, NEVER a re-encoding, mirroring the existing flow's "exact
// transmitted bytes" discipline for `requestHash`/`acceptHash`).
//
// ============================================================
// TRANSPORT-LEVEL AUTHENTICITY + CONFIDENTIALITY: REUSES `Envelope`
// ============================================================
//
// The deposit and confirm messages are not a new AEAD construction — they
// are `OneScanDeposit`/`OneScanConfirm` VALUES, sealed with `Envelope.sealBootstrap`
// and signed with `SignedEnvelope.sign` exactly like any other Dayward
// message, using `mid` in place of a real `pairId` as the HKDF `sharedInfo`
// (harmless: `Envelope` treats `pairId` as an opaque string, and
// `SealedEnvelope`'s own validation only requires
// non-empty/no-control-characters, which 64 lowercase hex trivially
// satisfies). This buys the AAD binding (senderDID/recipientDID
// tamper-evidence) and encrypt-then-sign authenticity for free, with zero
// new crypto code — the relay only ever sees ciphertext.
//
// ONE ASYMMETRY THIS FORCES: `Envelope.openBootstrap` requires the sender's raw
// agreement key as an argument (it has no `did:key` form to recover it
// from), which an ESTABLISHED pair already has on file but A does NOT for
// B's very first message. `OneScanFirstContactMessage` (bottom of this
// file) is the standard ECIES-shaped answer — the sender's agreement key
// travels in the clear alongside the `SignedEnvelope`. It is not
// authenticated there; the signed key inside the deposit is the one to use
// (see that type's doc). It is used ONLY for the deposit (B -> A); the
// confirm (A -> B) needs no such wrapper, since B has known A's full public
// identity since the QR scan.
//
// ============================================================
// WHAT THIS FILE DOES NOT DECIDE
// ============================================================
//
// Single-claimer enforcement (refusing a second stranger's deposit once
// A has locked onto one), the QR's TTL value, and human-confirmation
// timing are APPLICATION-LAYER decisions — this package has no concept
// of "the pending session a QR names" (same posture `ConnectProofOfPossession
// .swift`'s file doc states for the three-leg flow). What this file
// provides is the MECHANISM: an `OneScanInviteFreshness` check driven by
// a caller-supplied `now` (never `Date()` — matches `ConnectFreshness`'s
// posture exactly), and wire types whose shape validation happens at
// construction AND decode, so an application's state machine has sound,
// pre-validated values to make its policy decisions over.

import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

// MARK: - OneScanCapability

/// Errors constructing or decoding a `OneScanCapability`.
public enum OneScanCapabilityError: Error, Equatable, Sendable {
    /// `init(bytes:)` was given a byte array whose count wasn't exactly
    /// `OneScanCapability.byteCount`.
    case invalidLength(Int)
    /// A decoded wire string wasn't exactly `byteCount * 2` strict ASCII
    /// hex digits — same "strict ASCII hex only" rule as
    /// `FinalizeNonceError.invalidHexString` (`Lifecycle/MessageHeader.swift`).
    ///
    /// The associated value is a REDACTED description of the rejected
    /// string (`OneScanCapability.redactedDescription`), never the string
    /// itself. The capability is the one secret that makes the bootstrap
    /// mailbox reachable, and a near-valid one (uppercase hex, a stray
    /// character) still derives that mailbox, so unlike
    /// `RelayPreflightError.badPairId` — which names an address and shows
    /// an 8-character prefix — this preview shows no character of the value
    /// at all, only its UTF-8 length.
    case invalidHexString(String)
}

/// A's fresh, random 128-bit mailbox capability — the ONE secret that
/// makes the one-scan flow's bootstrap mailbox reachable only by someone
/// who saw the QR. See this file's header for the capability-pattern
/// rationale and why 128 bits (not 256) is enough: `mid`
/// (`OneScanMailbox.derive`) is what needs to be 256 bits / 64 hex
/// characters to satisfy the relay's `pairId` shape, not `cap` itself.
///
/// Mirrors `FinalizeNonce`'s shape deliberately (fixed byte count, lowercase
/// hex wire form, no default-RNG initializer) — the SAME "a value whose
/// entire job is to be unguessable must come from an audited CSPRNG the
/// caller names explicitly" reasoning applies here.
public struct OneScanCapability: Sendable, Equatable {
    /// 128 bits.
    public static let byteCount = 16

    private let storage: [UInt8]

    public var bytes: [UInt8] { storage }

    /// Lowercase hex representation, e.g. `"0f1e2d3c..."` (32 hex chars).
    public var hexString: String {
        storage.map { String(format: "%02x", $0) }.joined()
    }

    /// - Throws: `OneScanCapabilityError.invalidLength` if `bytes.count`
    ///   is not exactly `OneScanCapability.byteCount`.
    public init(bytes: [UInt8]) throws {
        guard bytes.count == OneScanCapability.byteCount else {
            throw OneScanCapabilityError.invalidLength(bytes.count)
        }
        storage = bytes
    }

    /// Creates a capability by drawing `byteCount` bytes from the given
    /// generator. No default (no ambient `SystemRandomNumberGenerator`)
    /// — see `PairIdentity.init()`'s doc for why this package always
    /// makes the entropy source explicit at the call site rather than
    /// implicit.
    public init(generator: inout some RandomNumberGenerator) {
        let drawn = (0..<OneScanCapability.byteCount).map { _ in
            UInt8.random(in: 0...255, using: &generator)
        }
        // Force-try is safe: exactly `byteCount` bytes were just drawn.
        // swiftlint:disable:next force_try
        self = try! OneScanCapability(bytes: drawn)
    }
}

extension OneScanCapability: Codable {
    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let hex = try container.decode(String.self)
        guard let bytes = OneScanCapability.bytes(fromHex: hex) else {
            throw OneScanCapabilityError.invalidHexString(OneScanCapability.redactedDescription(hex))
        }
        try self.init(bytes: bytes)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(hexString)
    }

    /// What `OneScanCapabilityError.invalidHexString` carries instead of a
    /// rejected capability string: its UTF-8 length and nothing else.
    static func redactedDescription(_ value: String) -> String {
        "<redacted capability, \(value.utf8.count) UTF-8 bytes>"
    }

    /// Strict ASCII-hex parse — a direct copy of `FinalizeNonce`'s own
    /// parser (not a shared extraction: see `ConnectKeyConfirmation
    /// .lengthPrefixed`'s doc for this package's established "two small
    /// identical functions with different owners" posture on exactly this
    /// kind of low-level primitive).
    private static func bytes(fromHex hex: String) -> [UInt8]? {
        guard hex.count == byteCount * 2 else { return nil }
        var result = [UInt8]()
        result.reserveCapacity(byteCount)
        var chars = hex.makeIterator()
        while let high = chars.next(), let low = chars.next() {
            guard let hi = nibbleValue(high), let lo = nibbleValue(low) else { return nil }
            result.append((hi << 4) | lo)
        }
        return result
    }

    /// LOWERCASE ONLY, and that is a wire rule: `hexString` above emits
    /// lowercase, and `OneScanInvite.capability`'s wire contract says "32
    /// lowercase hex characters". Accepting `A`-`F`
    /// (`Character.hexDigitValue` takes both cases) would admit two
    /// DIFFERENT QR strings for one capability: same 16 bytes, same `mid`,
    /// but different canonical invite bytes and therefore a different
    /// `qr_payload_hash`, the transcript binding both `.oneScanDeposit` and
    /// the human-compared `.checkCode` are computed over. Two devices
    /// reading the same capability through different casing would render
    /// DIFFERENT six-digit codes.
    private static func nibbleValue(_ character: Character) -> UInt8? {
        guard character.isASCII, !character.isUppercase, let value = character.hexDigitValue else { return nil }
        return UInt8(value)
    }
}

// MARK: - OneScanMailbox

/// Derives the one-scan bootstrap mailbox address from a capability. A
/// pure namespace.
public enum OneScanMailbox {
    /// Domain-separation prefix. PINNED FOREVER — changing it changes
    /// every `mid` this package produces and silently breaks pairing
    /// between builds, exactly like `ConnectConfirmationLeg.label` or a
    /// JWS `typ`.
    private static let derivationPrefix = Data("rdv-mbox-v1".utf8)

    /// `mid = lowercase-hex(SHA256("rdv-mbox-v1" ‖ cap))`.
    ///
    /// PLAIN CONCATENATION, DELIBERATELY NOT LENGTH-PREFIXED — and this is
    /// the one place in this package's newer code that diverges from the
    /// "always length-prefix, never separator-join" discipline
    /// `ConnectKeyConfirmation.swift`'s header and `PairID.derive`'s doc
    /// both describe. That discipline exists to prevent a boundary shift
    /// between two VARIABLE-length fields (`derive("a|b","c") ==
    /// derive("a","b|c")`). Neither operand here is variable:
    /// `derivationPrefix` is a fixed 11-byte literal and `cap` is a
    /// `OneScanCapability`, which can only ever construct with EXACTLY
    /// `OneScanCapability.byteCount` (16) bytes — there is no second
    /// capability length that could ever produce an ambiguous split at a
    /// different offset. A length prefix here would add bytes with no
    /// boundary it could ever need to disambiguate.
    public static func derive(capability: OneScanCapability) -> String {
        var preimage = derivationPrefix
        preimage.append(contentsOf: capability.bytes)
        let digest = SHA256.hash(data: preimage)
        return digest.map { String(format: "%02x", $0) }.joined()
    }
}

// MARK: - OneScanHashing

/// The "lowercase hex SHA-256" idiom `SignedConnectRequest.requestHash`/
/// `SignedConnectAccept.acceptHash`/`PairID.derive` each already
/// hand-roll privately, exposed here so `OneScanDeposit.qrPayloadHash`/
/// `OneScanConfirm.depositHash` have ONE shared, testable implementation
/// rather than a third private copy. A pure function — `data` is always
/// caller-supplied (a QR's raw scanned bytes, or a `SignedEnvelope.jws`'s
/// UTF-8 bytes), never anything this function reaches for itself.
public enum OneScanHashing {
    public static func sha256Hex(_ data: Data) -> String {
        let digest = SHA256.hash(data: data)
        return digest.map { String(format: "%02x", $0) }.joined()
    }
}

// MARK: - OneScanDisplayNameValidation (SECURITY.md §15.4)

/// Errors from `OneScanDisplayNameValidation.validate`.
public enum OneScanDisplayNameError: Error, Equatable, Sendable {
    /// `value` contained a bidirectional-formatting control character —
    /// see `OneScanDisplayNameValidation`'s own doc for exactly which
    /// scalars, and why that set specifically.
    case containsBidiControl
}

/// SECURITY.md §15.4's rule, applied to the one-scan flow's two
/// peer-supplied display names (`OneScanInvite.initiatorDisplayName`,
/// `OneScanDeposit.responderDisplayName`). A display name arrives from an
/// unauthenticated-or-not-yet-confirmed peer and is interpolated into an
/// application's own trusted sentence — "Connect with «name»?" — on the ONE
/// screen whose entire job is to state what a human is about to authorise.
/// An unframed RIGHT-TO-LEFT OVERRIDE reorders that sentence before the
/// human reads it — SECURITY.md §15.4's own "concrete failure."
///
/// THIS TYPE IS A SECOND GATE. `ConnectValidation.validateDisplayName` runs
/// FIRST in both `OneScanInvite.init` and `OneScanDeposit.init` and screens
/// the same twelve scalars, so a bidi display name on the one-scan path
/// throws `ConnectError.invalidDisplayName` (`invalid_display_name`, the
/// same reason string the three-leg path reports).
/// `OneScanDisplayNameError.containsBidiControl` remains public API and
/// remains what `validate` throws when called directly.
///
/// Every port implements the same twelve scalars through one shared
/// predicate, verified by the same vectors. The narrow set is DELIBERATE,
/// for two reasons `Spec/SECURITY.md` §15.4 states normatively:
///   1. `Spec/vectors/wire_encoding.json`'s
///      `accept_title_line_separator_not_escaped` case PINS that a
///      genuine U+2028/U+2029 in human-visible text MUST be ACCEPTED —
///      SECURITY.md §15.4 itself records this as the REFERENCE's actual,
///      conformance-tested behaviour ("Verified: ... U+2028/U+2029 ...
///      all pass"). Rejecting Zl/Zp here would contradict a vector this
///      package already ships and every port already conforms to.
///   2. The wider Unicode `Cf` category includes U+200D ZERO WIDTH
///      JOINER, which every multi-person and skin-tone-modified emoji
///      sequence uses on the wire. Rejecting `Cf` wholesale rejects a
///      legitimate "👩‍👩‍👧" in a display name for no security value.
/// Rejecting the narrower, always-a-reordering-primitive block closes the
/// ACTUAL attack without contradicting a vector this package already
/// ships or breaking a legitimate name.
enum OneScanDisplayNameValidation {
    /// - Throws: `OneScanDisplayNameError.containsBidiControl` if `value`
    ///   contains any of `WireTextValidation.hasBidiControl`'s twelve
    ///   scalars.
    ///
    /// The set lives in `WireTextValidation.hasBidiControl`, which every
    /// peer-supplied field uses.
    static func validate(_ value: String) throws {
        guard !WireTextValidation.hasBidiControl(value) else {
            throw OneScanDisplayNameError.containsBidiControl
        }
    }
}

// MARK: - OneScanInvite (the QR payload)

/// The ONE thing A's QR carries: a mailbox locator and A's ephemeral key
/// — deliberately NOT a whole signed payload (see this file's header).
/// Unsigned on purpose: the QR itself is the trusted, physically-verified
/// channel (the same bootstrap-trust role a caBLE/Matrix QR plays, and
/// the same role this package's OWN three-leg flow already assigns to an
/// out-of-band anchor — `ConnectProofOfPossession.swift`'s "RESIDUAL
/// RISK" paragraph names exactly this as PoP's unavoidable gap). Anyone
/// who can forge bytes onto the physical QR a person is looking at has
/// already defeated the human channel itself; no signature over these
/// fields changes that.
///
/// 0.7 (wire 0.2): the QR also carries `initiatorPQSigningKeyCommitment`
/// — SHA-256 of the shower's ML-DSA-65 public key, 32 bytes. The key itself
/// (1952 bytes) does not fit; it arrives in the shower's first mailbox
/// message, and the scanner refuses it unless it hashes to this value
/// (`OneScanFirstContactMessage.openFirstContact(…senderPQSigningKeyCommitment:)`).
/// Because the QR is the authentic channel, that check gives the shower's
/// ML-DSA key real authentication, not trust on first use.
///
/// WIRE CONTRACT: `initiator_display_name`, `capability` (32 lowercase
/// hex characters — `OneScanCapability`'s own Codable form),
/// `initiator_did`, `initiator_agreement_public_key` (standard base64 of
/// raw 32-byte X25519 public key bytes, matching every other agreement
/// key on this wire), `initiator_pq_signing_key_commitment` (standard
/// base64 of 32 bytes), `session_id`, `expires_at`.
public struct OneScanInvite: Codable, Sendable, Equatable {
    /// Shown to B's human as "Connect with «this»?" — B's FIRST
    /// confirmation gate, before B ever deposits anything. Same shape
    /// rules as `ConnectRequest.displayName`.
    public let initiatorDisplayName: String
    /// The mailbox capability — see `OneScanMailbox.derive`. `mid` is
    /// never itself a wire field; both sides derive it from this.
    public let capability: OneScanCapability
    /// A's `PairIdentity.did` — becomes the pair's permanent signing
    /// identity once activated, exactly like `ConnectRequest.signingDID`.
    public let initiatorDID: String
    /// A's raw X25519 agreement public key — becomes the pair's permanent
    /// agreement key, exactly like `ConnectRequest.agreementPublicKey`.
    public let initiatorAgreementPublicKey: Data
    /// A caller-minted handshake session id — scopes the mailbox
    /// conversation and the key-confirmation transcript, mirroring
    /// `ConnectRequest.sessionId`'s role.
    public let sessionId: String
    /// The absolute instant this QR/mailbox stops being honored — see
    /// `OneScanInviteFreshness.validate`. An ABSOLUTE deadline, not a
    /// `sentAt` + caller-supplied `maxAge` pair like the three-leg flow's
    /// `ConnectFreshness`: A picks the TTL once, at mint time, and bakes
    /// the deadline directly into what B scans, so there is no separate
    /// "what TTL constant does the other side expect" question. Floored
    /// to the whole second at construction AND decode, same convention as
    /// every other `Date` on this wire.
    public let expiresAt: Date
    /// `PQSigningKeyCommitment.commitment(to:)` of the shower's ML-DSA-65
    /// public key — see this type's doc.
    public let initiatorPQSigningKeyCommitment: Data

    public init(
        initiatorDisplayName: String,
        capability: OneScanCapability,
        initiatorDID: String,
        initiatorAgreementPublicKey: Data,
        initiatorPQSigningKeyCommitment: Data,
        sessionId: String,
        expiresAt: Date
    ) throws {
        try ConnectValidation.validateDisplayName(initiatorDisplayName)
        // SECURITY.md §15.4. Redundant: the `validateDisplayName` call above
        // screens the same twelve scalars and throws first. Kept as a second
        // gate — see `OneScanDisplayNameValidation`'s doc.
        try OneScanDisplayNameValidation.validate(initiatorDisplayName)
        try ConnectValidation.validateSigningDID(initiatorDID)
        try ConnectValidation.validateAgreementPublicKey(initiatorAgreementPublicKey)
        try ConnectValidation.validatePQSigningKeyCommitment(initiatorPQSigningKeyCommitment)
        try ConnectValidation.validateSessionId(sessionId)
        self.initiatorPQSigningKeyCommitment = initiatorPQSigningKeyCommitment
        self.initiatorDisplayName = initiatorDisplayName
        self.capability = capability
        self.initiatorDID = initiatorDID
        self.initiatorAgreementPublicKey = initiatorAgreementPublicKey
        self.sessionId = sessionId
        self.expiresAt = Date(timeIntervalSince1970: expiresAt.timeIntervalSince1970.rounded(.down))
    }

    private enum CodingKeys: String, CodingKey {
        case initiatorDisplayName = "initiator_display_name"
        case capability
        case initiatorDID = "initiator_did"
        case initiatorAgreementPublicKey = "initiator_agreement_public_key"
        case initiatorPQSigningKeyCommitment = "initiator_pq_signing_key_commitment"
        case sessionId = "session_id"
        case expiresAt = "expires_at"
    }

    /// Routes through `init` so a hand-crafted payload can't smuggle an
    /// invalid display name, DID, agreement key or session id past
    /// decode — mirrors every other connect-surface wire type's pattern.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(
            initiatorDisplayName: try container.decode(String.self, forKey: .initiatorDisplayName),
            capability: try container.decode(OneScanCapability.self, forKey: .capability),
            initiatorDID: try container.decode(String.self, forKey: .initiatorDID),
            initiatorAgreementPublicKey: try container.decode(Data.self, forKey: .initiatorAgreementPublicKey),
            initiatorPQSigningKeyCommitment: try container.decode(Data.self, forKey: .initiatorPQSigningKeyCommitment),
            sessionId: try container.decode(String.self, forKey: .sessionId),
            expiresAt: try container.decode(Date.self, forKey: .expiresAt)
        )
    }

    /// Convenience for `OneScanMailbox.derive(capability: capability)`.
    public var mailboxId: String {
        OneScanMailbox.derive(capability: capability)
    }

    /// This invite's canonical `DaywardWireCoding` bytes — what A
    /// actually encodes into the QR (`OneScanQRCode.encode`) and what
    /// `.oneScanDeposit`'s key-confirmation `bindingHash` names. Safe for
    /// A to hash directly (A is the ORIGINAL producer — no re-encoding
    /// ambiguity, unlike a RECEIVER re-deriving a hash from a decoded
    /// value; see `OneScanQRCode.ScannedPayload.canonicalBytes`'s doc for
    /// why B must NOT call this method on ITS side).
    public func canonicalEncoded() throws -> Data {
        try DaywardWireCoding.encoder().encode(self)
    }
}

// MARK: - OneScanInviteFreshness

/// Errors from `OneScanInviteFreshness.validate`.
public enum OneScanInviteFreshnessError: Error, Equatable, Sendable {
    /// `now` was after `expiresAt`. Associated value is how far past
    /// (`now.timeIntervalSince(expiresAt)`), for a caller that wants to
    /// log or display it.
    case expired(age: TimeInterval)
}

/// A pure freshness check for `OneScanInvite.expiresAt` — mirrors
/// `ConnectFreshness`'s posture exactly: NEVER calls `Date()`, `now` is
/// always a parameter. Unlike `ConnectFreshness`, there is only one
/// direction to check: `expiresAt` is an absolute deadline A committed to
/// at mint time, not a signed claim about WHEN A produced the message, so
/// there is no separate "claims to be from the future" case to guard —
/// see `OneScanInvite.expiresAt`'s doc.
public enum OneScanInviteFreshness {
    /// - Throws: `OneScanInviteFreshnessError.expired` if `now` is after
    ///   `expiresAt`. Exactly at the boundary is NOT expired — mirrors
    ///   `ConnectFreshness.validate`'s identical boundary rule.
    public static func validate(expiresAt: Date, now: Date) throws {
        guard now <= expiresAt else {
            throw OneScanInviteFreshnessError.expired(age: now.timeIntervalSince(expiresAt))
        }
    }

    /// THE DEADLINE A SCANNER MAY ACTUALLY HONOR — never simply the
    /// number in the QR.
    ///
    /// `validate` above answers only "has this passed?", which is the whole
    /// question for an HONEST invite but not for a hostile one: `expiresAt`
    /// arrives inside an UNSIGNED QR payload (`OneScanInvite`'s own doc
    /// explains why the QR is unsigned), so a malicious writer — or an
    /// honest device with a badly fast clock — can put a date years out,
    /// and a scanner that took it at face value would keep a live bootstrap
    /// capability, a sealed deposit and a pending identity alive for
    /// exactly that long. The five-minute bound is the thing that makes a
    /// photographed QR only briefly redeemable, so it cannot be a number
    /// the other side gets to choose upward.
    ///
    /// A scanner therefore takes the EARLIER of the two: what the QR
    /// claims, and its own TTL measured from the moment it scanned. A
    /// shorter claim is honored as-is (the shower may legitimately want a
    /// tighter window); a longer one is clamped to local policy.
    ///
    /// - Parameters:
    ///   - expiresAt: the deadline the scanned QR claims.
    ///   - now: the scanning device's own clock at scan time.
    ///   - maxLifetime: local policy — this device's own TTL for a one-scan
    ///     session.
    public static func effectiveDeadline(expiresAt: Date, now: Date, maxLifetime: TimeInterval) -> Date {
        min(expiresAt, now.addingTimeInterval(maxLifetime))
    }
}

// MARK: - OneScanQRCode (the scannable string)

/// Errors from `OneScanQRCode.decode`.
public enum OneScanQRCodeError: Error, Equatable, Sendable {
    /// The scanned text didn't start with `OneScanQRCode.scheme`.
    case invalidScheme
    /// The scanned text exceeded `OneScanQRCode.maxEncodedCharacters` —
    /// checked BEFORE any base64/JSON work runs, same "cheap bound before
    /// parsing" posture as `DIDKey.maxMethodSpecificIdBase58Length`.
    case payloadTooLarge
    /// The text after the scheme prefix wasn't valid base64url.
    case malformedBase64
    /// The decoded bytes were not a valid `OneScanInvite` JSON payload —
    /// mirrors `SignedConnectError.malformedPayload`'s "peer on an older
    /// build, not a forger" framing: a caller should render this as
    /// "this code couldn't be read," never as an accusation.
    case malformedPayload
    /// The payload is a Dayward 0.6 invite: it decodes as JSON but has no
    /// `initiator_pq_signing_key_commitment`. A refusal, reported apart so
    /// an app can say "the other phone must update".
    case legacyProtocol
}

/// Encodes/decodes an `OneScanInvite` to/from the literal string a QR
/// code carries. NOT an `https://` universal link — see this file's
/// header: this flow is scanned by camera only ("ONE QR. ONE SCAN."), so
/// there is no tap-through requirement pulling in a registered host or
/// the three-leg flow's link-parsing machinery. A pure namespace.
public enum OneScanQRCode {
    /// Fixed literal prefix — mirrors `otpauth://`/`wc:`-style QR-only
    /// URI schemes. `"v1"` is baked into the tag itself so a future wire
    /// change can introduce `rdv2p:` without ambiguity, the same
    /// versioning posture `"rdv-mbox-v1"`/`"rdv-kc-v1"` already establish
    /// for this package's other domain-separation tags.
    public static let scheme = "rdv1p:"

    /// See `OneScanQRCodeError.payloadTooLarge`'s doc for the DoS-cap
    /// rationale. A real `OneScanInvite` canonical-encodes to well under
    /// 1 KB (556 characters measured for a short display name, ≈1.5 KB of
    /// base64url at the absolute outside, given a 256-scalar display name
    /// and the 0.7 key commitment); 8192 characters is generous headroom,
    /// never a real limit for a genuine invite.
    public static let maxEncodedCharacters = 8192

    /// The result of a successful `decode` — the parsed invite PLUS the
    /// exact bytes it was parsed from.
    public struct ScannedPayload: Sendable, Equatable {
        public let invite: OneScanInvite
        /// The EXACT bytes decoded from the scanned string, BEFORE JSON
        /// parsing — NEVER a re-encoding of `invite`. This is what a
        /// caller building `OneScanDeposit.qrPayloadHash`/
        /// `ConnectConfirmationTranscript(leg: .oneScanDeposit, …)` MUST
        /// hash (via `OneScanHashing.sha256Hex`): re-serializing the
        /// PARSED `invite` value instead would be exactly the "hash of a
        /// re-encoding, not of what was actually transmitted" mistake
        /// `SignedConnectRequest.requestHash`'s own doc warns against —
        /// JSON re-encoding is not guaranteed byte-identical to what was
        /// physically scanned, even though `DaywardWireCoding`'s
        /// `.sortedKeys` output makes that divergence unlikely for an
        /// honest invite. This field removes the question entirely.
        public let canonicalBytes: Data

        public init(invite: OneScanInvite, canonicalBytes: Data) {
            self.invite = invite
            self.canonicalBytes = canonicalBytes
        }
    }

    /// Encodes `invite` as the literal string A's QR carries:
    /// `scheme + base64url(invite.canonicalEncoded())`.
    public static func encode(_ invite: OneScanInvite) throws -> String {
        let bytes = try invite.canonicalEncoded()
        return scheme + Base64URL.encode(bytes)
    }

    /// Decodes and validates a scanned QR string. `OneScanInvite.init(from:)`
    /// runs the same shape validation every construction path does — a
    /// hand-crafted or corrupted QR fails here, before any crypto or
    /// mailbox work is attempted.
    ///
    /// - Throws: `OneScanQRCodeError.invalidScheme`/`.payloadTooLarge`/
    ///   `.malformedBase64`/`.malformedPayload` for shape failures (see
    ///   each case's doc); a `ConnectError` case if the decoded JSON is
    ///   structurally valid but a field fails its own shape check (e.g.
    ///   `.invalidSigningDID`); `OneScanCapabilityError` if the
    ///   `capability` field isn't 32 valid lowercase-hex characters;
    ///   `DaywardWireDecodingError.duplicateKey` if the JSON names a key
    ///   twice.
    public static func decode(_ text: String) throws -> ScannedPayload {
        guard text.hasPrefix(scheme) else {
            throw OneScanQRCodeError.invalidScheme
        }
        guard text.count <= maxEncodedCharacters else {
            throw OneScanQRCodeError.payloadTooLarge
        }
        let encoded = String(text.dropFirst(scheme.count))
        guard let bytes = Base64URL.decode(encoded) else {
            throw OneScanQRCodeError.malformedBase64
        }
        do {
            // §6.1 rule 16. A QR payload is the most attacker-authored input
            // this protocol has: entirely unsigned, and `canonicalBytes` below
            // is hashed into `qrPayloadHash`, so one byte string with two
            // readings is exactly the divergence rule 16 forbids.
            let invite = try DaywardWireCoding.decode(OneScanInvite.self, from: bytes)
            return ScannedPayload(invite: invite, canonicalBytes: bytes)
        } catch DecodingError.keyNotFound(let key, _)
            where key.stringValue == "initiator_pq_signing_key_commitment" {
            throw OneScanQRCodeError.legacyProtocol
        } catch is DecodingError {
            throw OneScanQRCodeError.malformedPayload
        } catch DaywardWireDecodingError.notUTF8 {
            throw OneScanQRCodeError.malformedPayload
        }
    }
}

// MARK: - OneScanDeposit (B → A, over the mailbox)

/// B's ONE message to A: sent — sealed under `Envelope.seal`/signed under
/// `SignedEnvelope.sign` (using `mid` in place of a real `pairId`) —
/// AFTER B's human confirms "Connect with «A»?" (see this file's header,
/// "TRANSPORT-LEVEL AUTHENTICITY"). Structurally mirrors `ConnectAccept`
/// (displayName, sessionId, hash-of-the-prior-leg, responder identity,
/// key confirmation) minus the fields the one-scan flow has no use for
/// (no separate signing-DID PoP wrapper — `SignedEnvelope` already proves
/// B controls `responderDID`'s private key, since `senderDID` inside the
/// sealed envelope must equal the JWS's own signing key).
///
/// WIRE CONTRACT: `responder_display_name`, `session_id`,
/// `qr_payload_hash` (64 lowercase hex — SHA-256 of the QR's exact
/// canonical bytes, see `OneScanQRCode.ScannedPayload.canonicalBytes`),
/// `responder_did`, `responder_agreement_public_key`, `key_confirmation`
/// (32 bytes — `ConnectConfirmationLeg.oneScanDeposit`'s tag).
public struct OneScanDeposit: Codable, Sendable, Equatable {
    /// Shown to A's human as "Connect with «this»?" — A's confirmation
    /// gate. Same shape rules as `ConnectAccept.displayName`.
    public let responderDisplayName: String
    /// Echoes the QR's own `sessionId` — lets A's application layer
    /// cross-check this deposit against the session it is actually
    /// polling for, the same transcript-binding discipline
    /// `ConnectAccept.sessionId` already applies.
    public let sessionId: String
    /// The SHA-256 hex digest B computed over the RAW bytes it scanned
    /// (`OneScanHashing.sha256Hex(scanned.canonicalBytes)`) — lets A fail
    /// with a specific, diagnosable "this doesn't match what I displayed"
    /// error BEFORE checking the key-confirmation tag, mirroring
    /// `ConnectAccept.requestHash`'s identical diagnosability role.
    public let qrPayloadHash: String
    /// B's fresh `PairIdentity.did` — becomes the pair's permanent peer
    /// identity once A activates.
    public let responderDID: String
    /// B's fresh raw X25519 agreement public key — becomes the pair's
    /// permanent peer agreement key.
    public let responderAgreementPublicKey: Data
    /// B's `rdv-kc-v1` tag, leg `.oneScanDeposit` — proves B holds the
    /// X25519 private half of `responderAgreementPublicKey`. REQUIRED,
    /// never optional — same "no downgrade oracle" rule
    /// `ConnectAccept.keyConfirmation`'s doc states, for the identical
    /// reason.
    public let keyConfirmation: Data

    /// The scanner's ML-DSA-65 public key (1952 bytes). The deposit's
    /// composite signature is verified under it (the wrapper carries a copy
    /// in the clear for that purpose; `openDeposit` requires the two to be
    /// equal), and the shower pins it for every later signature.
    public let responderPQSigningPublicKey: Data

    /// The scanner's X-Wing public key (1216 bytes). The shower
    /// encapsulates to it when it confirms; the ciphertext rides
    /// `OneScanConfirm.kemCiphertext`. In the deposit, never in the QR, so
    /// the QR does not grow.
    public let responderKEMPublicKey: Data

    public init(
        responderDisplayName: String,
        sessionId: String,
        qrPayloadHash: String,
        responderDID: String,
        responderAgreementPublicKey: Data,
        keyConfirmation: Data,
        responderPQSigningPublicKey: Data,
        responderKEMPublicKey: Data
    ) throws {
        try ConnectValidation.validatePQSigningPublicKey(responderPQSigningPublicKey)
        try ConnectValidation.validateKEMPublicKey(responderKEMPublicKey)
        self.responderPQSigningPublicKey = responderPQSigningPublicKey
        self.responderKEMPublicKey = responderKEMPublicKey
        try ConnectValidation.validateDisplayName(responderDisplayName)
        // SECURITY.md §15.4. Redundant: the `validateDisplayName` call above
        // screens the same twelve scalars and throws first. Kept as a second
        // gate — see `OneScanDisplayNameValidation`'s doc.
        try OneScanDisplayNameValidation.validate(responderDisplayName)
        try ConnectValidation.validateSessionId(sessionId)
        try ConnectValidation.validateQrPayloadHash(qrPayloadHash)
        try ConnectValidation.validateSigningDID(responderDID)
        try ConnectValidation.validateAgreementPublicKey(responderAgreementPublicKey)
        try ConnectValidation.validateKeyConfirmation(keyConfirmation)
        self.responderDisplayName = responderDisplayName
        self.sessionId = sessionId
        self.qrPayloadHash = qrPayloadHash
        self.responderDID = responderDID
        self.responderAgreementPublicKey = responderAgreementPublicKey
        self.keyConfirmation = keyConfirmation
    }

    private enum CodingKeys: String, CodingKey {
        case responderDisplayName = "responder_display_name"
        case sessionId = "session_id"
        case qrPayloadHash = "qr_payload_hash"
        case responderDID = "responder_did"
        case responderAgreementPublicKey = "responder_agreement_public_key"
        case keyConfirmation = "key_confirmation"
        case responderPQSigningPublicKey = "responder_pq_signing_public_key"
        case responderKEMPublicKey = "responder_kem_public_key"
    }

    /// Routes through `init`, and uses `decode`/never `decodeIfPresent`
    /// for `keyConfirmation` — an absent tag fails HERE with
    /// `DecodingError.keyNotFound`, before any signature or transcript
    /// check runs, mirroring `ConnectAccept.init(from:)`'s identical rule.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(
            responderDisplayName: try container.decode(String.self, forKey: .responderDisplayName),
            sessionId: try container.decode(String.self, forKey: .sessionId),
            qrPayloadHash: try container.decode(String.self, forKey: .qrPayloadHash),
            responderDID: try container.decode(String.self, forKey: .responderDID),
            responderAgreementPublicKey: try container.decode(Data.self, forKey: .responderAgreementPublicKey),
            keyConfirmation: try container.decode(Data.self, forKey: .keyConfirmation),
            responderPQSigningPublicKey: try container.decode(Data.self, forKey: .responderPQSigningPublicKey),
            responderKEMPublicKey: try container.decode(Data.self, forKey: .responderKEMPublicKey)
        )
    }
}

// MARK: - OneScanConfirm (A → B, over the same mailbox)

/// A's completion message, mirroring `ConnectAck`'s role exactly: no NEW
/// identity (A's DID/key were already in the QR; B already recorded them
/// provisionally), just the transcript-binding hash of the prior leg plus
/// A's key-confirmation tag. Sealed/signed the same way as
/// `OneScanDeposit`, PUT to the SAME `mid`.
///
/// WIRE CONTRACT: `session_id`, `deposit_hash` (64 lowercase hex —
/// SHA-256 of the `SignedEnvelope` JWS carrying B's `OneScanDeposit`),
/// `key_confirmation` (32 bytes — `ConnectConfirmationLeg.oneScanClaim`'s
/// tag).
public struct OneScanConfirm: Codable, Sendable, Equatable {
    /// Echoes the QR's/deposit's `sessionId`.
    public let sessionId: String
    /// The SHA-256 hex digest of the EXACT `SignedEnvelope.jws` string
    /// carrying the `OneScanDeposit` this confirm answers — mirrors
    /// `ConnectAck.acceptHash`'s identical role and its "exact
    /// transmitted bytes, never a re-serialization" rule.
    public let depositHash: String
    /// A's `rdv-kc-v1` tag, leg `.oneScanClaim` — proves A holds the
    /// X25519 private half of the agreement key it advertised back on the
    /// QR. REQUIRED, never optional, same rule as every other
    /// `keyConfirmation` field on this surface.
    public let keyConfirmation: Data

    /// The X-Wing ciphertext (1120 bytes) the shower encapsulated to
    /// `OneScanDeposit.responderKEMPublicKey` (`PairSecret.encapsulate`). The
    /// scanner decapsulates it BEFORE checking `keyConfirmation`, which (leg
    /// `.oneScanClaim`) is keyed from the resulting `PairSecret`.
    public let kemCiphertext: Data

    public init(sessionId: String, depositHash: String, keyConfirmation: Data, kemCiphertext: Data) throws {
        try ConnectValidation.validateSessionId(sessionId)
        try ConnectValidation.validateDepositHash(depositHash)
        try ConnectValidation.validateKeyConfirmation(keyConfirmation)
        try ConnectValidation.validateKEMCiphertext(kemCiphertext)
        self.sessionId = sessionId
        self.depositHash = depositHash
        self.keyConfirmation = keyConfirmation
        self.kemCiphertext = kemCiphertext
    }

    private enum CodingKeys: String, CodingKey {
        case sessionId = "session_id"
        case depositHash = "deposit_hash"
        case keyConfirmation = "key_confirmation"
        case kemCiphertext = "kem_ciphertext"
    }

    /// Routes through `init`; `decode`, never `decodeIfPresent`, for
    /// `keyConfirmation` — same rule as `OneScanDeposit.init(from:)`.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(
            sessionId: try container.decode(String.self, forKey: .sessionId),
            depositHash: try container.decode(String.self, forKey: .depositHash),
            keyConfirmation: try container.decode(Data.self, forKey: .keyConfirmation),
            kemCiphertext: try container.decode(Data.self, forKey: .kemCiphertext)
        )
    }
}

// MARK: - OneScanDecline (either side → the other: "Not a match", made durable)

/// A HUMAN'S "NOT A MATCH", ON THE WIRE.
///
/// ============================================================
/// WHY A DECLINE IS A MESSAGE
/// ============================================================
///
/// If "Not a match" only deleted the tapping device's own session, the
/// OTHER device would never learn of it. An attacker who photographed A's
/// QR races honest B; A locks whichever fully-valid deposit arrives first.
/// Even in the benign case (honest B locked, honest B declines), A's human
/// could still tap Connect and build a one-sided pair to an identity B has
/// already deleted.
///
/// So a decline is a signed, sealed message the other device CHECKS before
/// it activates: a veto over the peer it was aimed at, rather than a local
/// no-op.
///
/// ============================================================
/// WHAT THIS DOES NOT DO — READ BEFORE WRITING "BOTH HUMANS CONFIRMED"
/// ============================================================
///
/// 1. IT IS A VETO OVER THE LOCKED PEER ONLY. A honors a decline signed by
///    the identity it LOCKED, and no other. It has to: anyone who
///    photographed the QR can reach the mailbox and sign their own
///    message, so honoring a stranger's decline would hand every
///    photographer a one-tap denial of service. In the attacker-wins race
///    above, honest B's decline is therefore NOT the locked peer's and A
///    ignores it — the mismatch is still caught only by A's own human
///    reading the digits. A decline is a veto for the handshake it names,
///    never a veto for the session.
/// 2. ABSENCE OF A DECLINE IS NOT CONSENT. A device that crashes, loses
///    the network, or is simply put in a pocket sends nothing. "No decline
///    arrived" therefore means "nothing arrived," and any code or copy
///    that reads it as "the other human approved" is lying. The one-scan
///    flow does NOT transmit a positive approval, so the property this
///    protocol enforces is precisely: EACH human authorises their OWN
///    device, and a peer that says no can stop the other from activating.
///    It is not "both humans agreed before anything was bound."
/// 3. IT LOSES A RACE IT CANNOT WIN. If A's human taps Connect and A's
///    check finds the mailbox clean, A activates; a decline written a
///    moment later arrives too late. The veto works when the decline is
///    durably in the mailbox before the other device's pre-activation
///    check, which is the ordinary case (the declining human decides while
///    the other is still reading digits) but is not a guarantee.
///
/// WIRE CONTRACT: `declined_deposit_hash` (64 lowercase hex — the SAME
/// `OneScanFirstContactMessage.depositBindingHash()` value
/// `OneScanConfirm.depositHash` carries), `key_confirmation` (32 bytes —
/// `ConnectConfirmationLeg.oneScanDecline`'s tag), `session_id`.
///
/// DELIBERATELY NOT SHAPED LIKE `OneScanConfirm`. This flow has no message
/// type field — a recipient decides what a sealed body IS by decoding it.
/// `declined_deposit_hash` has that name, rather than `deposit_hash`, so
/// the encoding of a confirm never decodes as a decline or the reverse:
/// each type's required field is absent from the other, and `decode`
/// (never `decodeIfPresent`) makes a wrong guess fail at the first parse.
/// Unknown keys are ignored, so a peer can still write one object that
/// decodes as several types. A receiver MUST verify `keyConfirmation`
/// under this type's own leg before treating a body as a decline
/// (`TRANSPORT.md` §13.10.3).
public struct OneScanDecline: Codable, Sendable, Equatable {
    /// Echoes the QR's/deposit's `sessionId`.
    public let sessionId: String
    /// The binding hash of the deposit being declined —
    /// `OneScanFirstContactMessage.depositBindingHash()`. The recipient
    /// MUST compare this against the deposit it is actually holding
    /// (`sentDepositHash` for the scanner, `lockedDepositHash` for the
    /// shower) before honoring anything, so a decline can never be
    /// replayed against a DIFFERENT handshake.
    public let declinedDepositHash: String
    /// The `rdv-kc-v1` tag, leg `.oneScanDecline` — proves the sender
    /// holds the X25519 private half of the agreement key this transcript
    /// names. REQUIRED, never optional, same rule as every other
    /// `keyConfirmation` on this surface. It does NOT identify which side
    /// sent this (the tag is symmetric — see that leg's own doc); the
    /// enclosing `SignedEnvelope`'s signature does.
    public let keyConfirmation: Data

    public init(sessionId: String, declinedDepositHash: String, keyConfirmation: Data) throws {
        try ConnectValidation.validateSessionId(sessionId)
        try ConnectValidation.validateDepositHash(declinedDepositHash)
        try ConnectValidation.validateKeyConfirmation(keyConfirmation)
        self.sessionId = sessionId
        self.declinedDepositHash = declinedDepositHash
        self.keyConfirmation = keyConfirmation
    }

    private enum CodingKeys: String, CodingKey {
        case sessionId = "session_id"
        case declinedDepositHash = "declined_deposit_hash"
        case keyConfirmation = "key_confirmation"
    }

    /// Routes through `init`; `decode`, never `decodeIfPresent`, for every
    /// field — see this type's doc on decode-disambiguation.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(
            sessionId: try container.decode(String.self, forKey: .sessionId),
            declinedDepositHash: try container.decode(String.self, forKey: .declinedDepositHash),
            keyConfirmation: try container.decode(Data.self, forKey: .keyConfirmation)
        )
    }
}

// MARK: - OneScanLockReceipt (A → B: "I have locked YOUR deposit, and only yours")

/// A'S COMMITMENT, PUT ON THE WIRE BEFORE EITHER HUMAN IS SHOWN A NUMBER.
///
/// ============================================================
/// THE ATTACK: A SIX-DIGIT CODE THAT COULD BE GROUND TO ORDER
/// ============================================================
///
/// This is a flaw of ORDERING, not of entropy. More digits would only make
/// the grind slower.
///
/// An SAS code is normally assumed to be OBSERVABLE. Its security comes
/// from PRIOR COMMITMENT — the parties are already pinned to each other by
/// the time anybody can read the digits — never from the digits being
/// secret. Six digits are entirely adequate for the NON-ADAPTIVE race (one
/// locked attempt, `10^-6`, no oracle). They are not adequate for an
/// ordering in which B displays first:
///
///   1. An attacker photographs A's QR (or shoulder-surfs it, or gets a
///      screenshot) and additionally controls, or has compromised, the
///      relay. Nothing about that is exotic: the QR is deliberately
///      unsigned public bootstrap material (`OneScanInvite`'s doc), and
///      the relay is explicitly untrusted (`Spec/SECURITY.md`).
///   2. Honest B scans, deposits, and IMMEDIATELY renders `C(A,B)` on its
///     screen.
///   3. The relay WITHHOLDS B's deposit from A. A is still waiting; A has
///      committed to nothing.
///   4. Having read the six digits off B's screen, the attacker generates
///      responder signing/agreement identities until `C(A,E) == C(A,B)`.
///      The responder DID and agreement key are transcript fields
///      (`OneScanCheckCode.compute`), so they are FREE GRINDING
///      VARIABLES, and the attacker can evaluate the code itself for each
///      candidate (it holds A's public agreement key from the QR and its
///      own candidate private key). Expected work: about `10^6` trials —
///      seconds on a laptop.
///   5. The relay hands A only E's deposit. A locks the first valid
///      deposit it sees. BOTH SCREENS NOW SHOW THE SAME SIX DIGITS, both
///      humans confirm truthfully, and A is paired with the attacker.
///
/// B eventually fails to activate — but A bound the attacker long before
/// that, which is the whole ballgame.
///
/// ============================================================
/// THE ANSWER: A COMMITS FIRST, AND SAYS SO, AND CANNOT TAKE IT BACK
/// ============================================================
///
/// The moment A validates a deposit it sets the single-claimer anchor — an
/// atomic state transition that makes every OTHER deposit for that session
/// permanently unacceptable (one durable winner). Without this message B
/// has no way to know that it happened, or whom it named.
///
/// This message is that evidence. A emits it immediately on locking,
/// machine-to-machine, with NO human in the loop, naming the deposit it
/// locked by `OneScanFirstContactMessage.depositBindingHash()`. B renders
/// nothing until it has verified a receipt that (a) is signed by A, (b)
/// belongs to this session and mailbox, (c) names B'S OWN deposit hash,
/// and (d) carries a valid `.oneScanReceipt` tag over the shared
/// transcript.
///
/// Re-run the attack against that ordering: the relay withholds B's
/// deposit and feeds E's. A locks E and receipts E. B never receives a
/// receipt naming its own deposit, so B NEVER DISPLAYS ANYTHING — and the
/// attacker has no target to grind toward. Conversely, if B ever does see
/// digits, A is already locked to B and can no longer be moved. The
/// adaptive oracle is gone; what remains is the plain, non-adaptive race,
/// which is what six digits are sized for.
///
/// ============================================================
/// WHY NOT A COMMITMENT/REVEAL EXCHANGE INSTEAD
/// ============================================================
///
/// The classic answer to an adaptive SAS is commit-then-reveal: each side
/// commits to its contribution before learning the other's. That
/// construction cannot help HERE, and the reason is specific rather than
/// aesthetic. Commit/reveal constrains the two PARTICIPANTS. The attacker
/// in this flow is not a participant whose contribution is pinned — it is
/// a THIRD responder, free to be a brand-new identity, and free to commit
/// to whatever it likes because A has not yet chosen whom it is talking
/// to. Committing E's own values earlier does not stop E from being
/// chosen. And the one contribution that IS fixed early — A's — is
/// already fully public: it is printed in the QR the attacker
/// photographed, so A has no secret contribution to withhold and later
/// reveal. The freedom being exploited is A's freedom to pick a
/// responder, so the commitment has to be A'S COMMITMENT TO A RESPONDER.
/// That is exactly, and only, what this message is.
///
/// ============================================================
/// STILL ONE SCAN
/// ============================================================
///
/// This adds a relay round trip, never a second QR. B already polls the
/// same mailbox on the same schedule for A's confirm; the receipt is one
/// more thing that arrives there, ahead of the confirm. The human sees B
/// show "waiting for the other phone" for a beat before its digits appear,
/// rather than digits that do not yet mean anything.
///
/// ============================================================
/// WHAT THIS DOES NOT DO
/// ============================================================
///
/// 1. IT DOES NOT DECIDE THE RACE. If the attacker's deposit simply ARRIVES
///    FIRST, A locks the attacker legitimately and receipts the attacker.
///    What the receipt changes is the outcome for honest B: instead of
///    being handed digits that a ground identity could be made to match, B
///    gets no digits at all, and can say so.
/// 2. IT DOES NOT TRANSMIT A HUMAN'S APPROVAL. Like `OneScanDecline`,
///    this is emitted by a device, not by a person — it is A's machine
///    saying "locked", never A's human saying "yes". Absence of a receipt
///    is not a refusal, and presence of one is not consent.
/// 3. IT CANNOT STOP A HUMAN WHO DOES NOT LOOK. A's screen still shows
///    digits once A locks, and a human who taps Connect without checking
///    that the other phone shows the same digits is still authorising
///    whoever A locked. No protocol message reaches that person.
///
/// WIRE CONTRACT: `session_id`, `accepted_deposit_hash` (64 lowercase hex
/// — the SAME `OneScanFirstContactMessage.depositBindingHash()` value
/// `OneScanConfirm.depositHash` and `OneScanDecline.declinedDepositHash`
/// carry), `key_confirmation` (32 bytes —
/// `ConnectConfirmationLeg.oneScanReceipt`'s tag).
///
/// DECODE-DISAMBIGUATED FROM ITS TWO SIBLINGS, on purpose and by the same
/// rule `OneScanDecline`'s doc states: this flow has no message-type
/// field, so a recipient learns what a sealed body IS by decoding it.
/// `accepted_deposit_hash` exists under that name — not as a reuse of
/// `deposit_hash` or `declined_deposit_hash` — so that the encoding of a
/// receipt never decodes as a confirm or a decline, or the reverse. Each of
/// the three types has a required field the other two lack. A peer can
/// still write one object with all three fields, so a receiver MUST verify
/// `keyConfirmation` under the type's own leg before treating a body as
/// that type (`TRANSPORT.md` §13.10.3).
public struct OneScanLockReceipt: Codable, Sendable, Equatable {
    /// Echoes the QR's/deposit's `sessionId`.
    public let sessionId: String
    /// The binding hash of the deposit A locked —
    /// `OneScanFirstContactMessage.depositBindingHash()`. B MUST compare
    /// this against the deposit it actually sent (`sentDepositHash`) and
    /// refuse to render a CheckCode on anything else; that comparison is
    /// the entire point of the message.
    public let acceptedDepositHash: String
    /// A's `rdv-kc-v1` tag, leg `.oneScanReceipt` — proves A holds the
    /// X25519 private half of the agreement key it advertised on the QR,
    /// over a transcript that names both parties and this exact deposit.
    /// REQUIRED, never optional, same rule as every other
    /// `keyConfirmation` on this surface.
    public let keyConfirmation: Data

    public init(sessionId: String, acceptedDepositHash: String, keyConfirmation: Data) throws {
        try ConnectValidation.validateSessionId(sessionId)
        try ConnectValidation.validateDepositHash(acceptedDepositHash)
        try ConnectValidation.validateKeyConfirmation(keyConfirmation)
        self.sessionId = sessionId
        self.acceptedDepositHash = acceptedDepositHash
        self.keyConfirmation = keyConfirmation
    }

    private enum CodingKeys: String, CodingKey {
        case sessionId = "session_id"
        case acceptedDepositHash = "accepted_deposit_hash"
        case keyConfirmation = "key_confirmation"
    }

    /// Routes through `init`; `decode`, never `decodeIfPresent`, for every
    /// field — see this type's doc on decode-disambiguation.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(
            sessionId: try container.decode(String.self, forKey: .sessionId),
            acceptedDepositHash: try container.decode(String.self, forKey: .acceptedDepositHash),
            keyConfirmation: try container.decode(Data.self, forKey: .keyConfirmation)
        )
    }
}

// MARK: - OneScanCheckCode
//
// An attacker who merely PHOTOGRAPHS the QR (never touches either phone)
// can redeem `cap` and deposit their OWN identity under ANY display name
// they choose — the shower's "Connect with «name»?" prompt then shows
// that ATTACKER-CHOSEN name, so it protects nothing; nothing before this
// leg forces the two humans to compare anything that is NOT itself
// attacker-controlled. Matrix shipped this exact one-scan shape as
// MSC4108, then MSC4388 documented the attack and answered it with a
// CheckCode: a short, human-compared value BOTH devices render, derived
// from material an attacker who only saw the QR cannot produce, because
// it takes BOTH sides' agreement PRIVATE keys to compute (a Diffie-Hellman
// computation, not a signature over attacker-chosen bytes).
//
// DERIVED FROM MATERIAL THAT ALREADY EXISTS — NO SECOND SECRET. `K_conf`
// is `ConnectKeyConfirmation`'s own internal HKDF output
// (`rendezvous-connect-confirm-v1`, unchanged) — the SAME key
// `.oneScanDeposit`/`.oneScanClaim` already derive from `Z =
// X25519(myAgreementPrivateKey, peerAgreementPublicKey)`. This type adds
// exactly one new domain-separating LABEL (`ConnectConfirmationLeg
// .checkCode`, `"rdv-checkcode-v1"`) over the EXISTING
// `ConnectConfirmationTranscript`/`ConnectKeyConfirmation.tag` mechanism —
// there is no new cryptographic primitive here, only a new leg and a
// decimal rendering of its tag.
//
// SIX DECIMAL DIGITS, NOT MATRIX'S TWO. A 2-digit code leans on Matrix's
// ASYMMETRIC roles (only one side is shown a code to re-type), while this
// flow has TWO SYMMETRIC human confirmations — "glance and tap" on both
// phones is the actual risk, not a re-typing error rate. ~20 bits (`10^6` ≈
// `2^19.9`) is cheap insurance against a glance-past.
//
// BOTH SCREENS SHOW IT, BOTH HUMANS COMPARE THE DIGITS — confirming must
// mean "the same six digits are on both phones," never "I saw a name." And
// it must never mean "the two NAMES match" either: each screen shows the
// PEER'S name, so for "Alice's iPhone" pairing with "Bob's iPad" those two
// strings cannot match by design, and asking a human to affirm that they do
// is how a person learns to tick past a security question without reading
// it (SECURITY.md §15.4a). Show the name as context; compare the digits.
// Each side computes it from ITS OWN keys plus the peer's.
//
// NEITHER SIDE MAY DISPLAY IT BEFORE THE SHOWER HAS LOCKED. Read
// `OneScanLockReceipt`'s doc before touching the timing here; it carries
// the attack, and the attack is entirely about WHEN these digits become
// visible rather than about how many of them there are. The rule both roles
// obey:
//   * The SHOWER may render only once a deposit has FULLY validated and
//     LOCKED (single-claimer anchor set) — never earlier, since before
//     that point it does not even hold a `responder` half to compute
//     over, and never for any deposit other than the locked one.
//   * The SCANNER may render only once it has verified an
//     `OneScanLockReceipt`, signed by the shower, naming the scanner's OWN
//     deposit. It is able to COMPUTE the digits as soon as it has minted
//     its identity — the transcript deliberately does not include the
//     receipt — but computing is not displaying, and a scanner that renders
//     before the receipt hands an attacker a value to grind against.
public enum OneScanCheckCode {
    /// Rendered digit count. `10^6`, zero-padded — see this type's own
    /// doc for why 6, not Matrix's 2.
    public static let digitCount = 6
    private static let modulus: UInt64 = 1_000_000

    /// Computes and renders THIS device's CheckCode for a one-scan
    /// session: `HMAC-SHA256(K_conf, LP(["rdv-checkcode-v1", sessionId,
    /// qrPayloadHash, initiatorDID, initiatorAgreementPublicKey,
    /// responderDID, responderAgreementPublicKey]))`, reduced mod
    /// `10^6` and zero-padded to `digitCount` digits.
    ///
    /// ROLE SLOTS: the SAME rule as every other leg — `initiator` = the
    /// device that SHOWED the QR, `responder` = the device that SCANNED
    /// it, filled from EACH SIDE'S OWN local state, never echoed from the
    /// wire. Both sides, once they agree on all seven transcript fields,
    /// derive the IDENTICAL K_conf (ECDH is commutative) and the
    /// IDENTICAL transcript bytes, so BOTH RENDER THE SAME SIX DIGITS —
    /// this is the whole point: a human compares one number, not two
    /// halves.
    ///
    /// - Parameters:
    ///   - qrPayloadHash: the SAME `bindingHash` `.oneScanDeposit` already
    ///     binds — never a second, independently computed hash.
    ///   - myAgreementPrivateKey: this device's own X25519 agreement
    ///     private key.
    ///   - peerAgreementPublicKey: the OTHER party's raw X25519 agreement
    ///     public key — whichever transcript slot is not this device's
    ///     own.
    /// - Throws: whatever `ConnectConfirmationTranscript.init`/
    ///   `ConnectKeyConfirmation.tag` throw (shape or ECDH failures) —
    ///   same vocabulary as every other leg on this surface.
    public static func compute(
        sessionId: String,
        qrPayloadHash: String,
        initiatorDID: String,
        initiatorAgreementPublicKey: Data,
        responderDID: String,
        responderAgreementPublicKey: Data,
        myAgreementPrivateKey: Curve25519.KeyAgreement.PrivateKey,
        peerAgreementPublicKey: Data
    ) throws -> String {
        let transcript = try ConnectConfirmationTranscript(
            leg: .checkCode, sessionId: sessionId, bindingHash: qrPayloadHash,
            initiatorDID: initiatorDID, initiatorAgreementPublicKey: initiatorAgreementPublicKey,
            responderDID: responderDID, responderAgreementPublicKey: responderAgreementPublicKey
        )
        let material = try ConnectKeyConfirmation.tag(
            for: transcript, myAgreementPrivateKey: myAgreementPrivateKey, peerAgreementPublicKey: peerAgreementPublicKey
        )
        return Self.render(material)
    }

    /// `material` (the 32-byte HMAC tag) read as a big-endian base-256
    /// integer, reduced mod `10^6`, zero-padded to `digitCount` ASCII
    /// decimal digits. `internal`, not `private` — exposed so a test can
    /// pin the RENDERING step against known byte patterns independent of
    /// a full ECDH, and so `Spec/vectors/one_scan.json`'s
    /// `check_code_digits` cases can vectorize it in isolation.
    ///
    /// MANUAL PADDING, NOT `String(format: "%06d", …)` — `%d` is
    /// locale-sensitive in Foundation on some locales (non-ASCII digit
    /// scripts); this produces ASCII `0`–`9` unconditionally, matching
    /// every other numeric-to-string conversion this package does.
    static func render(_ material: Data) -> String {
        var remainder: UInt64 = 0
        for byte in material {
            remainder = (remainder * 256 + UInt64(byte)) % modulus
        }
        let digits = String(remainder)
        return String(repeating: "0", count: max(0, digitCount - digits.count)) + digits
    }
}

// MARK: - OneScanFirstContactMessage (B → A: the one direction that needs bootstrapping)

/// Errors from `OneScanFirstContactMessage.open`/`.openDeposit`.
public enum OneScanFirstContactError: Error, Equatable, Sendable {
    /// The outer, unauthenticated `senderAgreementPublicKey` did not equal
    /// the signed key inside the decrypted payload. The AEAD tag does not
    /// rule this out — see `OneScanFirstContactMessage`'s doc. VALUE-FREE:
    /// both keys are ATTACKER-REACHABLE inputs.
    case senderAgreementKeyMismatch
    /// `OneScanDeposit.responderDID` inside the decrypted payload did not
    /// equal the DID whose key signed the envelope (`TRANSPORT.md`
    /// §13.10.3). Only the signer's DID is proven. VALUE-FREE: both DIDs
    /// are ATTACKER-REACHABLE inputs.
    case responderDIDMismatch
    /// The ML-DSA-65 key the wrapper carried in the clear (and the envelope's
    /// composite signature verified under) is not the one the decrypted,
    /// signed deposit names — or, in `openPinned`, not the key already
    /// pinned for this sender.
    case senderPQSigningKeyMismatch
    /// `openFirstContact(…senderPQSigningKeyCommitment:)`: the wrapper's
    /// ML-DSA-65 key does not hash to the commitment the scanned QR carried
    /// (`OneScanInvite.initiatorPQSigningKeyCommitment`). Checked before any
    /// signature work; the key is never pinned.
    case senderPQSigningKeyCommitmentMismatch
}

/// Wraps a `SignedEnvelope` with the ONE extra plaintext field a
/// FIRST-CONTACT recipient needs before it can open anything: the
/// sender's raw X25519 agreement public key.
///
/// WHY THIS EXISTS, AND WHY NEITHER `Envelope` NOR `SealedEnvelope` ALONE
/// SUFFICE. `Envelope.open` takes `senderAgreementKey` as a REQUIRED
/// ARGUMENT — by design (see that function's doc: "MUST come from the
/// caller's OWN connect-table row for the VERIFIED sender DID"), because
/// agreement keys have no `did:key` form (`PairIdentity`'s doc) and
/// cannot be recovered from the ciphertext itself without already
/// knowing the key needed to decrypt it. For an ESTABLISHED pair this is
/// never a problem — the recipient already has the peer's agreement key
/// on file from a completed handshake. For the one-scan flow's DEPOSIT
/// (B -> A), it IS a problem: A has never seen B's agreement key before
/// this exact message, so there is nothing to look up.
///
/// 0.7: EVERY ONE-SCAN MAILBOX BODY, IN BOTH DIRECTIONS, IS THIS WRAPPER.
/// Composite signatures need the signer's ML-DSA-65 key, which is 1952
/// bytes and cannot ride the QR. So the wrapper also carries
/// `senderPQSigningPublicKey` in the clear, the envelope's composite
/// signature is verified under it together with the DID's Ed25519 key, and
/// the receiver pins it. THREE ENTRY POINTS, one per trust situation — no
/// optional pinning switch:
///  - `openFirstContact(with:pairId:expectedRecipientDID:)` / `openDeposit`:
///    the shower, on the scanner's deposit. Nothing is known about the
///    sender yet; the key is learned here (the deposit's signed body
///    repeats it) and the human check code is what authenticates the peer.
///  - `openFirstContact(with:pairId:expectedRecipientDID:senderAgreementPublicKey:senderPQSigningKeyCommitment:)`:
///    the scanner, on the shower's FIRST verified message (receipt, confirm
///    or decline). The key must hash to the QR's
///    `initiatorPQSigningKeyCommitment` — authenticated by the QR itself.
///  - `openPinned(…senderPQSigningPublicKey:)`: every later message from a
///    sender whose key is already pinned; the parameter is non-optional.
/// The ML-DSA key cannot be swapped in transit: the composite message
/// representative M' carries both public keys (`JWS.swift`), so a
/// substituted ML-DSA key breaks the Ed25519 half.
///
/// The standard answer to "the recipient doesn't know the sender's
/// ephemeral key yet" — used by every ECIES-shaped scheme, TLS's
/// ephemeral key exchange, Signal's X3DH — is that the sender's public
/// key travels IN THE CLEAR alongside the ciphertext; only the PAYLOAD
/// needs confidentiality, not the sender's own already-public key
/// material. `senderAgreementPublicKey` here is exactly that.
///
/// NOT AUTHENTICATED, AND NOT TO BE STORED. This field sits OUTSIDE
/// `envelope`'s JWS and outside `depositBindingHash()`, so a relay can
/// replace it. AEAD success proves that both sides computed the same SHARED
/// SECRET, not that they used the same key BYTES: for an X25519 public key
/// `u`, the different canonical key `u⁻¹ mod p` (the point plus the order-2
/// point) gives the same shared secret after clamping, so `openFirstContact` succeeds
/// with it. A substitution leaks and forges nothing, but a recipient that
/// stored the outer key would build a different key-confirmation transcript
/// and check code from the peer's, and the pairing would fail.
///
/// The recipient MUST therefore use the signed
/// `responder_agreement_public_key` inside the deposit
/// (`OneScanDeposit.responderAgreementPublicKey`) and MUST reject a deposit
/// whose inner and outer keys differ. `openDeposit` does both, and also
/// rejects a deposit whose `responderDID` is not the authenticated sender
/// DID.
///
/// `senderDID`, by contrast, needs NO separate plaintext field: it is
/// already a plaintext-adjacent field of the EMBEDDED `SealedEnvelope`
/// (`envelope`'s own JWS payload), readable via an unauthenticated
/// base64url peek — the SAME chicken-and-egg-breaking technique
/// `SignedConnectRequest.verifyAndExtract`'s doc describes — and, unlike
/// the agreement key, it IS inside the JWS's signed payload, so once
/// `envelope.verifyAndExtract(with:)` succeeds it is fully authenticated.
///
/// WIRE CONTRACT: `sender_agreement_public_key` (standard base64 of raw
/// 32 bytes), `sender_pq_signing_public_key` (standard base64 of the raw
/// 1952-byte ML-DSA-65 key), `envelope` (a `SignedEnvelope` object).
public struct OneScanFirstContactMessage: Codable, Sendable, Equatable {
    public let senderAgreementPublicKey: Data
    public let envelope: SignedEnvelope

    /// - Throws: `ConnectError.invalidAgreementKey`/`.nonCanonicalAgreementKey`
    ///   if `senderAgreementPublicKey` isn't a well-formed raw X25519 key
    ///   — same shape check every other agreement key on this wire gets.
    /// The sender's ML-DSA-65 public key, in the clear — see the type doc.
    public let senderPQSigningPublicKey: Data

    public init(senderAgreementPublicKey: Data, senderPQSigningPublicKey: Data, envelope: SignedEnvelope) throws {
        try ConnectValidation.validateAgreementPublicKey(senderAgreementPublicKey)
        try ConnectValidation.validatePQSigningPublicKey(senderPQSigningPublicKey)
        self.senderAgreementPublicKey = senderAgreementPublicKey
        self.senderPQSigningPublicKey = senderPQSigningPublicKey
        self.envelope = envelope
    }

    private enum CodingKeys: String, CodingKey {
        case senderAgreementPublicKey = "sender_agreement_public_key"
        case senderPQSigningPublicKey = "sender_pq_signing_public_key"
        case envelope
    }

    /// Routes through `init` so a hand-crafted payload can't smuggle a
    /// malformed agreement key past decode.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(
            senderAgreementPublicKey: try container.decode(Data.self, forKey: .senderAgreementPublicKey),
            senderPQSigningPublicKey: try container.decode(Data.self, forKey: .senderPQSigningPublicKey),
            envelope: try container.decode(SignedEnvelope.self, forKey: .envelope)
        )
    }

    /// Seals `plaintext` for `recipient`, from `identity` — `Envelope
    /// .seal` + `SignedEnvelope.sign`, wrapped with `identity`'s own
    /// agreement public key alongside. The sending side never has the
    /// bootstrapping problem `openFirstContact` exists to solve (the SENDER always
    /// knows its own key); this is a convenience so a caller doesn't have
    /// to assemble the three calls by hand.
    public static func seal(
        plaintext: Data, from identity: PairIdentity, to recipient: PairPublicIdentity, pairId: String
    ) throws -> OneScanFirstContactMessage {
        try seal(
            plaintext: plaintext, from: identity,
            toDID: recipient.did, recipientAgreementKey: recipient.agreement, pairId: pairId
        )
    }

    /// `seal(plaintext:from:to:pairId:)` for a recipient known only by DID
    /// and X25519 key — the scanner's deposit, before it has learned the
    /// shower's ML-DSA-65 key (the QR carries only its SHA-256 commitment).
    public static func seal(
        plaintext: Data, from identity: PairIdentity,
        toDID recipientDID: String, recipientAgreementKey: Curve25519.KeyAgreement.PublicKey, pairId: String
    ) throws -> OneScanFirstContactMessage {
        let sealed = try Envelope.sealBootstrap(
            plaintext: plaintext, from: identity,
            toDID: recipientDID, recipientAgreementKey: recipientAgreementKey, pairId: pairId
        )
        let signed = try SignedEnvelope.sign(sealed, with: identity.signer)
        return try OneScanFirstContactMessage(
            senderAgreementPublicKey: identity.agreement.publicKey.rawRepresentation,
            senderPQSigningPublicKey: identity.pqSigningPublicKey,
            envelope: signed
        )
    }

    /// THE VALUE `OneScanConfirm.depositHash` BINDS — the SHA-256 hex
    /// digest of the UTF-8 bytes of this message's `envelope.jws`, and
    /// NEVER of this message's own outer JSON.
    ///
    /// ============================================================
    /// WHY THE INNER JWS AND NOT THE TRANSMITTED WRAPPER
    /// ============================================================
    ///
    /// Suppose each side hashed the transmitted
    /// `OneScanFirstContactMessage` JSON: B the bytes it encoded, A the
    /// bytes the relay handed it. Those two are the same string only for as
    /// long as NOBODY between them re-encodes it — and this wrapper is the
    /// ONE object on this wire that carries no signature of its own (see
    /// this type's doc: `sender_agreement_public_key` sits deliberately
    /// outside the JWS). A relay that parses and re-emits JSON — different
    /// key order, different whitespace, an equivalent JSON escape where the
    /// original had a literal character — changes nothing cryptographic and
    /// breaks nothing it can observe, but forks the hash: A then sends a
    /// confirm bound to ITS hash, A activates, and B rejects that confirm
    /// FOREVER because it does not equal the hash of the bytes B sent.
    /// Every signature and every AEAD tag verifies the whole way through;
    /// the pair is durably one-sided. That is strictly worse than a relay
    /// that simply drops the message.
    ///
    /// `envelope.jws` cannot be reserialized out from under either party:
    /// it is a compact JWS, three base64url segments joined by dots
    /// (`SignedEnvelope.validateJWSShape` — the charset contains nothing a
    /// JSON re-encoder may re-escape), and both roles reach it only after
    /// `verifyAndExtract`/decode has proved it authentic. Hashing it makes
    /// the binding a property of the signed content rather than of the
    /// envelope the transport happened to wrap it in — the same rule
    /// `ConnectAck.acceptHash` already follows for the three-leg flow, and
    /// exactly what `OneScanConfirm.depositHash`'s doc says. This function
    /// is the one implementation of it, so the two roles cannot drift
    /// apart.
    ///
    /// The STRING is not bound by the signature: the signature segment's
    /// spelling is not part of the signing input, and under a lenient
    /// base64url decoder a 64-byte signature has sixteen spellings, sixteen
    /// digests, and one verification result. A relay changing that one
    /// character would fork this value between the two devices with every
    /// check still passing. `Base64URL.decode` rejects non-canonical input
    /// (see its doc), so a tampered spelling fails `verifyAndExtract` and
    /// never reaches this function. The guarantee lives in the DECODER;
    /// loosening it re-opens this.
    ///
    /// Pinned by `Spec/vectors/one_scan.json`'s
    /// `deposit_hash_survives_wrapper_reserialization` case, which carries
    /// the same message twice — once canonical, once reserialized — and
    /// requires the identical digest from both; and, for the malleability
    /// half, by `OneScanPairingTests`'
    /// `nonCanonicalSignatureSpellingIsRefusedRatherThanForkingTheDepositHash`
    /// (the reserialization vector passes with a lenient decoder too, so it
    /// does not cover this).
    public func depositBindingHash() -> String {
        OneScanHashing.sha256Hex(Data(envelope.jws.utf8))
    }

    /// UNAUTHENTICATED peek at `envelope`'s embedded `SealedEnvelope
    /// .senderDID` — exists purely to select a verification key; see this
    /// type's doc. The returned value is NEVER trusted for anything
    /// beyond that: every `open…` entry point immediately re-derives it from
    /// `envelope.verifyAndExtract(with:)`'s own AUTHENTICATED result and
    /// never uses this method's return value again.
    ///
    /// - Throws: `JWSError.wrongPartCount`/`.malformedBase64` if
    ///   `envelope.jws` isn't shaped like a compact JWS; a `DecodingError`
    ///   if the payload segment doesn't decode as a `SealedEnvelope`.
    public func unauthenticatedSenderDID() throws -> String {
        let parts = envelope.jws.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3 else { throw JWSError.wrongPartCount(parts.count) }
        guard let payloadData = Base64URL.decode(String(parts[1])) else { throw JWSError.malformedBase64 }
        // §6.1 rule 16, on an explicitly UNAUTHENTICATED peek. The
        // duplicate-key check matters more here than on a verified path, not
        // less: this value picks WHICH key the real verification will then run
        // against.
        let sealed = try DaywardWireCoding.decode(SealedEnvelope.self, from: payloadData)
        return sealed.senderDID
    }

    /// The shape every entry point returns: the decrypted plaintext, the
    /// AUTHENTICATED sender DID (the envelope's signer), the sender agreement
    /// key used to open it, and the ML-DSA-65 key the signature verified
    /// under.
    public typealias Opened = (
        plaintext: Data, senderDID: String, senderAgreementPublicKey: Data, senderPQSigningPublicKey: Data
    )

    /// FIRST CONTACT, NOTHING KNOWN: verifies and decrypts a message whose
    /// sender this device has never seen, learning the sender's identity
    /// FROM the message itself (the shower opening the scanner's deposit —
    /// prefer `openDeposit`, which also checks the deposit's own fields).
    ///
    /// ORDER OF OPERATIONS, and why it is this order: (1) peek `senderDID`
    /// unauthenticated, purely to pick a verification key — nothing here is
    /// trusted yet; (2) `envelope.verifyAndExtract(with:)` — the REAL
    /// cryptographic check, under the DID's Ed25519 key AND the wrapper's
    /// ML-DSA-65 key, proving whoever produced `envelope` controls both and
    /// (via that function's own binding check) that the peeked `senderDID`
    /// really is what the signed payload declares; (3) ONLY NOW attempt
    /// decryption via `Envelope.openBootstrap`, using THIS message's
    /// unauthenticated `senderAgreementPublicKey`; (4) compare that key
    /// with `crossCheckAgreementKey`, if the caller supplies one. A
    /// successful open does NOT authenticate the outer agreement key (see
    /// this type's doc).
    ///
    /// The returned ML-DSA key is self-asserted (it signed this message,
    /// nothing more): pin it only under the human check-code gate.
    ///
    /// - Throws: whatever `unauthenticatedSenderDID`/`DIDKey.decode`/
    ///   `envelope.verifyAndExtract`/`Envelope.openBootstrap` throw,
    ///   propagated verbatim; `.senderAgreementKeyMismatch` per
    ///   `crossCheckAgreementKey`.
    public func openFirstContact(
        with myAgreementKey: Curve25519.KeyAgreement.PrivateKey,
        pairId: String,
        expectedRecipientDID: String,
        crossCheckAgreementKey: Data? = nil
    ) throws -> Opened {
        let opened = try verifyAndOpen(
            with: myAgreementKey, pairId: pairId, expectedRecipientDID: expectedRecipientDID,
            senderAgreementPublicKey: senderAgreementPublicKey
        )
        if let crossCheckAgreementKey, crossCheckAgreementKey != senderAgreementPublicKey {
            throw OneScanFirstContactError.senderAgreementKeyMismatch
        }
        return opened
    }

    /// FIRST CONTACT AGAINST A QR COMMITMENT: the scanner, on the shower's
    /// first verified message. `senderAgreementPublicKey` and
    /// `senderPQSigningKeyCommitment` are what the scanned QR carried
    /// (`OneScanInvite.initiatorAgreementPublicKey` /
    /// `.initiatorPQSigningKeyCommitment`). The wrapper's ML-DSA-65 key must
    /// hash to the commitment (checked FIRST, before any signature work) and
    /// its agreement key must equal the QR's; then the message is verified
    /// and opened with the QR's agreement key. On success pin the returned
    /// `senderPQSigningPublicKey` and use `openPinned` from then on.
    ///
    /// - Throws: `.senderPQSigningKeyCommitmentMismatch`;
    ///   `.senderAgreementKeyMismatch`; then whatever verification and
    ///   decryption throw.
    public func openFirstContact(
        with myAgreementKey: Curve25519.KeyAgreement.PrivateKey,
        pairId: String,
        expectedRecipientDID: String,
        senderAgreementPublicKey expectedAgreementKey: Data,
        senderPQSigningKeyCommitment: Data
    ) throws -> Opened {
        guard PQSigningKeyCommitment.matches(senderPQSigningPublicKey, commitment: senderPQSigningKeyCommitment) else {
            throw OneScanFirstContactError.senderPQSigningKeyCommitmentMismatch
        }
        guard expectedAgreementKey == senderAgreementPublicKey else {
            throw OneScanFirstContactError.senderAgreementKeyMismatch
        }
        return try verifyAndOpen(
            with: myAgreementKey, pairId: pairId, expectedRecipientDID: expectedRecipientDID,
            senderAgreementPublicKey: expectedAgreementKey
        )
    }

    /// PINNED SENDER: every message after the first, from a sender whose
    /// agreement key and ML-DSA-65 key this device already holds. Both are
    /// REQUIRED: the wrapper's copies must equal them (checked before any
    /// signature work), and the message is verified and opened under the
    /// pinned keys.
    ///
    /// - Throws: `.senderPQSigningKeyMismatch`; `.senderAgreementKeyMismatch`;
    ///   then whatever verification and decryption throw.
    public func openPinned(
        with myAgreementKey: Curve25519.KeyAgreement.PrivateKey,
        pairId: String,
        expectedRecipientDID: String,
        senderAgreementPublicKey pinnedAgreementKey: Data,
        senderPQSigningPublicKey pinnedPQSigningKey: Data
    ) throws -> Opened {
        guard pinnedPQSigningKey == senderPQSigningPublicKey else {
            throw OneScanFirstContactError.senderPQSigningKeyMismatch
        }
        guard pinnedAgreementKey == senderAgreementPublicKey else {
            throw OneScanFirstContactError.senderAgreementKeyMismatch
        }
        return try verifyAndOpen(
            with: myAgreementKey, pairId: pairId, expectedRecipientDID: expectedRecipientDID,
            senderAgreementPublicKey: pinnedAgreementKey
        )
    }

    /// The shared steps (2) and (3) of `openFirstContact`'s doc. Verifies
    /// under the wrapper's ML-DSA-65 key — every caller has already decided
    /// whether that key is acceptable.
    private func verifyAndOpen(
        with myAgreementKey: Curve25519.KeyAgreement.PrivateKey,
        pairId: String,
        expectedRecipientDID: String,
        senderAgreementPublicKey agreementKeyBytes: Data
    ) throws -> Opened {
        let claimedDID = try unauthenticatedSenderDID()
        let signingKey = try CompositeVerifyingKey(did: claimedDID, mlDSA65PublicKey: senderPQSigningPublicKey)
        let sealed = try envelope.verifyAndExtract(with: signingKey)
        let senderAgreementKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: agreementKeyBytes)
        let plaintext = try Envelope.openBootstrap(
            sealed, with: myAgreementKey, senderAgreementKey: senderAgreementKey,
            pairId: pairId, expectedRecipientDID: expectedRecipientDID
        )
        return (plaintext, sealed.senderDID, agreementKeyBytes, senderPQSigningPublicKey)
    }

    /// `openFirstContact(with:pairId:expectedRecipientDID:)`, then decode the plaintext
    /// as an `OneScanDeposit` and require (1) its signed
    /// `responderAgreementPublicKey` to equal the outer
    /// `senderAgreementPublicKey`, and (2) its `responderDID` to equal,
    /// byte for byte, the DID that signed the envelope (`TRANSPORT.md`
    /// §13.10.3). Use the returned deposit's key; the outer one is not
    /// authenticated (see this type's doc). Without the second check, a
    /// peer could sign as itself and name somebody else's DID.
    ///
    /// - Throws: whatever `openFirstContact` throws; whatever `DaywardWireCoding.decode`
    ///   throws for a plaintext that is not an `OneScanDeposit`;
    ///   `OneScanFirstContactError.senderAgreementKeyMismatch` if the two
    ///   keys differ; `.responderDIDMismatch` if the two DIDs differ.
    public func openDeposit(
        with myAgreementKey: Curve25519.KeyAgreement.PrivateKey,
        pairId: String,
        expectedRecipientDID: String
    ) throws -> (deposit: OneScanDeposit, senderDID: String) {
        let opened = try openFirstContact(with: myAgreementKey, pairId: pairId, expectedRecipientDID: expectedRecipientDID)
        let deposit = try DaywardWireCoding.decode(OneScanDeposit.self, from: opened.plaintext)
        guard deposit.responderAgreementPublicKey == senderAgreementPublicKey else {
            throw OneScanFirstContactError.senderAgreementKeyMismatch
        }
        guard WireIdentifier.equal(deposit.responderDID, opened.senderDID) else {
            throw OneScanFirstContactError.responderDIDMismatch
        }
        guard deposit.responderPQSigningPublicKey == senderPQSigningPublicKey else {
            throw OneScanFirstContactError.senderPQSigningKeyMismatch
        }
        return (deposit, opened.senderDID)
    }
}
