// ConnectKeyConfirmation.swift
// DaywardKit
//
// `rdv-kc-v1`: transcript-bound key confirmation on legs 2 and 3 of the
// connect handshake. Normative text: `Spec/PROTOCOL.md`.
//
// ============================================================
// THE AGREEMENT-KEY SUBSTITUTION (UNKNOWN KEY SHARE)
// ============================================================
//
// THE FLAW THIS FILE CLOSES. `ConnectProofOfPossession.swift` proves, for
// each of the three legs, that whoever produced the message controls the
// Ed25519 private key for the `signing_did` it advertises, and that the
// signature spans the whole payload — including the `agreement_public_key`
// bytes. That is a statement ABOUT A SIGNATURE, and a signature can be
// produced over any bytes the signer chooses, INCLUDING bytes describing
// somebody else's public key. Nothing anywhere in the handshake ever
// required a party to demonstrate it holds the X25519 PRIVATE half of the
// agreement key it advertised.
//
// So: Mallory sends B a `SignedConnectRequest` advertising `{signing_did:
// DID_M, agreement_public_key: X_Alice}`, signed with Mallory's own real
// Ed25519 key. PoP verifies — the attack's premise is that PoP is UNCHANGED
// and still succeeds. B records the peer as `(DID_M, X_Alice)` and, without
// key confirmation, could activate that binding: B then seals its messages
// to a key only ALICE can open, while believing it is talking to Mallory.
// That is an unknown key share, and the mirror direction (Mallory
// presenting A an accept claiming `{DID_M, X_Bob}`) is strictly worse,
// because A activates on leg 2 alone.
//
// "Sign more fields" is NOT the fix, and this is the single most
// important thing to understand before touching this file: Krawczyk's
// SIGMA paper §3.3 shows the misbinding attack survives even when each
// peer includes its own identity UNDER the signature. Our legs already
// sign the sender's own DID *and* the advertised key. That is the flaw,
// not the fix.
//
// THE FIX — key confirmation, i.e. SIGMA's MAC placed where TLS 1.3
// places `Finished`. Each side proves possession of the X25519 private
// half it advertised by carrying a 32-byte HMAC-SHA256 tag, keyed by an
// HKDF sub-key of the ECDH shared secret, over a length-prefixed
// transcript pinning BOTH DIDs, BOTH agreement keys, the `sessionId`, and
// the previous leg's JWS digest — INSIDE the signed payload of
// `ConnectAccept` (leg 2) and `ConnectAck` (leg 3). Key confirmation is a
// statement about A COMPUTATION THE ATTACKER CANNOT PERFORM. That is the
// entire difference from PoP. Mallory holds neither `a_priv` (she only
// copied Alice's public bytes) nor `b_priv`; deriving `K_conf` from
// `X_Alice` and `X_B` alone is CDH on Curve25519, and producing the tag
// without `K_conf` is an HMAC-SHA256 forgery under an unknown key.
//
// WHY LEG 1 CARRIES NOTHING, AND WHY THAT IS SAFE. At leg 1 the initiator
// does not know the responder at all, so there is no shared secret for it
// to prove. A tag on leg 1 is structurally impossible without a fourth
// flight, which is not needed (SIGMA and TLS both demonstrate three flights
// suffice for MUTUAL confirmation). The gap is harmless because
// CONFIRMATION ALWAYS PRECEDES USE: B refuses all protocol traffic on its
// row until a verified leg 3 arrives, and A stays pending until a verified
// leg 2 arrives. Neither side becomes usable before the tag that covers it
// verifies, which is the only property that matters.
//
// WHAT THIS FILE DOES NOT CLOSE: a full first-contact MITM, where Mallory
// generates a REAL keypair, holds both halves, and runs two internally
// self-consistent handshakes (Mallory↔Alice and Mallory↔Bob). Every
// signature and every confirmation verifies there, because she genuinely
// possesses everything she advertises. That has never been a UKS; it is
// bootstrap trust, and the only answer is an out-of-band human anchor.
//
// ============================================================
// THE CONSTRUCTION, PRECISELY
// ============================================================
//
//   LP(fields) = for each field: UInt32(field.count).bigEndian ‖ field
//
//   Z      = X25519(myAgreementPrivateKey, peerAdvertisedAgreementPublicKey)
//   K_conf = HKDF-SHA256(IKM:  Z,
//                        salt: "rendezvous-connect-confirm-v1",
//                        info: LP(["rdv-kc-v1", sessionId]),
//                        L:    32)
//
//   transcript = LP([ label, sessionId, bindingHash,
//                     initiatorDID, initiatorAgreementPublicKey,
//                     responderDID, responderAgreementPublicKey ])
//
//   T_B (leg 2) = HMAC-SHA256(K_conf, transcript(label: "rdv-kc-accept-v1",
//                                                bindingHash: requestHash))
//   T_A (leg 3) = HMAC-SHA256(K_conf, transcript(label: "rdv-kc-ack-v1",
//                                                bindingHash: acceptHash))
//
// SLOTS 4–7 ARE KEYED BY ROLE (initiator / responder), NEVER BY SENDER /
// RECEIVER. This is not a naming preference — it is the entire mechanism.
// It is what makes the two sides' transcripts identical for a given leg,
// and it is what makes the oracle attack impossible: every honest device
// writes ITS OWN DID and ITS OWN key into ITS OWN role's slot, sourced
// from local state, NEVER echoed from the wire. No honest device anywhere
// can be induced to emit a tag that places someone else's key beside a
// DID that is not its owner's. Get this wrong — fill the slots by "who
// sent this" instead of "who initiated" — and direction 2 of the attack
// (the responder substituting) stays wide open, because that direction
// turns on EXACTLY ONE field: slot 6, `responderDID`. Bob's transcript
// carries `DID_B`; a relaying Mallory needs A's to carry `DID_M`. The tag
// diverges and A refuses. `IdentityTests.tagOverPeerDIDInsteadOfOwnRoleSlotFails`
// is the SIGMA regression test for exactly this and is not optional.
//
// NO SEPARATOR CHARACTER EXISTS ANYWHERE IN THIS CONSTRUCTION, INCLUDING
// INSIDE THE HKDF INFO. A separator join is ambiguous
// (`SHA256("\(a)|\(b)")` collides `derive("a|b","c")` with
// `derive("a","b|c")`), and `ConnectValidation.validateSessionId` PERMITS
// `|` in a sessionId.
//
// The length-prefix helper below is DELIBERATELY A COPY of
// `Envelope.additionalAuthenticatedData`'s shape, not a shared extraction:
// that function's byte output is the authenticated input of every sealed
// envelope in existence, and refactoring it into a shared helper to save
// eight lines would put the AEAD's authenticated input at the mercy of a
// future edit made for this file's benefit.
//
// KEY SEPARATION FROM THE MESSAGE KEY, established twice over. The
// envelope's message key (`Envelope.derivedKey`) is
// `HKDF(Z, salt: "rendezvous-v1", sharedInfo: Data(pairId.utf8))` — and
// note it is derived from the SAME static-static shared secret `Z`, for
// the life of the pair.
//   * SALT. HKDF-Extract is `HMAC-SHA256(key: salt, msg: IKM)`. Two
//     different salts ⇒ two independent PRKs under the PRF assumption.
//     Sufficient on its own.
//   * INFO. The envelope's info is exactly 64 bytes of lowercase-hex
//     ASCII. Ours begins `00 00 00 09` — NUL bytes, never hex ASCII,
//     never 64 bytes.
// `sessionId` is in the info so a confirmation key CANNOT OUTLIVE ITS
// HANDSHAKE, which matters precisely because `Z` itself does.
// `IdentityTests.confirmationKeyIsNotTheEnvelopeKey` pins the
// non-equality.

import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

// MARK: - Leg

/// Which leg of the handshake a `ConnectConfirmationTranscript` is for.
/// Selects the transcript's first field (its domain-separating label) and
/// nothing else.
///
/// REFLECTION BETWEEN THE ORIGINAL TWO LEGS IS CLOSED THREE TIMES OVER, which
/// is why one confirmation key (rather than a per-leg HKDF `info`) is
/// sufficient: the label differs in CONTENT and in LENGTH (16 vs 13
/// bytes, so the `UInt32` prefixes already diverge at byte 3), and the
/// `bindingHash` field is a digest of a DIFFERENT message. A leg-2 tag
/// replayed as a leg-3 tag therefore fails on three independent grounds —
/// see `IdentityTests.acceptTagIsRejectedAsAckAndViceVersa`.
public enum ConnectConfirmationLeg: Sendable, Equatable {
    /// Leg 2 — `ConnectAccept.keyConfirmation`, B proving possession to A.
    /// Binds `SignedConnectRequest.requestHash`.
    case accept
    /// Leg 3 — `ConnectAck.keyConfirmation`, A proving possession to B.
    /// Binds `SignedConnectAccept.acceptHash`.
    case ack
    /// One-scan pairing (`OneScanPairing.swift`) — B's
    /// `OneScanDeposit.keyConfirmation`, B proving possession of the X25519
    /// private half of the ephemeral agreement key it is depositing, to A.
    /// THE SAME CONSTRUCTION AS `.accept`, reused rather than duplicated,
    /// with two differences forced by the one-scan flow's shape, not by any
    /// change to the mechanism: (1) there is no prior JWS to hash — leg 1
    /// is an UNSIGNED QR payload (`OneScanInvite`), not a
    /// `SignedConnectRequest` — so `bindingHash` here is the SHA-256 hex
    /// digest of the QR's own canonical wire bytes
    /// (`OneScanInvite.canonicalEncoded()`), computed by A from what it
    /// displayed and by B from the RAW bytes it actually scanned (never a
    /// re-encoding — see `OneScanDeposit.qrPayloadHash`'s doc); (2) the
    /// transcript's `initiator`/`responder` role slots are filled by the
    /// QR's `initiatorDID`/`initiatorAgreementPublicKey` (A's role) and the
    /// depositor's own fresh identity (B's role) — structurally identical
    /// to `.accept`'s role-slot rule, just with A playing the initiator
    /// role permanently (A minted the QR) rather than "whoever sent leg 1."
    case oneScanDeposit
    /// One-scan pairing — A's `OneScanConfirm.keyConfirmation`, A proving
    /// possession back to B, mirroring `.ack`'s role in the three-leg
    /// flow exactly: binds the hash of the PRIOR leg's SIGNED bytes
    /// (`OneScanConfirm.depositHash` = the SHA-256 hex digest of the
    /// `SignedEnvelope` JWS carrying B's `OneScanDeposit`), which
    /// transitively covers the whole prior transcript (B's deposit
    /// payload already embeds `qrPayloadHash`) the same way
    /// `ConnectAck.acceptHash` covers `ConnectAccept.requestHash`
    /// transitively — see `ConnectConfirmationTranscript.bindingHash`'s
    /// doc for why that needs no separate binding.
    case oneScanClaim
    /// One-scan pairing: the human-compared CheckCode both devices render
    /// after a deposit locks — NOT a possession proof gating a state
    /// transition the way every other leg is; a purely INFORMATIONAL
    /// rendering of the SAME `K_conf` this leg's four siblings already
    /// derive (see `OneScanCheckCode.compute`, `OneScanPairing.swift`).
    /// `bindingHash` is the QR's own `qrPayloadHash` — the identical value
    /// `.oneScanDeposit` already binds, never a second, independently
    /// invented hash — and the role slots follow the SAME rule as every
    /// other leg: initiator = the device that SHOWED the QR, responder =
    /// the device that SCANNED it. Computed by the scanner right after it
    /// mints its own identity, and by the shower only once a deposit has
    /// fully validated and locked — never before either side actually HOLDS
    /// both agreement keys the transcript names.
    ///
    /// COMPUTING IS NOT DISPLAYING. The scanner can compute this tag before
    /// the shower has locked anything, and it MUST NOT render the result
    /// until it has verified an `OneScanLockReceipt` naming its own deposit
    /// — see that type's doc for the adaptive grinding attack that ordering
    /// closes, and `.oneScanReceipt` below for the leg that carries the
    /// commitment.
    case checkCode
    /// One-scan pairing: the `OneScanDecline.keyConfirmation` tag — a
    /// human's "Not a match", made DURABLE and checkable by the other
    /// device instead of staying a local state change nobody else can see
    /// (`OneScanDecline`'s own doc has the attack this closes and, just as
    /// importantly, the one it does not).
    ///
    /// SAME `bindingHash` AS `.oneScanClaim` — the declined deposit's
    /// `depositBindingHash()`. That is deliberate: a decline is an answer
    /// to ONE specific locked deposit, and binding the same value the
    /// confirm binds is what makes "this decline is about the handshake
    /// you are holding" checkable rather than assumed. The role slots
    /// follow the universal rule: initiator = the device that SHOWED the
    /// QR, responder = the device that SCANNED it.
    ///
    /// SYMMETRIC, LIKE `.checkCode` AND UNLIKE EVERY OTHER LEG. Both roles
    /// may decline, and `ConnectKeyConfirmation.tag` over one transcript
    /// yields the IDENTICAL 32 bytes on both sides (`K_conf` depends on
    /// the ECDH and the session id, not on who is asking), so this tag
    /// does NOT identify which human said no. It is not asked to: the
    /// `SignedEnvelope` around the sealed decline is what authenticates
    /// the sender, and the receiving side verifies that signature against
    /// the SPECIFIC peer it locked before honoring anything. This tag's
    /// job is the same as everywhere else — proof the sender holds the
    /// agreement private key, and transcript binding — never sender
    /// identification.
    case oneScanDecline
    /// One-scan pairing: the `OneScanLockReceipt.keyConfirmation` tag — A's
    /// machine-to-machine "I have irrevocably locked THIS deposit," emitted
    /// the instant the single-claimer anchor is set and BEFORE either human
    /// is shown a CheckCode. `OneScanLockReceipt`'s own doc carries the
    /// adaptive grinding attack this closes and the ordering argument
    /// behind it.
    ///
    /// SAME `bindingHash` AS `.oneScanClaim` AND `.oneScanDecline` — the
    /// locked deposit's `depositBindingHash()`. All three answer the same
    /// question ("which deposit is this handshake about?") about the same
    /// one deposit, so binding a different value in any of them would make
    /// them uncheckable against each other.
    ///
    /// NOT SYMMETRIC, UNLIKE `.checkCode`/`.oneScanDecline`. Only the
    /// SHOWER ever emits this leg; the scanner only ever verifies it. The
    /// tag itself is still direction-agnostic (`K_conf` does not depend on
    /// who is asking) — what makes a receipt unforgeable by anyone who
    /// merely photographed the QR is the enclosing `SignedEnvelope`'s
    /// signature under A's signing key TOGETHER with this tag's dependence
    /// on A's agreement PRIVATE key. A QR photographer holds neither.
    ///
    /// `rdv-kc-oslockreceipt-v1` is 23 bytes — longer than every other
    /// label, so like `.oneScanDecline` it keeps BOTH belts (distinct
    /// content and a distinct length). That matters for the same reason it
    /// mattered there: this leg's transcript is otherwise byte-identical to
    /// `.oneScanClaim`'s and `.oneScanDecline`'s, and it gates a state
    /// transition — the scanner refuses to render a CheckCode without it.
    /// The label is the only thing standing between "I locked you,"
    /// "I confirm you" and "I refuse you".
    case oneScanReceipt

    /// The transcript's field-1 label. PINNED FOREVER, exactly like a
    /// JWS `typ` or a wire key name: changing either string changes every
    /// tag this package produces and silently breaks pairing between
    /// builds. Content is pairwise distinct across all five labels, which
    /// is the load-bearing property (a different label byte string can
    /// never HMAC-authenticate the same transcript as another). Length is
    /// ALSO pairwise distinct among the original four (13/15/16/17 bytes)
    /// — `.checkCode`'s `rdv-checkcode-v1` is 16 bytes too, the SAME
    /// length as `.accept`'s `rdv-kc-accept-v1`, so that particular pair
    /// loses the length-divergence belt (byte 3 of the `UInt32` prefix no
    /// longer differs between them) and relies on content alone, same as
    /// every other cross-leg pair always has. This is deliberate — the
    /// derivation this label implements was specified verbatim, is
    /// content-collision-free (HMAC over a genuinely different byte
    /// string), and `.checkCode` gates nothing (see this case's own doc):
    /// even a theoretical reflected tag could only ever mis-render a
    /// 6-digit number a human compares, never unlock a state transition.
    /// `IdentityTests`/`OneScanPairingTests` pin content-distinctness
    /// across all six and separately prove `.checkCode` cannot verify as
    /// `.accept` (or vice versa) despite the shared length.
    ///
    /// `.oneScanDecline`'s `rdv-kc-osdecline-v1` (19 bytes) is longer than
    /// every other label, so it keeps both belts — distinct content AND a
    /// distinct length — which matters more here than for `.checkCode`:
    /// unlike that leg, a decline DOES gate a state transition (the other
    /// device refuses to activate), and its transcript is otherwise
    /// byte-identical to `.oneScanClaim`'s. The label is the only thing
    /// separating a confirm's tag from a decline's, so it is the only
    /// thing standing between "they said yes" and "they said no."
    var label: String {
        switch self {
        case .accept: return "rdv-kc-accept-v1"
        case .ack: return "rdv-kc-ack-v1"
        case .oneScanDeposit: return "rdv-kc-osdep-v1"
        case .oneScanClaim: return "rdv-kc-osclaim-v1"
        case .checkCode: return "rdv-checkcode-v1"
        case .oneScanDecline: return "rdv-kc-osdecline-v1"
        case .oneScanReceipt: return "rdv-kc-oslockreceipt-v1"
        }
    }

    /// 0.7: which key a leg's tag is keyed from. The two legs that carry
    /// the X-Wing ciphertext — `.ack` of the connect handshake and
    /// `.oneScanClaim` (the one-scan confirm) — are keyed from the pair's
    /// `PairSecret` (`K_conf = HKDF(PairSecret, "dayward-v2",
    /// LP(["dayward/kc/v2", session_id]))`), so a verified tag also proves
    /// both sides derived the same X-Wing secret. Every other leg runs before
    /// any KEM ciphertext exists and stays keyed from the X25519 secret alone
    /// (`rdv-kc-v1`, unchanged from 0.6) — including `.accept`: in the
    /// three-leg flow the responder advertises its X-Wing key ON the accept,
    /// so the initiator encapsulates only after it.
    ///
    /// CONSEQUENCE (Spec/SECURITY.md §15.7): the initiator never receives a
    /// PairSecret-keyed tag back from the responder. The responder's `.ack`
    /// check is what proves the two derived the same secret; the
    /// initiator's assurance of that is the first envelope that opens.
    public var usesPairSecret: Bool {
        switch self {
        case .ack, .oneScanClaim: return true
        case .accept, .oneScanDeposit, .checkCode, .oneScanDecline, .oneScanReceipt: return false
        }
    }
}

// MARK: - Errors

/// Errors from `ConnectKeyConfirmation.tag`/`.verify` and the internal
/// `confirmationKey` seam.
///
/// VALUE-FREE BY CONVENTION, like every other error in this connect
/// surface (`PairIDError.invalidDID`'s doc states the rule): `pairId` is
/// a bearer capability, and no error here carries one or any other
/// caller-supplied value. Nothing about a failed confirmation needs to be
/// echoed back.
///
/// EXACTLY TWO CASES, and `malformedAgreementKey` is deliberately NOT
/// subdivided further: a caller's only correct response to either is to
/// treat the handshake as failed. See `tag`'s doc for the mapping.
public enum ConnectKeyConfirmationError: Error, Equatable, Sendable {
    /// `peerAgreementPublicKey` was not a constructible raw X25519 public
    /// key — in practice, not exactly 32 bytes.
    case malformedAgreementKey
    /// The ECDH produced no usable secret: either
    /// `sharedSecretFromKeyAgreement` itself threw (which is what
    /// CryptoKit does for every low-order point — see `tag`'s doc), or
    /// the resulting secret was all-zero. BOTH paths map here on purpose,
    /// so the two are indistinguishable to a caller.
    case degenerateAgreementKey
    /// The X25519-keyed `tag`/`verify` was called for a leg that is keyed
    /// from the `PairSecret` (`ConnectConfirmationLeg.usesPairSecret`).
    case legRequiresPairSecret
    /// The `PairSecret`-keyed `tag`/`verify` was called for a one-scan
    /// bootstrap leg, which is keyed from the X25519 secret alone.
    case legRequiresAgreementKeys
}

// MARK: - Transcript

/// The exact byte string a `rdv-kc-v1` tag is computed over.
///
/// THIS TYPE IS THE ONLY WAY TO BUILD A MAC INPUT. There is deliberately
/// no free-form `Data` overload on `ConnectKeyConfirmation.tag`/`.verify`:
/// an implementer cannot MAC the wrong fields, cannot omit one, and
/// cannot reorder them, because the only constructor takes all seven by
/// name and `encoded()` is the only serialization.
///
/// FILL THE ROLE SLOTS FROM LOCAL STATE, NEVER FROM THE WIRE. Restating
/// the file header because this is the single rule that makes the whole
/// construction work: `initiatorDID`/`initiatorAgreementPublicKey` are
/// the party that sent leg 1, and `responderDID`/
/// `responderAgreementPublicKey` are the party that sent leg 2 —
/// REGARDLESS of which of them is building this transcript. A device
/// filling its OWN role's slots must use its own persisted identity; a
/// device filling its PEER's role's slots must use what it PERSISTED for
/// that peer, not what the message in hand claims.
///
/// - Note: validation here is the same SHAPE validation the wire types
///   apply (`ConnectValidation`), and throws the same `ConnectError`
///   cases, so there is one vocabulary for "this field is malformed"
///   across the connect surface rather than a parallel one.
///   `ConnectKeyConfirmationError` is reserved for the two things that
///   can only go wrong at ECDH time.
public struct ConnectConfirmationTranscript: Sendable, Equatable {
    /// Field 1 — selects the domain-separating label.
    public let leg: ConnectConfirmationLeg
    /// Field 2 — the handshake session id, identical on all three legs.
    public let sessionId: String
    /// Field 3 — the PREVIOUS leg's JWS digest: `requestHash` for
    /// `.accept`, `acceptHash` for `.ack` (64 lowercase hex).
    ///
    /// LEG 3 BINDS `acceptHash` ONLY, NOT `requestHash`: `acceptHash` is a
    /// digest of the leg-2 JWS, whose payload contains `request_hash` *and*
    /// the leg-2 tag, so it TRANSITIVELY covers the entire prior
    /// transcript. This is exactly TLS `Finished`'s running-transcript
    /// structure.
    public let bindingHash: String
    /// Field 4 — the did:key of the party that sent LEG 1.
    public let initiatorDID: String
    /// Field 5 — raw 32-byte X25519 public key advertised on LEG 1.
    public let initiatorAgreementPublicKey: Data
    /// Field 6 — the did:key of the party that sent LEG 2. The single
    /// field direction 2 of the attack turns on.
    public let responderDID: String
    /// Field 7 — raw 32-byte X25519 public key advertised on LEG 2.
    public let responderAgreementPublicKey: Data

    /// - Throws: `ConnectError.invalidSessionId` /
    ///   `.invalidRequestHash` (for `.accept`) or `.invalidAcceptHash`
    ///   (for `.ack`) / `.invalidSigningDID` / `.invalidAgreementKey` /
    ///   `.nonCanonicalAgreementKey` — the same shape checks, and the
    ///   same error cases, the wire types themselves apply.
    ///
    ///   The `bindingHash` validator is chosen BY LEG rather than shared,
    ///   mirroring `ConnectValidation.validateRequestHash`/
    ///   `.validateAcceptHash`'s own deliberate duplication: the two
    ///   checks are byte-identical, but each field's error case stays
    ///   distinct and self-describing at the call site.
    public init(
        leg: ConnectConfirmationLeg,
        sessionId: String,
        bindingHash: String,
        initiatorDID: String,
        initiatorAgreementPublicKey: Data,
        responderDID: String,
        responderAgreementPublicKey: Data
    ) throws {
        try ConnectValidation.validateSessionId(sessionId)
        switch leg {
        case .accept: try ConnectValidation.validateRequestHash(bindingHash)
        case .ack: try ConnectValidation.validateAcceptHash(bindingHash)
        case .oneScanDeposit: try ConnectValidation.validateQrPayloadHash(bindingHash)
        case .oneScanClaim: try ConnectValidation.validateDepositHash(bindingHash)
        // .checkCode binds the SAME qr_payload_hash .oneScanDeposit does
        // (this leg's own doc) — never a second, independently invented
        // hash — so it takes the identical validator.
        case .checkCode: try ConnectValidation.validateQrPayloadHash(bindingHash)
        // .oneScanDecline answers ONE locked deposit and binds the SAME
        // deposit hash .oneScanClaim does — same validator, for the same
        // reason: a decline that bound anything else could not be checked
        // against the handshake the recipient is actually holding.
        case .oneScanDecline: try ConnectValidation.validateDepositHash(bindingHash)
        // .oneScanReceipt names the ONE deposit the shower locked, and
        // binds the SAME hash .oneScanClaim/.oneScanDecline do — same
        // validator, same reason: a receipt that bound anything else could
        // not be checked against the deposit the scanner actually sent.
        case .oneScanReceipt: try ConnectValidation.validateDepositHash(bindingHash)
        }
        try ConnectValidation.validateSigningDID(initiatorDID)
        try ConnectValidation.validateAgreementPublicKey(initiatorAgreementPublicKey)
        try ConnectValidation.validateSigningDID(responderDID)
        try ConnectValidation.validateAgreementPublicKey(responderAgreementPublicKey)
        self.leg = leg
        self.sessionId = sessionId
        self.bindingHash = bindingHash
        self.initiatorDID = initiatorDID
        self.initiatorAgreementPublicKey = initiatorAgreementPublicKey
        self.responderDID = responderDID
        self.responderAgreementPublicKey = responderAgreementPublicKey
    }

    /// The MAC input: `LP([label, sessionId, bindingHash, initiatorDID,
    /// initiatorAgreementPublicKey, responderDID,
    /// responderAgreementPublicKey])`.
    ///
    /// LENGTH-PREFIXED ON EVERY FIELD INCLUDING THE FIRST, with no
    /// separator byte anywhere — see the file header for why this is
    /// non-negotiable. `UInt32` big-endian prefixes make the encoding
    /// unambiguous for ANY seven byte strings, not merely for the
    /// DID-shaped and hex-shaped ones the validator admits today.
    ///
    /// Pinned byte-for-byte by the `confirmationTranscriptGoldenBytes…` tests.
    public func encoded() -> Data {
        ConnectKeyConfirmation.lengthPrefixed([
            Data(leg.label.utf8),
            Data(sessionId.utf8),
            Data(bindingHash.utf8),
            Data(initiatorDID.utf8),
            initiatorAgreementPublicKey,
            Data(responderDID.utf8),
            responderAgreementPublicKey
        ])
    }
}

// MARK: - Tag / verify

/// `rdv-kc-v1` — computes and checks the 32-byte key-confirmation tag
/// carried inside `ConnectAccept.keyConfirmation` and
/// `ConnectAck.keyConfirmation`. A pure namespace.
public enum ConnectKeyConfirmation {
    /// HMAC-SHA256 output length. `ConnectValidation.validateKeyConfirmation`
    /// pins the wire field to exactly this.
    public static let tagByteCount = 32

    /// HKDF salt. DISTINCT FROM `Envelope`'s `"rendezvous-v1"` — see the
    /// file header's key-separation argument. PINNED FOREVER.
    private static let hkdfSalt = Data("rendezvous-connect-confirm-v1".utf8)

    /// HKDF `info` = `LP(["rdv-kc-v1", sessionId])`. Length-prefixed, no
    /// separator: `validateSessionId` permits `|`, so a `"…-v1|<id>"`
    /// join would be genuinely ambiguous here, not merely ambiguous on
    /// principle.
    private static func hkdfInfo(sessionId: String) -> Data {
        lengthPrefixed([Data("rdv-kc-v1".utf8), Data(sessionId.utf8)])
    }

    /// `LP(fields)`. A deliberate COPY of `Envelope
    /// .additionalAuthenticatedData`'s encoding rather than a shared
    /// extraction — see the file header for why that function's
    /// authenticated input is left untouched.
    static func lengthPrefixed(_ fields: [Data]) -> Data {
        var out = Data()
        for field in fields {
            var length = UInt32(field.count).bigEndian
            withUnsafeBytes(of: &length) { out.append(contentsOf: $0) }
            out.append(field)
        }
        return out
    }

    /// Computes this side's tag over `transcript`.
    ///
    /// `peerAgreementPublicKey` is the OTHER party's advertised key —
    /// i.e. whichever of the transcript's two key slots is not this
    /// device's own. It is passed separately rather than inferred from
    /// the transcript because this function has no way to know which role
    /// its caller is playing, and guessing would be exactly the
    /// sender/receiver reasoning the role-slot rule forbids.
    ///
    /// - Throws:
    ///   * `ConnectKeyConfirmationError.malformedAgreementKey` if
    ///     `peerAgreementPublicKey` is not a constructible raw X25519
    ///     public key.
    ///   * `ConnectKeyConfirmationError.degenerateAgreementKey` if the
    ///     ECDH threw, or produced an all-zero secret.
    ///
    /// CANONICALITY IS DELIBERATELY NOT CHECKED HERE, only at the wire
    /// boundary (`ConnectValidation.validateAgreementPublicKey`, which
    /// every advertised key and every transcript slot passes through). Two
    /// reasons: (1) the honest reason a low-order point is refused here is
    /// that the ECDH FAILS, not that its encoding is odd — and two of the
    /// seven canonical low-order u-coordinates (`p`, `p+1`) are themselves
    /// non-canonical, so checking encoding first would report them as
    /// `malformedAgreementKey` and hide the real reason; (2) a
    /// non-canonical key can never reach this function in production,
    /// because the transcript slot it would have to occupy already rejected
    /// it.
    public static func tag(
        for transcript: ConnectConfirmationTranscript,
        myAgreementPrivateKey: Curve25519.KeyAgreement.PrivateKey,
        peerAgreementPublicKey: Data
    ) throws -> Data {
        guard !transcript.leg.usesPairSecret else { throw ConnectKeyConfirmationError.legRequiresPairSecret }
        let key = try confirmationKey(
            myAgreementPrivateKey: myAgreementPrivateKey,
            peerAgreementPublicKey: peerAgreementPublicKey,
            sessionId: transcript.sessionId
        )
        return Data(HMAC<SHA256>.authenticationCode(for: transcript.encoded(), using: key))
    }

    /// Checks `tag` against a freshly recomputed one.
    ///
    /// ALWAYS `HMAC.isValidAuthenticationCode`, NEVER `==` ON `Data`. This
    /// takes the `ContiguousBytes` overload, so a received `Data` tag is
    /// verified directly — there is no public initializer for a
    /// `HashedAuthenticationCode`, and reconstructing one is neither
    /// possible nor necessary. Measured: the `Data` overload returns
    /// `false` (it does not trap) for both a tampered 32-byte tag and a
    /// 31-byte one, so a wrong-length tag needs no separate guard here —
    /// `ConnectValidation.validateKeyConfirmation` rejects it at the wire
    /// boundary anyway.
    ///
    /// EVERY CALLER MUST TREAT `false` AND ANY THROW IDENTICALLY, as a
    /// failure. The `Bool`/`throws` split exists so a caller can LOG the
    /// difference between "wrong tag" and "unusable key", never so it can
    /// act differently on it.
    ///
    /// - Throws: exactly what `tag` throws, for exactly the same reasons.
    public static func verify(
        _ tag: Data,
        for transcript: ConnectConfirmationTranscript,
        myAgreementPrivateKey: Curve25519.KeyAgreement.PrivateKey,
        peerAgreementPublicKey: Data
    ) throws -> Bool {
        guard !transcript.leg.usesPairSecret else { throw ConnectKeyConfirmationError.legRequiresPairSecret }
        let key = try confirmationKey(
            myAgreementPrivateKey: myAgreementPrivateKey,
            peerAgreementPublicKey: peerAgreementPublicKey,
            sessionId: transcript.sessionId
        )
        return HMAC<SHA256>.isValidAuthenticationCode(
            tag, authenticating: transcript.encoded(), using: key
        )
    }

    // MARK: PairSecret-keyed legs (0.7)

    /// The v2 confirmation-key label.
    static let pairSecretInfoLabel = Data("dayward/kc/v2".utf8)

    /// The tag for a `PairSecret`-keyed leg (`.ack`, `.oneScanClaim`): `HMAC-SHA256(K_conf, transcript.encoded())` with
    /// `K_conf = HKDF-SHA256(PairSecret, salt "dayward-v2",
    /// info LP(["dayward/kc/v2", session_id]))`.
    ///
    /// - Throws: `.legRequiresAgreementKeys` for a bootstrap leg.
    public static func tag(for transcript: ConnectConfirmationTranscript, pairSecret: PairSecret) throws -> Data {
        guard transcript.leg.usesPairSecret else { throw ConnectKeyConfirmationError.legRequiresAgreementKeys }
        let key = confirmationKey(pairSecret: pairSecret, sessionId: transcript.sessionId)
        return Data(HMAC<SHA256>.authenticationCode(for: transcript.encoded(), using: key))
    }

    /// Constant-time verification of a `PairSecret`-keyed tag. `false` for a
    /// wrong tag — including one made under a different `PairSecret`, which
    /// is what a swapped or garbled KEM ciphertext produces.
    public static func verify(
        _ tag: Data, for transcript: ConnectConfirmationTranscript, pairSecret: PairSecret
    ) throws -> Bool {
        guard transcript.leg.usesPairSecret else { throw ConnectKeyConfirmationError.legRequiresAgreementKeys }
        let key = confirmationKey(pairSecret: pairSecret, sessionId: transcript.sessionId)
        return HMAC<SHA256>.isValidAuthenticationCode(tag, authenticating: transcript.encoded(), using: key)
    }

    /// `K_conf` from a `PairSecret`. `internal` for vectors and KATs.
    static func confirmationKey(pairSecret: PairSecret, sessionId: String) -> SymmetricKey {
        pairSecret.subkey(info: lengthPrefixed([pairSecretInfoLabel, Data(sessionId.utf8)]))
    }

    /// THE PRODUCTION DERIVATION: X25519 → degenerate-point guard → HKDF.
    ///
    /// The guard runs INSIDE `withUnsafeBytes` so the raw secret is never
    /// copied out of CryptoKit's own storage on the production path — the
    /// only place it is ever materialized as `Data` is the internal
    /// `confirmationKey(rawSharedSecret:sessionId:)` seam below, which
    /// exists solely so tests can reach the guard at all.
    ///
    /// MEASURED: all seven canonical low-order u-coordinates (`0`, `1`,
    /// both order-8 points, `p−1`, `p`, `p+1`) CONSTRUCT successfully as a
    /// `Curve25519.KeyAgreement.PublicKey` but throw
    /// `underlyingCoreCryptoError(-7)` at `sharedSecretFromKeyAgreement`.
    /// THE ALL-ZERO BRANCH IS THEREFORE UNREACHABLE ON APPLE PLATFORMS
    /// TODAY. It is kept because that CryptoKit behaviour is UNDOCUMENTED,
    /// and a swift-crypto/BoringSSL build of the same source deliberately
    /// does NOT reject the contributory check. Note the testing trap this
    /// creates, spelled out in `IdentityTests.lowOrderPeerKeyFailsClosed`:
    /// a test that feeds a low-order point passes via CryptoKit's throw and
    /// NEVER EXERCISES THE GUARD.
    private static func confirmationKey(
        myAgreementPrivateKey: Curve25519.KeyAgreement.PrivateKey,
        peerAgreementPublicKey: Data,
        sessionId: String
    ) throws -> SymmetricKey {
        let peerPublicKey: Curve25519.KeyAgreement.PublicKey
        do {
            peerPublicKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: peerAgreementPublicKey)
        } catch {
            throw ConnectKeyConfirmationError.malformedAgreementKey
        }
        let secret: SharedSecret
        do {
            secret = try myAgreementPrivateKey.sharedSecretFromKeyAgreement(with: peerPublicKey)
        } catch {
            throw ConnectKeyConfirmationError.degenerateAgreementKey
        }
        let allZero = secret.withUnsafeBytes { buffer -> Bool in
            var accumulator: UInt8 = 0
            for byte in buffer { accumulator |= byte }
            return accumulator == 0
        }
        guard !allZero else {
            throw ConnectKeyConfirmationError.degenerateAgreementKey
        }
        return secret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: hkdfSalt,
            sharedInfo: hkdfInfo(sessionId: sessionId),
            outputByteCount: 32
        )
    }

    /// INTERNAL TEST SEAM — the same derivation, from an
    /// already-materialized raw secret, so the all-zero guard is reachable
    /// from a test at all. There is no other way to reach it on Apple
    /// platforms: `sharedSecretFromKeyAgreement` throws first for every
    /// input that could produce a zero secret.
    ///
    /// THIS IS EXACT, NOT AN APPROXIMATION OF THE PRODUCTION PATH.
    /// Measured: `SharedSecret.hkdfDerivedSymmetricKey(
    /// using:salt:sharedInfo:outputByteCount:)` and
    /// `HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data:
    /// rawSecret), salt:info:outputByteCount:)` produce BYTE-IDENTICAL keys
    /// for the same salt/info — CryptoKit's `sharedInfo` is HKDF's `info`,
    /// with no additional framing.
    /// `IdentityTests.confirmationKeyMatchesSharedSecretDerivation` pins
    /// that equivalence, so a test written against this seam is a test of
    /// production behaviour.
    ///
    /// - Throws: `ConnectKeyConfirmationError.degenerateAgreementKey` if
    ///   `rawSharedSecret` is empty or all-zero. An empty input is folded
    ///   into the same case rather than given its own: an empty secret is
    ///   as degenerate as a zero one, and this seam is not a wire
    ///   boundary.
    static func confirmationKey(rawSharedSecret: Data, sessionId: String) throws -> SymmetricKey {
        var accumulator: UInt8 = 0
        for byte in rawSharedSecret { accumulator |= byte }
        guard !rawSharedSecret.isEmpty, accumulator != 0 else {
            throw ConnectKeyConfirmationError.degenerateAgreementKey
        }
        return HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: rawSharedSecret),
            salt: hkdfSalt,
            info: hkdfInfo(sessionId: sessionId),
            outputByteCount: 32
        )
    }
}
