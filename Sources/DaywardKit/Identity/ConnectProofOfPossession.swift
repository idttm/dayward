// ConnectProofOfPossession.swift
// DaywardKit
//
// Proof-of-Possession wrapper around ConnectRequest/ConnectAccept, and the
// deterministic pairId derivation both peers use once PoP has succeeded.
//
// THE PROBLEM: a bare `ConnectRequest`/`ConnectAccept` is an UNSIGNED key
// advertisement (see their own docs in `Identity/Envelope.swift` —
// "there is no signature over a `ConnectRequest`/`ConnectAccept` binding
// it to `signingDID`"). Anyone relaying it — an active MITM sitting on
// an unauthenticated transport — could swap in a different `signingDID`
// or `agreementPublicKey` before it reaches the recipient, mixing and
// matching identities the two peers never actually agreed to. Neither
// side has any way to tell "this signing key and this agreement key
// really do belong to the same party" from the bare message alone.
//
// THE FIX: `SignedConnectRequest`/`SignedConnectAccept` wrap the inner
// message in a JWS, by the SAME signing key the inner message advertises
// (`sign` self-binds this at construction — a message can never exist
// claiming a `signingDID` it wasn't actually signed by). `verifyAndExtract()`
// re-derives the verifying key FROM the message's OWN advertised
// `signingDID` (never from a caller-supplied key — there is no
// caller-supplied key to use yet, since this is FIRST CONTACT) and
// checks the signature against that. This is Proof of Possession: a
// successful verify proves whoever produced this message controls the
// private key for the DID it advertises. It does NOT (and cannot) prove
// the agreement key inside the same message belongs to the same party by
// any means OTHER than "the whole payload, including the agreement key
// bytes, was covered by one signature from the advertised signing key" —
// but that coverage is exactly what closes the mix-and-match attack: an
// attacker cannot swap the agreement key without invalidating the
// signature.
//
// ============================================================
// PURPOSE SEPARATION + TRANSCRIPT BINDING
// ============================================================
//
// THE ATTACK. If `ConnectRequest` and `ConnectAccept` had IDENTICAL signed
// field shapes and one SHARED JWS purpose, with the handshake's session id
// and DIRECTION only in the UNSIGNED URL path (`/connect/<sessionId>` /
// `/connect-accept/<sessionId>`), then ANY valid request or accept JWS
// could be placed under `/connect-accept/<a-different-pending-session>`.
// Purpose and shape checks would pass, verification would succeed, and the
// WRONG pending identity could be activated — a request replayed as an
// accept with NO re-signing.
//
// TWO INDEPENDENT DEFENCES, BOTH NEEDED:
//
//  1. PURPOSE SPLIT (`JWSPurpose.connectRequest` / `.connectAccept`,
//     `JWS.swift`): `SignedConnectRequest`/`SignedConnectAccept` sign under
//     DISTINCT, pinned purposes, so a request JWS can never verify as an
//     accept (or vice versa) — closes the ROLE-CONFUSION half. Alone, this
//     does NOT close the vulnerability: two DIFFERENT ConnectRequests (or
//     two different ConnectAccepts) would have no signed link to the
//     specific session/handshake they belong to, so an accept genuinely
//     produced for session A could still be replayed under session B's path
//     and verify — same purpose, same shape, different (unsigned) path.
//     Hence half 2:
//
//  2. TRANSCRIPT BINDING (`ConnectRequest.sessionId` /
//     `ConnectAccept.sessionId`/`.requestHash`, `Envelope.swift`): the
//     handshake session id is INSIDE the signed payload of BOTH messages,
//     and `ConnectAccept` additionally carries `requestHash` —
//     `SignedConnectRequest.requestHash` (below) of the EXACT request it
//     answers. The application layer is responsible for (a)
//     checking the signed `sessionId` equals the unsigned path segment it
//     arrived under, REJECTING any mismatch, and (b) persisting the request
//     hash THIS device actually sent alongside its pending row, so a later
//     accept's `requestHash` can be checked against what was ACTUALLY sent,
//     not just what the path claims. This package validates SHAPE ONLY for
//     both fields
//     (`ConnectValidation.validateSessionId`/`.validateRequestHash`) — the
//     cross-message agreement checks are, necessarily, an application-layer
//     job, since this package has no concept of "the pending row this
//     session id names."
//
// RESIDUAL RISK (honest — PoP is not bootstrap trust): PoP proves the
// sender of THIS message controls the DID it advertises. It does NOT prove
// that DID belongs to the human the recipient actually intends to pair
// with. A full-identity swap by an active MITM who intercepts the FIRST
// contact entirely — presenting its OWN, self-consistent, PoP-valid
// `SignedConnectRequest` as if it were Alice's — is not defeated by
// anything in this file. The answer to THAT threat is an out-of-band anchor
// (human fingerprint comparison, or a QR code exchange) — an OPTIONAL step
// outside this package's scope, since it requires a human-facing UI this
// protocol layer doesn't own. PoP kills mix-and-match on an
// already-observed handshake message; it does not, by itself, replace
// bootstrap trust for a transport with an active attacker positioned before
// first contact.
//
// ============================================================
// THE THIRD LEG
// ============================================================
//
// `ConnectRequest`'s doc names a DOUBLE gate: no other Dayward message type
// may be sent or accepted for a pair until BOTH sides of that gate have
// closed. With only two legs, B would be live the MOMENT it produced its
// accept, before A confirmed anything, and could never tell whether A
// finished.
//
// So there is a THIRD signed message, `ConnectAck` (`Envelope.swift`) /
// `SignedConnectAck` (this file) — A's completion acknowledgement of B's
// accept, under its OWN pinned JWS purpose (`JWSPurpose.connectAck`),
// binding the transcript (session id, A's own DID, and
// `SignedConnectAccept.acceptHash` of the SPECIFIC accept it answers) the
// same way `ConnectAccept.requestHash` binds the request/accept pair. The
// application's state machine enforces the gate: from the moment B produces
// its accept until a verified `ConnectAck`, B refuses all traffic on the
// pair. This package contributes PoP, purpose separation and transcript
// binding at the message-shape level; it has no concept of stored pairs.

import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

/// Errors from `SignedConnectRequest`/`SignedConnectAccept`.
public enum SignedConnectError: Error, Equatable, Sendable {
    /// `sign` was asked to sign a `ConnectRequest`/`ConnectAccept` whose
    /// own `signingDID` does NOT equal `signingKey`'s own `did:key` —
    /// self-binding at sign time, mirroring `MandateSigner.sign`: fails
    /// fast here rather than producing a JWS that could never pass
    /// `verifyAndExtract`'s PoP check anyway (a message can never exist
    /// claiming a `signingDID` it wasn't actually signed by).
    case signerNotAdvertisedDID
    /// `sign` was asked to sign a `ConnectAccept`/`ConnectAck` whose
    /// `pqSigningPublicKey` is not the ML-DSA-65 half of the signing key,
    /// or a `ConnectRequest` whose `initiatorPQSigningKeyCommitment` does
    /// not commit to it — the post-quantum twin of `signerNotAdvertisedDID`.
    case signerNotAdvertisedPQKey
    /// `SignedConnectAck.verifyAndExtract(initiatorPQSigningKeyCommitment:)`:
    /// the ML-DSA-65 key the ack carries does not hash to the commitment the
    /// responder pinned from the initiator's `ConnectRequest`. Checked
    /// BEFORE the signature, and a refusal: a key that was not committed to
    /// on leg 1 is never pinned, however well it signs.
    case pqSigningKeyCommitmentMismatch
    /// A decoded `jws` string wasn't exactly 3 non-empty, base64url-only,
    /// dot-separated segments — the RFC 7515 compact-serialization SHAPE,
    /// mirroring `SignedEnvelope.init`'s identical
    /// `SignedEnvelopeError.invalidJWSShape` check (`Envelope.swift`). See
    /// `ConnectJWSShapeValidation`'s doc for exactly where this is (and,
    /// deliberately, is not) enforced.
    case invalidJWSShape
    /// The JWS's payload segment decoded as base64url but was not a
    /// decodable message of the expected type — a `DecodingError`, raised
    /// by `verifyAndExtract`'s unauthenticated payload peek BEFORE any
    /// signature check runs.
    ///
    /// WHY THIS CASE EXISTS AT ALL, RATHER THAN LETTING THE RAW
    /// `DecodingError` PROPAGATE. `key_confirmation` is REQUIRED in
    /// `ConnectAccept`/`ConnectAck`, so the most likely producer of this
    /// error is A PEER RUNNING AN OLDER BUILD
    /// (`DecodingError.keyNotFound`). A caller that maps every throw out of
    /// `verifyAndExtract` to "this link was forged" would report that peer
    /// as a FORGER. This case lets it say "this link couldn't be read — it
    /// may come from a different version" instead.
    ///
    /// VALUE-FREE ON PURPOSE, like every other error in this surface: a
    /// `DecodingError`'s `codingPath`/`debugDescription` quote the
    /// offending payload's own field names and context, and this package
    /// does not put attacker-supplied or capability-bearing content into
    /// its errors. The underlying error is deliberately dropped, not
    /// wrapped.
    ///
    /// NOT the only "unreadable payload" signal: a payload that decodes
    /// structurally but fails a field's shape check still surfaces the
    /// specific `ConnectError` (e.g. `.invalidAgreementKey`), which is
    /// equally "couldn't be read" rather than "forged" and which a caller
    /// should treat the same way. Only `DecodingError` (and
    /// `DaywardWireDecodingError.notUTF8`, the same "cannot be read"
    /// verdict) is remapped here, because its raw type carries no useful,
    /// safely-displayable information.
    case malformedPayload
}

/// The 3-segment base64url shape check that
/// `SignedEnvelope.validateJWSShape` applies, for the three signed connect
/// types. Shared by all three types' `init(from:)` below so the rule is
/// written once.
///
/// ENFORCED ON DECODE, DELIBERATELY NOT ON `init(jws:)` — an asymmetry
/// with `SignedEnvelope`, whose `init(jws:)` DOES throw
/// `.invalidJWSShape` directly (`Envelope.swift`). That asymmetry is
/// intentional here, not an oversight:
///   1. DECODE IS THE THREAT-RELEVANT BOUNDARY: an ATTACKER-CONTROLLED
///     payload (a tapped connect link's fragment) arrives through
///     `init(from:)`. Direct `init(jws:)` construction is used by this
///     package's own trusted code (`sign`, whose input is `JWS.sign`'s
///     well-shaped output) or by a test building an adversarial fixture on
///     purpose.
///   2. SOURCE COMPATIBILITY: a throwing `init(jws:)` would break every
///     caller for no security gain; `verifyAndExtract` refuses a malformed
///     string anyway.
fileprivate enum ConnectJWSShapeValidation {
    /// Mirrors `SignedEnvelope.validateJWSShape`'s pattern
    /// `^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$` exactly, reusing
    /// the SAME character-class test (`Base64URL.isURLSafeBase64Character`,
    /// `JWS.swift`) rather than a third copy of one `switch`.
    static func validate(_ jws: String) throws {
        let parts = jws.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3, parts.allSatisfy({ !$0.isEmpty && $0.allSatisfy(Base64URL.isURLSafeBase64Character) }) else {
            throw SignedConnectError.invalidJWSShape
        }
    }
}

/// The shared body of all three types' `decodePayloadUnauthenticated` — the
/// base64url peek at the JWS payload segment, plus the ONE rule this helper
/// exists to state exactly once: a `DecodingError` becomes
/// `SignedConnectError.malformedPayload`, everything else propagates
/// untouched. Same shape, and the same reason, as
/// `ConnectJWSShapeValidation` directly above: three near-identical copies
/// of a `catch` clause whose whole point is that all three behave
/// IDENTICALLY would be three places for them to stop doing so.
/// `fileprivate`, not owned by any one of the three types.
///
/// See `SignedConnectError.malformedPayload`'s doc for why the
/// distinction matters (a peer on an older build must not be reported as
/// a forger) and why the underlying error is dropped rather than wrapped.
fileprivate enum ConnectPayloadDecoding {
    static func decode<T: Decodable>(_ type: T.Type, fromCompact compact: String) throws -> T {
        let parts = compact.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3 else { throw JWSError.wrongPartCount(parts.count) }
        guard let payloadData = Base64URL.decode(String(parts[1])) else { throw JWSError.malformedBase64 }
        do {
            // §6.1 rule 16, applied at THE seam all three connect legs share. A
            // `ConnectRequest` naming `session_id` twice verifies its
            // signature, produces one `request_hash`, and then binds two
            // different transcripts on two different implementations. A
            // `DaywardWireDecodingError.duplicateKey` is deliberately NOT
            // folded into `.malformedPayload` — that case exists to say "a peer
            // on an older build", and a duplicate key is not something any
            // build of any conformant writer produces.
            return try DaywardWireCoding.decode(type, from: payloadData)
        } catch is DecodingError {
            throw SignedConnectError.malformedPayload
        } catch DaywardWireDecodingError.notUTF8 {
            throw SignedConnectError.malformedPayload
        }
    }
}

/// A `ConnectRequest`, signed under `JWSPurpose.connectRequest` by the SAME
/// key it advertises — Proof of Possession. See the file doc for the
/// mix-and-match attack this closes, purpose separation and transcript
/// binding, and the residual risk.
///
/// WIRE CONTRACT: `jws` (the RFC 7515 compact string from
/// `JWS.sign(purpose: .connectRequest)`) — same shape as `SignedEnvelope`.
public struct SignedConnectRequest: Codable, Sendable, Equatable {
    public let jws: String

    /// Deliberately UNCHECKED — see `ConnectJWSShapeValidation`'s doc for
    /// why the shape check is on `init(from:)` below, not here.
    public init(jws: String) {
        self.jws = jws
    }

    private enum CodingKeys: String, CodingKey {
        case jws
    }

    /// Custom decode — mirrors `SignedEnvelope.init(from:)`'s pattern
    /// structurally, but validates directly rather than routing through
    /// `init(jws:)` (which stays non-throwing — see
    /// `ConnectJWSShapeValidation`'s doc for why).
    ///
    /// - Throws: `SignedConnectError.invalidJWSShape` if the decoded
    ///   `jws` isn't a well-shaped RFC 7515 compact serialization.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let jws = try container.decode(String.self, forKey: .jws)
        try ConnectJWSShapeValidation.validate(jws)
        self.jws = jws
    }

    /// The lowercase hex SHA-256 digest of the EXACT UTF-8 bytes of `jws` —
    /// this compact JWS string, as-is, never re-encoded or re-derived.
    /// `ConnectAccept.requestHash` carries this value to bind an accept to
    /// the SPECIFIC request it answers (see `ConnectAccept`'s doc and this
    /// file's header): the application layer computes this from the request
    /// it is ABOUT to send (persisting it alongside the pending row) or
    /// from the request it just received-and-verified (echoing it back in
    /// the accept it produces) — never recomputed from a re-serialized
    /// `ConnectRequest` value, since JSON re-encoding is not guaranteed
    /// byte-identical to what was actually transmitted and signed over.
    public var requestHash: String {
        let digest = SHA256.hash(data: Data(jws.utf8))
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    /// Signs `request`'s canonical `DaywardWireCoding` bytes under
    /// `JWSPurpose.connectRequest`, after confirming `signingKey`'s own
    /// `did:key` equals `request.signingDID` (self-binding — see
    /// `SignedConnectError.signerNotAdvertisedDID`'s doc).
    ///
    /// 0.7: signs with the Ed25519 half of `signingKey` ONLY
    /// (`JWSPurpose.connectRequest` is the one classical purpose — see
    /// `JWSPurpose.isComposite`), after also confirming the request's
    /// `initiatorPQSigningKeyCommitment` commits to `signingKey`'s ML-DSA-65
    /// half, so the key that arrives on leg 3 can be the signer's own.
    public static func sign(
        _ request: ConnectRequest, with signingKey: CompositeSigningKey
    ) throws -> SignedConnectRequest {
        guard signingKey.did == request.signingDID else {
            throw SignedConnectError.signerNotAdvertisedDID
        }
        guard PQSigningKeyCommitment.matches(
            signingKey.publicKey.mlDSA65PublicKeyData, commitment: request.initiatorPQSigningKeyCommitment
        ) else {
            throw SignedConnectError.signerNotAdvertisedPQKey
        }
        let payload = try DaywardWireCoding.encoder().encode(request)
        return SignedConnectRequest(
            jws: try JWS.signClassical(payload: payload, with: signingKey.ed25519, purpose: .connectRequest)
        )
    }

    /// Verifies Proof of Possession and returns the inner `ConnectRequest`.
    ///
    /// PoP's chicken-and-egg: the verifying key comes from the message's
    /// OWN `signingDID` field, so that field must be read before a key
    /// can even be selected for a real signature check. This reads it via
    /// an UNAUTHENTICATED decode of just the payload segment first (see
    /// `decodePayloadUnauthenticated`'s doc), derives the verifying key
    /// from the claimed `signingDID`, then runs `JWS.verify` — the actual
    /// cryptographic check — over the SAME compact `jws` string. The
    /// unauthenticated peek is only ever returned to the caller AFTER
    /// `JWS.verify` independently succeeds; if it fails, the peeked
    /// value is discarded and never observed outside this function.
    ///
    /// - Throws: whatever the unauthenticated decode throws
    ///   (`JWSError.wrongPartCount`/`.malformedBase64`;
    ///   `SignedConnectError.malformedPayload` — see that case's doc; or a
    ///   `ConnectError` if a field of an otherwise-decodable payload fails
    ///   its shape check); `DIDKeyError` if the claimed `signingDID`
    ///   somehow isn't a well-formed `did:key` (in practice unreachable —
    ///   `ConnectRequest.init(from:)` already validates this during the
    ///   peek decode above); `JWSError` (most commonly `.invalidHeader` for
    ///   a wrong-purpose token, or `.signatureVerificationFailed` for a
    ///   tampered payload or a message whose ADVERTISED `signingDID`
    ///   doesn't match who ACTUALLY signed it) if the real signature check
    ///   fails.
    public func verifyAndExtract() throws -> ConnectRequest {
        // PURPOSE BEFORE DECODE. `JWS.verify` below checks the header too, but
        // only after the payload has been decoded into this type; a substituted
        // payload of another purpose would then be reported as a shape problem.
        // See `JWS.requirePurposeHeader`'s doc.
        try JWS.requirePurposeHeader(jws, purpose: .connectRequest)
        let claimedRequest = try SignedConnectRequest.decodePayloadUnauthenticated(fromCompact: jws)
        // 0.7: leg 1 is CLASSICAL — the verifying key is the DID's Ed25519
        // key alone (`JWSPurpose.connectRequest`). The ML-DSA-65 key is only
        // committed to here; it is checked against that commitment, and its
        // composite signature verified, on leg 3.
        let signingKey = try DIDKey.decode(claimedRequest.signingDID)
        // The actual cryptographic check: re-verifies the ENTIRE JWS (header,
        // payload, signature) from scratch against the self-advertised key AND
        // `JWSPurpose.connectRequest` (an accept-purpose JWS is rejected here
        // at the header check, before signature verification is even attempted
        // — see this file's header). `claimedRequest` above was only ever used
        // to learn WHICH key to check against; this call is what proves
        // possession.
        _ = try JWS.verifyClassical(jws, with: signingKey, purpose: .connectRequest)
        return claimedRequest
    }

    /// Decodes ONLY the payload segment of `compact` — UNAUTHENTICATED,
    /// no signature check performed here — purely to break PoP's
    /// chicken-and-egg (see `verifyAndExtract`'s doc). Uses the exact
    /// same `Base64URL.decode` the real `JWS.verify` call uses on the
    /// same compact string, so the bytes this reads and the bytes
    /// `JWS.verify` later authenticates are guaranteed identical — there
    /// is no way for the "claimed" value read here to diverge from what
    /// the signature actually covers.
    private static func decodePayloadUnauthenticated(fromCompact compact: String) throws -> ConnectRequest {
        try ConnectPayloadDecoding.decode(ConnectRequest.self, fromCompact: compact)
    }
}

/// A `ConnectAccept`, signed under `JWSPurpose.connectAccept` by the SAME
/// key it advertises — the second half of the double gate's PoP wrapper.
/// Mirrors `SignedConnectRequest` structurally (a distinct type, not a type
/// alias, for the same reason `ConnectAccept` itself is distinct from
/// `ConnectRequest` — see that type's doc), but signs under a DIFFERENT,
/// distinct purpose — see this file's header — so a `SignedConnectRequest`
/// JWS can never verify here, or vice versa.
///
/// WIRE CONTRACT: `jws` — same shape as `SignedConnectRequest`.
public struct SignedConnectAccept: Codable, Sendable, Equatable {
    public let jws: String

    /// Deliberately UNCHECKED — see `SignedConnectRequest.init(jws:)`'s
    /// doc (mirrored here exactly) and `ConnectJWSShapeValidation`'s doc.
    public init(jws: String) {
        self.jws = jws
    }

    private enum CodingKeys: String, CodingKey {
        case jws
    }

    /// Mirrors `SignedConnectRequest.init(from:)` exactly; see that
    /// initializer's doc.
    ///
    /// - Throws: `SignedConnectError.invalidJWSShape` if the decoded
    ///   `jws` isn't a well-shaped RFC 7515 compact serialization.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let jws = try container.decode(String.self, forKey: .jws)
        try ConnectJWSShapeValidation.validate(jws)
        self.jws = jws
    }

    /// The lowercase hex SHA-256 digest of the EXACT UTF-8 bytes of `jws` —
    /// this compact JWS string, as-is, never re-encoded or re-derived.
    /// Mirrors `SignedConnectRequest.requestHash` exactly (same
    /// computation, same "exact transmitted bytes, never a
    /// re-serialization" rule — see that property's doc for the full
    /// rationale). `ConnectAck.acceptHash` carries this value to bind an
    /// ack to the SPECIFIC accept it answers: the application layer
    /// computes this from the accept it is ABOUT to send (persisting it
    /// alongside the awaiting-ack row) or from the accept it just
    /// received-and-verified (echoing it back in the ack it produces).
    public var acceptHash: String {
        let digest = SHA256.hash(data: Data(jws.utf8))
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    /// Signs `accept`'s canonical `DaywardWireCoding` bytes under
    /// `JWSPurpose.connectAccept`, after confirming `signingKey`'s own
    /// `did:key` equals `accept.signingDID` (self-binding).
    public static func sign(
        _ accept: ConnectAccept, with signingKey: CompositeSigningKey
    ) throws -> SignedConnectAccept {
        guard signingKey.did == accept.signingDID else {
            throw SignedConnectError.signerNotAdvertisedDID
        }
        guard signingKey.publicKey.mlDSA65PublicKeyData == accept.pqSigningPublicKey else {
            throw SignedConnectError.signerNotAdvertisedPQKey
        }
        let payload = try DaywardWireCoding.encoder().encode(accept)
        return SignedConnectAccept(jws: try JWS.sign(payload: payload, with: signingKey, purpose: .connectAccept))
    }

    /// Verifies Proof of Possession and returns the inner `ConnectAccept` —
    /// see `SignedConnectRequest.verifyAndExtract`'s doc for the full
    /// chicken-and-egg rationale, identical here. Verifies under
    /// `JWSPurpose.connectAccept` — a request-purpose JWS is rejected at
    /// the header check (see this file's header).
    public func verifyAndExtract() throws -> ConnectAccept {
        // PURPOSE BEFORE DECODE. `JWS.verify` below checks the header too, but
        // only after the payload has been decoded into this type; a substituted
        // payload of another purpose would then be reported as a shape problem.
        // See `JWS.requirePurposeHeader`'s doc.
        try JWS.requirePurposeHeader(jws, purpose: .connectAccept)
        let claimedAccept = try SignedConnectAccept.decodePayloadUnauthenticated(fromCompact: jws)
        let signingKey = try CompositeVerifyingKey(
            did: claimedAccept.signingDID, mlDSA65PublicKey: claimedAccept.pqSigningPublicKey
        )
        _ = try JWS.verify(jws, with: signingKey, purpose: .connectAccept)
        return claimedAccept
    }

    private static func decodePayloadUnauthenticated(fromCompact compact: String) throws -> ConnectAccept {
        try ConnectPayloadDecoding.decode(ConnectAccept.self, fromCompact: compact)
    }
}

/// A `ConnectAck`, signed under `JWSPurpose.connectAck` by the SAME key it
/// advertises — the THIRD leg's PoP wrapper (`ConnectAck`'s own doc,
/// `Envelope.swift`). Mirrors `SignedConnectRequest`/`SignedConnectAccept`
/// structurally — same self-binding-at-sign-time, same chicken-and-egg
/// unauthenticated-peek-then-verify shape in `verifyAndExtract` — but signs
/// under its OWN, third, distinct purpose, so a `SignedConnectAck` can
/// never verify as a request or an accept, or vice versa (all six pairwise
/// directions among the three message kinds are closed the same way — see
/// `JWSPurpose`'s doc).
///
/// WIRE CONTRACT: `jws` — same shape as `SignedConnectRequest`/
/// `SignedConnectAccept`.
public struct SignedConnectAck: Codable, Sendable, Equatable {
    public let jws: String

    /// Deliberately UNCHECKED — see `SignedConnectRequest.init(jws:)`'s
    /// doc (mirrored here exactly) and `ConnectJWSShapeValidation`'s doc.
    public init(jws: String) {
        self.jws = jws
    }

    private enum CodingKeys: String, CodingKey {
        case jws
    }

    /// Mirrors `SignedConnectRequest.init(from:)` exactly; see that
    /// initializer's doc.
    ///
    /// - Throws: `SignedConnectError.invalidJWSShape` if the decoded
    ///   `jws` isn't a well-shaped RFC 7515 compact serialization.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let jws = try container.decode(String.self, forKey: .jws)
        try ConnectJWSShapeValidation.validate(jws)
        self.jws = jws
    }

    /// Signs `ack`'s canonical `DaywardWireCoding` bytes under
    /// `JWSPurpose.connectAck`, after confirming `signingKey`'s own
    /// `did:key` equals `ack.signingDID` (self-binding — mirrors
    /// `SignedConnectRequest.sign`/`SignedConnectAccept.sign`).
    public static func sign(
        _ ack: ConnectAck, with signingKey: CompositeSigningKey
    ) throws -> SignedConnectAck {
        guard signingKey.did == ack.signingDID else {
            throw SignedConnectError.signerNotAdvertisedDID
        }
        guard signingKey.publicKey.mlDSA65PublicKeyData == ack.pqSigningPublicKey else {
            throw SignedConnectError.signerNotAdvertisedPQKey
        }
        let payload = try DaywardWireCoding.encoder().encode(ack)
        return SignedConnectAck(jws: try JWS.sign(payload: payload, with: signingKey, purpose: .connectAck))
    }

    /// Verifies Proof of Possession and returns the inner `ConnectAck` —
    /// see `SignedConnectRequest.verifyAndExtract`'s doc for the full
    /// chicken-and-egg rationale, identical here. Verifies under
    /// `JWSPurpose.connectAck` — a request- or accept-purpose JWS is
    /// rejected at the header check.
    ///
    /// `initiatorPQSigningKeyCommitment` is the commitment the responder
    /// PINNED from the initiator's verified `ConnectRequest`
    /// (`ConnectRequest.initiatorPQSigningKeyCommitment`). The ML-DSA-65 key
    /// the ack carries must hash to it (else
    /// `SignedConnectError.pqSigningKeyCommitmentMismatch`, before any
    /// signature work); the composite signature is then verified under that
    /// key plus the DID's Ed25519 key. On success the responder pins
    /// `ConnectAck.pqSigningPublicKey` for every later signature.
    public func verifyAndExtract(initiatorPQSigningKeyCommitment: Data) throws -> ConnectAck {
        // PURPOSE BEFORE DECODE. `JWS.verify` below checks the header too, but
        // only after the payload has been decoded into this type; a substituted
        // payload of another purpose would then be reported as a shape problem.
        // See `JWS.requirePurposeHeader`'s doc.
        try JWS.requirePurposeHeader(jws, purpose: .connectAck)
        let claimedAck = try SignedConnectAck.decodePayloadUnauthenticated(fromCompact: jws)
        guard PQSigningKeyCommitment.matches(
            claimedAck.pqSigningPublicKey, commitment: initiatorPQSigningKeyCommitment
        ) else {
            throw SignedConnectError.pqSigningKeyCommitmentMismatch
        }
        let signingKey = try CompositeVerifyingKey(
            did: claimedAck.signingDID, mlDSA65PublicKey: claimedAck.pqSigningPublicKey
        )
        _ = try JWS.verify(jws, with: signingKey, purpose: .connectAck)
        return claimedAck
    }

    private static func decodePayloadUnauthenticated(fromCompact compact: String) throws -> ConnectAck {
        try ConnectPayloadDecoding.decode(ConnectAck.self, fromCompact: compact)
    }
}

// MARK: - PairID derivation

/// Deterministically derives a stable, symmetric `pairId` string from two
/// `did:key` identities. BOTH peers MUST derive `pairId` this way — not
/// invent their own — for `Envelope.seal`/`open`'s `pairId` argument (the
/// HKDF `sharedInfo`, see `Envelope`'s doc) and `SealedEnvelope.pairId` to
/// agree once a connect handshake completes.
public enum PairID {
    /// `lowercase(hex(SHA256(sorted[0] + "|" + sorted[1])))`, where
    /// `sorted` is `[didA, didB].sorted()` — plain `String` (lexicographic
    /// Unicode-scalar) comparison.
    ///
    /// SYMMETRIC BY CONSTRUCTION: sorting the two DIDs before hashing
    /// means `derive(a, b) == derive(b, a)` regardless of which peer
    /// calls it or in which argument order — both sides of a pair
    /// compute the IDENTICAL string independently, with no negotiation
    /// step and no dependency on who initiated the connect handshake.
    ///
    /// WIRE-COMPATIBLE, not a wire type itself: the result is a plain
    /// `String`, exactly the shape `SealedEnvelope.pairId`/
    /// `MessageDedupeKey.pairId`/`ConsentGrant.pairId` already expect.
    /// This is a RECOMMENDED derivation for callers that want a
    /// deterministic `pairId` with no coordination step, not a new
    /// validated type — any non-empty, control-character-free `String`
    /// remains a legal `pairId` to every type in this package that
    /// carries one; nothing enforces that a `pairId` was actually
    /// produced by this function.
    public static func derive(_ didA: String, _ didB: String) -> String {
        let sorted = [didA, didB].sorted()
        let joined = Data("\(sorted[0])|\(sorted[1])".utf8)
        let digest = SHA256.hash(data: joined)
        return digest.map { String(format: "%02x", $0) }.joined()
    }
}

/// Errors from `PairID.deriveChecked`.
public enum PairIDError: Error, Equatable, Sendable {
    /// One (or both) of the two arguments did not decode as a
    /// well-formed `did:key` (`DIDKey.decode`). Value-free: the offending
    /// string is never echoed back into the error.
    case invalidDID
}

extension PairID {
    /// A VALIDATING sibling of `derive` — confirms BOTH arguments decode as
    /// well-formed `did:key` strings (`DIDKey.decode`) BEFORE hashing, then
    /// delegates to `derive` for the actual — UNCHANGED — computation.
    ///
    /// WHY: `derive`'s `SHA256("\(sorted[0])|\(sorted[1])")` construction
    /// means `derive("a|b", "c")` and `derive("a", "b|c")` collide — the
    /// same pair of joined bytes, hashed identically, from two semantically
    /// DIFFERENT input pairs. Safe for every real `did:key` (base58btc's
    /// alphabet — `Base58.alphabet`'s doc — excludes `|` entirely, so no
    /// genuine did can ever contain the separator `derive` joins with),
    /// unsafe as a public API surface: nothing stops a caller from handing
    /// `derive` two arbitrary, non-`did:key` strings.
    ///
    /// WHY A NEW FUNCTION, NOT A CHANGE TO `derive` ITSELF:
    ///   1. `derive`'s OUTPUT for `did:key` inputs is PINNED FOREVER:
    ///     `pairId` is a wire-visible value, and
    ///     `Spec/vectors/pair_id.json` and `PairIDTests.goldenVector` pin
    ///     it byte-for-byte.
    ///   2. `derive`'s SIGNATURE is non-throwing; making it throw would
    ///     break every existing caller, and callers that pass genuine
    ///     `did:key` strings are already safe.
    /// `deriveChecked` is purely ADDITIVE: it REJECTS exactly the inputs
    /// that could ever produce the collision. Prefer it in new code.
    ///
    /// - Throws: `PairIDError.invalidDID` if either argument does not
    ///   decode as a well-formed `did:key`. This alone is sufficient to
    ///   close the ambiguity: `DIDKey.decode` requires the base58btc
    ///   payload to decode to EXACTLY the `ed25519-pub` multicodec
    ///   prefix plus a 32-byte key, and base58btc's alphabet contains no
    ///   `|` character at all — so two strings that BOTH pass this check
    ///   can never contain the separator `derive` joins them with, and
    ///   the ambiguity `derive("a|b","c") == derive("a","b|c")` requires
    ///   an UNVALIDATED `"a|b"`/`"b|c"` argument to exist in the first
    ///   place.
    public static func deriveChecked(_ didA: String, _ didB: String) throws -> String {
        guard (try? DIDKey.decode(didA)) != nil else {
            throw PairIDError.invalidDID
        }
        guard (try? DIDKey.decode(didB)) != nil else {
            throw PairIDError.invalidDID
        }
        return derive(didA, didB)
    }
}
