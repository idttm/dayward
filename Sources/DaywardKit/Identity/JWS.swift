// JWS.swift
// DaywardKit
//
// JWS compact serialization (RFC 7515) restricted to the two algorithms this
// package speaks since 0.7: the COMPOSITE `DW-MLDSA65-Ed25519-v1` (envelopes,
// mandates and the two connect PQ carriers) and plain RFC 8037 `EdDSA` (the
// three connect LINKS — `JWSPurpose.connectRequest`/`.connectAccept`/
// `.connectAck` — and nothing else). Every signature DaywardKit produces or
// checks — `SignedEnvelope`, `MandateSigner`, `SignedConnectRequest`/
// `Accept`/`Ack`, `ConnectAcceptCarrier`/`ConnectAckCarrier` — goes through
// this file.
//
// COMPOSITE SIGNATURE (Spec/PROTOCOL.md §5.1). With `SI` the RFC 7515 §5.1
// signing input `ASCII(base64url(header) ‖ '.' ‖ base64url(payload))` and
// `L = "dayward-composite-v1"`:
//
//     M'        = LP([L, ed25519_pk, mldsa65_pk, SI])
//     signature = MLDSA65.sign(M', ctx = L) ‖ Ed25519.sign(M')   (3309 + 64 bytes)
//
// The ML-DSA half uses FIPS 204's context string (`ctx = L`), so the
// domain label is bound by the ML-DSA algorithm itself as well as by M'.
// Verification requires BOTH halves to verify over the same M'. Binding both
// public keys into M' means neither half can be re-signed under a
// substituted key of the other kind (a "key-substitution / stripping"
// attack): an ML-DSA key swapped in by a forger invalidates the Ed25519 half
// and vice versa.
//
// THIS IS DAYWARD'S OWN CONSTRUCTION, NOT THE IETF ONE. It has the general
// shape of draft-ietf-jose-pq-composite-sigs (`mldsa_sig ‖ trad_sig`, one
// shared message representative), but its M', its label and its context are
// Dayward's, and it is NOT byte-compatible with the draft — hence the
// Dayward-specific `alg` value `DW-MLDSA65-Ed25519-v1` rather than any
// registered name.
//
// NO DOWNGRADE. Each purpose's algorithm is fixed by its pinned header: a
// composite purpose refuses an `EdDSA` header (and an Ed25519-only or
// ML-DSA-only signature, by length), and the classical purpose refuses a
// composite one. A header Dayward 0.6 signed under (`"alg":"EdDSA"` with a
// 0.6 `typ`) is recognised first and refused as `JWSError.legacyProtocol`.
//
// WIRE CONTRACT (DOMAIN SEPARATION): every signed object in this package
// signs under a `JWSPurpose`-specific protected header, PINNED FOREVER
// per purpose — see `JWSPurpose.headerJSON`. This closes a union-payload
// attack that one shared `{"alg":"EdDSA"}` header would permit: if every
// verifier in the package checked for the SAME literal header bytes, a
// signer could construct one JSON payload that decodes successfully as
// BOTH a `SealedEnvelope` and a `Mandate` (Swift's `Decodable` ignores
// unrecognized extra keys — see `DaywardWireCoding`'s "lenient decode"
// posture), sign it ONCE, and have the resulting JWS accepted by both
// `SignedEnvelope.verifyAndExtract` and `MandateSigner.verify`.
// Purpose-specific headers make that impossible: a JWS signed for
// `.mandate` fails `.envelope`'s header check (and vice versa) before
// signature verification is even reached.
//
// No spaces, no extra members, no key reordering in any header — a
// package that only ever speaks one algorithm per purpose has no
// legitimate reason to accept a header with any other shape, so every
// header below is a hardcoded literal, not a JSON object comparison.
//
// RFC 8037 KAT EXEMPTION: the RFC 8037 Appendix A.4 known-answer test
// pins a bare `{"alg":"EdDSA"}` header byte-for-byte (it's a
// published vector — this package cannot re-sign it under a
// domain-separated header and still call it "the RFC's own bytes"). That
// KAT runs through the `internal` `signRaw`/`verifyRaw` entry points via
// `@testable import`, never through the purpose-based public API — see
// their doc.

import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

/// Errors from `JWS.verify`/`JWS.sign`.
public enum JWSError: Error, Equatable, Sendable {
    /// Didn't split into exactly 3 `.`-separated parts. Value = actual count.
    case wrongPartCount(Int)
    /// A part contained a `=` padding character. RFC 7515 §2 requires
    /// base64url WITHOUT padding on the wire; rejected outright rather
    /// than tolerated, so a peer can't smuggle a non-canonical encoding
    /// past verification.
    case unexpectedPadding
    /// A part wasn't valid base64url at all, once padding is ruled out.
    case malformedBase64
    /// The decoded header wasn't byte-identical to the expected pinned
    /// header — a different `alg`/`typ`, a DIFFERENT PURPOSE's header
    /// (domain separation), extra/reordered members, added whitespace, or
    /// the bare `{"alg":"EdDSA"}` fed to a purpose-based `verify`.
    case invalidHeader
    /// The decoded signature wasn't exactly 3373 bytes (ML-DSA-65's 3309 +
    /// Ed25519's 64 — `PostQuantumSizes.compositeSignature`). An
    /// Ed25519-only (64) or ML-DSA-only (3309) signature lands here. Value =
    /// actual length.
    case invalidSignatureLength(Int)
    /// One or both halves of the composite signature didn't verify against
    /// the recomputed message representative — tampered header/payload,
    /// tampered signature, or a wrong Ed25519 OR ML-DSA-65 public key.
    case signatureVerificationFailed
    /// The protected header is byte-for-byte one of the five headers
    /// Dayward 0.6 (wire 0.1) signed under (`JWSPurpose.legacyHeaders`).
    /// Checked BEFORE the purpose/header check, so an app can tell the user
    /// "the other phone must update" instead of "this was forged". It is
    /// still a refusal: nothing from a 0.6 peer is ever accepted.
    case legacyProtocol
    /// A composite entry point was called for a classical purpose (the
    /// three connect links), or the classical entry point for a composite
    /// purpose — a caller bug, never a wire condition.
    case algorithmNotAllowedForPurpose
}

/// Which signed object family a JWS is over (see the file doc for the
/// union-payload attack this closes). Every `DaywardKit` type that produces
/// or consumes a JWS picks exactly one purpose and never another:
/// `SignedEnvelope` → `.envelope`, `MandateSigner` → `.mandate`,
/// `SignedConnectRequest` → `.connectRequest`, `SignedConnectAccept` →
/// `.connectAccept`.
///
/// REQUEST/ACCEPT SPLIT: under one shared connect purpose a genuine,
/// validly-signed `SignedConnectRequest` JWS could be replayed as a
/// `SignedConnectAccept`, or vice versa. `.connectRequest`/`.connectAccept`
/// refuse that at the header check, before signature verification, the same
/// way `.envelope`/`.mandate` do for those two families. See
/// `ConnectProofOfPossession.swift`'s file doc for the full attack and for
/// TRANSCRIPT BINDING (`session_id`/`request_hash`), which closes the
/// SAME-PURPOSE half (an accept for one pending session replayed under a
/// DIFFERENT session's path).
///
/// THIRD LEG (the connect-handshake acknowledgement): `.connectAck` —
/// `SignedConnectAck` (`ConnectProofOfPossession.swift`). The double gate
/// (`Envelope.swift`'s `ConnectRequest` doc: "no other Dayward message type
/// may be sent or accepted for a pair until BOTH sides of that gate have
/// closed") names THREE messages, not two: B's accept closes ONE side; A's
/// acknowledgement of that accept closes the OTHER. `.connectAck` gets its
/// OWN distinct purpose for the exact same reason
/// `.connectRequest`/`.connectAccept` do — a `ConnectAck` JWS must never
/// verify as a request or an accept, or vice versa, even though nothing
/// about `Decodable`'s lenient-extra-keys behavior would otherwise stop it.
public enum JWSPurpose: Sendable, Equatable {
    case envelope
    case mandate
    case connectRequest
    case connectAccept
    case connectAck
    /// Leg 2's PQ carrier (`ConnectAcceptCarrier`, `ConnectPQCarrier.swift`):
    /// the responder's ML-DSA-65 and X-Wing keys, composite-signed, posted
    /// to the relay.
    case connectAcceptCarrier
    /// Leg 3's PQ carrier (`ConnectAckCarrier`): the initiator's ML-DSA-65
    /// key and the X-Wing ciphertext, composite-signed, posted to the relay.
    case connectAckCarrier

    /// The exact pinned protected-header BYTES for this purpose —
    /// `.sortedKeys` JSON (`alg` before `typ`), no spaces — PINNED
    /// FOREVER once shipped, one per case. A literal byte string, not
    /// built through `JSONEncoder`: a JSON encoder's key-ordering/spacing
    /// is an implementation detail that could drift across Foundation
    /// versions, and every one of these signed-over values must never
    /// drift.
    var headerJSON: Data {
        switch self {
        case .envelope: return Data(#"{"alg":"DW-MLDSA65-Ed25519-v1","typ":"rdv-env+jws"}"#.utf8)
        case .mandate: return Data(#"{"alg":"DW-MLDSA65-Ed25519-v1","typ":"rdv-mnd+jws"}"#.utf8)
        // The three classical headers (see `isComposite`) — the connect
        // LINKS. Each `typ` differs from 0.6's (`rdv-connect-req+jws` etc.)
        // so a 0.6 link is told apart (`JWSError.legacyProtocol`) rather than
        // half-parsed.
        case .connectRequest: return Data(#"{"alg":"EdDSA","typ":"rdv-connect-req-v2+jws"}"#.utf8)
        case .connectAccept: return Data(#"{"alg":"EdDSA","typ":"rdv-connect-acc-v2+jws"}"#.utf8)
        case .connectAck: return Data(#"{"alg":"EdDSA","typ":"rdv-connect-ack-v2+jws"}"#.utf8)
        case .connectAcceptCarrier:
            return Data(#"{"alg":"DW-MLDSA65-Ed25519-v1","typ":"rdv-connect-acc-pq+jws"}"#.utf8)
        case .connectAckCarrier:
            return Data(#"{"alg":"DW-MLDSA65-Ed25519-v1","typ":"rdv-connect-ack-pq+jws"}"#.utf8)
        }
    }

    /// `false` for exactly the three connect LINKS (`.connectRequest`,
    /// `.connectAccept`, `.connectAck`), which are signed with Ed25519 ALONE
    /// (RFC 8037 `EdDSA`) so each link stays under 1.5 KB (an ML-DSA-65 key
    /// plus signature would add ~7 KB before base64). Their post-quantum
    /// material rides the two composite-signed PQ carriers
    /// (`.connectAcceptCarrier`, `.connectAckCarrier`), each bound to its
    /// link by SHA-256. Every other purpose is composite. A purpose's
    /// algorithm is fixed by its pinned header, so a classical signature can
    /// never stand in for a composite one.
    public var isComposite: Bool {
        switch self {
        case .connectRequest, .connectAccept, .connectAck: return false
        case .envelope, .mandate, .connectAcceptCarrier, .connectAckCarrier: return true
        }
    }

    /// The five exact protected headers Dayward 0.6 (wire 0.1) signed
    /// under. Recognised BEFORE the purpose check so a peer on the old
    /// version is reported as `JWSError.legacyProtocol` ("the other phone
    /// must update"), never as a forgery. Still a refusal.
    static let legacyHeaders: Set<Data> = [
        Data(#"{"alg":"EdDSA","typ":"rdv-env+jws"}"#.utf8),
        Data(#"{"alg":"EdDSA","typ":"rdv-mnd+jws"}"#.utf8),
        Data(#"{"alg":"EdDSA","typ":"rdv-connect-req+jws"}"#.utf8),
        Data(#"{"alg":"EdDSA","typ":"rdv-connect-acc+jws"}"#.utf8),
        Data(#"{"alg":"EdDSA","typ":"rdv-connect-ack+jws"}"#.utf8)
    ]
}

/// RFC 7515 JWS compact serialization, narrowed to the composite
/// `DW-MLDSA65-Ed25519-v1` and, for the three connect links only, RFC 8037
/// `EdDSA`. A pure namespace — no stored state, no instances.
public enum JWS {
    /// The bare, non-domain-separated header (`{"alg":"EdDSA"}`, no `typ`
    /// member). Present ONLY as the exact expected header for the RFC 8037
    /// Appendix A.4 known-answer test in `IdentityTests` — see
    /// `signRaw`/`verifyRaw`'s doc. `internal`, not `public`: no
    /// signing/verification path in this package uses it.
    static let rfc8037BareHeaderJSON = Data(#"{"alg":"EdDSA"}"#.utf8)

    /// The `alg` every composite pinned header carries. Dayward's OWN
    /// identifier for Dayward's own construction (see the file doc) — it is
    /// deliberately not an IETF/IANA name, because the construction is not
    /// byte-compatible with draft-ietf-jose-pq-composite-sigs.
    public static let compositeAlgorithm = "DW-MLDSA65-Ed25519-v1"

    /// The domain-separation label that opens every composite message
    /// representative M' (see the file doc).
    static let compositeLabel = Data("dayward-composite-v1".utf8)

    /// Signs `payload` under `purpose`'s pinned header with BOTH halves of
    /// `key`, returning the 3-part compact JWS string `base64url(header) +
    /// "." + base64url(payload) + "." + base64url(mldsa65_sig ‖
    /// ed25519_sig)`. See the file doc for M'.
    ///
    /// NOT byte-reproducible: both CryptoKit's Ed25519 and its ML-DSA-65
    /// `signature(for:)` are HEDGED (they mix fresh entropy into the
    /// signature), so signing the same payload twice yields two different,
    /// both individually valid, signatures. RANDOMNESS EXEMPTION: these two
    /// hedged draws are among the sanctioned ambient-entropy uses listed in
    /// `PairIdentity.init()`'s doc. Verification has no randomness, so the
    /// vectors for this file are verify-only.
    public static func sign(
        payload: Data, with key: CompositeSigningKey, purpose: JWSPurpose
    ) throws -> String {
        guard purpose.isComposite else { throw JWSError.algorithmNotAllowedForPurpose }
        return try signComposite(payload: payload, with: key, headerJSON: purpose.headerJSON)
    }

    /// Verifies a compact JWS string was produced for `purpose` by BOTH
    /// halves of `key` — ANY other header, including a DIFFERENT purpose's
    /// pinned header, a 0.6 `"alg":"EdDSA"` header or the bare
    /// `{"alg":"EdDSA"}`, is rejected as `.invalidHeader` before signature
    /// verification is even attempted. This is the domain-separation and
    /// anti-downgrade enforcement point — see the file doc.
    ///
    /// Checks run in order, each a hard stop: part count, no padding
    /// present, header decodes to exactly `purpose`'s pinned bytes,
    /// payload/signature decode as base64url, signature is exactly
    /// 3309 + 64 bytes (so an Ed25519-only or ML-DSA-only signature is
    /// `.invalidSignatureLength`), then BOTH halves verify over M'
    /// (`.signatureVerificationFailed` if either does not). The signing
    /// input is rebuilt from the COMPACT STRING'S OWN header/payload
    /// segments (not by re-encoding the decoded bytes), so verification
    /// checks exactly what was transmitted.
    ///
    /// - Throws: `JWSError` — see each case's doc.
    public static func verify(
        _ compact: String, with key: CompositeVerifyingKey, purpose: JWSPurpose
    ) throws -> Data {
        guard purpose.isComposite else { throw JWSError.algorithmNotAllowedForPurpose }
        return try verifyComposite(compact, with: key, headerJSON: purpose.headerJSON)
    }

    /// M' = LP(["dayward-composite-v1", ed25519_pk, mldsa65_pk, SI]).
    static func compositeMessage(signingInput: Data, key: CompositeVerifyingKey) -> Data {
        ConnectKeyConfirmation.lengthPrefixed([
            compositeLabel,
            key.ed25519.rawRepresentation,
            key.mlDSA65.rawRepresentation,
            signingInput
        ])
    }

    /// Composite sign over an ARBITRARY protected-header byte string.
    /// `internal`: production code goes through `sign(payload:with:purpose:)`;
    /// the vector generator uses this to build wrong-header fixtures.
    static func signComposite(
        payload: Data, with key: CompositeSigningKey, headerJSON: Data
    ) throws -> String {
        let headerB64 = Base64URL.encode(headerJSON)
        let payloadB64 = Base64URL.encode(payload)
        let signingInput = Data("\(headerB64).\(payloadB64)".utf8)
        let message = compositeMessage(signingInput: signingInput, key: key.publicKey)
        var signature = try key.mlDSA65.signature(for: message, context: compositeLabel)
        signature.append(try key.ed25519.signature(for: message))
        return "\(headerB64).\(payloadB64).\(Base64URL.encode(signature))"
    }

    /// Composite verify against an ARBITRARY expected header byte string —
    /// same rationale as `signComposite`.
    static func verifyComposite(
        _ compact: String, with key: CompositeVerifyingKey, headerJSON: Data
    ) throws -> Data {
        let (headerPart, payloadPart, payloadData, signatureData) = try decodeParts(compact, headerJSON: headerJSON)
        guard signatureData.count == PostQuantumSizes.compositeSignature else {
            throw JWSError.invalidSignatureLength(signatureData.count)
        }
        let signingInput = Data("\(headerPart).\(payloadPart)".utf8)
        let message = compositeMessage(signingInput: signingInput, key: key)
        let mlDSASignature = signatureData.prefix(PostQuantumSizes.mlDSA65Signature)
        let ed25519Signature = signatureData.suffix(PostQuantumSizes.ed25519Signature)
        // Both halves are always evaluated; the result is their AND.
        let mlDSAValid = key.mlDSA65.isValidSignature(mlDSASignature, for: message, context: compositeLabel)
        let ed25519Valid = key.ed25519.isValidSignature(ed25519Signature, for: message)
        guard mlDSAValid && ed25519Valid else {
            throw JWSError.signatureVerificationFailed
        }
        return payloadData
    }

    /// The shared structural steps: part count, padding, header bytes,
    /// base64url of payload and signature.
    private static func decodeParts(
        _ compact: String, headerJSON: Data
    ) throws -> (header: String, payload: String, payloadData: Data, signature: Data) {
        let parts = compact.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3 else { throw JWSError.wrongPartCount(parts.count) }
        let headerPart = String(parts[0])
        let payloadPart = String(parts[1])
        let signaturePart = String(parts[2])

        guard !headerPart.contains("="), !payloadPart.contains("="), !signaturePart.contains("=") else {
            throw JWSError.unexpectedPadding
        }

        guard let headerData = Base64URL.decode(headerPart) else { throw JWSError.malformedBase64 }
        guard !JWSPurpose.legacyHeaders.contains(headerData) else { throw JWSError.legacyProtocol }
        guard headerData == headerJSON else { throw JWSError.invalidHeader }

        guard let payloadData = Base64URL.decode(payloadPart) else { throw JWSError.malformedBase64 }
        guard let signatureData = Base64URL.decode(signaturePart) else { throw JWSError.malformedBase64 }
        return (headerPart, payloadPart, payloadData, signatureData)
    }

    /// Checks ONLY that `compact`'s protected header is byte-for-byte
    /// `purpose`'s pinned header — no key, no signature check, no payload
    /// decode.
    ///
    /// WHY THIS EXISTS. Proof-of-possession is inherently
    /// decode-before-verify: the verifying key is `signingDID`, which is
    /// INSIDE the payload, so `SignedConnect*.verifyAndExtract` must decode
    /// the payload to learn which key to check against. That is structural
    /// and cannot be reordered away.
    ///
    /// What CAN be reordered is the PURPOSE check. If it ran only inside
    /// `JWS.verify`, after the payload had been decoded into the target
    /// type, a genuine `ConnectRequest` JWS relabelled as a
    /// `SignedConnectAccept` would fail first at decode, on the missing
    /// `keyConfirmation`, and surface as "malformed payload" — the case a
    /// peer running an older build produces. A cross-purpose substitution
    /// is not a version mismatch.
    ///
    /// Checking the header FIRST keeps the distinction: a wrong-purpose JWS
    /// is rejected as a forgery before its payload is ever decoded into one
    /// of our types, and a right-purpose JWS that fails to decode is
    /// genuinely a shape problem. It also means an attacker-shaped payload
    /// is not fed to a `Decodable` initializer until the message has
    /// at least claimed to be the kind of message we asked for.
    ///
    /// - Throws: `JWSError.wrongPartCount`/`.unexpectedPadding`/
    ///   `.malformedBase64` for a structurally broken compact string, or
    ///   `.invalidHeader` when the header is not `purpose`'s pinned bytes.
    public static func requirePurposeHeader(_ compact: String, purpose: JWSPurpose) throws {
        let parts = compact.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3 else { throw JWSError.wrongPartCount(parts.count) }
        let headerPart = String(parts[0])
        guard !headerPart.contains("=") else { throw JWSError.unexpectedPadding }
        guard let headerData = Base64URL.decode(headerPart) else { throw JWSError.malformedBase64 }
        guard !JWSPurpose.legacyHeaders.contains(headerData) else { throw JWSError.legacyProtocol }
        guard headerData == purpose.headerJSON else { throw JWSError.invalidHeader }
    }

    /// The CLASSICAL entry point — Ed25519 alone, RFC 8037 `EdDSA` over the
    /// RFC 7515 signing input, under a purpose's pinned header. Only the
    /// three connect links may use it (`JWSPurpose.isComposite`); every other
    /// purpose throws `.algorithmNotAllowedForPurpose`. `internal`: the only
    /// callers are the three `SignedConnect*` link types.
    ///
    /// Reproducibility differs by platform: CryptoKit's Ed25519 is hedged, but
    /// swift-crypto's on Linux is deterministic (RFC 8032), so the same payload
    /// yields the same link there. Nothing may rely on two links differing; the
    /// random session id inside every connect payload is what makes them unique.
    static func signClassical(
        payload: Data, with key: Curve25519.Signing.PrivateKey, purpose: JWSPurpose
    ) throws -> String {
        guard !purpose.isComposite else { throw JWSError.algorithmNotAllowedForPurpose }
        return try signRaw(payload: payload, with: key, headerJSON: purpose.headerJSON)
    }

    /// Verify half of `signClassical`: same structural checks as `verify`
    /// (part count, padding, 0.6 header → `.legacyProtocol`, pinned header),
    /// then a 64-byte Ed25519 signature over the signing input.
    static func verifyClassical(
        _ compact: String, with key: Curve25519.Signing.PublicKey, purpose: JWSPurpose
    ) throws -> Data {
        guard !purpose.isComposite else { throw JWSError.algorithmNotAllowedForPurpose }
        return try verifyRaw(compact, with: key, headerJSON: purpose.headerJSON)
    }

    /// Low-level ED25519-ONLY sign over an ARBITRARY protected-header byte
    /// string — bypasses `JWSPurpose` and the composite construction
    /// entirely. `internal`, not `public`: this
    /// exists ONLY so `IdentityTests`' RFC 8037 Appendix A.4 known-answer
    /// test (which must reproduce the RFC's own bare `{"alg":"EdDSA"}`
    /// header byte-for-byte — a purpose-tagged header would never match
    /// the RFC's published bytes) can still run, via `@testable import`.
    /// The only production caller is `signClassical`, which pins the header
    /// to a connect link's; everything else goes through
    /// `sign(payload:with:purpose:)`.
    static func signRaw(
        payload: Data, with privateKey: Curve25519.Signing.PrivateKey, headerJSON: Data
    ) throws -> String {
        let headerB64 = Base64URL.encode(headerJSON)
        let payloadB64 = Base64URL.encode(payload)
        let signingInput = Data("\(headerB64).\(payloadB64)".utf8)
        let signature = try privateKey.signature(for: signingInput)
        let signatureB64 = Base64URL.encode(signature)
        return "\(headerB64).\(payloadB64).\(signatureB64)"
    }

    /// Low-level verify against an ARBITRARY expected header byte string
    /// — same test-only rationale as `signRaw`; see its doc.
    static func verifyRaw(
        _ compact: String, with publicKey: Curve25519.Signing.PublicKey, headerJSON: Data
    ) throws -> Data {
        let (headerPart, payloadPart, payloadData, signatureData) = try decodeParts(compact, headerJSON: headerJSON)
        guard signatureData.count == 64 else { throw JWSError.invalidSignatureLength(signatureData.count) }

        let signingInput = Data("\(headerPart).\(payloadPart)".utf8)
        guard publicKey.isValidSignature(signatureData, for: signingInput) else {
            throw JWSError.signatureVerificationFailed
        }
        return payloadData
    }
}

/// base64url (RFC 4648 §5) WITHOUT padding — Foundation's `Data` base64
/// API only speaks standard (`+`/`/`, padded) base64, so this
/// translates. `internal`: an encoding detail of `JWS`.
enum Base64URL {
    /// `true` for exactly the RFC 4648 §5 base64url alphabet: `A`-`Z`,
    /// `a`-`z`, `0`-`9`, `-`, `_` — no padding (`=`), no standard-
    /// alphabet `+`/`/`. Shared by every "is this string SHAPED like a
    /// compact JWS" check in this package
    /// (`SignedEnvelope.validateJWSShape`, and `SignedConnectRequest`/`SignedConnectAccept`/
    /// `SignedConnectAck`'s identical checks in
    /// `ConnectProofOfPossession.swift`) so the alphabet is defined in
    /// exactly ONE place rather than several near-identical copies of
    /// the same `switch`. `internal`, not `private`: those checks live
    /// in sibling files within this same `Identity/` directory/module,
    /// not inside this type.
    static func isURLSafeBase64Character(_ character: Character) -> Bool {
        // `asciiValue`, not `Character` ranges: those compare by canonical
        // ordering and also match e.g. "a" + U+030D or U+212A KELVIN SIGN.
        guard let byte = character.asciiValue else { return false }
        switch byte {
        case UInt8(ascii: "A")...UInt8(ascii: "Z"),
             UInt8(ascii: "a")...UInt8(ascii: "z"),
             UInt8(ascii: "0")...UInt8(ascii: "9"),
             UInt8(ascii: "-"), UInt8(ascii: "_"):
            return true
        default:
            return false
        }
    }

    static func encode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .trimmingCharacters(in: CharacterSet(charactersIn: "="))
    }

    /// `nil` if `string` isn't valid base64url once re-padded — this
    /// includes a string that is otherwise-valid STANDARD base64:
    /// `+`/`/` are rejected outright before any translation, so a
    /// non-canonical input using the standard alphabet instead of the
    /// url-safe one can't sneak through by accident (translating `-`→`+`
    /// and `_`→`/` below would otherwise make a literal `+`/`/` in the
    /// input indistinguishable from one produced by that translation).
    ///
    /// CANONICAL ONLY, and this is a SECURITY property, not tidiness.
    /// `Data(base64Encoded:)` ignores non-canonical trailing bits: for a
    /// 64-byte Ed25519 signature the final of the segment's 86 characters
    /// carries only 2 significant bits, so SIXTEEN distinct spellings
    /// decode to identical bytes. The signature segment is not part of the
    /// signing input (`verifyRaw` rebuilds that from header ‖ payload), so
    /// a relay could rewrite that one character and leave every signature,
    /// every AEAD tag and every key-confirmation tag verifying on both
    /// sides — while changing the compact STRING, and therefore changing
    /// every digest taken over it.
    /// `OneScanFirstContactMessage.depositBindingHash()` is such a digest
    /// (and so are `ConnectRequest`'s `request_hash` and `ConnectAck`'s
    /// `accept_hash`). Forking it between the two devices builds precisely
    /// the durable one-sided pair `SECURITY.md` §15.4c exists to prevent:
    /// the shower locks and activates on `H'`, the scanner can never
    /// recognise a receipt or a confirm naming anything but its own `H`,
    /// and NOTHING fails a cryptographic check anywhere.
    ///
    /// The check is the MUST of `PROTOCOL.md` §5.4: re-encode the decoded
    /// bytes and require the result to be the input, character for
    /// character.
    /// Everything this package EMITS goes through `encode` above, whose output is canonical by
    /// construction, so no honest sender, in any port, produces a string
    /// this rejects.
    ///
    /// This ALSO makes an already-padded input `nil` (`encode` strips
    /// `=`, so a padded string can never equal the re-encoding), which is
    /// what §5.4's first MUST asks for. `JWS.verifyRaw`/
    /// `requirePurposeHeader` still test for `"="` themselves first, so
    /// they keep reporting `.unexpectedPadding` rather than the blunter
    /// `.malformedBase64`; that ordering is worth preserving, because the
    /// two say different things to somebody debugging a port.
    static func decode(_ string: String) -> Data? {
        guard !string.contains("+"), !string.contains("/") else { return nil }
        var base64 = string
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = base64.count % 4
        if remainder > 0 {
            base64 += String(repeating: "=", count: 4 - remainder)
        }
        guard let data = Data(base64Encoded: base64) else { return nil }
        guard encode(data) == string else { return nil }
        return data
    }
}
