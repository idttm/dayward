// JWS.swift
// DaywardKit
//
// JWS compact serialization (RFC 7515) restricted to the single algorithm
// this package ever uses: EdDSA over Ed25519 (RFC 8037). Every signature
// DaywardKit produces or checks — `SignedEnvelope`, `MandateSigner`,
// `SignedConnectRequest`/`SignedConnectAccept` — goes through this file.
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
    /// The decoded signature wasn't exactly 64 bytes (Ed25519's fixed
    /// length). Value = actual length.
    case invalidSignatureLength(Int)
    /// Signature didn't verify against the recomputed signing input —
    /// tampered header/payload, tampered signature, or wrong public key.
    case signatureVerificationFailed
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

    /// The exact pinned protected-header BYTES for this purpose —
    /// `.sortedKeys` JSON (`alg` before `typ`), no spaces — PINNED
    /// FOREVER once shipped, one per case. A literal byte string, not
    /// built through `JSONEncoder`: a JSON encoder's key-ordering/spacing
    /// is an implementation detail that could drift across Foundation
    /// versions, and every one of these signed-over values must never
    /// drift.
    var headerJSON: Data {
        switch self {
        case .envelope: return Data(#"{"alg":"EdDSA","typ":"rdv-env+jws"}"#.utf8)
        case .mandate: return Data(#"{"alg":"EdDSA","typ":"rdv-mnd+jws"}"#.utf8)
        case .connectRequest: return Data(#"{"alg":"EdDSA","typ":"rdv-connect-req+jws"}"#.utf8)
        case .connectAccept: return Data(#"{"alg":"EdDSA","typ":"rdv-connect-acc+jws"}"#.utf8)
        case .connectAck: return Data(#"{"alg":"EdDSA","typ":"rdv-connect-ack+jws"}"#.utf8)
        }
    }
}

/// RFC 7515 JWS compact serialization, narrowed to RFC 8037 EdDSA /
/// Ed25519 — the only algorithm this package speaks. A pure namespace —
/// no stored state, no instances.
public enum JWS {
    /// The bare, non-domain-separated header (`{"alg":"EdDSA"}`, no `typ`
    /// member). Present ONLY as the exact expected header for the RFC 8037
    /// Appendix A.4 known-answer test in `IdentityTests` — see
    /// `signRaw`/`verifyRaw`'s doc. `internal`, not `public`: no
    /// signing/verification path in this package uses it.
    static let rfc8037BareHeaderJSON = Data(#"{"alg":"EdDSA"}"#.utf8)

    /// Signs `payload` under `purpose`'s pinned header, returning the
    /// 3-part compact JWS string `base64url(header) + "." +
    /// base64url(payload) + "." + base64url(signature)`. Signing input is
    /// `ASCII(base64url(header) || '.' || base64url(payload))` (RFC 7515
    /// §5.1).
    ///
    /// NOT byte-reproducible: CryptoKit's Ed25519 `signature(for:)` is
    /// deliberately NON-deterministic ("hedged" — it mixes fresh entropy
    /// into the nonce rather than deriving it purely from (key, message)
    /// as bare RFC 8032 does), so signing the same payload twice with the
    /// same key can yield two different, both individually valid,
    /// signatures. RANDOMNESS EXEMPTION (item 7, entropy honesty): this
    /// hedged nonce is ONE of exactly THREE sanctioned ambient-entropy
    /// uses in this package — the others are `PairIdentity`'s key
    /// generation and the AEAD nonce `ChaChaPoly.seal` draws inside
    /// `Envelope.seal` (see each type's doc). Unlike those other two,
    /// this one isn't a call this package makes explicitly — it's
    /// CryptoKit's OWN internal behavior on every `signature(for:)` call
    /// — but it's still ambient entropy this package's signing path
    /// depends on and does not control, so it counts. This is a property
    /// of CryptoKit's implementation, not a contract this package makes
    /// — `IdentityTests`'
    /// `hedgedSigningProducesFiveIndependentlyVerifiableSignatures` signs
    /// the same payload 5 times and asserts every signature verifies; it
    /// does NOT assert the 5 signatures differ from each other, because
    /// hedging makes divergence LIKELY, not something this package can
    /// treat as contractual. Every signature this produces still verifies
    /// correctly under RFC 8032 — verification, unlike signing, has no
    /// randomness to vary. `IdentityTests`' RFC 8037 Appendix A.4
    /// known-answer test therefore checks `verifyRaw` against the RFC's
    /// own published signature byte-for-byte, and checks `signRaw` only
    /// for producing the correct deterministic header/payload segments
    /// plus a signature that round-trips through `verifyRaw` — not
    /// full-string equality to the RFC's example, which this package
    /// cannot reproduce.
    public static func sign(
        payload: Data, with privateKey: Curve25519.Signing.PrivateKey, purpose: JWSPurpose
    ) throws -> String {
        try signRaw(payload: payload, with: privateKey, headerJSON: purpose.headerJSON)
    }

    /// Verifies a compact JWS string was produced for `purpose` — ANY other
    /// header, including a DIFFERENT purpose's pinned header or the bare
    /// `{"alg":"EdDSA"}`, is rejected as `.invalidHeader` before signature
    /// verification is even attempted. This is the domain-separation
    /// enforcement point — see the file doc.
    ///
    /// Checks run in order, each a hard stop: part count, no padding
    /// present, header decodes to exactly `purpose`'s pinned bytes,
    /// payload/signature decode as base64url, signature is 64 bytes,
    /// signature verifies. The signing input is rebuilt from the COMPACT
    /// STRING'S OWN header/payload segments (not by re-encoding the
    /// decoded bytes), so verification checks exactly what was
    /// transmitted.
    ///
    /// - Throws: `JWSError` — see each case's doc.
    public static func verify(
        _ compact: String, with publicKey: Curve25519.Signing.PublicKey, purpose: JWSPurpose
    ) throws -> Data {
        try verifyRaw(compact, with: publicKey, headerJSON: purpose.headerJSON)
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
        guard headerData == purpose.headerJSON else { throw JWSError.invalidHeader }
    }

    /// Low-level sign over an ARBITRARY protected-header byte string —
    /// bypasses `JWSPurpose` entirely. `internal`, not `public`: this
    /// exists ONLY so `IdentityTests`' RFC 8037 Appendix A.4 known-answer
    /// test (which must reproduce the RFC's own bare `{"alg":"EdDSA"}`
    /// header byte-for-byte — a purpose-tagged header would never match
    /// the RFC's published bytes) can still run, via `@testable import`.
    /// NO PRODUCTION CODE PATH in this package calls this directly —
    /// always go through `sign(payload:with:purpose:)`.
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
        let parts = compact.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3 else { throw JWSError.wrongPartCount(parts.count) }
        let headerPart = String(parts[0])
        let payloadPart = String(parts[1])
        let signaturePart = String(parts[2])

        guard !headerPart.contains("="), !payloadPart.contains("="), !signaturePart.contains("=") else {
            throw JWSError.unexpectedPadding
        }

        guard let headerData = Base64URL.decode(headerPart) else { throw JWSError.malformedBase64 }
        guard headerData == headerJSON else { throw JWSError.invalidHeader }

        guard let payloadData = Base64URL.decode(payloadPart) else { throw JWSError.malformedBase64 }
        guard let signatureData = Base64URL.decode(signaturePart) else { throw JWSError.malformedBase64 }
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
