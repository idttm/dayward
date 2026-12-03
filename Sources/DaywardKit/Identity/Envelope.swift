// Envelope.swift
// DaywardKit
//
// The end-to-end envelope, the connect handshake that bootstraps a pair,
// and mandate signing. A relationship is only opened by the connect
// handshake, and an unverified message is undeliverable.
//
// WIRE CONTRACT: every `Codable` type here encodes to snake_case JSON
// keys via `DaywardWireCoding`, PINNED FOREVER once shipped.

import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

// MARK: - Sealed (encrypted) envelope

/// Errors thrown while constructing or decoding a `SealedEnvelope`.
///
/// `senderDID`/`recipientDID` are checked for `did:key` well-formedness —
/// SHAPE only (mirrors `ConnectValidation.validateSigningDID`), not that
/// the DID actually belongs to whoever sent this message; that trust
/// comes from `SignedEnvelope.verifyAndExtract`, one layer up. Without
/// this check, `SealedEnvelope`'s Swift decoder would happily accept an
/// arbitrary string that a peer's schema validator (which pins
/// `^did:key:z` on both fields — see
/// `Sources/DaywardKit/Schemas/sealed_envelope.schema.json`) would
/// reject: a Swift-accepted message could fail interop before it even
/// reaches signature verification. `pairId` is checked for the same
/// non-empty, control-character-free shape `Mandate`'s identity fields
/// already enforce (`Mandate.validateIdentityField`) — not DID
/// well-formedness, since `pairId` isn't a DID.
public enum SealedEnvelopeError: Error, Equatable, Sendable {
    /// `senderDID` didn't decode as a well-formed `did:key`.
    case invalidSenderDID
    /// `recipientDID` didn't decode as a well-formed `did:key`.
    case invalidRecipientDID
    /// `pairId` was empty or contained an ASCII control character.
    case invalidPairId
}

/// An encrypted message body plus routing metadata. Produced by
/// `Envelope.seal`, consumed by `Envelope.open`. Carries CIPHERTEXT
/// ONLY — see `SignedEnvelope` for why every instance that crosses the
/// wire is wrapped in one before it does.
///
/// WIRE CONTRACT: `sealed` (standard base64 of
/// `ChaChaPoly.SealedBox.combined` — nonce ‖ ciphertext ‖ tag —
/// via `DaywardWireCoding`'s default `Data` handling), `sender_did`,
/// `recipient_did`, `pair_id`. `senderDID`/`recipientDID`/`pairId` are
/// validated at construction AND at decode — see `SealedEnvelopeError`'s
/// doc — so no `SealedEnvelope` value can exist with a malformed DID or
/// an empty/control-character `pairId`. `Envelope.seal` always produces
/// real `did:key`s, so the happy path is unaffected.
///
/// NO ANTI-REPLAY AT L1. An identical `sealed` blob can be delivered again —
/// this type (and `SignedEnvelope` wrapping it) provides confidentiality
/// and sender authenticity, not freshness. Receivers MUST dedupe via L2
/// `MessageDedupeKey` (`pairId`, `messageId`) before any side effect.
public struct SealedEnvelope: Codable, Sendable, Equatable {
    public let sealed: Data
    /// The sender's signing `did:key` (`PairIdentity.did`).
    public let senderDID: String
    /// The recipient's signing `did:key`.
    public let recipientDID: String
    /// The pairwise relationship this belongs to — the same value used as
    /// HKDF `sharedInfo` at seal time and as `MessageDedupeKey.pairId`.
    public let pairId: String

    /// - Throws: `SealedEnvelopeError.invalidSenderDID` /
    ///   `.invalidRecipientDID` if the respective DID doesn't decode as a
    ///   well-formed `did:key`; `.invalidPairId` if `pairId` is empty or
    ///   contains an ASCII control character or a `Bidi_Control=Yes`
    ///   scalar (`WireTextValidation.hasDisallowedControl`).
    public init(sealed: Data, senderDID: String, recipientDID: String, pairId: String) throws {
        try SealedEnvelope.validate(senderDID: senderDID, recipientDID: recipientDID, pairId: pairId)
        self.sealed = sealed
        self.senderDID = senderDID
        self.recipientDID = recipientDID
        self.pairId = pairId
    }

    /// Shared by `init` and `init(from:)` so a hand-crafted JSON payload
    /// can't smuggle a malformed DID or `pairId` past decode.
    private static func validate(senderDID: String, recipientDID: String, pairId: String) throws {
        do {
            _ = try DIDKey.decode(senderDID)
        } catch {
            throw SealedEnvelopeError.invalidSenderDID
        }
        do {
            _ = try DIDKey.decode(recipientDID)
        } catch {
            throw SealedEnvelopeError.invalidRecipientDID
        }
        // IDENTIFIER, not peer-visible prose — but it gets the §15.4 bidi
        // rule anyway. A pairId is a derived SHA-256 hex string that
        // nothing renders to a human, so a bidi control here cannot
        // reorder a sentence; it also has no legitimate reading
        // whatsoever, and a value carrying one is either malformed or
        // hostile. Rejecting closes the class rather than the instance,
        // and no vector accepts an identifier containing one.
        guard !pairId.isEmpty, !WireTextValidation.hasDisallowedControl(pairId) else {
            throw SealedEnvelopeError.invalidPairId
        }
    }

    private enum CodingKeys: String, CodingKey {
        case sealed
        case senderDID = "sender_did"
        case recipientDID = "recipient_did"
        case pairId = "pair_id"
    }

    /// Routes through `init` so a hand-crafted payload can't smuggle a
    /// malformed DID or `pairId` past decode — mirrors `Mandate.init(from:)`
    /// / `ConnectRequest.init(from:)`'s pattern.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(
            sealed: try container.decode(Data.self, forKey: .sealed),
            senderDID: try container.decode(String.self, forKey: .senderDID),
            recipientDID: try container.decode(String.self, forKey: .recipientDID),
            pairId: try container.decode(String.self, forKey: .pairId)
        )
    }
}

/// Errors from `Envelope.open`.
public enum EnvelopeError: Error, Equatable, Sendable {
    /// `sealed.pairId` (the value the envelope itself declares) didn't
    /// equal the `pairId` argument the caller passed for key derivation.
    /// Caught explicitly, before decryption is even attempted, so a
    /// mismatched `pairId` fails with a specific, diagnosable error
    /// rather than only manifesting as an authentication-tag failure.
    case pairIdMismatch
    /// `expectedRecipientDID` was supplied to `open` and did not equal
    /// `sealed.recipientDID`. See `open`'s doc.
    case recipientMismatch
    /// The X25519 shared secret `derivedKey` computed was all-zero — the
    /// degenerate/contributory-behaviour case. UNREACHABLE ON APPLE
    /// PLATFORMS TODAY (CryptoKit throws at `sharedSecretFromKeyAgreement`
    /// first, so that `CryptoKitError` surfaces instead); reachable in a
    /// swift-crypto/BoringSSL build of this same source, and from the
    /// internal `Envelope.derivedKey(rawSharedSecret:pairId:)` test seam.
    /// See `derivedKey`'s doc for the full reasoning, and
    /// `ConnectKeyConfirmationError.degenerateAgreementKey`, which this
    /// case mirrors.
    case degenerateAgreementKey
}

/// HKDF-SHA256 + ChaCha20-Poly1305 E2E encryption for one pair's messages.
/// A pure namespace with TWO key sources (0.7):
///
///   * `seal(plaintext:from:to:pairSecret:pairId:)` / `open(_:pairSecret:...)`
///     — EVERY message of an ACTIVE pair. The key is
///     `HKDF-SHA256(IKM = PairSecret, salt = "dayward-v2",
///     info = LP(["dayward/envelope/v2", pairId]))`, so it is hybrid
///     post-quantum: it holds while either X25519 or ML-KEM-768 does (see
///     `PairSecret`).
///   * `sealBootstrap` / `openBootstrap` — ONLY the one-scan bootstrap
///     mailbox (`pairId` = the mailbox id `mid`), before any `PairSecret`
///     exists. X25519 alone, exactly the 0.6 derivation described below.
///     Its plaintexts are the pairing messages themselves (public keys,
///     hashes, a display name) — never user content.
///
/// The bootstrap derivation (unchanged from 0.6):
/// DERIVATION: `sharedSecretFromKeyAgreement` (X25519) →
/// `hkdfDerivedSymmetricKey(using: SHA256, salt: "rendezvous-v1",
/// sharedInfo: pairId, outputByteCount: 32)`. The fixed salt
/// domain-separates this from any other HKDF use of the same shared
/// secret; `pairId` as `sharedInfo` means the same two agreement keys
/// derive a DIFFERENT key per relationship context (see `IdentityTests`'
/// "wrong pairId" rejection). X25519 IS COMMUTATIVE: `ECDH(A_priv,
/// B_pub) == ECDH(B_priv, A_pub)` — both sides derive the identical key
/// from their own private key and the other's public key.
/// `IdentityTests` proves this with A→B and B→A round trips.
///
/// FORWARD-SECRECY POSTURE: static-static X25519 — `identity.agreement`
/// and `recipient.agreement` are both long-term, per-relationship keys
/// (see `PairIdentity`'s doc), never ephemeral. This means NO forward
/// secrecy: compromise of either side's long-term agreement key decrypts
/// that pair's ENTIRE message history, past and future, not just
/// messages sent after the compromise. This is a deliberate v1
/// trade-off (pairwise long-term keys fit an offline-first design far
/// more simply than a ratcheting/ephemeral-rekey scheme would), not an
/// oversight. Ephemeral re-keying (e.g. an X3DH- or Double-Ratchet-style
/// scheme layered on top of the pairwise identity) is an explicit v2
/// extension point, not something this file attempts.
///
/// COMPATIBILITY: `senderDID` and `recipientDID` are AEAD associated data
/// (`additionalAuthenticatedData`). An envelope sealed by a build that did
/// not bind them does not open here, and there is no fallback: a fallback
/// would accept the unauthenticated metadata the binding exists to refuse.
public enum Envelope {
    private static let hkdfSalt = Data("rendezvous-v1".utf8)

    /// The ChaCha20-Poly1305 additional authenticated data (AAD) binding
    /// `senderDID`/`recipientDID` into the AEAD tag — see `seal`'s doc.
    ///
    /// LENGTH-PREFIXED, NOT SEPARATOR-JOINED. A separator join is ambiguous
    /// for arbitrary strings (`"\(a)|\(b)"` is the same text for `("a|b",
    /// "c")` and `("a", "b|c")`; see `PairID.derive`). Both inputs are
    /// well-formed `did:key`s here, whose alphabet excludes `|`, so a join
    /// would be safe today; the `UInt32` big-endian length prefixes are
    /// unambiguous for ANY two byte strings and assume nothing about the
    /// inputs.
    ///
    /// `pairId` is DELIBERATELY NOT included here: it is already
    /// cryptographically bound to this exact derived key via HKDF
    /// `sharedInfo` (`derivedKey`, below) — a different, already-present
    /// binding mechanism. Adding it to the AAD would be redundant.
    private static func additionalAuthenticatedData(senderDID: String, recipientDID: String) -> Data {
        var aad = Data()
        for field in [senderDID, recipientDID] {
            let bytes = Data(field.utf8)
            var length = UInt32(bytes.count).bigEndian
            withUnsafeBytes(of: &length) { aad.append(contentsOf: $0) }
            aad.append(bytes)
        }
        return aad
    }

    /// Encrypts `plaintext` for `recipient`, from `identity`. Takes the
    /// recipient's full `PairPublicIdentity`, not a bare agreement key:
    /// `SealedEnvelope.recipientDID` needs the recipient's SIGNING did
    /// (agreement keys have no `did:key` form — see `PairIdentity`'s
    /// doc), and bundling both halves rules out a caller pairing the
    /// wrong DID with an unrelated agreement key.
    /// NONCE RANDOMNESS EXEMPTION: `ChaChaPoly.seal` is called without
    /// an explicit nonce, so CryptoKit draws one from its secure RNG —
    /// one of the sanctioned ambient-entropy uses in this package (the
    /// full list is in `PairIdentity.init()`'s doc: key generation, this
    /// nonce, hedged Ed25519 and ML-DSA-65 signing inside `JWS`, and
    /// X-Wing encapsulation in `PairSecret.encapsulate`). Reusing an AEAD
    /// nonce under a fixed key is catastrophic, so a nonce, like a key,
    /// must not be reproducible.
    ///
    /// `senderDID` and `recipientDID` are bound as AEAD associated data.
    /// `SignedEnvelope`'s signature also covers them, but a caller may use
    /// `seal`/`open` without `SignedEnvelope`; for that caller the AEAD tag
    /// is what makes these two wire-visible fields tamper-evident.
    ///
    /// COMPATIBILITY: see this type's doc.
    public static func sealBootstrap(
        plaintext: Data,
        from identity: PairIdentity,
        to recipient: PairPublicIdentity,
        pairId: String
    ) throws -> SealedEnvelope {
        try sealBootstrap(
            plaintext: plaintext, from: identity,
            toDID: recipient.did, recipientAgreementKey: recipient.agreement, pairId: pairId
        )
    }

    /// `sealBootstrap(plaintext:from:to:pairId:)` for a recipient whose
    /// ML-DSA-65 key is not known yet — the one-scan SCANNER sealing its
    /// deposit to the shower, whose QR carries only a DID and an X25519
    /// key (the QR does not grow; the shower's ML-DSA key arrives with
    /// its confirm). The bootstrap path needs nothing else.
    public static func sealBootstrap(
        plaintext: Data,
        from identity: PairIdentity,
        toDID recipientDID: String,
        recipientAgreementKey: Curve25519.KeyAgreement.PublicKey,
        pairId: String
    ) throws -> SealedEnvelope {
        let key = try derivedKey(privateKey: identity.agreement, publicKey: recipientAgreementKey, pairId: pairId)
        let aad = additionalAuthenticatedData(senderDID: identity.did, recipientDID: recipientDID)
        let box = try ChaChaPoly.seal(plaintext, using: key, authenticating: aad)
        return try SealedEnvelope(
            sealed: box.combined,
            senderDID: identity.did,
            recipientDID: recipientDID,
            pairId: pairId
        )
    }

    /// Decrypts a `SealedEnvelope` addressed to the holder of
    /// `myAgreementKey`, verifying the ChaCha20-Poly1305 tag.
    ///
    /// APPLICATION CONTRACT: `senderAgreementKey` MUST come from the
    /// caller's own connect-table row for the VERIFIED sender DID — the
    /// DID `SignedEnvelope.verifyAndExtract` already authenticated —
    /// never looked up from a bare, unauthenticated `sealed.senderDID`
    /// string. `sealed.senderDID` is metadata the sender wrote into the
    /// plaintext-adjacent envelope; nothing in this function checks it
    /// against `senderAgreementKey` (that binding is `SignedEnvelope`'s
    /// job, one layer up — see its doc), so a caller that resolves the
    /// agreement key FROM the unverified field instead of from its own
    /// verified contact table defeats the point of that binding.
    ///
    /// `expectedRecipientDID` is this device's own DID for the pair.
    /// Without it nothing here reads `sealed.recipientDID` for a decision:
    /// an authenticated peer could seal to this device's key while signing
    /// a `recipient_did` that names someone else, and verification and
    /// decryption would both succeed. Pass it whenever you know your local
    /// identity; a mismatch is rejected BEFORE decryption is attempted.
    /// `nil` (the default) skips the check.
    ///
    /// For an ordinary pair `pairId` is derived from both DIDs, so the
    /// check is redundant with it. For a one-scan envelope it is
    /// load-bearing: that `pairId` argument is a `mailboxId` derived from
    /// the QR capability, NOT from any DID, so nothing else binds the local
    /// identity. `OneScanFirstContactMessage.open` therefore takes it as a
    /// non-optional parameter.
    ///
    /// The associated data is recomputed from
    /// `sealed.senderDID`/`.recipientDID`, so a change to either field
    /// after `seal` fails the AEAD tag, exactly like a tampered
    /// `sealed.sealed` blob.
    ///
    /// - Throws: `EnvelopeError.pairIdMismatch` if `sealed.pairId` doesn't
    ///   equal the `pairId` argument — checked explicitly, before
    ///   decryption, so a mismatched `pairId` fails with a specific,
    ///   diagnosable error rather than manifesting only as an
    ///   authentication-tag failure; `EnvelopeError.recipientMismatch` if
    ///   `expectedRecipientDID` was supplied and doesn't equal
    ///   `sealed.recipientDID` — checked next, still before decryption; any
    ///   `CryptoKitError` the tag check surfaces — a tampered
    ///   `sealed.sealed` blob, a tampered `sealed.senderDID`/
    ///   `.recipientDID` (AAD-bound), a `senderAgreementKey` that doesn't
    ///   match the actual sender, a `myAgreementKey` the envelope wasn't
    ///   sealed to, a forged `sealed.pairId` that agrees with the `pairId`
    ///   argument but doesn't match what `seal` actually derived the key
    ///   from, or an envelope sealed without this associated data — plus
    ///   `SealedBox.init(combined:)`'s error if `sealed.sealed` isn't even
    ///   shaped like a sealed box.
    public static func openBootstrap(
        _ sealed: SealedEnvelope,
        with myAgreementKey: Curve25519.KeyAgreement.PrivateKey,
        senderAgreementKey: Curve25519.KeyAgreement.PublicKey,
        pairId: String,
        expectedRecipientDID: String? = nil
    ) throws -> Data {
        guard WireIdentifier.equal(sealed.pairId, pairId) else {
            throw EnvelopeError.pairIdMismatch
        }
        if let expectedRecipientDID, sealed.recipientDID != expectedRecipientDID {
            throw EnvelopeError.recipientMismatch
        }
        let key = try derivedKey(privateKey: myAgreementKey, publicKey: senderAgreementKey, pairId: pairId)
        let aad = additionalAuthenticatedData(senderDID: sealed.senderDID, recipientDID: sealed.recipientDID)
        let box = try ChaChaPoly.SealedBox(combined: sealed.sealed)
        return try ChaChaPoly.open(box, using: key, authenticating: aad)
    }

    // MARK: Established pairs (PairSecret)

    /// The v2 envelope label: `info = LP(["dayward/envelope/v2", pairId])`.
    static let pairSecretInfoLabel = Data("dayward/envelope/v2".utf8)

    /// Encrypts `plaintext` for `recipient` on an ACTIVE pair, under the key
    /// derived from the pair's `PairSecret` (see this type's doc). Same AAD
    /// (`senderDID`, `recipientDID`), same random-nonce ChaCha20-Poly1305 and
    /// same `SealedEnvelope` wire shape as `sealBootstrap` — only the key
    /// source differs, so the envelope does not grow.
    ///
    /// NONCE RANDOMNESS EXEMPTION: as `sealBootstrap`.
    public static func seal(
        plaintext: Data,
        from identity: PairIdentity,
        to recipient: PairPublicIdentity,
        pairSecret: PairSecret,
        pairId: String
    ) throws -> SealedEnvelope {
        let key = derivedKey(pairSecret: pairSecret, pairId: pairId)
        let aad = additionalAuthenticatedData(senderDID: identity.did, recipientDID: recipient.did)
        let box = try ChaChaPoly.seal(plaintext, using: key, authenticating: aad)
        return try SealedEnvelope(
            sealed: box.combined,
            senderDID: identity.did,
            recipientDID: recipient.did,
            pairId: pairId
        )
    }

    /// Decrypts a `SealedEnvelope` of an ACTIVE pair with the pair's
    /// `PairSecret`, verifying the ChaCha20-Poly1305 tag. The same checks, in
    /// the same order, as `openBootstrap`: `pairId` match, then the optional
    /// recipient check, both before decryption.
    ///
    /// APPLICATION CONTRACT: `pairSecret` MUST be the secret stored with the
    /// pair row of the VERIFIED sender DID (`SignedEnvelope.verifyAndExtract`
    /// authenticated it), never one looked up from the unverified
    /// `sealed.senderDID`.
    ///
    /// - Throws: `EnvelopeError.pairIdMismatch`,
    ///   `EnvelopeError.recipientMismatch`, or CryptoKit's authentication
    ///   failure (a wrong secret, a tampered blob or tampered AAD fields).
    public static func open(
        _ sealed: SealedEnvelope,
        pairSecret: PairSecret,
        pairId: String,
        expectedRecipientDID: String? = nil
    ) throws -> Data {
        guard WireIdentifier.equal(sealed.pairId, pairId) else {
            throw EnvelopeError.pairIdMismatch
        }
        if let expectedRecipientDID, sealed.recipientDID != expectedRecipientDID {
            throw EnvelopeError.recipientMismatch
        }
        let key = derivedKey(pairSecret: pairSecret, pairId: pairId)
        let aad = additionalAuthenticatedData(senderDID: sealed.senderDID, recipientDID: sealed.recipientDID)
        let box = try ChaChaPoly.SealedBox(combined: sealed.sealed)
        return try ChaChaPoly.open(box, using: key, authenticating: aad)
    }

    /// `HKDF-SHA256(PairSecret, salt "dayward-v2",
    /// info LP(["dayward/envelope/v2", pairId]))`. `internal` so the vectors
    /// and known-answer tests can pin it.
    static func derivedKey(pairSecret: PairSecret, pairId: String) -> SymmetricKey {
        pairSecret.subkey(info: ConnectKeyConfirmation.lengthPrefixed([pairSecretInfoLabel, Data(pairId.utf8)]))
    }

    // MARK: One-scan bootstrap (X25519)

    /// THE ONE degenerate-secret predicate, shared by the production
    /// derivation and its test seam so there is exactly one
    /// implementation of "this secret is unusable" rather than two
    /// copies that could drift apart.
    ///
    /// Routing both through this function makes the seam test cover the
    /// predicate the production path evaluates. What it cannot cover is the
    /// production path's `guard`/`throw` itself: nothing on Apple platforms
    /// can reach that.
    ///
    /// Takes a `Collection` rather than `Data` so the production caller
    /// can hand it the `UnsafeRawBufferPointer` from
    /// `SharedSecret.withUnsafeBytes` directly: the raw secret is never
    /// copied out of CryptoKit's own storage to be checked.
    ///
    /// An EMPTY input is degenerate too, and falls out of the same
    /// accumulator rather than needing its own branch.
    private static func isDegenerateSecret(_ bytes: some Collection<UInt8>) -> Bool {
        var accumulator: UInt8 = 0
        for byte in bytes { accumulator |= byte }
        return accumulator == 0
    }

    /// THE PRODUCTION DERIVATION for both `seal` and `open`: X25519 →
    /// degenerate-point guard → HKDF.
    ///
    /// The guard is the same one
    /// `ConnectKeyConfirmation.confirmationKey(myAgreementPrivateKey:
    /// peerAgreementPublicKey:sessionId:)` applies, for the same reasons:
    ///
    ///   * MEASURED: all seven canonical low-order u-coordinates (`0`,
    ///     `1`, both order-8 points, `p−1`, `p`, `p+1`) CONSTRUCT
    ///     successfully as a `Curve25519.KeyAgreement.PublicKey` but
    ///     throw `underlyingCoreCryptoError(-7)` at
    ///     `sharedSecretFromKeyAgreement`, so THE ALL-ZERO BRANCH IS
    ///     UNREACHABLE ON APPLE PLATFORMS TODAY.
    ///   * It is kept because that CryptoKit behaviour is UNDOCUMENTED, and
    ///     a swift-crypto/BoringSSL build of this source deliberately does
    ///     NOT reject the contributory check; it would otherwise derive
    ///     `HKDF(0³²)`, a message key the attacker who supplied the
    ///     degenerate point also knows.
    ///   * `ConnectValidation.validateAgreementPublicKey` does NOT close
    ///     this upstream — it rejects only non-canonical encodings (`>=
    ///     p`), never small order, so `0x00`×32, `0x01`, `p−1` and both
    ///     order-8 u-coordinates all pass it.
    ///   * Testing trap: a test that feeds a low-order point passes via
    ///     CryptoKit's throw and NEVER EXERCISES THE GUARD.
    ///     `EnvelopeDegenerateSharedSecretTests
    ///     .allZeroSharedSecretIsRefused` reaches it through the seam
    ///     below; `.lowOrderSenderKeyFailsClosed` documents the trap.
    ///
    /// The guard runs INSIDE `withUnsafeBytes` so the raw secret is never
    /// copied out of CryptoKit's own storage on the production path — the
    /// only place it is ever materialized as `Data` is the internal
    /// `derivedKey(rawSharedSecret:pairId:)` seam below, which exists
    /// solely so tests can reach the guard at all.
    ///
    /// Unlike `ConnectKeyConfirmation`, this path preserves CryptoKit's
    /// own key-agreement error rather than wrapping it. Apple's backend
    /// throws at ECDH; the Linux Swift Crypto test backend reaches the
    /// all-zero guard below. Both reject before HKDF. The envelope vector
    /// `reject_degenerate_sender_agreement_key` deliberately marks its
    /// reason advisory; only rejection is normative for that case.
    private static func derivedKey(
        privateKey: Curve25519.KeyAgreement.PrivateKey,
        publicKey: Curve25519.KeyAgreement.PublicKey,
        pairId: String
    ) throws -> SymmetricKey {
        let sharedSecret = try privateKey.sharedSecretFromKeyAgreement(with: publicKey)
        guard !sharedSecret.withUnsafeBytes(isDegenerateSecret) else {
            throw EnvelopeError.degenerateAgreementKey
        }
        return sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: hkdfSalt,
            sharedInfo: Data(pairId.utf8),
            outputByteCount: 32
        )
    }

    /// INTERNAL TEST SEAM — the same derivation, from an already-
    /// materialized raw secret, so the all-zero guard is reachable from
    /// a test at all. Mirrors `ConnectKeyConfirmation
    /// .confirmationKey(rawSharedSecret:sessionId:)` exactly, and exists
    /// for the identical reason: there is no other way to reach the
    /// guard on Apple platforms, because `sharedSecretFromKeyAgreement`
    /// throws first for every input that could produce a zero secret.
    ///
    /// THIS IS EXACT, NOT AN APPROXIMATION OF THE PRODUCTION PATH.
    /// `SharedSecret.hkdfDerivedSymmetricKey(using:salt:sharedInfo:
    /// outputByteCount:)` and `HKDF<SHA256>.deriveKey(inputKeyMaterial:
    /// SymmetricKey(data: rawSecret), salt:info:outputByteCount:)` produce
    /// BYTE-IDENTICAL keys for the same salt/info — CryptoKit's
    /// `sharedInfo` is HKDF's `info`, with no additional framing.
    /// `EnvelopeDegenerateSharedSecretTests
    /// .derivedKeyMatchesSharedSecretDerivation` pins that equivalence (as
    /// `IdentityTests.confirmationKeyMatchesSharedSecretDerivation` does
    /// for `ConnectKeyConfirmation`), so a test written against this seam
    /// is a test of production behaviour.
    ///
    /// - Throws: `EnvelopeError.degenerateAgreementKey` if
    ///   `rawSharedSecret` is empty or all-zero. An empty input is folded
    ///   into the same case rather than given its own: an empty secret is
    ///   as degenerate as a zero one, and this seam is not a wire boundary.
    static func derivedKey(rawSharedSecret: Data, pairId: String) throws -> SymmetricKey {
        guard !isDegenerateSecret(rawSharedSecret) else {
            throw EnvelopeError.degenerateAgreementKey
        }
        return HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: rawSharedSecret),
            salt: hkdfSalt,
            info: Data(pairId.utf8),
            outputByteCount: 32
        )
    }
}

// MARK: - Signed envelope (encrypt-then-sign)

/// A `SealedEnvelope`, signed. This — never a bare `SealedEnvelope` — is
/// what actually crosses the wire/relay: an unverified message is
/// undeliverable. ENCRYPT-THEN-SIGN: the relay shuttling this between two
/// agents never decrypts anything — it only authenticates WHO sent a blob
/// before agreeing to deliver it, which encrypt-then-sign lets it do from
/// the outside, without ever holding a decryption key.
///
/// `verifyAndExtract` binds the verifying key to `SealedEnvelope.
/// senderDID`, not just to the JWS — a bare `JWS.verify` only proves
/// SOME valid keypair produced this signature, never that it's the
/// keypair the payload's own `senderDID` field claims. Without that
/// extra check this type would be vulnerable to re-signing/stripping:
/// `SealedEnvelope` is unencrypted metadata (its `sealed` field is
/// ciphertext, but `senderDID`/`recipientDID`/`pairId` are plaintext),
/// so anyone who obtains one — say, by intercepting Alice's
/// `SignedEnvelope` to Bob — could strip Alice's signature, re-sign the
/// SAME `SealedEnvelope` bytes with THEIR OWN key, and hand it to a
/// relay. `JWS.verify` alone would happily accept that: it's a
/// genuinely valid signature, just by the wrong party, while
/// `senderDID` still names Alice — an attribution split-brain, and a
/// bypass of any relay policy gated on `senderDID`. `verifyAndExtract`
/// closes this by requiring `signingKey`'s own `did:key` to equal the
/// decoded `senderDID`; a message that fails either check never reaches
/// an application handler.
///
/// NO ANTI-REPLAY AT L1. An identical `SignedEnvelope` blob can be delivered
/// again — this type provides authenticity and confidentiality, not
/// freshness. Receivers MUST dedupe via L2 `MessageDedupeKey` (`pairId`,
/// `messageId`) before any side effect.
///
/// WIRE CONTRACT: `jws` (the RFC 7515 compact string from
/// `JWS.sign(purpose: .envelope)`).
public struct SignedEnvelope: Codable, Sendable, Equatable {
    public let jws: String

    /// - Throws: `SignedEnvelopeError.invalidJWSShape` if `jws` isn't
    ///   exactly 3 dot-separated, non-empty base64url segments (RFC 4648 §5
    ///   charset `A-Za-z0-9_-`, no padding character) — the RFC 7515
    ///   compact-serialization SHAPE that `signed_envelope.schema.json`
    ///   pins. Shape only: header/payload/signature bytes are validated at
    ///   `JWS.verify` time, not here.
    public init(jws: String) throws {
        try SignedEnvelope.validateJWSShape(jws)
        self.jws = jws
    }

    /// Mirrors `signed_envelope.schema.json`'s pattern
    /// `^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$` exactly. Shared
    /// by `init` and `init(from:)` so a hand-crafted JSON payload can't
    /// smuggle a malformed `jws` string past decode. The character-class
    /// test itself is `Base64URL.isURLSafeBase64Character` (`JWS.swift`),
    /// shared with the signed connect types.
    private static func validateJWSShape(_ jws: String) throws {
        let parts = jws.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3, parts.allSatisfy({ !$0.isEmpty && $0.allSatisfy(Base64URL.isURLSafeBase64Character) }) else {
            throw SignedEnvelopeError.invalidJWSShape
        }
    }

    private enum CodingKeys: String, CodingKey {
        case jws
    }

    /// Routes through `init` so a hand-crafted payload can't smuggle a
    /// malformed `jws` string past decode.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(jws: try container.decode(String.self, forKey: .jws))
    }

    /// Signs `sealed`'s canonical `DaywardWireCoding` bytes under
    /// `JWSPurpose.envelope` — see `MandateSigner.sign`'s doc for why
    /// canonical bytes matter, and `JWSPurpose`'s doc for why the purpose
    /// matters (domain separation).
    public static func sign(_ sealed: SealedEnvelope, with signingKey: CompositeSigningKey) throws -> SignedEnvelope {
        let payload = try DaywardWireCoding.encoder().encode(sealed)
        return try SignedEnvelope(jws: try JWS.sign(payload: payload, with: signingKey, purpose: .envelope))
    }

    /// Verifies this envelope's signature under `signingKey` AND
    /// `JWSPurpose.envelope` (a JWS signed for any other purpose — e.g.
    /// `.mandate` — fails here with `JWSError.invalidHeader` before
    /// signature verification is even attempted, closing the union-payload
    /// attack the file doc of `JWS.swift` describes), decodes the
    /// `SealedEnvelope` it carries, and confirms `signingKey`'s own
    /// `did:key` equals the decoded `senderDID` — closing the
    /// re-signing/stripping attack described in the type's doc. Copies
    /// `MandateSigner.verify`'s pattern: never trust a self-reported
    /// identity field without checking it against the key that actually
    /// signed. Unverified bytes are never decoded, and a decoded envelope
    /// whose declared sender doesn't match the verifying key is never
    /// returned.
    ///
    /// - Throws: `JWSError` if the signature doesn't verify (including
    ///   `.invalidHeader` for a wrong-purpose or bare-header token); a
    ///   `DecodingError` if the authenticated payload isn't valid;
    ///   `SignedEnvelopeError.senderBindingMismatch` if the decoded
    ///   `senderDID` doesn't equal `signingKey`'s own `did:key`.
    public func verifyAndExtract(with signingKey: CompositeVerifyingKey) throws -> SealedEnvelope {
        let payload = try JWS.verify(jws, with: signingKey, purpose: .envelope)
        // §6.1 rule 16. These bytes are a PEER's, and the signature above
        // proves only that the peer authored them, not that they say one thing.
        // `DaywardWireCoding.decode` rejects a repeated key before the decoder
        // gets to pick a winner; see `WireDuplicateKeys.swift` for the measured
        // first-wins/last-wins split this closes.
        let sealed = try DaywardWireCoding.decode(SealedEnvelope.self, from: payload)
        guard signingKey.did == sealed.senderDID else {
            throw SignedEnvelopeError.senderBindingMismatch
        }
        return sealed
    }
}

/// Errors from `SignedEnvelope.init`/`init(from:)`/`verifyAndExtract`.
public enum SignedEnvelopeError: Error, Equatable, Sendable {
    /// The JWS verified under `signingKey` (it really is a valid
    /// signature by SOME key), but the decoded `SealedEnvelope.
    /// senderDID` doesn't equal `signingKey`'s own `did:key` — the
    /// re-signing/stripping attack `SignedEnvelope`'s doc describes.
    case senderBindingMismatch
    /// `jws` wasn't a well-shaped RFC 7515 compact serialization — see
    /// `SignedEnvelope.init`'s doc.
    case invalidJWSShape
}

// MARK: - Connect handshake

/// Errors validating a `ConnectRequest`/`ConnectAccept`.
public enum ConnectError: Error, Equatable, Sendable {
    /// `displayName` was empty once trimmed, contained an ASCII control
    /// character **or one of the twelve `Bidi_Control=Yes` scalars**
    /// anywhere in the untrimmed value, or exceeded
    /// `ConnectValidation.maxDisplayNameUTF8Bytes` (256) UTF-8 bytes — see
    /// `ConnectValidation.validateDisplayName`.
    ///
    /// Copy shown to a human should name both halves ("invalid characters" alone names only one).
    case invalidDisplayName
    /// `agreementPublicKey` wasn't exactly 32 bytes (a raw X25519 public
    /// key's length). Associated value is the actual byte count.
    case invalidAgreementKey(Int)
    /// `signingDID` didn't decode as a well-formed `did:key` — wraps
    /// whatever `DIDKeyError` `DIDKey.decode` raised.
    case invalidSigningDID
    /// `sessionId` was empty once trimmed, or contained an ASCII control
    /// character anywhere in the untrimmed value, or exceeded
    /// `ConnectValidation.maxSessionIdLength` Unicode scalars — see
    /// `ConnectValidation.validateSessionId`.
    case invalidSessionId
    /// `ConnectAccept.requestHash` was not exactly 64 lowercase hex
    /// characters — see `ConnectValidation.validateRequestHash`.
    /// `PairID.derive`'s output shape, deliberately mirrored: both are
    /// SHA-256 hex digests.
    case invalidRequestHash
    /// `ConnectAck.acceptHash` was not exactly 64 lowercase hex characters
    /// — see `ConnectValidation.validateAcceptHash`. Same shape as
    /// `invalidRequestHash`: both are SHA-256 hex digests of a compact JWS
    /// string.
    case invalidAcceptHash
    /// `ConnectAccept.keyConfirmation` / `ConnectAck.keyConfirmation` was
    /// not exactly `ConnectKeyConfirmation.tagByteCount` (32) bytes — an
    /// HMAC-SHA256 tag's length. Associated value is the actual byte count,
    /// mirroring `invalidAgreementKey`'s shape exactly (both are "a
    /// fixed-length raw byte field arrived at the wrong length").
    case invalidKeyConfirmation(Int)
    /// `agreementPublicKey` was 32 bytes but encoded a little-endian value
    /// `>= 2^255 − 19`, i.e. not a canonical Curve25519 field element — see
    /// `ConnectValidation.validateAgreementPublicKey` for the measurement
    /// and the reason this matters specifically once a tag proves
    /// possession of "the advertised key".
    case nonCanonicalAgreementKey
    /// One-scan pairing (`OneScanPairing.swift`): `OneScanDeposit
    /// .qrPayloadHash` — or `ConnectConfirmationTranscript(leg:
    /// .oneScanDeposit, bindingHash:)` — was not exactly 64 lowercase hex
    /// characters. SAME shape as `invalidRequestHash` (a SHA-256 hex
    /// digest), kept as its own case for the same reason
    /// `invalidAcceptHash` is kept separate from `invalidRequestHash`:
    /// each field's error stays distinct and self-describing at the call
    /// site, even though the check is byte-identical.
    case invalidQrPayloadHash
    /// One-scan pairing: `OneScanConfirm.depositHash` — or
    /// `ConnectConfirmationTranscript(leg: .oneScanClaim, bindingHash:)`
    /// — was not exactly 64 lowercase hex characters. SAME shape as
    /// `invalidAcceptHash`/`invalidQrPayloadHash`, kept separate for the
    /// same self-describing-error-case reason.
    case invalidDepositHash
    /// A post-quantum signing key (`pq_signing_public_key` and its
    /// one-scan siblings) was not exactly 1952 bytes or did not parse as an
    /// ML-DSA-65 public key. Associated value: the byte count.
    case invalidPQSigningKey(Int)
    /// An X-Wing public key (`kem_public_key` /
    /// `responder_kem_public_key`) was not exactly 1216 bytes or did not
    /// parse. Associated value: the byte count.
    case invalidKEMPublicKey(Int)
    /// An X-Wing ciphertext (`kem_ciphertext`) was not exactly 1120 bytes.
    /// Associated value: the byte count.
    case invalidKEMCiphertext(Int)
    /// An ML-DSA-65 key commitment (`initiator_pq_signing_key_commitment`)
    /// was not exactly 32 bytes. Associated value: the byte count.
    case invalidPQSigningKeyCommitment(Int)
    /// A `pq_carrier_capability` (wire 0.2, legs 2 and 3) was not exactly
    /// 16 bytes. Associated value: the byte count.
    case invalidPQCarrierCapability(Int)
    /// A `pq_carrier_hash` (wire 0.2, legs 2 and 3) was not exactly 32
    /// bytes. Associated value: the byte count.
    case invalidPQCarrierHash(Int)
}

/// The sender side of the `display_name` cap (PROTOCOL.md §8.2, wire 0.2):
/// a name is at most 256 UTF-8 bytes on the wire, and a receiver refuses a
/// longer one (`invalid_display_name`). A sender does not refuse a long
/// name a human typed: it shortens it here, at an extended grapheme cluster
/// boundary, so no character (an emoji ZWJ sequence, a letter and its
/// combining marks, a flag) is ever cut in half. `ConnectFlow.makeRequest`
/// and `.makeAccept` apply it; a caller building a `ConnectRequest`,
/// `ConnectAccept`, `OneScanInvite` or `OneScanDeposit` directly applies it
/// before the initializer, which validates and never truncates.
public enum ConnectDisplayName {
    /// The wire cap, in UTF-8 bytes.
    public static let maxUTF8Bytes = ConnectValidation.maxDisplayNameUTF8Bytes

    /// `name` unchanged when it fits; otherwise its longest prefix of whole
    /// grapheme clusters that is at most `maxUTF8Bytes` UTF-8 bytes. The
    /// result is a byte prefix of `name`. It is not re-validated here: a
    /// name made only of whitespace, or carrying a control character, is
    /// still refused by the message initializer.
    public static func truncated(_ name: String) -> String {
        guard name.utf8.count > maxUTF8Bytes else { return name }
        var end = name.startIndex
        var bytes = 0
        var index = name.startIndex
        while index < name.endIndex {
            let next = name.index(after: index)
            let size = name.utf8.distance(from: index, to: next)
            guard bytes + size <= maxUTF8Bytes else { break }
            bytes += size
            end = next
            index = next
        }
        return String(name[..<end])
    }
}

/// Shared validation for `ConnectRequest`/`ConnectAccept`'s fields — this
/// is the FIRST message type a stranger's agent can send ("no cold
/// outreach"), so every field here is unauthenticated peer input and
/// validated accordingly, before a human ever sees it.
enum ConnectValidation {
    /// Peer-supplied display names are capped well below anything a
    /// legitimate human name needs — an unbounded string from an
    /// unauthenticated peer is a cheap memory/storage/rendering DoS
    /// vector (this handshake happens before any human-confirm gate).
    ///
    /// Wire 0.2 (Dayward 0.7): measured in UTF-8 BYTES, not Unicode
    /// scalars (PROTOCOL.md §8.2). 256 scalars of 4-byte characters made a
    /// 1 KB name and pushed the connect-accept link past its 1536-byte
    /// ceiling; 256 bytes keeps every legal connect link under it. A
    /// sender shortens a longer name with `ConnectDisplayName.truncated`.
    static let maxDisplayNameUTF8Bytes = 256

    /// Same DoS-cap rationale as `maxDisplayNameLength` — a caller-minted
    /// session id (typically a UUID string, 36 characters) never needs
    /// anywhere near this; generous headroom, not a tight fit.
    static let maxSessionIdLength = 256

    /// Same posture as `ICSTextValidation.isSafeCommonName`
    /// (ICS/ICSEvent.swift): a peer-supplied name is exactly the kind of
    /// string a control-character/injection payload rides on.
    ///
    /// Three checks: (1) non-empty AFTER trimming whitespace — whitespace
    /// isn't a control character, so an all-whitespace name would slip
    /// past check (2) alone; (2) no ASCII control character (`< 0x20` or
    /// `0x7F`) and no `Bidi_Control=Yes` scalar anywhere in the ORIGINAL
    /// (untrimmed) value; (3) at most `maxDisplayNameUTF8Bytes` UTF-8
    /// bytes.
    ///
    /// PEER-VISIBLE TEXT — AND THE HEADLINE CASE FOR THE BIDI HALF OF CHECK
    /// (2) (`Spec/SECURITY.md` §15.4). `display_name` is the only
    /// peer-supplied string this protocol asks an application to
    /// interpolate into the application's OWN sentence — *"«name» wants to
    /// connect with you."* — on the one screen whose entire job is to state
    /// what a human is about to authorise. An unframed U+202E RIGHT-TO-LEFT
    /// OVERRIDE reorders that sentence before the human reads it.
    ///
    /// BOTH HALVES OF CHECK (2) REPORT `invalidDisplayName`. The reason
    /// string is a port-observable CLASS of rejection. See
    /// `WireTextValidation.hasDisallowedControl`.
    static func validateDisplayName(_ value: String) throws {
        guard !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw ConnectError.invalidDisplayName
        }
        guard !WireTextValidation.hasDisallowedControl(value) else {
            throw ConnectError.invalidDisplayName
        }
        guard value.utf8.count <= maxDisplayNameUTF8Bytes else {
            throw ConnectError.invalidDisplayName
        }
    }

    /// Raw X25519 public keys are always exactly 32 bytes; anything else
    /// can never be a valid `Curve25519.KeyAgreement.PublicKey` and is
    /// rejected here rather than surfacing later as an opaque
    /// `CryptoKitError` wherever the key is first used.
    ///
    /// NON-CANONICAL ENCODINGS ARE ALSO REJECTED, and the reason is
    /// specific to key confirmation rather than general hygiene. X25519
    /// MASKS THE HIGH BIT of the u-coordinate before scalar multiplication.
    /// MEASURED: taking a genuine CryptoKit-generated public key and
    /// setting bit 255 of byte 31 yields a DIFFERENT 32-byte string whose
    /// shared secret is BYTE-IDENTICAL to the original's. Two consequences,
    /// both bad once `ConnectKeyConfirmation` exists:
    ///   1. A tag would prove possession of the private half of an
    ///      EQUIVALENCE CLASS of byte strings, not of the exact bytes the
    ///      peer advertised — which is precisely the property key
    ///      confirmation claims to establish.
    ///   2. An application's byte-equality comparison of agreement keys
    ///      could be driven down the wrong branch by a functionally
    ///      identical key.
    /// The rule is "reject when the little-endian value is `>= 2^255 −
    /// 19`", which covers both the high-bit twin (any value with bit 255
    /// set is `>= 2^255 > p`) and the three unreduced representatives
    /// `p`, `p+1`, `p+2`… MEASURED SAFE FOR HONEST KEYS: 0 of 2000
    /// CryptoKit-generated public keys had the high bit set and 0 of 2000
    /// were `>= p` — mathematically unsurprising, since a u-coordinate is
    /// always a reduced field element. These are PUBLIC values, so there
    /// is no constant-time obligation and the early-exit comparison below
    /// is fine.
    static func validateAgreementPublicKey(_ value: Data) throws {
        guard value.count == 32 else {
            throw ConnectError.invalidAgreementKey(value.count)
        }
        guard isCanonicalAgreementPublicKey(value) else {
            throw ConnectError.nonCanonicalAgreementKey
        }
    }

    /// `value`, read as a 32-byte little-endian integer, is strictly less
    /// than `p = 2^255 − 19`. Split out from `validateAgreementPublicKey`
    /// as a predicate so tests can state the property directly, and so
    /// the comparison itself is readable.
    ///
    /// `p` little-endian is `ED FF … FF 7F`. The loop walks from the MOST
    /// significant byte down and returns at the first difference; falling
    /// off the end means `value == p` exactly, which is NOT canonical
    /// (`p ≡ 0`).
    static func isCanonicalAgreementPublicKey(_ value: Data) -> Bool {
        guard value.count == 32 else { return false }
        let bytes = [UInt8](value)
        var modulus = [UInt8](repeating: 0xFF, count: 32)
        modulus[0] = 0xED
        modulus[31] = 0x7F
        for index in stride(from: 31, through: 0, by: -1) where bytes[index] != modulus[index] {
            return bytes[index] < modulus[index]
        }
        return false
    }

    /// A 32-byte `PQSigningKeyCommitment` (SHA-256 output). Shape only:
    /// whether a key matches it is checked where the key arrives.
    static func validatePQSigningKeyCommitment(_ value: Data) throws {
        guard value.count == PQSigningKeyCommitment.byteCount else {
            throw ConnectError.invalidPQSigningKeyCommitment(value.count)
        }
    }

    /// A 1952-byte ML-DSA-65 public key that parses. Length is checked
    /// before the bytes reach the parser.
    static func validatePQSigningPublicKey(_ value: Data) throws {
        do {
            _ = try CompositeVerifyingKey.parseMLDSA65(value)
        } catch {
            throw ConnectError.invalidPQSigningKey(value.count)
        }
    }

    /// A 1216-byte X-Wing public key whose ML-KEM part passes the FIPS 203
    /// modulus check (`XWingInputChecks`) and that parses.
    static func validateKEMPublicKey(_ value: Data) throws {
        guard value.count == PostQuantumSizes.kemPublicKey,
              XWingInputChecks.mlKEMEncapsulationKeyPassesModulusCheck(value) else {
            throw ConnectError.invalidKEMPublicKey(value.count)
        }
        do {
            _ = try XWingMLKEM768X25519.PublicKey(rawRepresentation: value)
        } catch {
            throw ConnectError.invalidKEMPublicKey(value.count)
        }
    }

    /// An X-Wing ciphertext: exactly 1120 bytes. (There is no structural
    /// check beyond the length; a garbled ciphertext decapsulates to an
    /// unrelated secret and the key-confirmation tag refuses it.)
    static func validatePQCarrierCapability(_ value: Data) throws {
        guard value.count == ConnectPQCarrier.capabilityByteCount else {
            throw ConnectError.invalidPQCarrierCapability(value.count)
        }
    }

    static func validatePQCarrierHash(_ value: Data) throws {
        guard value.count == ConnectPQCarrier.hashByteCount else {
            throw ConnectError.invalidPQCarrierHash(value.count)
        }
    }

    static func validateKEMCiphertext(_ value: Data) throws {
        guard value.count == PostQuantumSizes.kemCiphertext else {
            throw ConnectError.invalidKEMCiphertext(value.count)
        }
    }

    /// `ConnectAccept.keyConfirmation` / `ConnectAck.keyConfirmation` — the
    /// 32-byte HMAC-SHA256 tag proving the sender holds the private half of
    /// the X25519 key it advertised. Mirrors `validateAgreementPublicKey`'s
    /// posture exactly: a fixed-length raw byte field, checked for length
    /// at construction AND at decode, so no value of either type can exist
    /// carrying a wrong-sized tag.
    ///
    /// SHAPE ONLY. Whether the tag VERIFIES is the application layer's job:
    /// this package has no concept of the pending pairing this session
    /// names, which is where the local identity and the peer material for
    /// the transcript's role slots live.
    static func validateKeyConfirmation(_ value: Data) throws {
        guard value.count == ConnectKeyConfirmation.tagByteCount else {
            throw ConnectError.invalidKeyConfirmation(value.count)
        }
    }

    /// The handshake session id, inside the signed payload of both
    /// `ConnectRequest` and `ConnectAccept` (the unsigned link path also
    /// carries it — see `ConnectProofOfPossession.swift`'s file doc for the
    /// attack a signed copy closes). Not a UUID-shape check on purpose:
    /// this package only requires safe, bounded text. A caller that wants a
    /// specific shape enforces that itself.
    ///
    /// Same three checks as `validateDisplayName`, IN THE SAME ORDER:
    /// non-empty after trimming, then no ASCII control character and no
    /// `Bidi_Control=Yes` scalar in the untrimmed value, then at most
    /// `maxSessionIdLength` Unicode scalars.
    ///
    /// IDENTIFIER, not peer-visible prose. A `session_id` is an opaque
    /// caller-minted handle that nothing renders to a human, so §15.4's
    /// reordering attack does not reach it — but a bidi control in an
    /// identifier has no legitimate reading at all, so the rule applies
    /// here too and the class is closed rather than one instance of it. No
    /// vector accepts an identifier carrying one.
    ///
    /// NOTE THE ORDER, AND DO NOT UNIFY IT WITH
    /// `ThreadMessageFieldValidation.validateText`'s, which runs the
    /// control scan FIRST on purpose. There, §9.8 pins the reason
    /// strings and one input must get exactly one answer; here no vector
    /// pins the reason for a whitespace-and-control mixture, so
    /// emptiness-first costs nothing and is the more useful report.
    static func validateSessionId(_ value: String) throws {
        guard !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw ConnectError.invalidSessionId
        }
        guard !WireTextValidation.hasDisallowedControl(value) else {
            throw ConnectError.invalidSessionId
        }
        guard value.unicodeScalars.count <= maxSessionIdLength else {
            throw ConnectError.invalidSessionId
        }
    }

    /// `ConnectAccept.requestHash` — the lowercase hex SHA-256 digest of
    /// the EXACT UTF-8 bytes of the `SignedConnectRequest` compact JWS
    /// string this accept answers (`SignedConnectRequest.requestHash`,
    /// `ConnectProofOfPossession.swift` — see that property's doc for the
    /// exact algorithm). Shape only, mirroring `PairID.derive`'s own output
    /// format exactly (both are SHA-256 hex digests): exactly 64
    /// characters, each `0`-`9` or lowercase `a`-`f`. This does NOT (and
    /// cannot) confirm the hash actually corresponds to any REAL request —
    /// only that it is SHAPED like one; the actual binding check (does this
    /// hash match the request THIS device sent?) is the receiving
    /// application's job, one layer up.
    static func validateRequestHash(_ value: String) throws {
        guard value.utf8.count == 64 else {
            throw ConnectError.invalidRequestHash
        }
        let isLowercaseHex = value.utf8.allSatisfy { byte in
            (byte >= 0x30 && byte <= 0x39) || (byte >= 0x61 && byte <= 0x66) // '0'-'9' or 'a'-'f'
        }
        guard isLowercaseHex else {
            throw ConnectError.invalidRequestHash
        }
    }

    /// `ConnectAck.acceptHash` — the lowercase hex SHA-256 digest of the
    /// EXACT UTF-8 bytes of the `SignedConnectAccept` compact JWS string
    /// this ack answers (`SignedConnectAccept.acceptHash`,
    /// `ConnectProofOfPossession.swift` — see that property's doc).
    /// IDENTICAL shape check to `validateRequestHash` (both are SHA-256 hex
    /// digests of a compact JWS string) — kept as a SEPARATE function, not
    /// a shared call, purely so each field's error case stays distinct and
    /// self-describing at the call site (mirrors `validateRequestHash`'s
    /// own doc: "shape only" — the actual "does this hash match the accept
    /// I actually sent" check is the receiving application's job, one layer
    /// up).
    static func validateAcceptHash(_ value: String) throws {
        guard value.utf8.count == 64 else {
            throw ConnectError.invalidAcceptHash
        }
        let isLowercaseHex = value.utf8.allSatisfy { byte in
            (byte >= 0x30 && byte <= 0x39) || (byte >= 0x61 && byte <= 0x66) // '0'-'9' or 'a'-'f'
        }
        guard isLowercaseHex else {
            throw ConnectError.invalidAcceptHash
        }
    }

    /// One-scan pairing (`OneScanPairing.swift`): `OneScanDeposit
    /// .qrPayloadHash` — the lowercase hex SHA-256 digest of the EXACT
    /// canonical bytes of the `OneScanInvite` QR payload B scanned.
    /// IDENTICAL shape check to `validateRequestHash`/`validateAcceptHash`
    /// (both are SHA-256 hex digests) — kept SEPARATE purely so this
    /// field's error case stays distinct and self-describing at the call
    /// site, mirroring those two functions' own doc.
    static func validateQrPayloadHash(_ value: String) throws {
        guard value.utf8.count == 64 else {
            throw ConnectError.invalidQrPayloadHash
        }
        let isLowercaseHex = value.utf8.allSatisfy { byte in
            (byte >= 0x30 && byte <= 0x39) || (byte >= 0x61 && byte <= 0x66) // '0'-'9' or 'a'-'f'
        }
        guard isLowercaseHex else {
            throw ConnectError.invalidQrPayloadHash
        }
    }

    /// One-scan pairing: `OneScanConfirm.depositHash` — the lowercase hex
    /// SHA-256 digest of the EXACT UTF-8 bytes of the `SignedEnvelope`
    /// JWS carrying B's `OneScanDeposit`. IDENTICAL shape check to
    /// `validateRequestHash`/`validateAcceptHash`/`validateQrPayloadHash`,
    /// kept separate for the same reason.
    static func validateDepositHash(_ value: String) throws {
        guard value.utf8.count == 64 else {
            throw ConnectError.invalidDepositHash
        }
        let isLowercaseHex = value.utf8.allSatisfy { byte in
            (byte >= 0x30 && byte <= 0x39) || (byte >= 0x61 && byte <= 0x66) // '0'-'9' or 'a'-'f'
        }
        guard isLowercaseHex else {
            throw ConnectError.invalidDepositHash
        }
    }

    /// Confirms `value` parses as a well-formed `did:key` — SHAPE
    /// validation only (mirrors `DIDKey.decode`'s own checks); it does
    /// NOT confirm `value` is actually the DID of whoever sent this
    /// message (there is no signature over a `ConnectRequest`/
    /// `ConnectAccept` binding it to `signingDID` — that trust is
    /// established later, by the double-gate human confirmation itself,
    /// not by this type).
    static func validateSigningDID(_ value: String) throws {
        do {
            _ = try DIDKey.decode(value)
        } catch {
            throw ConnectError.invalidSigningDID
        }
    }
}

/// The FIRST message in the connect handshake: A announces itself to B. "No
/// cold outreach": a `ConnectRequest` is the only message type allowed to
/// open a brand-new relationship.
///
/// THE DOUBLE GATE: `ConnectRequest` → a human on B's side accepts →
/// `ConnectAccept` → a human on A's side acknowledges. No other Dayward
/// message type may be sent or accepted for a pair until BOTH sides of that
/// gate have closed; enforcing that is the receiving application's job, not
/// something this type checks itself.
///
/// `sessionId` is inside the signed payload as well as in the unsigned URL
/// path, so an application can reject any mismatch between the two BEFORE
/// trusting either — see `ConnectProofOfPossession.swift`'s file doc for
/// the cross-session replay this closes.
///
/// 0.7 (wire 0.2): THIS LEG STAYS SMALL. It rides a link a person taps or
/// pastes into a chat app, so it carries no post-quantum key: only
/// `initiatorPQSigningKeyCommitment`, the 32-byte SHA-256 of the
/// initiator's ML-DSA-65 key, and it is signed with Ed25519 ALONE
/// (`JWSPurpose.connectRequest`, RFC 8037 `EdDSA`). The key itself arrives
/// on leg 3 in the composite-signed PQ carrier
/// (`ConnectAckCarrier.pqSigningPublicKey`) and the responder refuses it
/// unless it matches this commitment
/// (`ConnectAckCarrier.verify(_:for:initiatorPQSigningKeyCommitment:)`).
///
/// WIRE CONTRACT: `display_name`, `signing_did`, `agreement_public_key`
/// (standard base64 of raw 32-byte X25519 public key bytes), `sent_at`,
/// `session_id`, `initiator_pq_signing_key_commitment` (standard base64 of
/// 32 bytes).
public struct ConnectRequest: Codable, Sendable, Equatable {
    /// Shown to the recipient's human before they decide to accept.
    public let displayName: String
    /// The sender's `PairIdentity.did` (signing `did:key`).
    public let signingDID: String
    /// Raw X25519 agreement public key bytes — not a `did:key` (see
    /// `PairIdentity`'s doc for why).
    public let agreementPublicKey: Data
    /// Caller-injected, never `Date()`; floored to a whole second at
    /// construction AND decode — mirrors `DaywardMessageHeader.sentAt`.
    public let sentAt: Date
    /// The caller-minted handshake session id — see this type's doc and
    /// `ConnectValidation.validateSessionId`'s doc for the shape this
    /// enforces (and does NOT enforce — no UUID-format requirement at this
    /// layer).
    public let sessionId: String

    /// `PQSigningKeyCommitment.commitment(to:)` of the initiator's ML-DSA-65
    /// public key — 32 bytes. Signed (Ed25519) as part of this payload, so
    /// it is bound to `signingDID`; the key it commits to is checked against
    /// it on leg 3, and it is bound into the `PairSecret` transcript.
    public let initiatorPQSigningKeyCommitment: Data

    public init(
        displayName: String, signingDID: String, agreementPublicKey: Data, sentAt: Date, sessionId: String,
        initiatorPQSigningKeyCommitment: Data
    ) throws {
        try ConnectValidation.validateDisplayName(displayName)
        try ConnectValidation.validateSigningDID(signingDID)
        try ConnectValidation.validateAgreementPublicKey(agreementPublicKey)
        try ConnectValidation.validateSessionId(sessionId)
        try ConnectValidation.validatePQSigningKeyCommitment(initiatorPQSigningKeyCommitment)
        self.displayName = displayName
        self.signingDID = signingDID
        self.agreementPublicKey = agreementPublicKey
        self.sentAt = Date(timeIntervalSince1970: sentAt.timeIntervalSince1970.rounded(.down))
        self.sessionId = sessionId
        self.initiatorPQSigningKeyCommitment = initiatorPQSigningKeyCommitment
    }

    private enum CodingKeys: String, CodingKey {
        case displayName = "display_name"
        case signingDID = "signing_did"
        case agreementPublicKey = "agreement_public_key"
        case sentAt = "sent_at"
        case sessionId = "session_id"
        case initiatorPQSigningKeyCommitment = "initiator_pq_signing_key_commitment"
    }

    /// Routes through `init` so a hand-crafted payload can't smuggle an
    /// invalid display name, fractional-second `sent_at`, or malformed
    /// `sessionId` past decode.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(
            displayName: try container.decode(String.self, forKey: .displayName),
            signingDID: try container.decode(String.self, forKey: .signingDID),
            agreementPublicKey: try container.decode(Data.self, forKey: .agreementPublicKey),
            sentAt: try container.decode(Date.self, forKey: .sentAt),
            sessionId: try container.decode(String.self, forKey: .sessionId),
            initiatorPQSigningKeyCommitment: try container.decode(Data.self, forKey: .initiatorPQSigningKeyCommitment)
        )
    }
}

/// The SECOND message: B's accept of A's `ConnectRequest`, echoing B's
/// own identity back. Still behind the second half of the double gate —
/// see `ConnectRequest`'s doc: this message existing is not itself the
/// end of the gate, a human ack on A's side is. A distinct type, not a
/// type alias — its wire shape is `ConnectRequest`'s PLUS ONE FIELD
/// (`requestHash`, below), and the two are signed under DISTINCT JWS
/// purposes (`JWSPurpose.connectAccept` vs `.connectRequest` —
/// `ConnectProofOfPossession.swift`) — different handshake steps, not
/// wire-interchangeable.
///
/// `requestHash` is the field `ConnectRequest` does NOT have. It binds an
/// accept to the SPECIFIC request it answers: it MUST equal
/// `SignedConnectRequest.requestHash` (`ConnectProofOfPossession.swift`)
/// for that request — a lowercase hex SHA-256 digest of the request's own
/// compact JWS bytes. See `ConnectProofOfPossession.swift`'s file doc for
/// the attack this closes, and `ConnectValidation.validateRequestHash`'s
/// doc for the shape this enforces (shape only — the "does this hash match
/// what I sent" check is the application's job, one layer up).
///
/// `keyConfirmation` (`rdv-kc-v1`, keyed from the X25519 secret alone — no
/// KEM secret exists yet when this leg is built; see
/// `ConnectConfirmationLeg.usesPairSecret`) is the SECOND field
/// `ConnectRequest` does not have, and the one that closes the agreement-key substitution
/// (unknown key share): B's 32-byte HMAC-SHA256 tag proving it holds the
/// private half of the `agreement_public_key` it advertises — see
/// `ConnectKeyConfirmation.swift`'s file doc for the whole construction and
/// the attack. THREE THINGS ABOUT THIS FIELD ARE LOAD-BEARING:
///  1. IT IS REQUIRED, NEVER OPTIONAL. `decode`, never `decodeIfPresent`;
///     a non-Optional property; no `if let` fallthrough anywhere in this
///     package or its callers. An optional field with a fallback is a
///     DOWNGRADE ORACLE — Mallory simply omits it. An absent field throws
///     `DecodingError.keyNotFound` at decode, BEFORE any signature check
///     runs.
///  2. IT LIVES INSIDE THE SIGNED PAYLOAD, not alongside the JWS in
///     `SignedConnectAccept`. As a sibling of `jws` an attacker strips it
///     and the signature still verifies. Inside, there are two
///     independent barriers: stripping fails the decode, tampering fails
///     the Ed25519 signature.
///  3. IT IS `Data`, NOT A 64-HEX `String`, deliberately. It matches
///     `agreement_public_key`'s existing base64 encoding, needs no hex
///     codec, HMAC wants bytes — and it makes the parameter
///     TYPE-DISTINCT from the adjacent 64-hex `String` `requestHash`, so
///     a transposed call site fails to COMPILE instead of silently
///     comparing the wrong things.
/// COMPATIBILITY: a build without this field cannot produce an accept this
/// build will decode, and vice versa — both devices must run the same build
/// to complete a NEW pairing. Existing `.active` pairs are entirely
/// unaffected (nothing about the message path changes).
///
/// 0.7 (wire 0.2): THIS LEG STAYS SMALL, like leg 1. It rides a link, so it
/// is signed with Ed25519 ALONE (`JWSPurpose.connectAccept`, `EdDSA`) and
/// carries none of the responder's post-quantum keys. They travel in the
/// leg's PQ CARRIER (`ConnectAcceptCarrier`, `ConnectPQCarrier.swift`), a
/// composite-signed blob the responder posts to the relay BEFORE it shares
/// this link, at the mailbox `ConnectPQCarrier.mailboxAddress(capability:)`
/// derives from `pqCarrierCapability`. `pqCarrierHash` is SHA-256 of the
/// carrier's exact bytes: the initiator refuses any carrier that does not
/// hash to it, before it decodes or verifies anything in it.
///
/// WIRE CONTRACT: `display_name`, `signing_did`, `agreement_public_key`,
/// `sent_at`, `session_id` (all as `ConnectRequest`), PLUS `request_hash`,
/// `key_confirmation`, `pq_carrier_capability` (standard base64 of 16
/// bytes) and `pq_carrier_hash` (standard base64 of 32 bytes).
public struct ConnectAccept: Codable, Sendable, Equatable {
    public let displayName: String
    public let signingDID: String
    public let agreementPublicKey: Data
    public let sentAt: Date
    /// See this type's doc and `ConnectRequest.sessionId`'s doc. MUST equal
    /// the `sessionId` of the `ConnectRequest` this accept answers; the
    /// application layer is responsible for checking that (this package
    /// only validates SHAPE, not cross-message agreement).
    public let sessionId: String
    /// See this type's doc. `SignedConnectRequest.requestHash` of the EXACT
    /// request this accept answers.
    public let requestHash: String
    /// See this type's doc. B's 32-byte HMAC-SHA256 key-confirmation tag
    /// over `ConnectConfirmationTranscript(leg: .accept, bindingHash:
    /// requestHash, …)`. REQUIRED; there is no valid `ConnectAccept`
    /// without one.
    public let keyConfirmation: Data

    /// 16 fresh random bytes naming the relay mailbox of this leg's PQ
    /// carrier (`ConnectPQCarrier.mailboxAddress(capability:)`). Only a
    /// holder of this link can compute that address.
    public let pqCarrierCapability: Data

    /// SHA-256 of the exact bytes of this leg's PQ carrier
    /// (`ConnectPQCarrier.hash(of:)`), 32 bytes.
    public let pqCarrierHash: Data

    public init(
        displayName: String, signingDID: String, agreementPublicKey: Data, sentAt: Date,
        sessionId: String, requestHash: String, keyConfirmation: Data,
        pqCarrierCapability: Data, pqCarrierHash: Data
    ) throws {
        try ConnectValidation.validateDisplayName(displayName)
        try ConnectValidation.validateSigningDID(signingDID)
        try ConnectValidation.validateAgreementPublicKey(agreementPublicKey)
        try ConnectValidation.validateSessionId(sessionId)
        try ConnectValidation.validateRequestHash(requestHash)
        try ConnectValidation.validateKeyConfirmation(keyConfirmation)
        try ConnectValidation.validatePQCarrierCapability(pqCarrierCapability)
        try ConnectValidation.validatePQCarrierHash(pqCarrierHash)
        self.displayName = displayName
        self.signingDID = signingDID
        self.agreementPublicKey = agreementPublicKey
        self.sentAt = Date(timeIntervalSince1970: sentAt.timeIntervalSince1970.rounded(.down))
        self.sessionId = sessionId
        self.requestHash = requestHash
        self.keyConfirmation = keyConfirmation
        self.pqCarrierCapability = pqCarrierCapability
        self.pqCarrierHash = pqCarrierHash
    }

    /// The relay mailbox this leg's PQ carrier was posted to — what the
    /// initiator fetches (`GET /pair/{address}/messages`) before it calls
    /// `ConnectFlow.makeAck`.
    public var pqCarrierMailboxAddress: String {
        // Force-try is safe: the capability's length was validated at init.
        // swiftlint:disable:next force_try
        try! ConnectPQCarrier.mailboxAddress(capability: pqCarrierCapability)
    }

    private enum CodingKeys: String, CodingKey {
        case displayName = "display_name"
        case signingDID = "signing_did"
        case agreementPublicKey = "agreement_public_key"
        case sentAt = "sent_at"
        case sessionId = "session_id"
        case requestHash = "request_hash"
        case keyConfirmation = "key_confirmation"
        case pqCarrierCapability = "pq_carrier_capability"
        case pqCarrierHash = "pq_carrier_hash"
    }

    /// `container.decode`, NEVER `decodeIfPresent`, for
    /// `key_confirmation` — see this type's doc, point 1. An accept
    /// missing the field fails HERE, with `DecodingError.keyNotFound`,
    /// before any signature or transcript check runs.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(
            displayName: try container.decode(String.self, forKey: .displayName),
            signingDID: try container.decode(String.self, forKey: .signingDID),
            agreementPublicKey: try container.decode(Data.self, forKey: .agreementPublicKey),
            sentAt: try container.decode(Date.self, forKey: .sentAt),
            sessionId: try container.decode(String.self, forKey: .sessionId),
            requestHash: try container.decode(String.self, forKey: .requestHash),
            keyConfirmation: try container.decode(Data.self, forKey: .keyConfirmation),
            pqCarrierCapability: try container.decode(Data.self, forKey: .pqCarrierCapability),
            pqCarrierHash: try container.decode(Data.self, forKey: .pqCarrierHash)
        )
    }
}

/// The THIRD message in the connect handshake: A's completion
/// acknowledgement of B's `ConnectAccept`. The double gate in
/// `ConnectRequest`'s doc has TWO closes: B accepts, THEN A acknowledges.
/// Producing an accept is not completion: B MUST NOT use the pair until a
/// verified `ConnectAck` arrives, and without this message B has no way to
/// learn whether A ever completed.
///
/// DELIBERATELY A SMALL, DISTINCT SHAPE — not `ConnectRequest`/
/// `ConnectAccept` plus one field, unlike how `ConnectAccept` relates to
/// `ConnectRequest`: an ack conveys no NEW identity (no `displayName`, no
/// `agreementPublicKey` — both sides already exchanged and trusted those
/// during the first two legs), so there is nothing here for a
/// role-confusion attack to even reuse. What it MUST bind — the transcript
/// — is exactly three required fields, none of them forger-omittable:
///  - `sessionId`: the SAME handshake session id `ConnectRequest`/
///    `ConnectAccept.sessionId` carry — lets the receiving application
///    cross-check the signed claim against the unsigned link path it
///    arrived under, exactly the transcript-binding pattern
///    `ConnectRequest`/`ConnectAccept`'s own docs describe.
///  - `signingDID`: A's own `did:key` — PoP's self-binding (`SignedConnectAck
///    .sign`) already requires this to equal the actual signing key, and
///    the receiving application additionally requires it to equal the
///    SPECIFIC peer DID B recorded for this pair (never merely "any valid
///    DID") — an ack from anyone else is refused.
///  - `acceptHash`: `SignedConnectAccept.acceptHash`
///    (`ConnectProofOfPossession.swift`) of the EXACT accept JWS this ack
///    answers — binds the ack to the SPECIFIC accept B actually sent, the
///    same transcript-binding role `ConnectAccept.requestHash` plays for
///    the request/accept pair.
///  - `keyConfirmation` (`rdv-kc-v1`): A's 32-byte HMAC-SHA256 tag proving
///    A holds the private half of the `agreement_public_key` it advertised
///    back on LEG 1. This is the field that makes leg 1's silence safe: B
///    recorded A's advertised key provisionally, refused all traffic on it,
///    and only becomes usable when THIS tag verifies. Every point in
///    `ConnectAccept.keyConfirmation`'s doc applies verbatim — required
///    never optional, inside the signed payload, and `Data` rather than a
///    64-hex `String` so it cannot be transposed with the adjacent
///    `acceptHash` without a compile error. Its transcript binds
///    `acceptHash` ONLY, not `requestHash`, and
///    `ConnectConfirmationTranscript.bindingHash`'s doc explains why that
///    transitively covers the whole prior transcript.
///
/// 0.7 (wire 0.2): like legs 1 and 2, THIS LEG STAYS SMALL and is signed
/// with Ed25519 alone (`JWSPurpose.connectAck`). The initiator's
/// post-quantum material — its ML-DSA-65 key (which must match leg 1's
/// `initiator_pq_signing_key_commitment`) and the X-Wing ciphertext — rides
/// the leg's PQ CARRIER (`ConnectAckCarrier`), posted to the relay before
/// this link is shared, at the mailbox derived from `pqCarrierCapability`;
/// `pqCarrierHash` is SHA-256 of its exact bytes. `keyConfirmation` (leg
/// `.ack`) is keyed from the `PairSecret`, whose transcript binds both
/// carriers' capabilities and hashes.
///
/// WIRE CONTRACT: `session_id`, `signing_did`, `accept_hash`,
/// `key_confirmation`, `pq_carrier_capability`, `pq_carrier_hash`.
public struct ConnectAck: Codable, Sendable, Equatable {
    /// The handshake session id — see this type's doc.
    public let sessionId: String
    /// The acknowledger's (A's) signing `did:key`.
    public let signingDID: String
    /// `SignedConnectAccept.acceptHash` of the accept this ack answers.
    public let acceptHash: String
    /// See this type's doc. A's key-confirmation tag over
    /// `ConnectConfirmationTranscript(leg: .ack, bindingHash: acceptHash,
    /// …)`. REQUIRED; there is no valid `ConnectAck` without one.
    public let keyConfirmation: Data
    /// 16 fresh random bytes naming the relay mailbox of this leg's PQ
    /// carrier — see `ConnectAccept.pqCarrierCapability`.
    public let pqCarrierCapability: Data
    /// SHA-256 of the exact bytes of this leg's PQ carrier, 32 bytes.
    public let pqCarrierHash: Data

    public init(
        sessionId: String, signingDID: String, acceptHash: String, keyConfirmation: Data,
        pqCarrierCapability: Data, pqCarrierHash: Data
    ) throws {
        try ConnectValidation.validateSessionId(sessionId)
        try ConnectValidation.validateSigningDID(signingDID)
        try ConnectValidation.validateAcceptHash(acceptHash)
        try ConnectValidation.validateKeyConfirmation(keyConfirmation)
        try ConnectValidation.validatePQCarrierCapability(pqCarrierCapability)
        try ConnectValidation.validatePQCarrierHash(pqCarrierHash)
        self.sessionId = sessionId
        self.signingDID = signingDID
        self.acceptHash = acceptHash
        self.keyConfirmation = keyConfirmation
        self.pqCarrierCapability = pqCarrierCapability
        self.pqCarrierHash = pqCarrierHash
    }

    /// The relay mailbox this leg's PQ carrier was posted to — what the
    /// responder fetches before it calls `ConnectFlow.completeAsResponder`.
    public var pqCarrierMailboxAddress: String {
        // Force-try is safe: the capability's length was validated at init.
        // swiftlint:disable:next force_try
        try! ConnectPQCarrier.mailboxAddress(capability: pqCarrierCapability)
    }

    private enum CodingKeys: String, CodingKey {
        case sessionId = "session_id"
        case signingDID = "signing_did"
        case acceptHash = "accept_hash"
        case keyConfirmation = "key_confirmation"
        case pqCarrierCapability = "pq_carrier_capability"
        case pqCarrierHash = "pq_carrier_hash"
    }

    /// Routes through `init` so a hand-crafted payload can't smuggle a
    /// malformed `sessionId`/`signingDID`/`acceptHash`/`keyConfirmation`
    /// past decode — and, `decode`, NEVER `decodeIfPresent`, so an ack with
    /// the tag stripped fails here rather than being treated as an
    /// unconfirmed-but-acceptable ack.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(
            sessionId: try container.decode(String.self, forKey: .sessionId),
            signingDID: try container.decode(String.self, forKey: .signingDID),
            acceptHash: try container.decode(String.self, forKey: .acceptHash),
            keyConfirmation: try container.decode(Data.self, forKey: .keyConfirmation),
            pqCarrierCapability: try container.decode(Data.self, forKey: .pqCarrierCapability),
            pqCarrierHash: try container.decode(Data.self, forKey: .pqCarrierHash)
        )
    }
}

// MARK: - Connect freshness

/// Errors from `ConnectFreshness.validate`.
///
/// TWO DISTINCT cases, not one collapsed "not fresh" case. A caller may
/// show both to a human as the same message, but "too old" and "claims to
/// be from the future" point at different root causes when debugging (a
/// slow human, a wrong sender clock, a replayed link).
public enum ConnectFreshnessError: Error, Equatable, Sendable {
    /// `now` was more than `maxAge` after `sentAt` — the ordinary "this
    /// link sat around too long" case. Associated value is the actual
    /// elapsed interval (`now.timeIntervalSince(sentAt)`), for a caller
    /// that wants to log or display it.
    case expired(age: TimeInterval)
    /// `sentAt` was more than `futureTolerance` after `now` — `sentAt`
    /// claims an instant the verifier has not reached yet. Since `sentAt`
    /// lives inside the PoP-SIGNED payload (`ConnectRequest`/
    /// `ConnectAccept` — both are only ever handed to this check AFTER
    /// `SignedConnectRequest.verifyAndExtract`/`SignedConnectAccept.verifyAndExtract`
    /// succeed), this is not a tamperable field in transit — whatever it
    /// says is genuinely what the SENDER's own clock read at signing time.
    /// The two honest explanations left are the SENDER's clock running
    /// fast, or the RECEIVER's (this device's) own clock running slow — see
    /// `validate`'s doc for why `futureTolerance` exists specifically to
    /// absorb the second of those before treating a small forward skew as
    /// suspicious. Associated value is the actual
    /// `sentAt.timeIntervalSince(now)` skew.
    case sentInFuture(skew: TimeInterval)
}

/// A pure freshness check for a signed `sentAt` claim.
/// `ConnectRequest.sentAt`/`ConnectAccept.sentAt` are the intended
/// callers (see each type's doc). `ConnectAck` carries no `sentAt` at
/// all and is NOT a caller here — see its own doc ("an ack conveys no
/// NEW identity").
///
/// This check bounds when legs 1 and 2 are PROCESSED. It bounds nothing
/// about how long leg 3 may then be WITHHELD: an ack link is a static
/// string a human may forward at any later date. An application that wants
/// to bound that interval measures it from its own record of when it
/// produced the accept.
///
/// Without a freshness check a captured `ConnectRequest`/`ConnectAccept`
/// link fragment (the connect handshake travels as a URL fragment a human
/// forwards by hand) stays acceptable for as long as the receiving side
/// keeps its pending record.
///
/// THE MECHANISM IS HERE, THE NUMBERS ARE NOT. `maxAge` and
/// `futureTolerance` are CALLER-SUPPLIED: the protocol pins no carry window
/// for a human-forwarded connect link, so how long a link may reasonably
/// sit unopened is the application's decision. `NegotiationTimeoutPolicy`
/// (`Negotiation.swift`) is the same shape, a pure, caller-clocked check,
/// with protocol-named defaults.
///
/// NEVER CALLS `Date()`: `now` is always a parameter, exactly like every
/// other freshness/expiry check in this package.
public enum ConnectFreshness {
    /// - Throws: `ConnectFreshnessError.expired` if `now` is more than
    ///   `maxAge` past `sentAt`; `.sentInFuture` if `sentAt` is more than
    ///   `futureTolerance` past `now`. Exactly at either boundary is NOT
    ///   a failure — mirrors `NegotiationTimeoutPolicy`'s own "strictly
    ///   past" boundary rule (`isProposalExpired`'s doc: "exactly at the
    ///   boundary is NOT yet expired").
    ///
    ///   CLOCK SKEW, BOTH DIRECTIONS: `maxAge` and `futureTolerance` are
    ///   DELIBERATELY separate parameters, not one symmetric window,
    ///   because the two directions carry different risk. A `sentAt` long
    ///   in the PAST has an entirely mundane explanation (a human took a
    ///   while to open a forwarded link) — `maxAge` should be generous. A
    ///   `sentAt` in the FUTURE has no mundane explanation beyond ordinary
    ///   clock drift between two independent devices — `futureTolerance`
    ///   should be tight, just loose enough to not reject a genuine message
    ///   from a peer whose clock is a few minutes fast, or to wrongly
    ///   reject one this device only THINKS is from the future because ITS
    ///   OWN clock is running slow (`now` here is whatever the CALLER
    ///   supplies, and this function has no way to know if that value is
    ///   itself accurate, so it stays tolerant in that direction rather
    ///   than strict).
    public static func validate(sentAt: Date, now: Date, maxAge: TimeInterval, futureTolerance: TimeInterval) throws {
        let age = now.timeIntervalSince(sentAt)
        guard age <= maxAge else {
            throw ConnectFreshnessError.expired(age: age)
        }
        let skew = -age // == sentAt.timeIntervalSince(now); positive means sentAt is after now.
        guard skew <= futureTolerance else {
            throw ConnectFreshnessError.sentInFuture(skew: skew)
        }
    }
}

// MARK: - Mandate signing

/// Errors from `MandateSigner.sign`/`MandateSigner.verify`.
public enum MandateSignerError: Error, Equatable, Sendable {
    /// `expectedIssuerDID` was not a well-formed `did:key` — wraps
    /// whatever `DIDKeyError` `DIDKey.decode` raised.
    case didMismatch
    /// The JWS verified (signed by the key embedded in
    /// `expectedIssuerDID`), but the decoded `Mandate.issuerDID` doesn't
    /// equal `expectedIssuerDID`. The signature alone only proves who
    /// signed the bytes, not that the mandate's self-reported issuer
    /// field agrees with the caller's expectation.
    case issuerMismatch
    /// `MandateSigner.sign` was asked to sign a `Mandate` whose own
    /// `issuerDID` does NOT equal `signingKey`'s own `did:key` — signing
    /// fails FAST here rather than producing a JWS that
    /// `MandateSigner.verify` would later reject anyway (`verify` already
    /// requires the signing key embedded in `expectedIssuerDID` to match,
    /// so without this check the mistake would surface only at
    /// verification time, on the OTHER side of the wire).
    case signerNotIssuer
}

/// Signs and verifies a `Mandate` as a compact JWS under
/// `JWSPurpose.mandate` ("each grant ... is a signed ... VC-shaped
/// mandate"). A pure namespace.
public enum MandateSigner {
    /// Signs `mandate`'s canonical `DaywardWireCoding` bytes under
    /// `JWSPurpose.mandate`.
    ///
    /// Signing over `.sortedKeys`-encoded bytes, not a hash of the Swift
    /// value, is what makes verification sound: the same `Mandate`
    /// value always encodes to the same bytes, so `verify`'s signature
    /// check — which recomputes the signing input from the transmitted
    /// bytes — checks the exact mandate a verifier decodes, never a
    /// value that could silently differ in key order from what was
    /// signed.
    ///
    /// SELF-BINDING AT SIGN TIME: `verify` already requires the key
    /// embedded in `expectedIssuerDID` to be the one that produced the
    /// signature (see its doc); `sign` checks the mirror-image
    /// invariant BEFORE ever calling `JWS.sign` — `signingKey`'s own
    /// `did:key` (via `DIDKey.encode`) must equal `mandate.issuerDID`.
    /// Without this, `sign` would happily produce a validly-formed JWS for
    /// a mandate whose issuer claim doesn't match the signer, and the
    /// mistake would only surface later, as an opaque verification failure
    /// on whichever peer eventually calls `verify`.
    ///
    /// - Throws: `MandateSignerError.signerNotIssuer` if
    ///   `DIDKey.encode(publicKey: signingKey.publicKey)` doesn't equal
    ///   `mandate.issuerDID`.
    public static func sign(_ mandate: Mandate, with signingKey: CompositeSigningKey) throws -> String {
        guard signingKey.did == mandate.issuerDID else {
            throw MandateSignerError.signerNotIssuer
        }
        let payload = try DaywardWireCoding.encoder().encode(mandate)
        return try JWS.sign(payload: payload, with: signingKey, purpose: .mandate)
    }

    /// Verifies `jws` under the composite key formed by the Ed25519 key
    /// EMBEDDED IN `expectedIssuerDID` (via `DIDKey.decode`) and the issuer's
    /// PINNED ML-DSA-65 key `issuerPQSigningPublicKey`, AND
    /// `JWSPurpose.mandate` — never a key looked
    /// up some other way, never a different purpose's token (an
    /// `.envelope`-purpose JWS, e.g. one produced by `SignedEnvelope.sign`,
    /// fails here with `JWSError.invalidHeader` before signature
    /// verification, even if it happens to decode as valid `Mandate` JSON —
    /// closing the union-payload attack `JWS.swift`'s file doc describes) —
    /// and checks the decoded mandate's own `issuerDID` agrees with
    /// `expectedIssuerDID`. A mandate whose `issuerDID` claims one DID but
    /// was signed by a different keypair fails the signature check before
    /// `issuerDID` is even compared.
    ///
    /// - Throws: `MandateSignerError.didMismatch` if `expectedIssuerDID`
    ///   doesn't decode as a `did:key` or `issuerPQSigningPublicKey` is not
    ///   a 1952-byte ML-DSA-65 key; `JWSError` (propagated, not
    ///   wrapped) if the signature doesn't verify (including
    ///   `.invalidHeader` for a wrong-purpose token); a `DecodingError`
    ///   if the payload isn't a valid `Mandate`;
    ///   `MandateSignerError.issuerMismatch` on issuer disagreement.
    public static func verify(
        _ jws: String, expectedIssuerDID: String, issuerPQSigningPublicKey: Data
    ) throws -> Mandate {
        let signingKey: CompositeVerifyingKey
        do {
            signingKey = try CompositeVerifyingKey(did: expectedIssuerDID, mlDSA65PublicKey: issuerPQSigningPublicKey)
        } catch {
            throw MandateSignerError.didMismatch
        }
        let payload = try JWS.verify(jws, with: signingKey, purpose: .mandate)
        // §6.1 rule 16. `payload` is the verified JWS payload — a PEER's bytes;
        // the signature above proves only that the peer authored them, not that
        // they say one thing. `DaywardWireCoding. decode` rejects a repeated
        // key before the decoder gets to pick a winner; see
        // `WireDuplicateKeys.swift` for the measured first-wins/last-wins split
        // this closes.
        let mandate = try DaywardWireCoding.decode(Mandate.self, from: payload)
        guard mandate.issuerDID == expectedIssuerDID else {
            throw MandateSignerError.issuerMismatch
        }
        return mandate
    }
}
