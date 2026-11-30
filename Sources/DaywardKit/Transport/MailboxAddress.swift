// MailboxAddress.swift
// DaywardKit
//
// The relay address of an ACTIVE pair's long-term mailbox
// (Spec/TRANSPORT.md §13.11). Additive: nothing about `PairID`, the
// envelope, or any wire type changes.
//
// WHY A SECOND IDENTIFIER. A `pairId` (`PairID.derive`) is a hash of the
// two PUBLIC signing DIDs. Anyone who has seen both DIDs can compute it:
// whoever photographed a one-scan QR code (the QR carries the shower's
// DID, and the deposit that follows carries the scanner's DID in the
// clear inside its JWS payload), or whoever saw both connect links. If
// the long-term mailbox is addressed by the `pairId`, that onlooker can
// read the mailbox's metadata, fill it until real sends are refused
// (`mailbox_full`, §13.7), and rebind any relay route keyed by the same
// id. No message content is exposed — envelopes are sealed — but the
// pair's availability is.
//
// The address below mixes in the pair's X25519 shared secret, which only
// the two agreement private keys can produce, so an onlooker who knows
// both DIDs (and both agreement PUBLIC keys) still cannot compute it.

import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

/// Errors from `MailboxAddress.derive`. Value-free, like every error in
/// this package that sits next to a bearer capability: neither the
/// `pairId` nor any key material is echoed into the error.
public enum MailboxAddressError: Error, Equatable, Sendable {
    /// `pairId` is not exactly 64 lowercase ASCII hex characters — the
    /// shape `PairID.derive` produces and `RelayPreflight.validate(pairId:)`
    /// enforces. Checked BEFORE any key agreement.
    case invalidPairId
    /// The X25519 shared secret was all-zero (or empty), or key agreement
    /// itself refused the peer key. Both mean the peer agreement key is a
    /// low-order point, and both are refused before HKDF runs: an address
    /// derived from a zero secret would be computable by anyone who knows
    /// the `pairId`, which is exactly what this type exists to prevent.
    case degenerateAgreementKey
}

/// The secret relay mailbox address of an active pair (Spec/TRANSPORT.md
/// §13.11):
///
/// ```
/// Z       = X25519(myAgreementPrivateKey, peerAgreementPublicKey)
/// address = lowercase-hex( HKDF-SHA256( IKM  = Z,
///                                       salt = UTF8("rendezvous-v1"),
///                                       info = UTF8("dayward/mailbox-address/v1|" ‖ pairId),
///                                       L    = 32 ) )
/// ```
///
/// The result is 64 lowercase hex characters, so it satisfies
/// `RelayPreflight.validate(pairId:)` and the relay's own `pairId` pattern
/// unchanged: the relay cannot tell an address from a `pairId` and needs
/// no change to serve it.
///
/// WHEN IT APPLIES. Use it as the mailbox id — the `pairId:` argument of
/// `MailboxTransport.append`/`.list` — for an ACTIVE pair's long-term
/// mailbox, and for any other relay route a deployment keys by that
/// mailbox id. It does NOT replace the `pairId` anywhere else: the
/// envelope's `pair_id` field, the envelope key's HKDF info, dedupe
/// (`MessageDedupeKey`) and consent all keep the `pairId` exactly as
/// before. Pairing-time mailboxes keep their own addresses too — the
/// one-scan deposit mailbox stays `OneScanMailbox.derive(capability:)`,
/// and anything used before both agreement keys are known cannot use
/// this derivation at all.
///
/// SYMMETRIC. X25519 is commutative, so both peers — each with its own
/// private key and the other's public key — derive the identical address
/// with no negotiation.
///
/// DOMAIN SEPARATION. The salt is the envelope key's salt (`Envelope`),
/// on purpose: the two derivations share an extract step and differ only
/// in `info`. The envelope key's `info` is the bare `pairId`, which is
/// always 64 hex characters and so can never begin with `dayward/`; this
/// function refuses any `pairId` of another shape, so no input to it can
/// collide with an envelope-key derivation over the same shared secret.
///
/// COMPATIBILITY. Both peers MUST follow the same rule. A client that
/// still addresses the long-term mailbox by the bare `pairId` and a
/// client that uses this address read and write different mailboxes and
/// never see each other's messages. The `pairId`-addressed long-term
/// mailbox is deprecated because an onlooker can compute it.
public enum MailboxAddress {
    /// HKDF salt. The SAME bytes as the envelope key's salt (see the type
    /// doc for why sharing it is safe).
    private static let hkdfSalt = Data("rendezvous-v1".utf8)

    /// The fixed prefix of the HKDF `info`. The full `info` is this
    /// prefix followed immediately by the 64 `pairId` characters — no
    /// length prefix, no terminator.
    public static let infoPrefix = "dayward/mailbox-address/v1|"

    /// Derives the long-term mailbox address of the pair identified by
    /// `pairId`, from this side's agreement private key and the peer's
    /// agreement public key.
    ///
    /// `peerAgreementKey` MUST come from this device's own verified record
    /// of the pair (the key the connect or one-scan handshake confirmed),
    /// never from message metadata.
    ///
    /// - Parameters:
    ///   - myAgreementKey: this side's X25519 private key for this pair
    ///     (`PairIdentity.agreement`).
    ///   - peerAgreementKey: the peer's X25519 public key for this pair.
    ///   - pairId: the pair's `PairID.derive` value — exactly 64 lowercase
    ///     hex characters.
    /// - Returns: 64 lowercase hex characters.
    /// - Throws: `MailboxAddressError.invalidPairId` if `pairId` has any
    ///   other shape (checked first, before key agreement);
    ///   `MailboxAddressError.degenerateAgreementKey` if key agreement
    ///   fails or yields an all-zero secret (a low-order peer key).
    public static func derive(
        myAgreementKey: Curve25519.KeyAgreement.PrivateKey,
        peerAgreementKey: Curve25519.KeyAgreement.PublicKey,
        pairId: String
    ) throws -> String {
        try validate(pairId: pairId)
        let sharedSecret: SharedSecret
        do {
            sharedSecret = try myAgreementKey.sharedSecretFromKeyAgreement(with: peerAgreementKey)
        } catch {
            // CryptoKit refuses a low-order peer key here rather than
            // returning zeros; swift-crypto builds reach the zero check
            // below instead. Either way the peer key is degenerate, and the
            // caller gets one reason for it.
            throw MailboxAddressError.degenerateAgreementKey
        }
        guard !sharedSecret.withUnsafeBytes(isDegenerateSecret) else {
            throw MailboxAddressError.degenerateAgreementKey
        }
        let key = sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: hkdfSalt,
            sharedInfo: info(pairId: pairId),
            outputByteCount: 32
        )
        return hex(key)
    }

    /// The same derivation from an already-computed raw X25519 shared
    /// secret. Exists for the conformance vectors (the all-zero secret
    /// cannot be produced through `derive(myAgreementKey:...)` on Apple
    /// platforms, because CryptoKit refuses at key agreement first) and
    /// for callers whose X25519 lives outside CryptoKit. Byte-identical to
    /// `derive(myAgreementKey:peerAgreementKey:pairId:)` for the secret
    /// those keys produce: CryptoKit's `sharedInfo` is HKDF's `info`, with
    /// no additional framing.
    ///
    /// - Throws: `MailboxAddressError.invalidPairId` (checked first);
    ///   `MailboxAddressError.degenerateAgreementKey` if `rawSharedSecret`
    ///   is empty or all-zero.
    public static func derive(rawSharedSecret: Data, pairId: String) throws -> String {
        try validate(pairId: pairId)
        guard !isDegenerateSecret(rawSharedSecret) else {
            throw MailboxAddressError.degenerateAgreementKey
        }
        let key = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: rawSharedSecret),
            salt: hkdfSalt,
            info: info(pairId: pairId),
            outputByteCount: 32
        )
        return hex(key)
    }

    // MARK: - Internals

    /// The full HKDF `info`: `infoPrefix` ‖ `pairId`, as UTF-8.
    static func info(pairId: String) -> Data {
        Data((infoPrefix + pairId).utf8)
    }

    /// The relay's own `pairId` shape, reused rather than restated:
    /// exactly 64 lowercase ASCII hex characters.
    private static func validate(pairId: String) throws {
        do {
            try RelayPreflight.validate(pairId: pairId)
        } catch {
            throw MailboxAddressError.invalidPairId
        }
    }

    /// True for an empty or all-zero secret. Constant-time over the
    /// secret's bytes (an OR accumulator, no early exit).
    private static func isDegenerateSecret(_ bytes: some Collection<UInt8>) -> Bool {
        var accumulator: UInt8 = 0
        for byte in bytes { accumulator |= byte }
        return accumulator == 0
    }

    private static func hex(_ key: SymmetricKey) -> String {
        key.withUnsafeBytes { buffer in
            buffer.map { String(format: "%02x", $0) }.joined()
        }
    }
}
