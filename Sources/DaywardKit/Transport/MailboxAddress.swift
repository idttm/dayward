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
// The address below is derived from the pair's `PairSecret` (0.7), which
// only the two devices hold, so an onlooker who knows both DIDs and every
// public key still cannot compute it.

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
}

/// The secret relay mailbox address of an active pair (Spec/TRANSPORT.md
/// §13.11):
///
/// ```
/// address = lowercase-hex( HKDF-SHA256( IKM  = PairSecret,
///                                       salt = UTF8("dayward-v2"),
///                                       info = UTF8("dayward/mailbox-address/v2|" ‖ pairId),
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
/// and anything used before the `PairSecret` exists cannot use this
/// derivation at all.
///
/// SYMMETRIC. Both peers hold the same `PairSecret`, so both derive the
/// identical address with no negotiation.
///
/// DOMAIN SEPARATION. Every v2 subkey of the `PairSecret` shares the salt
/// `"dayward-v2"` and differs in `info`: the envelope key's `info` is
/// `LP(["dayward/envelope/v2", pairId])` (it begins with a 4-byte length,
/// never with `d`), the confirmation key's is `LP(["dayward/kc/v2", ...])`,
/// and this one is the unprefixed text above, so no two collide.
///
/// COMPATIBILITY. Both peers MUST follow the same rule. A client that
/// still addresses the long-term mailbox by the bare `pairId` and a
/// client that uses this address read and write different mailboxes and
/// never see each other's messages. The `pairId`-addressed long-term
/// mailbox is deprecated because an onlooker can compute it.
public enum MailboxAddress {
    /// The fixed prefix of the HKDF `info`. The full `info` is this
    /// prefix followed immediately by the 64 `pairId` characters — no
    /// length prefix, no terminator. (`v2` since 0.7: the IKM is the
    /// `PairSecret`, salt `"dayward-v2"`.)
    public static let infoPrefix = "dayward/mailbox-address/v2|"

    /// Derives the long-term mailbox address of the pair identified by
    /// `pairId` from the pair's `PairSecret`:
    ///
    /// ```
    /// address = HEX(HKDF-SHA256(IKM = PairSecret, salt = "dayward-v2",
    ///                           info = "dayward/mailbox-address/v2|" ‖ pairId, L = 32))
    /// ```
    ///
    /// Hybrid post-quantum like every v2 subkey: an onlooker who knows both
    /// DIDs and both public keys cannot compute it while EITHER X25519 or
    /// ML-KEM-768 holds.
    ///
    /// - Parameters:
    ///   - pairSecret: the pair's `PairSecret` (both sides hold the same one).
    ///   - pairId: the pair's `PairID.derive` value — exactly 64 lowercase
    ///     hex characters.
    /// - Returns: 64 lowercase hex characters.
    /// - Throws: `MailboxAddressError.invalidPairId` if `pairId` has any
    ///   other shape.
    public static func derive(pairSecret: PairSecret, pairId: String) throws -> String {
        try validate(pairId: pairId)
        return hex(pairSecret.subkey(info: info(pairId: pairId)))
    }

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

    private static func hex(_ key: SymmetricKey) -> String {
        key.withUnsafeBytes { buffer in
            buffer.map { String(format: "%02x", $0) }.joined()
        }
    }
}
