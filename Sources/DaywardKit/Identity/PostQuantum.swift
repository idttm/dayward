// PostQuantum.swift
// DaywardKit
//
// The hybrid post-quantum layer added in 0.7 (wire protocol 0.2). Normative
// text: Spec/PROTOCOL.md §3.6 (keys), §5.1 (composite JWS) and §8.9 (the
// pair secret); threat model in Spec/SECURITY.md §15.7.
//
// WHY. A pair's only public-key cryptography used to be X25519 (pair key,
// envelope key, mailbox address, key confirmation) and Ed25519 (`did:key`
// identity and every signature). Both fall to a cryptographically relevant
// quantum computer, and envelope ciphertext recorded from the relay today
// ("harvest now, decrypt later") would be readable then. 0.7 makes both
// halves HYBRID — secure while EITHER the classical OR the post-quantum
// primitive holds:
//
//   * CONFIDENTIALITY — `PairSecret`: one 32-byte secret per pair, derived
//     from the static-static X25519 secret AND an X-Wing
//     (X25519 + ML-KEM-768) encapsulation made once, during pairing. Every
//     long-term symmetric key (envelope key, mailbox address, the
//     post-pairing key-confirmation key) derives from it.
//   * AUTHENTICITY — `CompositeSigningKey`/`CompositeVerifyingKey`: every
//     composite JWS (`DW-MLDSA65-Ed25519-v1`) carries an ML-DSA-65
//     signature AND an Ed25519 signature over the same domain-separated
//     input; verification requires both (`JWS.sign`/`JWS.verify`).
//
// The identity name is unchanged: a `did:key` over the Ed25519 key. The
// ML-DSA-65 key is advertised during pairing inside a composite-signed
// message and PINNED per pair (`PairPublicIdentity.pqSigning`). The
// initiator's key is first COMMITTED to (`PQSigningKeyCommitment`, 32 bytes)
// in the link or QR, which must stay small, and the key that arrives later
// must match that commitment.
//
// One deliberate exception to "every signature is composite": the three
// connect LINKS (`SignedConnectRequest`/`Accept`/`Ack`) are Ed25519 only, so
// each link stays under 1.5 KB. The post-quantum material of legs 2 and 3
// (ML-DSA-65 keys, the X-Wing key and ciphertext) rides a composite-signed
// PQ CARRIER posted to the relay and bound to its link by hash
// (`ConnectPQCarrier.swift`). Spec/SECURITY.md §15.7 states what that costs.

import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

// MARK: - Sizes

/// The fixed sizes of the post-quantum objects on the wire (FIPS 203/204 and
/// draft-connolly-cfrg-xwing-kem). Every one is checked BEFORE the bytes are
/// handed to a parser.
public enum PostQuantumSizes {
    /// X-Wing (ML-KEM-768 + X25519) encapsulation key.
    public static let kemPublicKey = 1216
    /// X-Wing ciphertext.
    public static let kemCiphertext = 1120
    /// X-Wing shared secret.
    public static let kemSharedSecret = 32
    /// ML-DSA-65 public key.
    public static let mlDSA65PublicKey = 1952
    /// ML-DSA-65 signature.
    public static let mlDSA65Signature = 3309
    /// Ed25519 signature.
    public static let ed25519Signature = 64
    /// A composite JWS signature: `mldsa65_sig ‖ ed25519_sig`.
    public static let compositeSignature = mlDSA65Signature + ed25519Signature
    /// The 32-byte seed both ML-DSA-65 and X-Wing private keys are stored as.
    public static let privateKeySeed = 32
}

// MARK: - Composite signing keys

/// Errors constructing a composite key from wire bytes.
public enum CompositeKeyError: Error, Equatable, Sendable {
    /// The ML-DSA-65 public key was not exactly
    /// `PostQuantumSizes.mlDSA65PublicKey` bytes, or did not parse.
    /// Associated value: the byte count received.
    case invalidPostQuantumKey(Int)
}

/// An Ed25519 + ML-DSA-65 signing key pair — the only kind of key
/// `JWS.sign` accepts. `ed25519` is the `did:key` identity key; `mlDSA65` is
/// its post-quantum sibling.
public struct CompositeSigningKey: Sendable {
    public let ed25519: Curve25519.Signing.PrivateKey
    public let mlDSA65: MLDSA65.PrivateKey

    public init(ed25519: Curve25519.Signing.PrivateKey, mlDSA65: MLDSA65.PrivateKey) {
        self.ed25519 = ed25519
        self.mlDSA65 = mlDSA65
    }

    public var publicKey: CompositeVerifyingKey {
        CompositeVerifyingKey(ed25519: ed25519.publicKey, mlDSA65: mlDSA65.publicKey)
    }

    /// The `did:key` of the Ed25519 half.
    public var did: String { DIDKey.encode(publicKey: ed25519.publicKey) }
}

/// The public half of a `CompositeSigningKey` — the only kind of key
/// `JWS.verify` accepts.
public struct CompositeVerifyingKey: Sendable {
    public let ed25519: Curve25519.Signing.PublicKey
    public let mlDSA65: MLDSA65.PublicKey

    public init(ed25519: Curve25519.Signing.PublicKey, mlDSA65: MLDSA65.PublicKey) {
        self.ed25519 = ed25519
        self.mlDSA65 = mlDSA65
    }

    /// Builds a verifying key from a peer's `did:key` and its PINNED
    /// ML-DSA-65 public key bytes.
    ///
    /// - Throws: `DIDKeyError` for a bad DID;
    ///   `CompositeKeyError.invalidPostQuantumKey` for a bad ML-DSA key.
    public init(did: String, mlDSA65PublicKey: Data) throws {
        self.init(
            ed25519: try DIDKey.decode(did),
            mlDSA65: try CompositeVerifyingKey.parseMLDSA65(mlDSA65PublicKey)
        )
    }

    /// The `did:key` of the Ed25519 half.
    public var did: String { DIDKey.encode(publicKey: ed25519) }

    /// The ML-DSA-65 public key's raw bytes — what is advertised on the wire
    /// and pinned per pair.
    public var mlDSA65PublicKeyData: Data { mlDSA65.rawRepresentation }

    static func parseMLDSA65(_ bytes: Data) throws -> MLDSA65.PublicKey {
        guard bytes.count == PostQuantumSizes.mlDSA65PublicKey else {
            throw CompositeKeyError.invalidPostQuantumKey(bytes.count)
        }
        do {
            return try MLDSA65.PublicKey(rawRepresentation: bytes)
        } catch {
            throw CompositeKeyError.invalidPostQuantumKey(bytes.count)
        }
    }
}

extension CompositeVerifyingKey: Equatable {
    public static func == (lhs: CompositeVerifyingKey, rhs: CompositeVerifyingKey) -> Bool {
        lhs.ed25519.rawRepresentation == rhs.ed25519.rawRepresentation
            && lhs.mlDSA65.rawRepresentation == rhs.mlDSA65.rawRepresentation
    }
}

// MARK: - ML-DSA-65 key commitment

/// `SHA-256(ML-DSA-65 public key)` — 32 bytes that stand in for the
/// 1952-byte key wherever the key itself would not fit:
///
///   * the connect link's leg 1 (`ConnectRequest.initiatorPQSigningKeyCommitment`):
///     the key arrives on leg 3 (`ConnectAck.pqSigningPublicKey`), and the
///     responder refuses it unless it hashes to this value;
///   * the one-scan QR (`OneScanInvite.initiatorPQSigningKeyCommitment`): the
///     key arrives in the shower's first mailbox message, and the scanner
///     refuses it unless it hashes to this value. The QR is the authentic
///     channel (a person scanned it), so this gives the shower's ML-DSA key
///     real authentication rather than trust on first use.
///
/// SHA-256's collision resistance (128-bit, quantum: still ≥ 2^85 with the
/// best known attack) is what binds the key; the commitment is public and
/// needs no secret.
public enum PQSigningKeyCommitment {
    /// SHA-256 output length.
    public static let byteCount = 32

    /// The commitment to `mlDSA65PublicKey`'s raw bytes.
    public static func commitment(to mlDSA65PublicKey: Data) -> Data {
        Data(SHA256.hash(data: mlDSA65PublicKey))
    }

    /// `true` iff `mlDSA65PublicKey` hashes to `commitment`. The values are
    /// public, so an ordinary comparison is fine.
    public static func matches(_ mlDSA65PublicKey: Data, commitment: Data) -> Bool {
        self.commitment(to: mlDSA65PublicKey) == commitment
    }
}

// MARK: - X-Wing input checks

/// The two X-Wing input checks the protocol makes NORMATIVE (PROTOCOL.md
/// §3.6 and §8.9) instead of leaving them to whatever a library does.
/// X-Wing public keys and ciphertexts are `ML-KEM-768 part ‖ X25519 part`
/// (draft-connolly-cfrg-xwing-kem-09 §5): 1184 + 32 and 1088 + 32 bytes.
enum XWingInputChecks {
    /// ML-KEM-768's `q`.
    static let mlKEMModulus = 3329
    /// The `t` vector of an ML-KEM-768 encapsulation key: 3 × 256 twelve-bit
    /// coefficients, 1152 bytes, ahead of the 32-byte seed ρ.
    static let mlKEMEncodedTBytes = 1152

    /// FIPS 203 §7.2 "modulus check": every 12-bit coefficient of the
    /// encapsulation key's `t` must be below `q`, i.e. ByteEncode12(ByteDecode12(t))
    /// must give back the same bytes. A key that fails it MUST be refused
    /// (`invalid_kem_public_key`) — checked here explicitly rather than
    /// trusted to the library, so every port refuses the same keys.
    static func mlKEMEncapsulationKeyPassesModulusCheck(_ xwingPublicKey: Data) -> Bool {
        guard xwingPublicKey.count == PostQuantumSizes.kemPublicKey else { return false }
        let bytes = [UInt8](xwingPublicKey.prefix(mlKEMEncodedTBytes))
        var offset = 0
        while offset < mlKEMEncodedTBytes {
            let b0 = Int(bytes[offset]), b1 = Int(bytes[offset + 1]), b2 = Int(bytes[offset + 2])
            let first = b0 | ((b1 & 0x0F) << 8)
            let second = (b1 >> 4) | (b2 << 4)
            guard first < mlKEMModulus, second < mlKEMModulus else { return false }
            offset += 3
        }
        return true
    }

    /// The seven X25519 u-coordinates (top bit cleared) of the points of
    /// order 1, 2, 4 and 8, and their non-canonical twins `p` and `p + 1`:
    /// exactly the inputs for which X25519 with a clamped scalar returns
    /// 32 zero bytes. Compared with byte 31's top bit masked, as X25519
    /// itself masks it.
    static let lowOrderX25519Points: [[UInt8]] = [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
    ].map { hex in
        stride(from: 0, to: hex.count, by: 2).map { offset -> UInt8 in
            let start = hex.index(hex.startIndex, offsetBy: offset)
            return UInt8(hex[start..<hex.index(start, offsetBy: 2)], radix: 16)!
        }
    }

    /// Whether the X25519 part of an X-Wing ciphertext (its last 32 bytes) is
    /// a low-order point. X25519 of it is all-zero for EVERY private key,
    /// so the classical half of the combiner contributes nothing; some
    /// libraries raise, others return zeros. The protocol refuses it before
    /// decapsulation (`decapsulation_failed`, PROTOCOL.md §8.9).
    static func hasLowOrderX25519Part(_ kemCiphertext: Data) -> Bool {
        guard kemCiphertext.count >= 32 else { return false }
        var point = [UInt8](kemCiphertext.suffix(32))
        point[31] &= 0x7F
        var found = false
        for candidate in lowOrderX25519Points {
            var difference: UInt8 = 0
            for index in 0..<32 { difference |= candidate[index] ^ point[index] }
            found = found || difference == 0
        }
        return found
    }

    /// X-Wing decapsulation with the protocol's checks: length, then the
    /// low-order X25519 part, then the library. Any failure is
    /// `PairSecretError.decapsulationFailed` (a wrong length is
    /// `.invalidKEMCiphertext`). A garbled ML-KEM part does NOT fail here
    /// (implicit rejection): the key-confirmation tag refuses it.
    static func decapsulate(
        _ kemCiphertext: Data, with privateKey: XWingMLKEM768X25519.PrivateKey
    ) throws -> SymmetricKey {
        guard kemCiphertext.count == PostQuantumSizes.kemCiphertext else {
            throw PairSecretError.invalidKEMCiphertext(kemCiphertext.count)
        }
        guard !hasLowOrderX25519Part(kemCiphertext) else { throw PairSecretError.decapsulationFailed }
        do {
            return try privateKey.decapsulate(kemCiphertext)
        } catch {
            throw PairSecretError.decapsulationFailed
        }
    }
}

// MARK: - PairSecret

/// Errors constructing or deriving a `PairSecret`. Value-free apart from
/// byte counts: no key material or secret is ever echoed.
public enum PairSecretError: Error, Equatable, Sendable {
    /// `init(rawRepresentation:)` was given other than 32 bytes.
    case invalidLength(Int)
    /// `init(rawRepresentation:)` was given 32 zero bytes — never a real
    /// derived secret (probability 2^-256), so always a corrupted or blank
    /// stored value.
    case degenerateSecret
    /// An X-Wing public key was not exactly 1216 bytes or did not parse.
    case invalidKEMPublicKey(Int)
    /// An X-Wing ciphertext was not exactly 1120 bytes.
    case invalidKEMCiphertext(Int)
    /// The caller's agreement key is neither the initiator's nor the
    /// responder's in `PairSecretParties` — it is not a party to this pair.
    case notAParty
    /// `decapsulate` was called with an identity whose X-Wing public key is
    /// not the `responderKEMPublicKey` the transcript names.
    case kemKeyMismatch
    /// The X25519 shared secret was all-zero, or key agreement refused the
    /// peer key (a low-order point).
    case degenerateAgreementKey
    /// X-Wing decapsulation threw, the ciphertext's X25519 part is a
    /// low-order point (`XWingInputChecks.hasLowOrderX25519Part`, refused
    /// before decapsulation), or a shared secret was not 32 bytes.
    /// (ML-KEM's implicit rejection means a GARBLED ciphertext of the right
    /// length does NOT throw: it yields an unrelated secret, which the
    /// key-confirmation tag then refuses.)
    case decapsulationFailed
}

/// The ONE long-term secret of an active pair, 32 bytes, from which every
/// long-term symmetric key derives (`Envelope.seal`/`open`,
/// `MailboxAddress.derive`, `ConnectKeyConfirmation`'s PairSecret-keyed
/// legs).
///
/// ```
/// PairSecret = HKDF-SHA256(
///     IKM  = Z_x25519 ‖ ss_xwing,
///     salt = "dayward-v2",
///     info = LP(["dayward/pair-secret/v2", pairId, SHA256(transcript)]),
///     L    = 32)
/// ```
///
/// `Z_x25519` is the static-static X25519 secret of the two agreement keys;
/// `ss_xwing` is the X-Wing shared secret of the one encapsulation made
/// during pairing (the INITIATOR encapsulates to the RESPONDER's X-Wing key,
/// in both pairing flows); `transcript` is
/// `PairSecretParties.transcript(kemCiphertext:)`. Secure while either X25519
/// or ML-KEM-768 holds.
///
/// IN MEMORY the secret, the IKM and every intermediate are CryptoKit
/// `SymmetricKey`/`SharedSecret` values, never plain `Data`; the bytes are
/// copied out only by `rawRepresentation`, the persistence boundary.
///
/// PERSISTENCE: the application stores `rawRepresentation` (Keychain, or
/// equivalent) with the pair row and rebuilds it with
/// `init(rawRepresentation:)`. Deliberately NOT `Codable`: it never travels
/// on the wire. `description` is redacted so it does not leak into logs.
public struct PairSecret: Sendable {
    public static let byteCount = 32
    static let hkdfSalt = Data("dayward-v2".utf8)
    static let pairSecretLabel = "dayward/pair-secret/v2"

    private let key: SymmetricKey

    /// Restores a persisted secret.
    ///
    /// - Throws: `.invalidLength` for other than 32 bytes;
    ///   `.degenerateSecret` for 32 zero bytes.
    public init(rawRepresentation: Data) throws {
        guard rawRepresentation.count == PairSecret.byteCount else {
            throw PairSecretError.invalidLength(rawRepresentation.count)
        }
        guard !PairSecret.isAllZero(rawRepresentation) else { throw PairSecretError.degenerateSecret }
        self.key = SymmetricKey(data: rawRepresentation)
    }

    private init(key: SymmetricKey) {
        self.key = key
    }

    /// The 32 raw secret bytes — the persistence boundary, and the ONLY
    /// place the secret leaves `SymmetricKey`. SENSITIVE — store as a secret.
    public var rawRepresentation: Data { key.withUnsafeBytes { Data($0) } }

    var symmetricKey: SymmetricKey { key }

    /// HKDF-SHA256 from this secret with the shared `"dayward-v2"` salt and a
    /// caller-chosen `info` — the single seam every v2 subkey goes through.
    func subkey(info: Data) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: key, salt: PairSecret.hkdfSalt, info: info, outputByteCount: 32)
    }

    /// The derivation, from already-computed inputs. `internal` and pure: the
    /// known-answer tests and vectors run it from fixed bytes; production
    /// passes CryptoKit's own `SharedSecret`/`SymmetricKey`.
    static func derive(
        x25519SharedSecret: some ContiguousBytes, xwingSharedSecret: some ContiguousBytes,
        pairId: String, transcript: Data
    ) throws -> PairSecret {
        let ikm = try inputKeyMaterial(x25519SharedSecret: x25519SharedSecret, xwingSharedSecret: xwingSharedSecret)
        let info = ConnectKeyConfirmation.lengthPrefixed([
            Data(pairSecretLabel.utf8),
            Data(pairId.utf8),
            Data(SHA256.hash(data: transcript))
        ])
        return PairSecret(key: HKDF<SHA256>.deriveKey(inputKeyMaterial: ikm, salt: hkdfSalt, info: info, outputByteCount: 32))
    }

    /// `Z ‖ ss` as a `SymmetricKey`. The 64-byte concatenation buffer is
    /// zeroed before it is released (best effort: Swift gives no guarantee
    /// that a copy was not made elsewhere, but no `Data` copy is kept).
    static func inputKeyMaterial(
        x25519SharedSecret: some ContiguousBytes, xwingSharedSecret: some ContiguousBytes
    ) throws -> SymmetricKey {
        var buffer = [UInt8](repeating: 0, count: 64)
        defer {
            buffer.withUnsafeMutableBytes { raw in
                for index in raw.indices { raw[index] = 0 }
            }
        }
        let zState: Int = buffer.withUnsafeMutableBytes { destination in
            x25519SharedSecret.withUnsafeBytes { z -> Int in
                guard z.count == 32 else { return 1 }
                guard !isAllZero(z) else { return 1 }
                destination.baseAddress!.copyMemory(from: z.baseAddress!, byteCount: 32)
                return 0
            }
        }
        guard zState == 0 else { throw PairSecretError.degenerateAgreementKey }
        let ssState: Int = buffer.withUnsafeMutableBytes { destination in
            xwingSharedSecret.withUnsafeBytes { ss -> Int in
                guard ss.count == 32 else { return 1 }
                (destination.baseAddress! + 32).copyMemory(from: ss.baseAddress!, byteCount: 32)
                return 0
            }
        }
        guard ssState == 0 else { throw PairSecretError.decapsulationFailed }
        return SymmetricKey(data: buffer)
    }

    static func isAllZero(_ bytes: some Collection<UInt8>) -> Bool {
        var accumulator: UInt8 = 0
        for byte in bytes { accumulator |= byte }
        return accumulator == 0
    }

    // MARK: Pairing

    /// The ENCAPSULATING side of ONE-SCAN pairing — the shower, before it
    /// seals its `OneScanConfirm`. Encapsulates to
    /// `parties.responderKEMPublicKey` and derives the pair secret over the
    /// ten-field transcript. Send the returned `kemCiphertext` in the
    /// composite-signed reply. (The connect-link flow does not call this: it
    /// binds its PQ carriers into a fourteen-field transcript — use
    /// `ConnectFlow.makeAck`.)
    ///
    /// RANDOMNESS: X-Wing encapsulation draws fresh entropy (a sanctioned
    /// ambient-entropy use — see `PairIdentity.init()`'s list).
    public static func encapsulate(
        for parties: PairSecretParties, myAgreementKey: Curve25519.KeyAgreement.PrivateKey
    ) throws -> (pairSecret: PairSecret, kemCiphertext: Data) {
        let z = try parties.x25519SharedSecret(myAgreementKey: myAgreementKey)
        let (ciphertext, ss) = try encapsulateKEM(to: parties.responderKEMPublicKey)
        let secret = try derive(
            x25519SharedSecret: z, xwingSharedSecret: ss, pairId: parties.pairId,
            transcript: parties.transcript(kemCiphertext: ciphertext)
        )
        return (secret, ciphertext)
    }

    /// The X-Wing encapsulation alone, to `responderKEMPublicKey`. Split out
    /// of `encapsulate` because the connect flow must sign the ciphertext
    /// into its leg-3 carrier, and hash that carrier into the transcript,
    /// BEFORE it can derive the secret (`ConnectFlow.makeAck`).
    static func encapsulateKEM(to responderKEMPublicKey: Data) throws -> (kemCiphertext: Data, sharedSecret: SymmetricKey) {
        guard XWingInputChecks.mlKEMEncapsulationKeyPassesModulusCheck(responderKEMPublicKey) else {
            throw PairSecretError.invalidKEMPublicKey(responderKEMPublicKey.count)
        }
        let kemKey: XWingMLKEM768X25519.PublicKey
        do {
            kemKey = try XWingMLKEM768X25519.PublicKey(rawRepresentation: responderKEMPublicKey)
        } catch {
            throw PairSecretError.invalidKEMPublicKey(responderKEMPublicKey.count)
        }
        let result = try kemKey.encapsulate()
        let ciphertext = result.encapsulated
        guard ciphertext.count == PostQuantumSizes.kemCiphertext else {
            throw PairSecretError.invalidKEMCiphertext(ciphertext.count)
        }
        return (ciphertext, result.sharedSecret)
    }

    /// The connect flow's derivation (both sides): X25519 with the peer, the
    /// given X-Wing secret, and the FOURTEEN-field connect transcript
    /// (`PairSecretParties.transcript(kemCiphertext:connectCarriers:)`).
    static func deriveConnect(
        parties: PairSecretParties, myAgreementKey: Curve25519.KeyAgreement.PrivateKey,
        xwingSharedSecret: SymmetricKey, kemCiphertext: Data, carriers: ConnectCarrierBinding
    ) throws -> PairSecret {
        let z = try parties.x25519SharedSecret(myAgreementKey: myAgreementKey)
        return try derive(
            x25519SharedSecret: z, xwingSharedSecret: xwingSharedSecret, pairId: parties.pairId,
            transcript: parties.transcript(kemCiphertext: kemCiphertext, connectCarriers: carriers)
        )
    }

    /// The DECAPSULATING side of ONE-SCAN pairing — the scanner, on a
    /// verified `OneScanConfirm` (the connect-link flow uses
    /// `ConnectFlow.completeAsResponder`). `myIdentity`'s X-Wing key must be the one
    /// `parties.responderKEMPublicKey` names.
    ///
    /// A garbled ciphertext of the right length does not throw here (ML-KEM
    /// implicit rejection) — it yields a different secret, and the reply's
    /// key-confirmation tag, keyed from this secret, is what refuses it.
    public static func decapsulate(
        _ kemCiphertext: Data, for parties: PairSecretParties, myIdentity: PairIdentity
    ) throws -> PairSecret {
        guard kemCiphertext.count == PostQuantumSizes.kemCiphertext else {
            throw PairSecretError.invalidKEMCiphertext(kemCiphertext.count)
        }
        let ss = try decapsulateKEM(kemCiphertext, for: parties, myIdentity: myIdentity)
        let z = try parties.x25519SharedSecret(myAgreementKey: myIdentity.agreement)
        return try derive(
            x25519SharedSecret: z, xwingSharedSecret: ss, pairId: parties.pairId,
            transcript: parties.transcript(kemCiphertext: kemCiphertext)
        )
    }
}

extension PairSecret {
    /// The X-Wing decapsulation alone (length and key checks included) —
    /// the half of `decapsulate` the connect flow reuses.
    static func decapsulateKEM(
        _ kemCiphertext: Data, for parties: PairSecretParties, myIdentity: PairIdentity
    ) throws -> SymmetricKey {
        guard kemCiphertext.count == PostQuantumSizes.kemCiphertext else {
            throw PairSecretError.invalidKEMCiphertext(kemCiphertext.count)
        }
        guard myIdentity.kem.publicKey.rawRepresentation == parties.responderKEMPublicKey else {
            throw PairSecretError.kemKeyMismatch
        }
        return try XWingInputChecks.decapsulate(kemCiphertext, with: myIdentity.kem)
    }
}

extension PairSecret: Equatable {
    /// Constant-time over the 32 bytes.
    public static func == (lhs: PairSecret, rhs: PairSecret) -> Bool {
        lhs.key.withUnsafeBytes { a in
            rhs.key.withUnsafeBytes { b in
                guard a.count == b.count else { return false }
                var accumulator: UInt8 = 0
                for index in 0..<a.count { accumulator |= a[index] ^ b[index] }
                return accumulator == 0
            }
        }
    }
}

extension PairSecret: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String { "PairSecret(<redacted>)" }
    public var debugDescription: String { description }
    /// No children: `dump`/`Mirror` show nothing of the key either.
    public var customMirror: Mirror { Mirror(self, children: [], displayStyle: .struct) }
}

/// The ROLE-KEYED public material both sides bind into `PairSecret`'s
/// transcript. Slots are filled by role (initiator = the party that started
/// pairing: the connect-link sender, or the one-scan QR shower; responder =
/// the other one), never by "me"/"peer", so both sides build byte-identical
/// transcripts.
///
/// `responderKEMPublicKey` is the responder's X-Wing public key — in both
/// flows the responder advertises it (three-leg: `ConnectAcceptCarrier.kemPublicKey`;
/// one-scan: `OneScanDeposit.responderKEMPublicKey`) and the initiator
/// encapsulates to it.
public struct PairSecretParties: Sendable, Equatable {
    public let initiatorDID: String
    public let initiatorAgreementPublicKey: Data
    public let initiatorPQSigningPublicKey: Data
    public let responderDID: String
    public let responderAgreementPublicKey: Data
    public let responderPQSigningPublicKey: Data
    public let responderKEMPublicKey: Data

    public init(
        initiatorDID: String,
        initiatorAgreementPublicKey: Data,
        initiatorPQSigningPublicKey: Data,
        responderDID: String,
        responderAgreementPublicKey: Data,
        responderPQSigningPublicKey: Data,
        responderKEMPublicKey: Data
    ) throws {
        try ConnectValidation.validateSigningDID(initiatorDID)
        try ConnectValidation.validateAgreementPublicKey(initiatorAgreementPublicKey)
        try ConnectValidation.validatePQSigningPublicKey(initiatorPQSigningPublicKey)
        try ConnectValidation.validateSigningDID(responderDID)
        try ConnectValidation.validateAgreementPublicKey(responderAgreementPublicKey)
        try ConnectValidation.validatePQSigningPublicKey(responderPQSigningPublicKey)
        try ConnectValidation.validateKEMPublicKey(responderKEMPublicKey)
        self.initiatorDID = initiatorDID
        self.initiatorAgreementPublicKey = initiatorAgreementPublicKey
        self.initiatorPQSigningPublicKey = initiatorPQSigningPublicKey
        self.responderDID = responderDID
        self.responderAgreementPublicKey = responderAgreementPublicKey
        self.responderPQSigningPublicKey = responderPQSigningPublicKey
        self.responderKEMPublicKey = responderKEMPublicKey
    }

    /// `PairID.derive(initiatorDID, responderDID)`.
    public var pairId: String { PairID.derive(initiatorDID, responderDID) }

    /// `SHA-256(initiatorPQSigningPublicKey)` — the value the link (three-leg)
    /// or the QR (one-scan) carried before the key itself arrived.
    public var initiatorPQSigningKeyCommitment: Data {
        PQSigningKeyCommitment.commitment(to: initiatorPQSigningPublicKey)
    }

    static let transcriptLabel = "dayward/pair-secret-transcript/v2"

    /// The ONE-SCAN flow's transcript: `LP([label, initiatorDID,
    /// initiatorAgreementPK, initiatorPQSigningPK,
    /// initiatorPQSigningKeyCommitment, responderDID, responderAgreementPK,
    /// responderPQSigningPK, responderKEMPK, kemCiphertext])` — ten fields,
    /// the same `UInt32`-big-endian length prefix
    /// `ConnectConfirmationTranscript.encoded()` uses. Pinned by
    /// `Spec/vectors/pair_secret.json`.
    public func transcript(kemCiphertext: Data) -> Data {
        ConnectKeyConfirmation.lengthPrefixed([
            Data(PairSecretParties.transcriptLabel.utf8),
            Data(initiatorDID.utf8),
            initiatorAgreementPublicKey,
            initiatorPQSigningPublicKey,
            initiatorPQSigningKeyCommitment,
            Data(responderDID.utf8),
            responderAgreementPublicKey,
            responderPQSigningPublicKey,
            responderKEMPublicKey,
            kemCiphertext
        ])
    }

    static let connectTranscriptLabel = "dayward/pair-secret-transcript/connect/v2"

    /// The CONNECT-LINK flow's transcript (wire 0.2): `LP([label,
    /// initiatorDID, initiatorAgreementPK, initiatorPQSigningPK,
    /// initiatorPQSigningKeyCommitment, responderDID, responderAgreementPK,
    /// responderPQSigningPK, responderKEMPK, kemCiphertext,
    /// acceptCarrierCapability, acceptCarrierHash, ackCarrierCapability,
    /// ackCarrierHash])` — fourteen fields, with its OWN label
    /// (`dayward/pair-secret-transcript/connect/v2`), so a connect transcript
    /// can never equal a one-scan one. The last four bind the two PQ
    /// carriers (`ConnectPQCarrier.swift`): the PairSecret, and with it the
    /// leg-3 key-confirmation tag, exist only for the exact carriers both
    /// sides used. Pinned by `Spec/vectors/pair_secret.json`
    /// (`connect_flow_*` cases).
    public func transcript(kemCiphertext: Data, connectCarriers: ConnectCarrierBinding) -> Data {
        ConnectKeyConfirmation.lengthPrefixed([
            Data(PairSecretParties.connectTranscriptLabel.utf8),
            Data(initiatorDID.utf8),
            initiatorAgreementPublicKey,
            initiatorPQSigningPublicKey,
            initiatorPQSigningKeyCommitment,
            Data(responderDID.utf8),
            responderAgreementPublicKey,
            responderPQSigningPublicKey,
            responderKEMPublicKey,
            kemCiphertext,
            connectCarriers.acceptCarrierCapability,
            connectCarriers.acceptCarrierHash,
            connectCarriers.ackCarrierCapability,
            connectCarriers.ackCarrierHash
        ])
    }

    /// X25519 of `myAgreementKey` and whichever party's agreement key is NOT
    /// mine — kept as CryptoKit's `SharedSecret`, never copied to `Data`.
    func x25519SharedSecret(myAgreementKey: Curve25519.KeyAgreement.PrivateKey) throws -> SharedSecret {
        let mine = myAgreementKey.publicKey.rawRepresentation
        let peerBytes: Data
        if mine == initiatorAgreementPublicKey {
            peerBytes = responderAgreementPublicKey
        } else if mine == responderAgreementPublicKey {
            peerBytes = initiatorAgreementPublicKey
        } else {
            throw PairSecretError.notAParty
        }
        let z: SharedSecret
        do {
            let peer = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: peerBytes)
            z = try myAgreementKey.sharedSecretFromKeyAgreement(with: peer)
        } catch {
            throw PairSecretError.degenerateAgreementKey
        }
        // swift-crypto/BoringSSL hands back an all-zero secret for a
        // low-order point instead of throwing; CryptoKit throws above.
        guard !z.withUnsafeBytes({ PairSecret.isAllZero($0) }) else {
            throw PairSecretError.degenerateAgreementKey
        }
        return z
    }
}
