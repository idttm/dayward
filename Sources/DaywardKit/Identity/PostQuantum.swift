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
//     JWS carries an ML-DSA-65 signature AND an Ed25519 signature over the
//     same domain-separated input; verification requires both
//     (`JWS.sign`/`JWS.verify`).
//
// The identity name is unchanged: a `did:key` over the Ed25519 key. The
// ML-DSA-65 key is advertised during pairing inside the signed handshake
// payload and PINNED per pair (`PairPublicIdentity.pqSigning`).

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

// MARK: - PairSecret

/// Errors constructing or deriving a `PairSecret`. Value-free apart from
/// byte counts: no key material or secret is ever echoed.
public enum PairSecretError: Error, Equatable, Sendable {
    /// `init(rawRepresentation:)` was given other than 32 bytes.
    case invalidLength(Int)
    /// An X-Wing public key was not exactly 1216 bytes or did not parse.
    case invalidKEMPublicKey(Int)
    /// An X-Wing ciphertext was not exactly 1120 bytes.
    case invalidKEMCiphertext(Int)
    /// The caller's agreement key is neither the initiator's nor the
    /// responder's in `PairSecretParties` — it is not a party to this pair.
    case notAParty
    /// `decapsulate` was called with an identity whose X-Wing public key is
    /// not the `kemPublicKey` the transcript names.
    case kemKeyMismatch
    /// The X25519 shared secret was all-zero, or key agreement refused the
    /// peer key (a low-order point).
    case degenerateAgreementKey
    /// X-Wing decapsulation threw. (ML-KEM's implicit rejection means a
    /// GARBLED ciphertext of the right length does NOT throw: it yields an
    /// unrelated secret, which the key-confirmation tag then refuses.)
    case decapsulationFailed
}

/// The ONE long-term secret of an active pair, 32 bytes, from which every
/// long-term symmetric key derives (`Envelope.seal`/`open`,
/// `MailboxAddress.derive`, `ConnectKeyConfirmation`'s post-pairing legs).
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
/// during pairing; `transcript` is `PairSecretParties.transcript(...)`.
/// Secure while either X25519 or ML-KEM-768 holds.
///
/// PERSISTENCE: the application stores `rawRepresentation` (Keychain, or
/// equivalent) with the pair row and rebuilds it with
/// `init(rawRepresentation:)`. Deliberately NOT `Codable`: it never travels
/// on the wire. `description` is redacted so it does not leak into logs.
public struct PairSecret: Sendable {
    public static let byteCount = 32
    static let hkdfSalt = Data("dayward-v2".utf8)
    static let pairSecretLabel = "dayward/pair-secret/v2"

    private let bytes: Data

    public init(rawRepresentation: Data) throws {
        guard rawRepresentation.count == PairSecret.byteCount else {
            throw PairSecretError.invalidLength(rawRepresentation.count)
        }
        self.bytes = Data(rawRepresentation)
    }

    /// The 32 raw secret bytes. SENSITIVE — store as a secret.
    public var rawRepresentation: Data { bytes }

    var symmetricKey: SymmetricKey { SymmetricKey(data: bytes) }

    /// HKDF-SHA256 from this secret with the shared `"dayward-v2"` salt and a
    /// caller-chosen `info` — the single seam every v2 subkey goes through.
    func subkey(info: Data) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: symmetricKey, salt: PairSecret.hkdfSalt, info: info, outputByteCount: 32
        )
    }

    /// The derivation, from already-computed inputs. `internal` and pure: the
    /// known-answer tests and vectors run it from fixed bytes.
    static func derive(
        x25519SharedSecret: Data, xwingSharedSecret: Data, pairId: String, transcript: Data
    ) throws -> PairSecret {
        guard !isAllZero(x25519SharedSecret), x25519SharedSecret.count == 32 else {
            throw PairSecretError.degenerateAgreementKey
        }
        var ikm = Data(x25519SharedSecret)
        ikm.append(xwingSharedSecret)
        let info = ConnectKeyConfirmation.lengthPrefixed([
            Data(pairSecretLabel.utf8),
            Data(pairId.utf8),
            Data(SHA256.hash(data: transcript))
        ])
        let key = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: ikm), salt: hkdfSalt, info: info, outputByteCount: 32
        )
        return try PairSecret(rawRepresentation: key.withUnsafeBytes { Data($0) })
    }

    static func isAllZero(_ bytes: some Collection<UInt8>) -> Bool {
        var accumulator: UInt8 = 0
        for byte in bytes { accumulator |= byte }
        return accumulator == 0
    }

    // MARK: Pairing

    /// The ENCAPSULATING side of pairing (three-leg flow: the responder,
    /// before it signs its `ConnectAccept`; one-scan: the shower, before it
    /// seals its `OneScanConfirm`). Encapsulates to `parties.kemPublicKey`
    /// and derives the pair secret. Send the returned `kemCiphertext` in the
    /// signed reply.
    ///
    /// RANDOMNESS: X-Wing encapsulation draws fresh entropy (a sanctioned
    /// ambient-entropy use — see `PairIdentity.init()`'s list).
    public static func encapsulate(
        for parties: PairSecretParties, myAgreementKey: Curve25519.KeyAgreement.PrivateKey
    ) throws -> (pairSecret: PairSecret, kemCiphertext: Data) {
        let z = try parties.x25519SharedSecret(myAgreementKey: myAgreementKey)
        let kemKey: XWingMLKEM768X25519.PublicKey
        do {
            kemKey = try XWingMLKEM768X25519.PublicKey(rawRepresentation: parties.kemPublicKey)
        } catch {
            throw PairSecretError.invalidKEMPublicKey(parties.kemPublicKey.count)
        }
        let result = try kemKey.encapsulate()
        let ss = result.sharedSecret.withUnsafeBytes { Data($0) }
        let ciphertext = result.encapsulated
        guard ciphertext.count == PostQuantumSizes.kemCiphertext else {
            throw PairSecretError.invalidKEMCiphertext(ciphertext.count)
        }
        let secret = try derive(
            x25519SharedSecret: z, xwingSharedSecret: ss, pairId: parties.pairId,
            transcript: parties.transcript(kemCiphertext: ciphertext)
        )
        return (secret, ciphertext)
    }

    /// The DECAPSULATING side of pairing (three-leg flow: the initiator, on
    /// a verified `ConnectAccept`; one-scan: the scanner, on a verified
    /// `OneScanConfirm`). `myIdentity`'s X-Wing key must be the one
    /// `parties.kemPublicKey` names.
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
        guard myIdentity.kem.publicKey.rawRepresentation == parties.kemPublicKey else {
            throw PairSecretError.kemKeyMismatch
        }
        let z = try parties.x25519SharedSecret(myAgreementKey: myIdentity.agreement)
        let ss: Data
        do {
            ss = try myIdentity.kem.decapsulate(kemCiphertext).withUnsafeBytes { Data($0) }
        } catch {
            throw PairSecretError.decapsulationFailed
        }
        return try derive(
            x25519SharedSecret: z, xwingSharedSecret: ss, pairId: parties.pairId,
            transcript: parties.transcript(kemCiphertext: kemCiphertext)
        )
    }
}

extension PairSecret: Equatable {
    /// Constant-time over the 32 bytes.
    public static func == (lhs: PairSecret, rhs: PairSecret) -> Bool {
        guard lhs.bytes.count == rhs.bytes.count else { return false }
        var accumulator: UInt8 = 0
        for (a, b) in zip(lhs.bytes, rhs.bytes) { accumulator |= a ^ b }
        return accumulator == 0
    }
}

extension PairSecret: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String { "PairSecret(<redacted>)" }
    public var debugDescription: String { description }
}

/// The ROLE-KEYED public material both sides bind into `PairSecret`'s
/// transcript. Slots are filled by role (initiator = the party that started
/// pairing: the connect-link sender, or the one-scan QR shower), never by
/// "me"/"peer", so both sides build byte-identical transcripts.
///
/// `kemPublicKey` is the X-Wing public key of whichever party advertised one
/// (three-leg: the initiator, in `ConnectRequest`; one-scan: the scanner, in
/// `OneScanDeposit`).
public struct PairSecretParties: Sendable, Equatable {
    public let initiatorDID: String
    public let initiatorAgreementPublicKey: Data
    public let initiatorPQSigningPublicKey: Data
    public let responderDID: String
    public let responderAgreementPublicKey: Data
    public let responderPQSigningPublicKey: Data
    public let kemPublicKey: Data

    public init(
        initiatorDID: String,
        initiatorAgreementPublicKey: Data,
        initiatorPQSigningPublicKey: Data,
        responderDID: String,
        responderAgreementPublicKey: Data,
        responderPQSigningPublicKey: Data,
        kemPublicKey: Data
    ) throws {
        try ConnectValidation.validateSigningDID(initiatorDID)
        try ConnectValidation.validateAgreementPublicKey(initiatorAgreementPublicKey)
        try ConnectValidation.validatePQSigningPublicKey(initiatorPQSigningPublicKey)
        try ConnectValidation.validateSigningDID(responderDID)
        try ConnectValidation.validateAgreementPublicKey(responderAgreementPublicKey)
        try ConnectValidation.validatePQSigningPublicKey(responderPQSigningPublicKey)
        try ConnectValidation.validateKEMPublicKey(kemPublicKey)
        self.initiatorDID = initiatorDID
        self.initiatorAgreementPublicKey = initiatorAgreementPublicKey
        self.initiatorPQSigningPublicKey = initiatorPQSigningPublicKey
        self.responderDID = responderDID
        self.responderAgreementPublicKey = responderAgreementPublicKey
        self.responderPQSigningPublicKey = responderPQSigningPublicKey
        self.kemPublicKey = kemPublicKey
    }

    /// `PairID.derive(initiatorDID, responderDID)`.
    public var pairId: String { PairID.derive(initiatorDID, responderDID) }

    static let transcriptLabel = "dayward/pair-secret-transcript/v2"

    /// `LP([label, initiatorDID, initiatorAgreementPK, initiatorPQSigningPK,
    /// responderDID, responderAgreementPK, responderPQSigningPK, kemPK,
    /// kemCiphertext])` — the same `UInt32`-big-endian length prefix
    /// `ConnectConfirmationTranscript.encoded()` uses.
    public func transcript(kemCiphertext: Data) -> Data {
        ConnectKeyConfirmation.lengthPrefixed([
            Data(PairSecretParties.transcriptLabel.utf8),
            Data(initiatorDID.utf8),
            initiatorAgreementPublicKey,
            initiatorPQSigningPublicKey,
            Data(responderDID.utf8),
            responderAgreementPublicKey,
            responderPQSigningPublicKey,
            kemPublicKey,
            kemCiphertext
        ])
    }

    /// X25519 of `myAgreementKey` and whichever party's agreement key is NOT
    /// mine.
    func x25519SharedSecret(myAgreementKey: Curve25519.KeyAgreement.PrivateKey) throws -> Data {
        let mine = myAgreementKey.publicKey.rawRepresentation
        let peerBytes: Data
        if mine == initiatorAgreementPublicKey {
            peerBytes = responderAgreementPublicKey
        } else if mine == responderAgreementPublicKey {
            peerBytes = initiatorAgreementPublicKey
        } else {
            throw PairSecretError.notAParty
        }
        do {
            let peer = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: peerBytes)
            let z = try myAgreementKey.sharedSecretFromKeyAgreement(with: peer).withUnsafeBytes { Data($0) }
            guard !PairSecret.isAllZero(z) else { throw PairSecretError.degenerateAgreementKey }
            return z
        } catch {
            throw PairSecretError.degenerateAgreementKey
        }
    }
}
