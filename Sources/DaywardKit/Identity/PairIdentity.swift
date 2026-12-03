// PairIdentity.swift
// DaywardKit
//
// Pairwise identity: an Ed25519 `did:key` per relationship.
//
// DESIGN DECISION: Ed25519 SIGNS ONLY — it can't do Diffie-Hellman key
// agreement; that requires the sibling Montgomery curve, X25519. So a
// `PairIdentity` is deliberately TWO keypairs:
//   - `signing` (`Curve25519.Signing.PrivateKey`) — the identity key. Its
//     public half is what `DIDKey.encode` turns into `did:key:z...`; the
//     ONLY key type `MandateSigner`/`JWS` sign or verify with.
//   - `agreement` (`Curve25519.KeyAgreement.PrivateKey`) — the transport-
//     crypto sibling `Envelope` uses for X25519 ECDH. No `did:key` form
//     of its own (see `Envelope`'s doc).
// Both halves are per-relationship (pairwise): generated fresh per
// relationship, never reused across pairs, so neither key links a
// person's activity across their different contacts.
//
// WIRE CONTRACT: no wire types here (no `Codable`) — `PairIdentity`
// holds live key material, never serialized directly. Public halves
// reach the wire only via `DIDKey.encode` (`String`) and raw `Data`
// (e.g. `ConnectRequest.agreementPublicKey`).

import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

/// A pair-scoped identity: one signing keypair and one key-agreement
/// keypair, generated together for a single relationship, plus (0.7) their
/// post-quantum siblings: an ML-DSA-65 signing key and an X-Wing
/// (X25519 + ML-KEM-768) KEM key. See the file doc for why signing can't
/// stand in for agreement, and `PostQuantum.swift` for the hybrid design.
public struct PairIdentity: Sendable {
    /// The identity key. Its public half's `did:key` form (via
    /// `DIDKey.encode`) is how this pair-identity is named on the wire.
    /// The classical half of every composite signature (`signer`).
    public let signing: Curve25519.Signing.PrivateKey

    /// The transport-crypto key. Its static-static X25519 secret with the
    /// peer is one of the two inputs to `PairSecret` (and the whole key of
    /// the one-scan bootstrap envelopes). Never appears in a `did:key`.
    public let agreement: Curve25519.KeyAgreement.PrivateKey

    /// The post-quantum half of every composite signature (`signer`). Its
    /// public key is advertised during pairing and pinned by the peer.
    public let pqSigning: MLDSA65.PrivateKey

    /// The X-Wing KEM key. Used once, during pairing, when this identity is
    /// the RESPONDER: it is advertised in `ConnectAccept.kemPublicKey` /
    /// `OneScanDeposit.responderKEMPublicKey` and the initiator encapsulates
    /// to it.
    public let kem: XWingMLKEM768X25519.PrivateKey

    /// Creates a pair identity from existing key material — the path
    /// every test and every restore-from-storage caller uses.
    public init(
        signing: Curve25519.Signing.PrivateKey,
        agreement: Curve25519.KeyAgreement.PrivateKey,
        pqSigning: MLDSA65.PrivateKey,
        kem: XWingMLKEM768X25519.PrivateKey
    ) {
        self.signing = signing
        self.agreement = agreement
        self.pqSigning = pqSigning
        self.kem = kem
    }

    /// Generates a brand-new pair identity.
    ///
    /// RANDOMNESS EXEMPTION: this package sanctions exactly FIVE
    /// ambient-entropy uses, and this is one of them. The others are the
    /// AEAD nonce `ChaChaPoly.seal` draws inside `Envelope.seal` (see that
    /// function's doc); the hedged nonce CryptoKit's Ed25519
    /// `signature(for:)` draws internally on every `JWS.sign`; the hedged
    /// randomness ML-DSA-65 `signature(for:)` draws on every `JWS.sign`
    /// (FIPS 204's default "hedged" variant — like Ed25519's, CryptoKit's
    /// own behaviour, not a call this package makes explicitly); and the
    /// X-Wing encapsulation randomness drawn once per pairing in
    /// `PairSecret.encapsulate`. Every other value in this package is
    /// caller-injected and deterministic (no `Date()`, no `UUID()`), but
    /// a key that could be predicted or reproduced defeats the point of
    /// having one: keys MUST come from a CSPRNG. Tests needing reproducible
    /// keys use `init(signing:agreement:pqSigning:kem:)` with keys built
    /// from raw/seed representations, never this initializer.
    ///
    /// - Throws: only if the platform's ML-DSA / X-Wing key generation
    ///   throws (an RNG or platform failure).
    public init() throws {
        self.init(
            signing: Curve25519.Signing.PrivateKey(),
            agreement: Curve25519.KeyAgreement.PrivateKey(),
            pqSigning: try MLDSA65.PrivateKey(),
            kem: try XWingMLKEM768X25519.PrivateKey.generate()
        )
    }

    /// The composite (Ed25519 + ML-DSA-65) key every signature this
    /// identity makes goes through.
    public var signer: CompositeSigningKey {
        CompositeSigningKey(ed25519: signing, mlDSA65: pqSigning)
    }

    /// The public halves of this identity — what gets handed to a peer
    /// (e.g. inside `ConnectRequest`/`ConnectAccept`).
    public var publicIdentity: PairPublicIdentity {
        PairPublicIdentity(signing: signing.publicKey, agreement: agreement.publicKey, pqSigning: pqSigning.publicKey)
    }

    /// This identity's `did:key` string, derived from `signing`'s public
    /// half. Convenience for `publicIdentity.did`.
    public var did: String {
        DIDKey.encode(publicKey: signing.publicKey)
    }

    /// The raw X-Wing public key (1216 bytes) — what this side advertises
    /// when it is the one the peer encapsulates to.
    public var kemPublicKey: Data { kem.publicKey.rawRepresentation }

    /// The raw ML-DSA-65 public key (1952 bytes) — advertised in the
    /// handshake and pinned by the peer.
    public var pqSigningPublicKey: Data { pqSigning.publicKey.rawRepresentation }

    /// `PQSigningKeyCommitment.commitment(to: pqSigningPublicKey)` — the
    /// 32 bytes this identity puts in a connect link
    /// (`ConnectRequest.initiatorPQSigningKeyCommitment`) or a one-scan QR
    /// (`OneScanInvite.initiatorPQSigningKeyCommitment`) when it initiates.
    public var pqSigningKeyCommitment: Data { PQSigningKeyCommitment.commitment(to: pqSigningPublicKey) }

    // MARK: - Persistence

    /// The raw private-key bytes of all four keys, packaged together for a
    /// caller that needs to PERSIST a `PairIdentity` outside this package's
    /// process, reconstructed on demand via `init(persistedRepresentation:)`.
    ///
    /// WHY A NAMED TYPE rather than callers reaching for each key's raw
    /// bytes directly: the four halves must always travel and be restored
    /// TOGETHER, under one name, so a persistence layer has exactly one
    /// shape to serialize/store/load and cannot mismatch them.
    ///
    /// SENSITIVITY: every field is RAW PRIVATE KEY MATERIAL — this package
    /// has no opinion on how a caller stores them beyond "not in the clear".
    public struct PersistedRepresentation: Sendable, Equatable {
        /// `signing.rawRepresentation` — 32 raw bytes, Ed25519 seed form.
        public let signingRawRepresentation: Data
        /// `agreement.rawRepresentation` — 32 raw bytes, X25519 scalar form.
        public let agreementRawRepresentation: Data
        /// `pqSigning.seedRepresentation` — 32 raw bytes, the FIPS 204 seed ξ.
        public let pqSigningSeedRepresentation: Data
        /// `kem.seedRepresentation` — 32 raw bytes, the X-Wing seed.
        public let kemSeedRepresentation: Data

        public init(
            signingRawRepresentation: Data,
            agreementRawRepresentation: Data,
            pqSigningSeedRepresentation: Data,
            kemSeedRepresentation: Data
        ) {
            self.signingRawRepresentation = signingRawRepresentation
            self.agreementRawRepresentation = agreementRawRepresentation
            self.pqSigningSeedRepresentation = pqSigningSeedRepresentation
            self.kemSeedRepresentation = kemSeedRepresentation
        }
    }

    /// This identity's `PersistedRepresentation` — the raw private-key
    /// bytes a caller hands to an at-rest store and later feeds back to
    /// `init(persistedRepresentation:)` to reconstruct an IDENTICAL
    /// `PairIdentity` (same `did`, same ML-DSA and X-Wing public keys).
    public var persistedRepresentation: PersistedRepresentation {
        PersistedRepresentation(
            signingRawRepresentation: signing.rawRepresentation,
            agreementRawRepresentation: agreement.rawRepresentation,
            pqSigningSeedRepresentation: pqSigning.seedRepresentation,
            kemSeedRepresentation: kem.seedRepresentation
        )
    }

    /// Reconstructs a `PairIdentity` from a persisted
    /// `PersistedRepresentation` — the restore half of that round trip.
    /// Throws only for malformed/wrong-length raw key bytes (every key
    /// requires exactly 32 bytes) — a corrupted or truncated read, not a
    /// validation policy this package invents.
    public init(persistedRepresentation: PersistedRepresentation) throws {
        self.init(
            signing: try Curve25519.Signing.PrivateKey(
                rawRepresentation: persistedRepresentation.signingRawRepresentation
            ),
            agreement: try Curve25519.KeyAgreement.PrivateKey(
                rawRepresentation: persistedRepresentation.agreementRawRepresentation
            ),
            pqSigning: try MLDSA65.PrivateKey(
                seedRepresentation: persistedRepresentation.pqSigningSeedRepresentation, publicKey: nil
            ),
            kem: try XWingMLKEM768X25519.PrivateKey(
                seedRepresentation: persistedRepresentation.kemSeedRepresentation, publicKey: nil
            )
        )
    }
}

/// The public halves of a `PairIdentity` — what a peer actually receives
/// and pins. `pqSigning` arrives in a composite-signed pairing message
/// (never in a QR or a link, which carry only its commitment) and is pinned
/// per pair: every later signature from this peer is verified
/// against `verifier`, i.e. the DID's Ed25519 key AND this ML-DSA-65 key.
/// (The X-Wing key is used once, during pairing, and is not part of the
/// pinned public identity.)
public struct PairPublicIdentity: Sendable {
    public let signing: Curve25519.Signing.PublicKey
    public let agreement: Curve25519.KeyAgreement.PublicKey
    public let pqSigning: MLDSA65.PublicKey

    public init(
        signing: Curve25519.Signing.PublicKey,
        agreement: Curve25519.KeyAgreement.PublicKey,
        pqSigning: MLDSA65.PublicKey
    ) {
        self.signing = signing
        self.agreement = agreement
        self.pqSigning = pqSigning
    }

    /// Builds a peer's public identity from the raw bytes an application
    /// stores for it: its DID, its 32-byte agreement key and its pinned
    /// 1952-byte ML-DSA-65 key.
    public init(did: String, agreementPublicKey: Data, pqSigningPublicKey: Data) throws {
        self.init(
            signing: try DIDKey.decode(did),
            agreement: try Curve25519.KeyAgreement.PublicKey(rawRepresentation: agreementPublicKey),
            pqSigning: try CompositeVerifyingKey.parseMLDSA65(pqSigningPublicKey)
        )
    }

    /// This identity's `did:key` string, derived from `signing`. There
    /// is deliberately no equivalent derived from `agreement` — see
    /// `Envelope`'s doc for why `agreement` never gets a `did:key` form.
    public var did: String {
        DIDKey.encode(publicKey: signing)
    }

    /// The composite verifying key for every signature from this peer.
    public var verifier: CompositeVerifyingKey {
        CompositeVerifyingKey(ed25519: signing, mlDSA65: pqSigning)
    }
}

extension PairPublicIdentity: Equatable {
    /// Compares raw key bytes rather than relying on library-provided
    /// `Equatable` conformance (which not every CryptoKit key type has),
    /// so this stays independent of the SDK version this builds against.
    public static func == (lhs: PairPublicIdentity, rhs: PairPublicIdentity) -> Bool {
        lhs.signing.rawRepresentation == rhs.signing.rawRepresentation
            && lhs.agreement.rawRepresentation == rhs.agreement.rawRepresentation
            && lhs.pqSigning.rawRepresentation == rhs.pqSigning.rawRepresentation
    }
}

/// Errors constructing or decoding a `did:key` string.
public enum DIDKeyError: Error, Equatable, Sendable {
    /// Didn't start with `"did:key:"`.
    case missingPrefix
    /// The method-specific id (after `did:key:`) didn't start with the
    /// base58btc multibase prefix `'z'`.
    case invalidMultibase
    /// The multibase payload (after `'z'`) had a character outside the
    /// base58btc alphabet.
    case invalidBase58
    /// The decoded bytes' first two bytes weren't the ed25519-pub
    /// multicodec prefix `0xED 0x01`.
    case invalidMulticodec
    /// After the two-byte multicodec prefix, not exactly 32 bytes (an
    /// Ed25519 public key's length).
    case invalidKeyLength(Int)
    /// The base58 payload (after the `'z'` multibase prefix, before
    /// decoding) exceeded `DIDKey.maxMethodSpecificIdBase58Length` —
    /// rejected on UTF-8 BYTE COUNT alone, before `Base58.decode`'s
    /// quadratic accumulator ever runs on it. Associated value is the
    /// actual byte count.
    case oversizedBase58Payload(Int)

    /// The 32 decoded bytes are a NON-CANONICAL point encoding — the
    /// encoded `y`, with the sign bit masked off, is numerically `>= p =
    /// 2²⁵⁵−19` and is therefore not a reduced field element at all. See
    /// `DIDKey.rejectNonCanonicalEncoding` for why this is checked and why
    /// the masking step is the part that is easy to get catastrophically
    /// wrong.
    ///
    /// VALUE-FREE, deliberately — unlike this enum's two older cases,
    /// which carry a length. The only value there would be to carry is
    /// the offending 32 bytes, which are ATTACKER-CHOSEN: putting them in
    /// an error is an invitation to log attacker-controlled data, and the
    /// caller learns nothing actionable from them (there is exactly one
    /// remediation — reject the DID). This also matches the surrounding
    /// surface's capability posture: errors in the connect path are
    /// value-free by convention.
    case nonCanonicalPublicKey

    /// The 32 decoded bytes encode a point of SMALL ORDER (1, 2, 4 or 8) —
    /// one of the 14 byte strings in `DIDKey.smallOrderPublicKeys`. Such a
    /// point is not a real identity: nobody holds a private key for it, and
    /// CryptoKit's `isValidSignature` accepts a degenerate `(R = A, S = 0)`
    /// signature under it, so accepting one would let anyone forge a JWS
    /// over any payload with no private key at all. See
    /// `DIDKey.smallOrderPublicKeys` for the measurement and the derivation
    /// of the list.
    ///
    /// Value-free for the same reason as `nonCanonicalPublicKey`.
    case smallOrderPublicKey
}

/// `did:key` (https://w3c-ccg.github.io/did-method-key/) encode/decode
/// for Ed25519 signing keys — the ONLY key type this package ever turns
/// into a `did:key`. See `PairIdentity`'s doc for why the agreement key
/// has no `did:key` form.
///
/// Wire shape: `"did:key:" + "z" + base58btc(0xED 0x01 ++ <32 raw
/// Ed25519 public-key bytes>)`. `0xED 0x01` is the two-byte varint
/// (multiformats/multicodec) encoding of the `ed25519-pub` multicodec
/// value `0xED`; `z` is the multibase prefix for base58btc.
public enum DIDKey {
    private static let prefix = "did:key:"
    private static let multibasePrefix: Character = "z"
    private static let multicodecEd25519Pub: [UInt8] = [0xED, 0x01]
    private static let ed25519KeyByteCount = 32

    /// The exact number of base58btc characters `decode`'s method-specific
    /// id (the `'z'`-prefixed payload) is ever allowed to be, checked
    /// BEFORE `Base58.decode` ever runs — that function's own doc:
    /// "decode... walks input bytes ... maintaining an accumulator", an
    /// O(n²) little-endian digit-array walk over the INPUT STRING's length.
    /// A tapped link carrying a near-cap, valid-alphabet `signing_did`
    /// would otherwise burn CPU proportional to its (attacker-chosen)
    /// length before any signature is ever checked, one layer up
    /// (`SignedConnectRequest.verifyAndExtract`'s "chicken-and-egg"
    /// unauthenticated peek — `ConnectProofOfPossession.swift` — decodes
    /// `signingDID` via THIS function before PoP verification even starts).
    ///
    /// DERIVED, NOT A HAND-PICKED ROUND FIGURE — computed by running
    /// THIS FILE'S OWN `Base58.encode` (the identical algorithm `decode`
    /// below must invert) against the WORST-CASE payload of the size a
    /// real ed25519 `did:key` method-specific id decodes to:
    /// `multicodecEd25519Pub.count + ed25519KeyByteCount` bytes (2 + 32
    /// = 34), every byte `0xFF`. Base58 encodes a fixed-length byte
    /// string's UNDERLYING INTEGER VALUE, and the number of base58
    /// digits needed for a value `V` (`floor(log₅₈(V)) + 1`) is
    /// MONOTONICALLY NON-DECREASING in `V` — so for a FIXED byte length,
    /// no value can ever need MORE digits than the maximum representable
    /// value (all bytes `0xFF`) needs. This is therefore a
    /// MATHEMATICALLY EXACT, PROVABLE upper bound on what a genuine
    /// 34-byte method-specific id can ever encode to — not a heuristic
    /// over-estimate — computed once, lazily, from the SAME two
    /// constants (`multicodecEd25519Pub.count`, `ed25519KeyByteCount`)
    /// that already define what a valid ed25519 `did:key` payload
    /// length IS, so it can never silently drift out of sync with them.
    /// `DIDKeyTests.everyValidDIDKeyMethodSpecificIdIsExactly47Base58Characters`
    /// independently confirms (by exhaustive random sampling, not just
    /// this one worst-case construction) that every ACTUAL valid
    /// ed25519 `did:key` — fixed `0xED 0x01` prefix, any 32-byte key —
    /// lands on EXACTLY this length, never fewer: a nonzero fixed
    /// leading byte (`0xED`) keeps the represented integer inside a
    /// range too narrow to ever cross a base58-digit-count boundary. So
    /// this bound is not merely safe, it is TIGHT: nothing shorter would
    /// accept every genuine `did:key`, and nothing a genuine `did:key`
    /// could ever produce exceeds it.
    private static let maxMethodSpecificIdBase58Length: Int = {
        let byteCount = multicodecEd25519Pub.count + ed25519KeyByteCount
        let worstCasePayload = [UInt8](repeating: 0xFF, count: byteCount)
        return Base58.encode(worstCasePayload).count
    }()

    // MARK: - Point validation (small-order + canonicality)
    //
    // Normative text: `Spec/PROTOCOL.md` (the `did:key` rules) and
    // `Spec/SECURITY.md`.
    //
    // THE BREAK. Checking only the wire shape covers the ENVELOPE around
    // the key — the `did:key:` prefix, the `'z'` multibase tag, the base58
    // alphabet, the `0xED 0x01` multicodec, the 32-byte length. The POINT
    // must be checked too, because CryptoKit's
    // `Curve25519.Signing.PublicKey.isValidSignature` accepts the
    // degenerate signature `(R = A, S = 0)` — the 64 bytes formed by
    // concatenating the public key's own encoding with 32 zero bytes —
    // whenever `A` has small order.
    //
    // WHY THAT SIGNATURE VERIFIES. Ed25519 verification checks
    // `[S]B == R + [h]A` where `h = SHA-512(R ‖ A ‖ M)` reduced mod L.
    // With `S = 0` the left side is the identity `O`, so the equation
    // becomes `R + [h]A == O`; with `R = A` it becomes `[h+1]A == O`,
    // which holds exactly when `ord(A)` divides `h+1`. For `ord(A) = 1`
    // that is ALWAYS true; for `ord(A) = n` it is true for a `1/n`
    // fraction of messages. No private key is involved anywhere.
    //
    // MEASURED with CryptoKit, 64 messages each:
    //
    //     order-1 identity  (y = 1)       64/64 verified
    //     order-2           (y = p−1)     33/64 verified
    //     order-4           (y = 0)       17/64 verified
    //     order-8                          9/64 verified
    //     honest generated key             0/64 verified
    //
    // — the 1/1, ~1/2, ~1/4, ~1/8 parity ladder the algebra above predicts.
    // An attacker who wants certainty simply uses the identity point, which
    // works for every message on the first try.
    //
    // CONSEQUENCE: anyone could mint a `did:key` for a point NOBODY owns
    // and forge a `SignedConnectRequest`/`Accept`/`Ack` — or any signed
    // `Envelope` or `Mandate` — that sails through `verifyAndExtract`. That
    // is not a confidentiality break (the forger is the counterparty), but
    // it destroys proof-of-possession's stated guarantee and poisons the
    // attribution property this protocol rests on: a signature under an
    // unowned DID is a perfect alibi.
    //
    // NO HONEST STORED KEY CAN BECOME UNDECODABLE. `decode` also runs on
    // values an application reads back from storage, so these gates must
    // never refuse a key an honest peer produced:
    //
    //   NON-CANONICAL — impossible. Every honest DID is
    //   produced by `DIDKey.encode`, which serializes
    //   `publicKey.rawRepresentation`, which is RFC 8032 point encoding:
    //   `y` is a reduced field element by construction, so the masked
    //   value is always `< p`. Measured: 0/4000 freshly generated keys had
    //   a masked `y >= p`, and `honestlyGeneratedKeysAreNeverRejected`
    //   re-measures it in the suite.
    //
    //   SMALL-ORDER — impossible, and not merely improbable. An Ed25519
    //   public key is `[s]B`, which lies in `⟨B⟩`, the subgroup of PRIME
    //   order `L`. Since `L` is prime and `gcd(L, 8) = 1`, the only
    //   element `⟨B⟩` shares with the 8-element torsion subgroup is the
    //   identity — so `[s]B` has small order if and only if `s ≡ 0 mod L`.
    //   Clamping forces `2²⁵⁴ ≤ s < 2²⁵⁵` (bit 254 set, bit 255 clear) and
    //   `s ≡ 0 mod 8` (low three bits cleared). Within `[2²⁵⁴, 2²⁵⁵)` the
    //   multiples of `L` are exactly `4L…7L` (`4L > 2²⁵⁴` and `8L > 2²⁵⁵`),
    //   and `L` is odd, so `mL ≡ 0 mod 8` needs `m ≡ 0 mod 8` — which none
    //   of 4, 5, 6, 7 is. A correctly clamped Ed25519 key can therefore
    //   NEVER be the identity, hence never small-order.
    //
    // No tolerance flag is therefore needed.
    //
    // A stored key that DOES trip these gates could only have been planted
    // by an attacker; its becoming undecodable is the correct outcome.
    //
    // NO CONSTANT-TIME OBLIGATION. Every byte examined here arrives from
    // the wire or from storage and is public by construction; there is no
    // secret to leak by early-exiting. Same posture as the X25519
    // canonicality check in `ConnectValidation.validateAgreementPublicKey`.

    /// The 32-byte little-endian encoding of the field prime
    /// `p = 2²⁵⁵ − 19`: `ED FF×30 7F`. Used only by
    /// `rejectNonCanonicalEncoding`.
    private static let fieldPrimeLittleEndian: [UInt8] =
        [0xED] + [UInt8](repeating: 0xFF, count: 30) + [0x7F]

    /// The seven canonical byte strings that decode to a point of order
    /// 1, 2, 4 or 8 on edwards25519 — i.e. the whole torsion subgroup,
    /// plus the two alternate (`y + p`) encodings of the two torsion
    /// points whose `y` is small enough for `y + p` to still fit in 255
    /// bits. Written with the SIGN BIT CLEAR; `smallOrderPublicKeys`
    /// generates each one's sign-bit-set twin.
    ///
    /// DERIVED, NOT RECALLED. These were produced by taking an arbitrary
    /// point `R` on edwards25519 and computing `[L]R` (`L` = the prime
    /// group order `2²⁵² + 277420...648493`), which lands in the torsion
    /// subgroup for every `R`; retrying until `[L]R` had order exactly 8
    /// — i.e. until it GENERATED the whole subgroup — then enumerating
    /// all eight multiples and encoding each in RFC 8032 form (`y`
    /// little-endian, bit 255 = low bit of `x`). The resulting set is
    /// byte-for-byte the blacklist libsodium's `has_small_order` ships,
    /// which is the cross-check: two independent derivations agreeing.
    /// The test `smallOrderBlacklistIsExactlyTheFourteenKnownEncodings`
    /// re-states the same 14 values as hex, independently of these byte literals,
    /// so a typo in either place fails the suite.
    ///
    /// The cofactor of edwards25519 is 8 and its torsion subgroup is
    /// cyclic of order 8, so this list is EXHAUSTIVE — there is no ninth
    /// point of small order to have missed.
    private static let smallOrderPointsSignBitClear: [[UInt8]] = {
        // 31 trailing zero bytes; and the tail shared by the three
        // encodings near the top of the field: 30 × 0xFF then 0x7F.
        let zeroTail = [UInt8](repeating: 0x00, count: 31)
        let highTail = [UInt8](repeating: 0xFF, count: 30) + [0x7F]
        return [
            // order 4 — y = 0. Encodes (±√−1, 0).
            [0x00] + zeroTail,
            // order 1 — y = 1. The IDENTITY point (0, 1). This is the
            // dangerous one: the degenerate signature verifies for it
            // 64/64, i.e. deterministically, for every message.
            [0x01] + zeroTail,
            // order 8.
            [0x26, 0xE8, 0x95, 0x8F, 0xC2, 0xB2, 0x27, 0xB0,
             0x45, 0xC3, 0xF4, 0x89, 0xF2, 0xEF, 0x98, 0xF0,
             0xD5, 0xDF, 0xAC, 0x05, 0xD3, 0xC6, 0x33, 0x39,
             0xB1, 0x38, 0x02, 0x88, 0x6D, 0x53, 0xFC, 0x05],
            // order 8 (the other one; `y` is the additive inverse of the
            // previous entry's `y`).
            [0xC7, 0x17, 0x6A, 0x70, 0x3D, 0x4D, 0xD8, 0x4F,
             0xBA, 0x3C, 0x0B, 0x76, 0x0D, 0x10, 0x67, 0x0F,
             0x2A, 0x20, 0x53, 0xFA, 0x2C, 0x39, 0xCC, 0xC6,
             0x4E, 0xC7, 0xFD, 0x77, 0x92, 0xAC, 0x03, 0x7A],
            // order 2 — y = p−1, i.e. (0, −1). Canonical.
            [0xEC] + highTail,
            // order 4 — y = p, a NON-CANONICAL re-encoding of y = 0.
            [0xED] + highTail,
            // order 1 — y = p+1, a NON-CANONICAL re-encoding of y = 1
            // (the identity again).
            [0xEE] + highTail,
        ]
    }()

    /// Every 32-byte string that a permissive Ed25519 implementation
    /// could read as a small-order point: the seven above, each with the
    /// sign bit (bit 255 — the high bit of byte 31) both clear and set,
    /// for 14 in total. The sign bit is part of the ENCODING and does not
    /// change `y`, so both spellings of each point must be rejected;
    /// omitting the twins would leave the whole attack open behind a
    /// one-bit change.
    ///
    /// `internal` rather than `private` purely so the tests can enumerate
    /// it and assert every entry is rejected — there is no production
    /// caller outside this file.
    static let smallOrderPublicKeys: Set<[UInt8]> = {
        Set(smallOrderPointsSignBitClear.flatMap { point -> [[UInt8]] in
            var twin = point
            twin[31] |= 0x80
            return [point, twin]
        })
    }()

    /// Rejects an encoding whose `y` is not a reduced field element, i.e.
    /// whose little-endian value (AFTER masking the sign bit) is `>= p`.
    /// Such a string is not a point encoding at all: it is a second,
    /// illegitimate spelling of some point that already has a canonical
    /// spelling, which means the same key would present under two different
    /// `did:key` strings and therefore two different identities.
    ///
    /// ⚠️ THE SIGN BIT IS THE WHOLE TRAP, AND IT BEHAVES THE OPPOSITE WAY
    /// TO THE X25519 CASE. In RFC 8032, bit 255 of the encoding is not part
    /// of `y` at all — it carries the low bit of `x`, so that the verifier
    /// can pick which of the two square roots to recover. It is set for
    /// very close to HALF of all honest keys. Measured over 4000 freshly
    /// generated `Curve25519.Signing.PrivateKey` public halves: **2040 had
    /// bit 255 set**, and **0 had a masked `y` `>= p`**. So comparing the
    /// raw 32 bytes against `p` without masking would reject roughly 51% of
    /// all legitimate keys in the field — a total outage, not a subtle bug.
    ///
    /// This is exactly INVERTED from the X25519 canonicality check in
    /// `ConnectValidation.validateAgreementPublicKey`, where 0/2000
    /// honest keys had the high bit set: an X25519 public key is a bare
    /// Montgomery `u`-coordinate with no sign bit to carry, and X25519
    /// itself masks bit 255 away. The two checks LOOK alike and are not
    /// alike, and the masking step here is not optional hardening — it is
    /// load-bearing for correctness. Do not "unify" them.
    ///
    /// Big-endian-style comparison walked from the most significant byte
    /// down; returns `true` on exact equality with `p` too, since `p` is
    /// itself `>= p`.
    private static func isNonCanonicalEncoding(_ key: [UInt8]) -> Bool {
        var y = key
        y[31] &= 0x7F // strip the x-sign bit — see the doc above.
        var index = 31
        while index >= 0 {
            if y[index] != fieldPrimeLittleEndian[index] {
                return y[index] > fieldPrimeLittleEndian[index]
            }
            index -= 1
        }
        return true // y == p exactly, which is still not < p.
    }

    /// Encodes an Ed25519 signing public key as a `did:key:z...` string.
    ///
    /// KNOWN-ANSWER VECTOR: `did:key:z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLV
    /// VQR3djdX3mDooWp` must decode (`DIDKey.decode`) to public key
    /// `3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59
    /// da29` and re-encode byte-for-byte back to the same string — see
    /// `IdentityTests`. This `Base58` implementation is independently
    /// verified against the standard "Hello World" → `JxF12TrwUP45BMd`
    /// base58btc vector and round-trips correctly on it, so if the DID
    /// vector ever disagrees with a future change here, treat that as a
    /// regression in THIS file, not in the vector.
    public static func encode(publicKey: Curve25519.Signing.PublicKey) -> String {
        let prefixed = multicodecEd25519Pub + Array(publicKey.rawRepresentation)
        return prefix + String(multibasePrefix) + Base58.encode(prefixed)
    }

    /// Decodes a `did:key:z...` string back to an Ed25519 signing public
    /// key, validating every layer of the wire shape.
    ///
    /// The last two gates below are about the POINT, not the wire shape,
    /// and they are what stops anyone minting a `did:key` nobody owns and
    /// forging a JWS under it with no private key. See the point-validation
    /// block above for the break, the algebra and the measurement.
    ///
    /// - Throws: `DIDKeyError.missingPrefix`, `.invalidMultibase`,
    ///   `.oversizedBase58Payload` (checked BEFORE `.invalidBase58`, see
    ///   `maxMethodSpecificIdBase58Length`'s doc for why),
    ///   `.invalidBase58`, `.invalidMulticodec`, `.invalidKeyLength`,
    ///   `.nonCanonicalPublicKey`, or `.smallOrderPublicKey`.
    public static func decode(_ did: String) throws -> Curve25519.Signing.PublicKey {
        guard did.hasPrefix(prefix) else { throw DIDKeyError.missingPrefix }
        let methodSpecificId = did.dropFirst(prefix.count)
        guard let first = methodSpecificId.first, first == multibasePrefix else {
            throw DIDKeyError.invalidMultibase
        }
        let base58Substring = methodSpecificId.dropFirst()
        // Cheapest possible measurement (a single UTF-8 byte-count pass, no
        // grapheme-cluster work, no base58 arithmetic) BEFORE Base58.decode's
        // quadratic accumulator ever sees this string — see
        // maxMethodSpecificIdBase58Length's doc for the exact, derived bound
        // and why it never rejects a genuine did:key.
        guard base58Substring.utf8.count <= maxMethodSpecificIdBase58Length else {
            throw DIDKeyError.oversizedBase58Payload(base58Substring.utf8.count)
        }
        let base58Payload = String(base58Substring)
        guard let decoded = Base58.decode(base58Payload) else {
            throw DIDKeyError.invalidBase58
        }
        guard decoded.count >= multicodecEd25519Pub.count,
              Array(decoded.prefix(multicodecEd25519Pub.count)) == multicodecEd25519Pub else {
            throw DIDKeyError.invalidMulticodec
        }
        let keyBytes = Array(decoded.dropFirst(multicodecEd25519Pub.count))
        guard keyBytes.count == ed25519KeyByteCount else {
            throw DIDKeyError.invalidKeyLength(keyBytes.count)
        }
        // CANONICALITY BEFORE MEMBERSHIP, deliberately. This is a statement
        // about the ENCODING (is this 32-byte string even a legal spelling of a
        // field element?); the blacklist below is a statement about the POINT
        // (does this legal spelling name a point of small order?). Asking the
        // second question about a string that fails the first is meaningless,
        // so canonicality goes first, and that ordering decides which error the
        // four non-canonical entries of the blacklist report: `ED…7F` (y = p),
        // `EE…7F` (y = p+1) and both of their sign-bit twins surface as
        // `.nonCanonicalPublicKey`, never as `.smallOrderPublicKey`. `EC…FF` —
        // the sign-bit twin of y = p−1 — masks back to a canonical y and DOES
        // reach the blacklist.
        // `smallOrderPointEncodingsAreRejectedWithTheRightError` pins that
        // exact partition so a future reorder is caught.
        //
        // The four entries the canonicality gate shadows are kept in the
        // blacklist anyway rather than pruned: the two gates are
        // independent defences and the list's value is that it is the
        // COMPLETE, checkable-against-libsodium set. Pruning it to "only
        // the reachable ones" would make it a thing a reviewer has to
        // re-derive instead of diff.
        guard !isNonCanonicalEncoding(keyBytes) else {
            throw DIDKeyError.nonCanonicalPublicKey
        }
        // The point itself. CryptoKit accepts every one of these as a
        // `PublicKey` (measured: 14/14 construct successfully), so this must be
        // caught here; there is no underlying check to lean on.
        guard !smallOrderPublicKeys.contains(keyBytes) else {
            throw DIDKeyError.smallOrderPublicKey
        }
        return try Curve25519.Signing.PublicKey(rawRepresentation: Data(keyBytes))
    }
}

/// Base58btc (Bitcoin alphabet) encode/decode — Foundation has no
/// built-in base58. `internal`, not `public`: a multibase-encoding
/// detail of `DIDKey`, not part of this package's API.
///
/// Standard "bytes as a big integer, repeatedly reduced mod 58"
/// algorithm: `encode` walks input bytes most-significant-first,
/// maintaining an accumulator as a little-endian array of base-58
/// digits; `decode` mirrors it. Both handle leading zero bytes/`'1'`
/// characters via the base58 convention (each leading zero byte maps to
/// exactly one leading `'1'`, since a positional numeral system can't
/// otherwise represent a leading zero).
enum Base58 {
    private static let alphabet = Array("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")

    static func encode(_ bytes: [UInt8]) -> String {
        let zerosCount = bytes.prefix(while: { $0 == 0 }).count
        var digits = [UInt8]() // little-endian base-58 digits
        for byte in bytes {
            var carry = Int(byte)
            for i in 0..<digits.count {
                carry += Int(digits[i]) << 8
                digits[i] = UInt8(carry % 58)
                carry /= 58
            }
            while carry > 0 {
                digits.append(UInt8(carry % 58))
                carry /= 58
            }
        }
        let leadingOnes = String(repeating: "1", count: zerosCount)
        let body = String(digits.reversed().map { alphabet[Int($0)] })
        return leadingOnes + body
    }

    static func decode(_ string: String) -> [UInt8]? {
        let zerosCount = string.prefix(while: { $0 == "1" }).count
        var bytes = [UInt8]() // little-endian byte accumulator
        for character in string {
            guard let digit = alphabet.firstIndex(of: character) else { return nil }
            var carry = digit
            for i in 0..<bytes.count {
                carry += Int(bytes[i]) * 58
                bytes[i] = UInt8(carry & 0xFF)
                carry >>= 8
            }
            while carry > 0 {
                bytes.append(UInt8(carry & 0xFF))
                carry >>= 8
            }
        }
        let leadingZeros = [UInt8](repeating: 0, count: zerosCount)
        return leadingZeros + bytes.reversed()
    }
}
