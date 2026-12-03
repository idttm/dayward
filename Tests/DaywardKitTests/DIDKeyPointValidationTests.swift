// DIDKeyPointValidationTests.swift
// DaywardKitTests
//
// Small-order and canonicality checks in `DIDKey.decode`.
//
// WHAT THIS FILE IS FOR. Validating only the wire shape covers every layer
// of the `did:key` WRAPPER — the `did:key:` prefix, the `'z'` multibase
// tag, the base58btc alphabet, the `0xED 0x01` multicodec, the 32-byte
// length — and nothing about the POINT those 32 bytes encode. That is a
// proof-of-possession break: CryptoKit's
// `Curve25519.Signing.PublicKey.isValidSignature` accepts the degenerate
// signature `(R = A, S = 0)` under a small-order public key, so anyone
// could mint a `did:key` that NOBODY owns and forge a JWS over any payload
// with no private key at all.
//
// THE ALGEBRA, so the tests below are readable. Ed25519 verification
// checks `[S]B == R + [h]A` with `h = SHA-512(R ‖ A ‖ M) mod L`. Put
// `S = 0` and the left side collapses to the identity `O`; put `R = A`
// and the check becomes `[h+1]A == O`, which holds exactly when `ord(A)`
// divides `h + 1`. For the identity point (`ord = 1`) that is true for
// EVERY message; for order 2, 4, 8 it is true for about 1/2, 1/4, 1/8 of
// them. No private key appears anywhere in that story — which is the
// whole problem.
//
// TWO GATES ARE UNDER TEST, and they are different kinds of statement:
//   - `.nonCanonicalPublicKey` is about the ENCODING — is this 32-byte
//     string even a legal spelling of a field element (`y < p`)?
//   - `.smallOrderPublicKey` is about the POINT — does this legal
//     spelling name one of the 8 torsion points?
// Canonicality runs first in `decode`, which decides which error the four
// non-canonical blacklist entries report;
// `smallOrderPointEncodingsAreRejectedWithTheRightError` pins that exact
// partition so a future reorder cannot slip through unnoticed.

import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import Testing
@testable import DaywardKit

@Suite("DIDKey small-order and canonicality point validation")
struct DIDKeyPointValidationTests {

    // MARK: - Fixtures

    /// The complete 14-entry set of 32-byte strings that a permissive
    /// Ed25519 implementation could read as a point of order 1, 2, 4 or 8.
    ///
    /// RESTATED HERE AS HEX, INDEPENDENTLY of the byte-array literals in
    /// `DIDKey.smallOrderPointsSignBitClear`. That independence is the
    /// point: `smallOrderBlacklistIsExactlyTheFourteenKnownEncodings`
    /// compares the two, so a typo in EITHER place fails the suite rather
    /// than silently dropping a blacklist entry — which would silently
    /// re-open the forgery for exactly one point.
    ///
    /// Provenance: derived by multiplying an arbitrary curve point by the
    /// prime group order `L` until the result had order exactly 8 (i.e.
    /// generated the whole torsion subgroup), enumerating all 8 multiples,
    /// encoding each in RFC 8032 form, then adding the `y + p`
    /// re-encodings that still fit in 255 bits and every sign-bit twin.
    /// The result matches libsodium's `has_small_order` blacklist
    /// byte-for-byte — two independent derivations agreeing.
    static let smallOrderHex: [String] = [
        // order 4 — y = 0, and its sign-bit twin.
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        // order 1 — y = 1, the IDENTITY point, and its sign-bit twin.
        "0100000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000080",
        // order 8, and its sign-bit twin.
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        // order 8 (the other one), and its sign-bit twin.
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        // order 2 — y = p−1, and its sign-bit twin. BOTH are canonical
        // once the sign bit is masked off, so both reach the blacklist.
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        // order 4 — y = p, a NON-CANONICAL re-encoding of y = 0.
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        // order 1 — y = p+1, a NON-CANONICAL re-encoding of the identity.
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    ]

    /// The four entries above whose masked `y` is `>= p` — they trip the
    /// CANONICALITY gate, which runs first, so they never reach the
    /// blacklist. Everything else in `smallOrderHex` trips the blacklist.
    static let nonCanonicalSmallOrderHex: Set<String> = [
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    ]

    static func bytes(fromHex hex: String) -> [UInt8] {
        var out: [UInt8] = []
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            out.append(UInt8(hex[index..<next], radix: 16)!)
            index = next
        }
        return out
    }

    static func hex(_ bytes: [UInt8]) -> String {
        bytes.map { String(format: "%02x", $0) }.joined()
    }

    /// A `did:key` string for ARBITRARY 32 bytes — including bytes that
    /// `DIDKey.decode` must refuse. Built with the same multicodec +
    /// multibase spelling `DIDKey.encode` uses, but WITHOUT going through
    /// `DIDKey.encode`, because that takes a `Curve25519.Signing
    /// .PublicKey` and the whole point is to mint a DID for a point that
    /// is not a legitimate key. This is exactly what an attacker does: 20
    /// lines of base58, no dependency on our library at all.
    static func forgedDID(forEncodedPoint point: [UInt8]) -> String {
        "did:key:z" + Base58.encode([0xED, 0x01] + point)
    }

    /// The 64-byte degenerate signature `(R = A, S = 0)`: the public key's
    /// own encoding, then 32 zero bytes. Requires no private key.
    static func degenerateSignature(forEncodedPoint point: [UInt8]) -> Data {
        Data(point) + Data(repeating: 0, count: 32)
    }

    static func probeMessages(count: Int) -> [Data] {
        (0..<count).map { Data("small-order validation probe input \($0)".utf8) }
    }

    // MARK: - 1. Why the check exists: the raw CryptoKit behaviour

    /// THE REASON THIS FILE EXISTS, pinned so that it FAILS LOUDLY if the
    /// platform changes. A swift-crypto/BoringSSL build would still need
    /// the gates.
    ///
    /// The counts are exact, not approximate: `h = SHA-512(R ‖ A ‖ M)` is
    /// deterministic, so for a FIXED set of 64 messages the number that
    /// happen to satisfy `ord(A) | h+1` is a fixed integer. The ladder 64 /
    /// 33 / 17 / 9 is the 1, 1/2, 1/4, 1/8 parity structure the algebra in
    /// this file's header predicts, for orders 1, 2, 4 and 8 respectively.
    ///
    /// Note the practical consequence: an attacker does not need to grind
    /// for a lucky message. The IDENTITY point verifies 64/64 — every
    /// message, first try, deterministically.
    @Test("Raw CryptoKit accepts the degenerate (R = A, S = 0) signature under a small-order key")
    func cryptoKitAcceptsTheDegenerateSignatureUnderSmallOrderKeys() throws {
        let messages = Self.probeMessages(count: 64)

        func acceptedCount(forEncodedPoint point: [UInt8]) throws -> Int {
            let key = try Curve25519.Signing.PublicKey(rawRepresentation: Data(point))
            let signature = Self.degenerateSignature(forEncodedPoint: point)
            return messages.reduce(into: 0) { total, message in
                if key.isValidSignature(signature, for: message) { total += 1 }
            }
        }

        // order 1 — the identity point (y = 1).
        let identity = try acceptedCount(
            forEncodedPoint: Self.bytes(fromHex: Self.smallOrderHex[2])
        )
        #expect(identity == 64)

        // order 2 — y = p−1.
        let orderTwo = try acceptedCount(
            forEncodedPoint: Self.bytes(fromHex: Self.smallOrderHex[8])
        )
        #expect(orderTwo == 33)

        // order 4 — y = 0.
        let orderFour = try acceptedCount(
            forEncodedPoint: Self.bytes(fromHex: Self.smallOrderHex[0])
        )
        #expect(orderFour == 17)

        // order 8.
        let orderEight = try acceptedCount(
            forEncodedPoint: Self.bytes(fromHex: Self.smallOrderHex[4])
        )
        #expect(orderEight == 9)

        // An HONESTLY generated key rejects the same construction every
        // time — the contrast that makes the four counts above damning
        // rather than merely curious.
        let honest = Curve25519.Signing.PrivateKey().publicKey
        let honestAccepted = try acceptedCount(
            forEncodedPoint: [UInt8](honest.rawRepresentation)
        )
        #expect(honestAccepted == 0)
    }

    /// CryptoKit will happily hand back a `PublicKey` for all 14 of these,
    /// so there is no underlying validation for `DIDKey.decode` to lean on
    /// — the gates have to live in our code. If this ever starts failing,
    /// CryptoKit began filtering points at construction; that is worth
    /// knowing.
    @Test("CryptoKit constructs a PublicKey from every blacklisted encoding, so we must filter them ourselves")
    func cryptoKitDoesNotRejectSmallOrderEncodingsAtConstruction() {
        for hex in Self.smallOrderHex {
            let raw = Data(Self.bytes(fromHex: hex))
            let constructed = (try? Curve25519.Signing.PublicKey(rawRepresentation: raw)) != nil
            #expect(constructed, "CryptoKit rejected \(hex) at construction")
        }
    }

    // MARK: - 2. The blacklist itself

    /// Cross-checks the byte-array literals in `PairIdentity.swift`
    /// against the hex restatement at the top of this file. Two
    /// independent spellings of the same 14 values; a typo in either
    /// fails here rather than silently unblocking one point.
    @Test("The small-order blacklist is exactly the fourteen known encodings")
    func smallOrderBlacklistIsExactlyTheFourteenKnownEncodings() {
        let expected = Set(Self.smallOrderHex.map { Self.bytes(fromHex: $0) })
        #expect(expected.count == 14)
        #expect(DIDKey.smallOrderPublicKeys == expected)

        // Every entry is exactly a 32-byte point encoding. Closure form,
        // not a key-path — `allSatisfy(\.someBool)` resolves the throwing
        // overload and the macro expansion does not compile.
        let allCorrectLength = DIDKey.smallOrderPublicKeys.allSatisfy { $0.count == 32 }
        #expect(allCorrectLength)
    }

    /// Every blacklisted point is refused by `decode`, AND the error each
    /// one reports is pinned. The partition is not decoration: it records
    /// that canonicality is checked BEFORE membership, which is the
    /// ordering `decode` documents. Reordering the two gates flips four
    /// of these fourteen and fails here.
    @Test("Every blacklisted small-order encoding is rejected, with the error the gate order implies", arguments: DIDKeyPointValidationTests.smallOrderHex)
    func smallOrderPointEncodingsAreRejectedWithTheRightError(hex: String) {
        let did = Self.forgedDID(forEncodedPoint: Self.bytes(fromHex: hex))
        let expected: DIDKeyError = Self.nonCanonicalSmallOrderHex.contains(hex)
            ? .nonCanonicalPublicKey
            : .smallOrderPublicKey
        #expect(throws: expected) {
            try DIDKey.decode(did)
        }
    }

    // MARK: - 3. Canonicality

    /// Non-canonical encodings that are NOT small-order — so they can only
    /// be caught by the `y >= p` gate, never by the blacklist. `p+2` and
    /// `2²⁵⁵−1` are ordinary field-element overflows; without this gate
    /// each would be a second, illegitimate `did:key` spelling of a key
    /// that already has a canonical one, i.e. one key presenting as two
    /// identities.
    @Test("Encodings whose masked y is at or above the field prime are rejected as non-canonical", arguments: [
        // y = p exactly — the boundary. `>=`, not `>`.
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        // y = p+2. Not a torsion point; only the canonicality gate sees it.
        "efffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        // y = 2²⁵⁵−1, the largest value expressible with the sign bit clear.
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        // The same three with the sign bit SET — masking must not rescue them.
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "efffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    ])
    func nonCanonicalEncodingsAtOrAboveTheFieldPrimeAreRejected(hex: String) {
        let did = Self.forgedDID(forEncodedPoint: Self.bytes(fromHex: hex))
        #expect(throws: DIDKeyError.nonCanonicalPublicKey) {
            try DIDKey.decode(did)
        }
    }

    /// `p−1` is the largest CANONICAL value, so the boundary must not be
    /// off by one in the rejecting direction. It happens to be the
    /// order-2 torsion point, so it is still refused — but by the
    /// BLACKLIST, which is what proves the canonicality gate let it
    /// through. Together with the `y = p` case above this pins the
    /// comparison as exactly `>= p`.
    @Test("The canonicality boundary is exactly p: p-1 passes the canonicality gate and is caught by the blacklist instead")
    func theCanonicalityBoundaryIsExactlyTheFieldPrime() {
        let did = Self.forgedDID(
            forEncodedPoint: Self.bytes(fromHex: "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
        )
        #expect(throws: DIDKeyError.smallOrderPublicKey) {
            try DIDKey.decode(did)
        }
    }

    /// ⚠️ THE SIGN-BIT TEST. THIS IS THE ONE THAT WOULD HAVE TAKEN THE
    /// PRODUCT DOWN.
    ///
    /// In RFC 8032 the high bit of byte 31 is NOT part of `y` — it carries
    /// the low bit of `x`, so the verifier can choose between the two
    /// square roots. It is set for very close to half of all honest keys.
    /// A canonicality check that compared the raw 32 bytes against `p`
    /// without masking that bit off would therefore reject roughly HALF
    /// of every legitimate key in the field.
    ///
    /// `y = 2` with the sign bit set is the minimal witness: its RAW
    /// little-endian value is `2²⁵⁵ + 2`, which is far above `p`, while
    /// its MASKED value is `2`, which is far below. An unmasked
    /// comparison rejects it; the correct one accepts it. It is not in
    /// the torsion subgroup, so nothing else can be refusing it either.
    ///
    /// Note this is exactly INVERTED from the X25519 canonicality check in
    /// `validateAgreementPublicKey`, where 0/2000 honest keys had the high
    /// bit set — an X25519 public key is a bare `u`-coordinate with no sign
    /// bit at all. The two checks look alike and are not alike.
    @Test("The x-sign bit is masked out of y before the canonicality comparison")
    func theSignBitIsMaskedOutBeforeTheCanonicalityComparison() throws {
        var point = [UInt8](repeating: 0, count: 32)
        point[0] = 0x02
        point[31] = 0x80 // sign bit set: raw value = 2^255 + 2, masked y = 2

        // Sanity: the raw value really is above p, so this witness is
        // meaningful rather than vacuous.
        let prime = Self.bytes(fromHex: "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
        #expect(point[31] > prime[31])

        // ...and the masked value really is below p.
        var masked = point
        masked[31] &= 0x7F
        #expect(masked[31] < prime[31])

        let decoded = try DIDKey.decode(Self.forgedDID(forEncodedPoint: point))
        #expect([UInt8](decoded.rawRepresentation) == point)
    }

    // MARK: - 4. No honest key is ever rejected

    /// The empirical half of the argument in `PairIdentity.swift` that the
    /// gates refuse no honest key: across
    /// thousands of freshly generated keys, every one encodes to a
    /// `did:key` that decodes back to the identical 32 bytes.
    ///
    /// The `highBitSet` assertion is what makes this sample MEANINGFUL
    /// rather than lucky. If the run somehow produced no key with the sign
    /// bit set, the sample would never have exercised the masking path and
    /// a broken comparison could pass unnoticed. Measured: 2040 of 4000.
    /// Asserting merely "a substantial fraction" rather than a fixed count
    /// keeps this deterministic enough to never flake — the chance of fewer
    /// than a quarter of 4000 fair coin flips landing heads is far below
    /// any rate that matters.
    @Test("No honestly generated Ed25519 key is ever rejected, across thousands of them")
    func honestlyGeneratedKeysAreNeverRejected() throws {
        let sampleCount = 4000
        var highBitSet = 0

        for _ in 0..<sampleCount {
            let publicKey = Curve25519.Signing.PrivateKey().publicKey
            let raw = [UInt8](publicKey.rawRepresentation)
            if raw[31] & 0x80 != 0 { highBitSet += 1 }

            // The exact round trip every stored `peer_did` goes through.
            let did = DIDKey.encode(publicKey: publicKey)
            let decoded = try DIDKey.decode(did)
            #expect([UInt8](decoded.rawRepresentation) == raw)

            // And the blacklist must never contain one, which the
            // clamping argument in `PairIdentity.swift` proves is
            // impossible rather than merely unlikely.
            #expect(!DIDKey.smallOrderPublicKeys.contains(raw))
        }

        #expect(highBitSet > sampleCount / 4)
        #expect(highBitSet < sampleCount * 3 / 4)
    }

    /// The published known-answer vector must be unaffected. A point
    /// check that broke the canonical `did:key` test vector would be
    /// rejecting real keys, and this catches that in one line.
    @Test("The known-answer did:key vector decodes")
    func knownAnswerVectorStillDecodes() throws {
        let did = "did:key:z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp"
        let decoded = try DIDKey.decode(did)
        #expect(
            Self.hex([UInt8](decoded.rawRepresentation))
                == "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29"
        )
        #expect(DIDKey.encode(publicKey: decoded) == did)
    }

    // MARK: - 5. The one that matters: the forgery does not verify

    /// THE END-TO-END ATTACK, and the proof that `DIDKey.decode`'s
    /// gate is the ONLY thing standing between it and success.
    ///
    /// The forger owns nothing. She picks the identity point, spells it
    /// as a `did:key` with 20 lines of base58 (no dependency on this
    /// package), hand-writes a `ConnectRequest` payload naming that DID,
    /// and appends `(R = A, S = 0)` as the signature. There is no private
    /// key anywhere in this test — note that nothing here calls
    /// `Curve25519.Signing.PrivateKey`.
    ///
    /// The test asserts all three links of the chain:
    ///   1. `DIDKey.decode` refuses the DID.
    ///   2. `JWS.verifyRaw`, handed the small-order key DIRECTLY, still
    ///      ACCEPTS the forged token. This is the load-bearing assertion:
    ///      the real cryptographic check is fooled, so gate 1 is not
    ///      belt-and-braces on top of some other defence — it is the only
    ///      defence. If someone ever deletes the gate believing JWS would
    ///      have caught it, this line says otherwise.
    ///   3. `verifyAndExtract` therefore throws.
    ///
    /// On (3)'s error: `verifyAndExtract` decodes the payload
    /// unauthenticated first, and `ConnectRequest.init(from:)` validates
    /// `signing_did` via `ConnectValidation.validateSigningDID`, which
    /// wraps any `DIDKeyError` as `ConnectError.invalidSigningDID`. So the
    /// forgery dies at the payload decode, one step EARLIER than
    /// `verifyAndExtract`'s own `DIDKey.decode` call — belt and braces
    /// falling out of the existing structure. Assertion (1) pins the root
    /// cause underneath that wrapper so the reason is unambiguous.
    ///
    /// Leg 1 only: the gate is in `DIDKey.decode`, which all three legs
    /// share, so covering one leg covers the mechanism.
    @Test("A did:key forged from a small-order point cannot reach a successful verifyAndExtract")
    func forgedSmallOrderDIDCannotReachVerifyAndExtract() throws {
        // The identity point: `ord = 1`, so the degenerate signature
        // verifies for EVERY message and the forgery is deterministic.
        let point = Self.bytes(fromHex: "0100000000000000000000000000000000000000000000000000000000000000")
        let forgedDID = Self.forgedDID(forEncodedPoint: point)

        // 1. `DIDKey.decode` refuses the DID.
        #expect(throws: DIDKeyError.smallOrderPublicKey) {
            try DIDKey.decode(forgedDID)
        }

        // Hand-build the payload the way an attacker would — plain JSON,
        // no `ConnectRequest.init` (which refuses the DID).
        let payloadObject: [String: Any] = [
            "display_name": "Mallory",
            "signing_did": forgedDID,
            "agreement_public_key": Data(repeating: 0x2A, count: 32).base64EncodedString(),
            "sent_at": "2026-08-08T12:00:00Z",
            "session_id": "f8-forged-session",
            "pq_signing_public_key": PQFixture.pqSigningPublicKey.base64EncodedString(),
            "kem_public_key": PQFixture.kemPublicKey.base64EncodedString(),
        ]
        let payload = try JSONSerialization.data(withJSONObject: payloadObject, options: [.sortedKeys])

        let headerB64 = Base64URL.encode(JWSPurpose.connectRequest.headerJSON)
        let payloadB64 = Base64URL.encode(payload)
        let signatureB64 = Base64URL.encode(Self.degenerateSignature(forEncodedPoint: point))
        let compact = "\(headerB64).\(payloadB64).\(signatureB64)"

        // 2. The load-bearing assertion: the ACTUAL signature check
        //    accepts this token when handed the point as a key. Nothing
        //    below `DIDKey.decode` catches the forgery.
        let smallOrderKey = try Curve25519.Signing.PublicKey(rawRepresentation: Data(point))
        let verified = try JWS.verifyRaw(
            compact, with: smallOrderKey, headerJSON: JWSPurpose.connectRequest.headerJSON
        )
        #expect(verified == payload)

        // 3. And so the whole thing is refused at the protocol boundary.
        #expect(throws: ConnectError.invalidSigningDID) {
            try SignedConnectRequest(jws: compact).verifyAndExtract()
        }
    }

    /// The same forged DID is also refused by `PairID.deriveChecked`, the
    /// other public entry point that validates a DID before using it. A
    /// forged identity must not be able to name a pair, either — otherwise
    /// it could still poison an attribution record even while every
    /// signature check refused it.
    @Test("A forged small-order did:key cannot be used to derive a checked pairId")
    func forgedSmallOrderDIDCannotDeriveACheckedPairID() throws {
        let forgedDID = Self.forgedDID(
            forEncodedPoint: Self.bytes(fromHex: "0100000000000000000000000000000000000000000000000000000000000000")
        )
        let honestDID = try PairIdentity().did

        #expect(throws: PairIDError.invalidDID) {
            try PairID.deriveChecked(forgedDID, honestDID)
        }
        // Order-independent — `deriveChecked` sorts, so both slots matter.
        #expect(throws: PairIDError.invalidDID) {
            try PairID.deriveChecked(honestDID, forgedDID)
        }
    }

    // MARK: - 6. Wire-shape errors come before the point gates

    /// The point gates run LAST, after every wire-shape check, so a
    /// malformed DID reports its specific structural error rather than a
    /// point error. Cheap checks first is the same discipline `decode`
    /// applies to the length cap.
    @Test("The wire-shape errors fire ahead of the point gates")
    func wireShapeErrorsStillPrecedeThePointGates() {
        let identityPoint = Self.bytes(fromHex: "0100000000000000000000000000000000000000000000000000000000000000")
        let forged = Self.forgedDID(forEncodedPoint: identityPoint)

        // Missing prefix — checked first, even though the point is bad.
        #expect(throws: DIDKeyError.missingPrefix) {
            try DIDKey.decode(String(forged.dropFirst("did:key:".count)))
        }
        // Missing multibase tag, same payload.
        #expect(throws: DIDKeyError.invalidMultibase) {
            try DIDKey.decode("did:key:" + String(forged.dropFirst("did:key:z".count)))
        }
        // Wrong multicodec: a small-order point behind a `0xEC 0x01`
        // prefix is a multicodec failure, not a point failure.
        #expect(throws: DIDKeyError.invalidMulticodec) {
            try DIDKey.decode("did:key:z" + Base58.encode([0xEC, 0x01] + identityPoint))
        }
        // Wrong length: 31 bytes of a small-order point.
        #expect(throws: DIDKeyError.invalidKeyLength(31)) {
            try DIDKey.decode("did:key:z" + Base58.encode([0xED, 0x01] + identityPoint.dropLast()))
        }
    }
}
