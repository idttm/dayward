// ConformanceVectorsTests.swift
// DaywardKitTests
//
// GENERATES AND VERIFIES `Spec/vectors/*.json` — the conformance vectors
// a port in another language runs to prove it speaks this protocol.
//
// ============================================================
// THE DUAL ROLE (read this before changing anything here)
// ============================================================
//
// Every vector in `Spec/vectors/` is produced by RUNNING THE REAL
// `DaywardKit` API in this file. None is hand-written. That is the
// whole point: a hand-written vector describes what someone BELIEVED the
// code does, and drifts silently the first time the code changes.
//
// Each `@Test` below does two things for one set:
//
//   1. EMIT. Compute the set's cases from the public (and, where noted,
//      `@testable`-internal) API and serialize them to
//      `Spec/vectors/<set>.json`.
//
//        * If the file does not exist, it is written.
//        * If it exists and `RDV_REGENERATE_VECTORS` is set in the
//          environment, it is rewritten.
//        * Otherwise — the normal `swift test` run — the committed file
//          is left alone, and for the DETERMINISTIC sets the freshly
//          computed bytes are compared against it. A Swift change that
//          alters `did:key` encoding, `PairID.derive`, canonical wire
//          JSON, the `rdv-kc-v1` transcript, relay error mapping or the
//          cursor rule therefore FAILS THE PACKAGE GATE instead of
//          silently diverging from every port.
//
//   2. CONSUME. Load the file back off disk and run every case through the
//      API exactly as a port would — decode the DID, verify the JWS, open
//      the envelope, recompute the tag, map the relay error — and assert
//      `expected`. It is what catches a change that leaves the vector bytes
//      alone but breaks what they mean.
//
// WHY SOME SETS ARE NOT BYTE-COMPARED. `jws.json`, `envelope.json` and
// `links.json` contain material this package cannot reproduce: CryptoKit's
// Ed25519 signing is hedged (a fresh nonce every call) and
// `ChaChaPoly.seal` draws a random AEAD nonce. Regenerating those sets
// produces different bytes every time, so the committed file is the
// authority and only the CONSUME half runs against it — which is exactly
// `Spec/VECTOR_FORMAT.md` rule 3: "signature vectors are verify-only:
// they carry a signature to check, never a signature to reproduce."
// Verification is deterministic, so the regression property survives: a
// change to a JWS purpose header, to the AEAD's AAD, or to the HKDF
// derivation makes the committed vectors fail to verify.
//
// WHAT THIS FILE CANNOT VERIFY. The `/i/` and `/connect*` link grammar and
// the relay's HTTP surface are NOT implemented in this package: the link
// parser is a client's and the HTTP endpoints are a relay's. Those parts of
// `links.json` and `relay_http.json` are TRANSCRIBED, and each file says so
// in its own `provenance` block.

import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import Testing
@testable import DaywardKit

// ============================================================
// MARK: - Tiny ordered-JSON writer
// ============================================================

/// A JSON value with ORDERED object members, so the emitted vector files
/// are byte-stable across runs and readable in a diff. Foundation's
/// `JSONSerialization` cannot promise key order for a heterogeneous tree,
/// and `JSONEncoder` would need a `Codable` type per case shape.
private indirect enum JV {
    case str(String)
    case int(Int)
    case int64(Int64)
    case bool(Bool)
    case null
    case arr([JV])
    case obj([(String, JV)])
}

private func jsonEscape(_ value: String) -> String {
    var out = ""
    out.reserveCapacity(value.utf8.count + 2)
    for scalar in value.unicodeScalars {
        switch scalar {
        case "\"": out += "\\\""
        case "\\": out += "\\\\"
        case "\n": out += "\\n"
        case "\r": out += "\\r"
        case "\t": out += "\\t"
        case "\u{08}": out += "\\b"
        case "\u{0C}": out += "\\f"
        default:
            if scalar.value < 0x20 {
                out += String(format: "\\u%04x", scalar.value)
            } else {
                out.unicodeScalars.append(scalar)
            }
        }
    }
    return out
}

private func render(_ value: JV, indent: Int = 0) -> String {
    let pad = String(repeating: "  ", count: indent)
    let inner = String(repeating: "  ", count: indent + 1)
    switch value {
    case .str(let s): return "\"\(jsonEscape(s))\""
    case .int(let i): return String(i)
    case .int64(let i): return String(i)
    case .bool(let b): return b ? "true" : "false"
    case .null: return "null"
    case .arr(let items):
        if items.isEmpty { return "[]" }
        let body = items.map { inner + render($0, indent: indent + 1) }.joined(separator: ",\n")
        return "[\n\(body)\n\(pad)]"
    case .obj(let members):
        if members.isEmpty { return "{}" }
        let body = members.map { inner + "\"\(jsonEscape($0.0))\": " + render($0.1, indent: indent + 1) }
            .joined(separator: ",\n")
        return "{\n\(body)\n\(pad)}"
    }
}

/// The `Spec/VECTOR_FORMAT.md` envelope every file carries.
private func vectorFile(
    set: String,
    description: String,
    extra: [(String, JV)] = [],
    cases: [JV]
) -> Data {
    var members: [(String, JV)] = [
        ("vector_set", .str(set)),
        ("spec_version", .str(specVersion)),
        ("generated_from", .str(generatedFrom)),
        ("description", .str(description))
    ]
    members.append(contentsOf: extra)
    members.append(("cases", .arr(cases)))
    return Data((render(.obj(members)) + "\n").utf8)
}

private let specVersion = "0.2"

/// PINNED LITERAL, not a live `git rev-parse`. A live sha would change on
/// every commit and make the byte-compare in `ensureVectorFile` fail for
/// reasons that have nothing to do with the protocol. Do not update it.
///
/// A FIXED HISTORICAL LABEL: the hash does not name a commit in this
/// repository. It is INSIDE every vector file, so changing it rewrites all
/// of them — including `jws`, `envelope` and `links`, which are generated
/// with `deterministic: false` and would come back with fresh signatures
/// and nonces. The byte-compare is the real provenance check: it recomputes
/// every case of a deterministic set from the live code on every plain
/// `swift test`.
private let generatedFrom = "DaywardKit 0.0.1 @ 7930d46"

// ============================================================
// MARK: - Encoding helpers (deliberately local, not the package's)
// ============================================================
//
// base64url and hex are implemented here rather than reused from
// `DaywardKit.Base64URL`, so a bug in the package's own encoder cannot
// agree with itself and hide. The vectors' `_b64` fields are produced by
// THIS code; the package's encoder appears in the vectors only where it
// is the thing under test (the JWS segments).

private func b64u(_ data: Data) -> String {
    var text = data.base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
    while text.hasSuffix("=") { text.removeLast() }
    return text
}

private func b64uDecode(_ text: String) -> Data? {
    guard !text.contains("+"), !text.contains("/"), !text.contains("=") else { return nil }
    var padded = text
        .replacingOccurrences(of: "-", with: "+")
        .replacingOccurrences(of: "_", with: "/")
    let remainder = padded.count % 4
    if remainder > 0 { padded += String(repeating: "=", count: 4 - remainder) }
    return Data(base64Encoded: padded)
}

private func hexToData(_ hex: String) -> Data {
    var out = Data(capacity: hex.count / 2)
    var index = hex.startIndex
    while index < hex.endIndex {
        let next = hex.index(index, offsetBy: 2)
        out.append(UInt8(hex[index..<next], radix: 16)!)
        index = next
    }
    return out
}

private func hexString(_ bytes: [UInt8]) -> String {
    bytes.map { String(format: "%02x", $0) }.joined()
}

/// `LP(fields)` = for each field `UInt32(count).bigEndian ‖ field`.
/// Re-implemented locally for the same reason as base64url above: the
/// vectors publish `transcript_b64`/`aad_b64`/`hkdf_info_b64`, and each is
/// cross-checked against the package's own output rather than merely
/// echoing it.
private func lengthPrefixedLocal(_ fields: [Data]) -> Data {
    var out = Data()
    for field in fields {
        var length = UInt32(field.count).bigEndian
        withUnsafeBytes(of: &length) { out.append(contentsOf: $0) }
        out.append(field)
    }
    return out
}

// ============================================================
// MARK: - Fixed fixtures (no generation, no clock)
// ============================================================

private enum Fx {
    static let aliceSigningSeed = "a1000000000000000000000000000000000000000000000000000000000000a1"
    static let aliceAgreementSeed = "a2000000000000000000000000000000000000000000000000000000000000a2"
    static let bobSigningSeed = "b1000000000000000000000000000000000000000000000000000000000000b1"
    static let bobAgreementSeed = "b2000000000000000000000000000000000000000000000000000000000000b2"
    static let malloryySigningSeed = "c1000000000000000000000000000000000000000000000000000000000000c1"
    static let malloryAgreementSeed = "c2000000000000000000000000000000000000000000000000000000000000c2"
    // 0.7: the 32-byte FIPS 204 ML-DSA-65 seed (xi) and X-Wing seed of each
    // fixture identity, so a port can rebuild every post-quantum key.
    static let aliceMLDSASeed = "a3000000000000000000000000000000000000000000000000000000000000a3"
    static let aliceKEMSeed = "a4000000000000000000000000000000000000000000000000000000000000a4"
    static let bobMLDSASeed = "b3000000000000000000000000000000000000000000000000000000000000b3"
    static let bobKEMSeed = "b4000000000000000000000000000000000000000000000000000000000000b4"
    static let malloryMLDSASeed = "c3000000000000000000000000000000000000000000000000000000000000c3"
    static let malloryKEMSeed = "c4000000000000000000000000000000000000000000000000000000000000c4"

    static func signing(_ seed: String) throws -> Curve25519.Signing.PrivateKey {
        try Curve25519.Signing.PrivateKey(rawRepresentation: hexToData(seed))
    }

    static func agreement(_ seed: String) throws -> Curve25519.KeyAgreement.PrivateKey {
        try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: hexToData(seed))
    }

    static func identity(_ signingSeed: String, _ agreementSeed: String, _ mldsaSeed: String, _ kemSeed: String) throws -> PairIdentity {
        PairIdentity(
            signing: try signing(signingSeed),
            agreement: try agreement(agreementSeed),
            pqSigning: try MLDSA65.PrivateKey(seedRepresentation: hexToData(mldsaSeed), publicKey: nil),
            kem: try XWingMLKEM768X25519.PrivateKey(seedRepresentation: hexToData(kemSeed), publicKey: nil)
        )
    }

    static func alice() throws -> PairIdentity {
        try identity(aliceSigningSeed, aliceAgreementSeed, aliceMLDSASeed, aliceKEMSeed)
    }

    static func bob() throws -> PairIdentity {
        try identity(bobSigningSeed, bobAgreementSeed, bobMLDSASeed, bobKEMSeed)
    }

    static func mallory() throws -> PairIdentity {
        try identity(malloryySigningSeed, malloryAgreementSeed, malloryMLDSASeed, malloryKEMSeed)
    }

    /// 2026-08-02T12:34:56Z — the instant the rest of this suite uses,
    /// built from components rather than `Date()`.
    static let sentAt: Date = {
        var components = DateComponents()
        components.year = 2026
        components.month = 8
        components.day = 2
        components.hour = 12
        components.minute = 34
        components.second = 56
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "UTC")!
        return calendar.date(from: components)!
    }()

    static let sessionId = "6f1d5b2c-0a34-4f7e-9c11-8b2d3e4f5a60"
    static let contextId = "ctx-vector-0001"

    /// A second, UUID-shaped session id, distinct from `sessionId` — used
    /// only to carry a genuinely-signed leg-1 payload under the WRONG
    /// path, for `reject_connect_link_leg1_session_id_mismatch`. Must be
    /// UUID-parseable so the case fails on the session-id comparison and
    /// not on the earlier "is this a UUID" shape check.
    static let otherSessionId = "11111111-2222-4333-8444-555555555555"
}

// ============================================================
// MARK: - File plumbing
// ============================================================

private enum VectorIO {
    /// `<package root>/Spec/vectors`, located from this file rather than
    /// from the current working directory (which `swift test` does not
    /// promise).
    static var directory: URL {
        URL(fileURLWithPath: #filePath)          // .../Tests/DaywardKitTests/ConformanceVectorsTests.swift
            .deletingLastPathComponent()          // .../Tests/DaywardKitTests
            .deletingLastPathComponent()          // .../Tests
            .deletingLastPathComponent()          // .../DaywardKit
            .appendingPathComponent("Spec")
            .appendingPathComponent("vectors")
    }

    static var regenerating: Bool {
        ProcessInfo.processInfo.environment["RDV_REGENERATE_VECTORS"] != nil
    }

    /// `Spec/vector_manifest.json`: the pinned per-set case counts and the
    /// digest of every vector file. Regenerate on purpose with
    /// `python3 tools/interop/pin_vectors.py`.
    static var manifest: URL {
        directory.deletingLastPathComponent().appendingPathComponent("vector_manifest.json")
    }
}

/// Writes `fresh` to `Spec/vectors/<set>.json` when the file is absent or
/// regeneration was requested; otherwise leaves the committed file alone
/// and — when `deterministic` — asserts the freshly computed bytes still
/// match it. Returns the bytes now on disk, which is what the consume
/// half runs against.
@discardableResult
private func ensureVectorFile(
    set: String,
    deterministic: Bool,
    makeFresh: () throws -> Data
) throws -> Data {
    let url = VectorIO.directory.appendingPathComponent("\(set).json")
    try FileManager.default.createDirectory(
        at: VectorIO.directory, withIntermediateDirectories: true
    )
    let exists = FileManager.default.fileExists(atPath: url.path)

    if !exists || VectorIO.regenerating {
        let fresh = try makeFresh()
        try fresh.write(to: url, options: .atomic)
        return fresh
    }

    let onDisk = try Data(contentsOf: url)
    if deterministic {
        let fresh = try makeFresh()
        #expect(
            fresh == onDisk,
            """
            Spec/vectors/\(set).json no longer matches what DaywardKit computes.
            Either a wire-visible behaviour changed (every port is now wrong — say so \
            and bump the protocol), or the change was unintended. Regenerate \
            deliberately with RDV_REGENERATE_VECTORS=1 swift test, and update \
            `generatedFrom` in ConformanceVectorsTests.swift.
            """
        )
    }
    return onDisk
}

// ---- reading a vector file back ------------------------------------

private struct VectorCase {
    let raw: [String: Any]

    func string(_ key: String) throws -> String {
        guard let value = raw[key] as? String else {
            throw VectorError.missingField(key)
        }
        return value
    }

    func optionalString(_ key: String) -> String? { raw[key] as? String }

    func int(_ key: String) throws -> Int {
        guard let value = raw[key] as? NSNumber else { throw VectorError.missingField(key) }
        return value.intValue
    }

    func optionalInt(_ key: String) -> Int? { (raw[key] as? NSNumber)?.intValue }

    func bool(_ key: String) throws -> Bool {
        guard let value = raw[key], type(of: value) == Bool.self, let flag = value as? Bool else {
            throw VectorError.missingField(key)
        }
        return flag
    }

    /// Only a JSON Boolean `true` makes a case's reason advisory. A number or a
    /// string (`1`, `"true"`) must not turn a normative reason into a wildcard.
    var reasonIsAdvisory: Bool {
        guard let flag = raw["reason_advisory"], type(of: flag) == Bool.self else { return false }
        return flag as? Bool == true
    }

    func data(_ key: String) throws -> Data {
        guard let value = b64uDecode(try string(key)) else { throw VectorError.badBase64(key) }
        return value
    }

    func optionalData(_ key: String) -> Data? {
        guard let text = optionalString(key) else { return nil }
        return b64uDecode(text)
    }

    var name: String { (raw["name"] as? String) ?? "<unnamed>" }
    var accepts: Bool { (raw["expected"] as? String) == "accept" }
    var reason: String { (raw["reason"] as? String) ?? "" }
}

private enum VectorError: Error {
    case missingField(String)
    case badBase64(String)
    case notAnObject
}

private func loadCases(_ bytes: Data) throws -> [VectorCase] {
    // JSONSerialization on Linux drops literal U+FEFF inside strings. Decode
    // fixtures without that transformation: canonical bytes are the authority.
    guard let root = try JSONDecoder().decode(VectorJSON.self, from: bytes).value as? [String: Any],
          let cases = root["cases"] as? [[String: Any]] else {
        throw VectorError.notAnObject
    }
    return cases.map { VectorCase(raw: $0) }
}

private struct VectorJSON: Decodable {
    let value: Any

    init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if container.decodeNil() { value = NSNull() }
        else if let text = try? container.decode(String.self) { value = text }
        // Booleans stay Swift `Bool`, never NSNumber, so `1` and `true` stay distinct.
        else if let bool = try? container.decode(Bool.self) { value = bool }
        else if let integer = try? container.decode(Int64.self) { value = NSNumber(value: integer) }
        else if let number = try? container.decode(Double.self) { value = NSNumber(value: number) }
        else if let array = try? container.decode([VectorJSON].self) { value = array.map(\.value) }
        else { value = try container.decode([String: VectorJSON].self).mapValues(\.value) }
    }
}

// ============================================================
// MARK: - did_key
// ============================================================

@Suite("Conformance vectors")
struct ConformanceVectorsTests {

    // ---------------------------------------------------------------
    // did:key
    // ---------------------------------------------------------------

    @Test("did_key.json — generated, byte-pinned, and replayed through DIDKey")
    func didKeyVectors() throws {
        let bytes = try ensureVectorFile(set: "did_key", deterministic: true) {
            try Self.makeDIDKeyVectors()
        }

        for testCase in try loadCases(bytes) {
            let did = try testCase.string("did")
            if testCase.accepts {
                let expected = try testCase.data("public_key_b64")
                do {
                    let key = try DIDKey.decode(did)
                    #expect(key.rawRepresentation == expected, "decode mismatch: \(testCase.name)")
                    #expect(DIDKey.encode(publicKey: key) == did, "re-encode mismatch: \(testCase.name)")
                } catch {
                    Issue.record("case \(testCase.name) should decode but threw \(error)")
                }
            } else {
                do {
                    _ = try DIDKey.decode(did)
                    Issue.record("case \(testCase.name) should have been rejected (\(testCase.reason))")
                } catch let error as DIDKeyError {
                    #expect(Self.reason(for: error) == testCase.reason, "wrong reason for \(testCase.name)")
                } catch {
                    Issue.record("case \(testCase.name) threw an unexpected error \(error)")
                }
            }
        }
    }

    private static func reason(for error: DIDKeyError) -> String {
        switch error {
        case .missingPrefix: return "missing_prefix"
        case .invalidMultibase: return "invalid_multibase"
        case .invalidBase58: return "invalid_base58"
        case .invalidMulticodec: return "invalid_multicodec"
        case .invalidKeyLength: return "invalid_key_length"
        case .oversizedBase58Payload: return "oversized_base58_payload"
        case .nonCanonicalPublicKey: return "non_canonical_public_key"
        case .smallOrderPublicKey: return "small_order_public_key"
        }
    }

    /// `did:key:z` + base58btc(`0xED 0x01` ‖ 32 bytes). Uses the package's
    /// own `Base58`, because the multibase payload of a REJECT case must
    /// be one this implementation would really produce — otherwise the
    /// case could fail for the wrong reason.
    private static func didFor(rawKeyBytes: [UInt8]) -> String {
        "did:key:z" + Base58.encode([0xED, 0x01] + rawKeyBytes)
    }

    private static func makeDIDKeyVectors() throws -> Data {
        var cases: [JV] = []

        func accept(_ name: String, _ note: String, key: Data) {
            let did = DIDKey.encode(publicKey: try! Curve25519.Signing.PublicKey(rawRepresentation: key))
            cases.append(.obj([
                ("name", .str(name)),
                ("note", .str(note)),
                ("expected", .str("accept")),
                ("public_key_b64", .str(b64u(key))),
                ("did", .str(did))
            ]))
        }

        func reject(_ name: String, _ note: String, did: String, reason: String, reasonAdvisory: Bool = false) {
            var members: [(String, JV)] = [
                ("name", .str(name)),
                ("note", .str(note)),
                ("expected", .str("reject")),
                ("did", .str(did)),
                ("reason", .str(reason))
            ]
            // Set only for the two x=0/sign-bit-set torsion cases, where a
            // strict RFC-8032 decoder legitimately reports a different
            // (malformed-encoding) reason than DaywardKit's
            // small_order_public_key — see the call sites' notes.
            if reasonAdvisory { members.append(("reason_advisory", .bool(true))) }
            cases.append(.obj(members))
        }

        // --- accepts -------------------------------------------------
        let goldenKey = hexToData("3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29")
        accept(
            "accept_w3c_known_answer",
            "The did:key spec's own ed25519 example. Pins base58btc, the 0xED 0x01 multicodec framing and the 'z' multibase prefix all at once.",
            key: goldenKey
        )
        accept(
            "accept_fixture_alice",
            "A key derived from a fixed seed, used across the other sets so a port can correlate.",
            key: try Fx.alice().signing.publicKey.rawRepresentation
        )
        accept(
            "accept_fixture_bob",
            "Second fixed-seed key.",
            key: try Fx.bob().signing.publicKey.rawRepresentation
        )

        // A genuine key whose ENCODING has bit 255 (the x-sign bit) set.
        // Roughly half of all real Ed25519 public keys look like this, and
        // an implementation that compares the raw 32 bytes against p
        // WITHOUT first masking that bit rejects all of them.
        var signBitKey: Data?
        var probe = 1
        while probe < 4096 && signBitKey == nil {
            var seed = [UInt8](repeating: 0, count: 32)
            seed[31] = UInt8(probe & 0xFF)
            seed[30] = UInt8((probe >> 8) & 0xFF)
            let candidate = try Curve25519.Signing.PrivateKey(rawRepresentation: Data(seed)).publicKey.rawRepresentation
            if candidate.last! & 0x80 != 0 { signBitKey = candidate }
            probe += 1
        }
        accept(
            "accept_high_sign_bit_set",
            "Bit 255 of the encoding is the low bit of x, NOT part of y. It must be masked off before the y < p comparison. Measured in DaywardKit: 2040 of 4000 honest keys have it set — an unmasked comparison rejects about half the world.",
            key: try #require(signBitKey)
        )

        // --- shape rejects -------------------------------------------
        let goldenDID = DIDKey.encode(
            publicKey: try Curve25519.Signing.PublicKey(rawRepresentation: goldenKey)
        )
        let goldenBase58 = String(goldenDID.dropFirst("did:key:z".count))

        reject(
            "reject_missing_did_key_prefix",
            "Right payload, wrong DID method.",
            did: "did:web:z" + goldenBase58,
            reason: "missing_prefix"
        )
        reject(
            "reject_wrong_multibase_prefix",
            "'f' is base16 in multibase; only base58btc ('z') is legal here.",
            did: "did:key:f" + goldenBase58,
            reason: "invalid_multibase"
        )
        reject(
            "reject_non_base58_character",
            "'0' is excluded from the base58btc alphabet.",
            did: "did:key:z0" + String(goldenBase58.dropFirst()),
            reason: "invalid_base58"
        )
        reject(
            "reject_oversized_base58_payload",
            "48 alphabet characters. Every genuine ed25519 did:key method-specific id is exactly 47, and the length is checked BEFORE base58's quadratic decode runs — a port that decodes first has a cheap CPU-burn vector.",
            did: "did:key:z" + String(repeating: "1", count: 48),
            reason: "oversized_base58_payload"
        )
        reject(
            "reject_wrong_multicodec",
            "0xEC 0x01 is x25519-pub, not ed25519-pub. Same length, same framing, different curve.",
            did: "did:key:z" + Base58.encode([0xEC, 0x01] + [UInt8](goldenKey)),
            reason: "invalid_multicodec"
        )
        reject(
            "reject_key_too_short",
            "Correct multicodec, 31 key bytes instead of 32.",
            did: "did:key:z" + Base58.encode([0xED, 0x01] + [UInt8](goldenKey.dropLast())),
            reason: "invalid_key_length"
        )

        // --- point rejects -------------------------------------------
        reject(
            "reject_non_canonical_y_equals_p_plus_5",
            "y = p + 5, i.e. not a reduced field element. Not a torsion point either, so it exercises the canonicality gate on its own. Accepting it would give one point two different did:key spellings, hence two identities.",
            did: didFor(rawKeyBytes: [0xF2] + [UInt8](repeating: 0xFF, count: 30) + [0x7F]),
            reason: "non_canonical_public_key"
        )

        // Every small-order encoding, taken from the implementation's own
        // blacklist rather than restated here, sorted for stable output.
        // Four of the fourteen (y = p and y = p+1, and their sign-bit
        // twins) are caught by the canonicality gate first and therefore
        // report non_canonical_public_key — the ordering is part of the
        // contract, so the vectors pin which error each one produces.
        //
        // Those four cases prove nothing about the blacklist on their own: a
        // port with a canonicality check and NO torsion blacklist at all
        // rejects them too, for an unrelated reason. The two branches below
        // give each group of cases the note that matches its `reason`.
        //
        // Two of the ten blacklist-reachable cases — the sign-bit-set encodings
        // of y=1 and y=p−1, i.e. x=0 with the sign bit SET — are ALSO exactly
        // the encoding RFC 8032 §5.1.3 says a strict decoder must refuse
        // outright (x=0 has only one legal sign). Such a decoder reports a
        // malformed-encoding reason before any order check ever runs;
        // DaywardKit reaches the blacklist and reports
        // `small_order_public_key`. Both reject — there is no security gap —
        // but a port whose decoder is stricter here is CORRECT while reporting
        // a different reason string. Those two cases carry `reason_advisory:
        // true` (see VECTOR_FORMAT.md) so a conformance report does not fail a
        // correct port over wording.
        let x0SignBitSetEncodings: Set<String> = [
            // y = 1 (the identity, order 1), sign bit set.
            hexString([0x01] + [UInt8](repeating: 0x00, count: 30) + [0x80]),
            // y = p − 1 (order 2), sign bit set.
            hexString([0xEC] + [UInt8](repeating: 0xFF, count: 30) + [0xFF])
        ]
        let torsion = DIDKey.smallOrderPublicKeys.map { hexString($0) }.sorted()
        var shadowedByCanonicalityCount = 0
        var reachesBlacklistCount = 0
        for hex in torsion {
            let bytes = [UInt8](hexToData(hex))
            let did = didFor(rawKeyBytes: bytes)
            let expectedReason: String
            do {
                _ = try DIDKey.decode(did)
                expectedReason = "accept"      // cannot happen; surfaces loudly if it ever does
            } catch let error as DIDKeyError {
                expectedReason = reason(for: error)
            }
            let shortName = "reject_torsion_\(hex.prefix(6))_\(hex.suffix(2))"
            if expectedReason == "non_canonical_public_key" {
                shadowedByCanonicalityCount += 1
                reject(
                    shortName,
                    "A NON-CANONICAL re-encoding of a small-order point (y >= p once the sign bit is masked off). Caught by the canonicality gate BEFORE the small-order blacklist is ever consulted, so its reason is non_canonical_public_key, NOT small_order_public_key. A port that has a canonicality check and NO torsion blacklist at all still rejects this exact case — on its own it proves nothing about the blacklist. The reachable cases (reason small_order_public_key) are the ones a missing blacklist would actually let through.",
                    did: did,
                    reason: expectedReason
                )
            } else {
                reachesBlacklistCount += 1
                let isX0SignBitSet = x0SignBitSetEncodings.contains(hex)
                if isX0SignBitSet {
                    reject(
                        shortName,
                        "A point of order 1 or 2, encoded CANONICALLY (y < p) but with x=0 and the sign bit SET — RFC 8032 section 5.1.3 requires a decoder to refuse this exact encoding outright (x=0 has only one legal sign), so a strict RFC-8032-based port rejects it BEFORE any order check and reports a malformed-encoding reason, never small_order_public_key. DaywardKit does not special-case x=0 and reaches the blacklist normally. Both reject; no security gap. This case's reason is ADVISORY (reason_advisory: true) — accept either a malformed/invalid-encoding reason or small_order_public_key.",
                        did: did,
                        reason: expectedReason,
                        reasonAdvisory: true
                    )
                } else {
                    reject(
                        shortName,
                        "A point of order 1, 2, 4 or 8, encoded CANONICALLY (y < p) — this case reaches the small-order blacklist and is caught there. CryptoKit accepts the degenerate signature (R = A, S = 0) under such a key, so a port with a canonicality check but NO torsion blacklist accepts this exact key and is forgeable under it.",
                        did: did,
                        reason: expectedReason
                    )
                }
            }
        }

        return vectorFile(
            set: "did_key",
            description: "A port proves it encodes and decodes did:key for Ed25519 exactly as DaywardKit does, and that it refuses small-order and non-canonical points instead of turning them into identities.",
            extra: [
                // The load-bearing fact, stated once in a place a port
                // can read without parsing every case's note: of the 14
                // torsion encodings, exactly 4 are shadowed by the
                // canonicality gate (reason non_canonical_public_key) and
                // never reach the blacklist; the remaining 10 are
                // canonical AND small-order, and are the ones a missing
                // blacklist actually lets through.
                ("torsion_case_breakdown", .obj([
                    ("total", .int(torsion.count)),
                    ("shadowed_by_canonicality_gate", .int(shadowedByCanonicalityCount)),
                    ("shadowed_by_canonicality_gate_reason", .str("non_canonical_public_key")),
                    ("reaches_small_order_blacklist", .int(reachesBlacklistCount)),
                    ("reaches_small_order_blacklist_reason", .str("small_order_public_key")),
                    ("note", .str("Only the reaches_small_order_blacklist cases exercise the blacklist; a port with a canonicality check and no torsion blacklist at all still passes every shadowed_by_canonicality_gate case."))
                ]))
            ],
            cases: cases
        )
    }

    // ---------------------------------------------------------------
    // pair_id
    // ---------------------------------------------------------------

    @Test("pair_id.json — derivation is byte-identical and order-free")
    func pairIdVectors() throws {
        let bytes = try ensureVectorFile(set: "pair_id", deterministic: true) {
            try Self.makePairIDVectors()
        }

        for testCase in try loadCases(bytes) {
            let didA = try testCase.string("did_a")
            let didB = try testCase.string("did_b")
            if testCase.accepts {
                let expected = try testCase.string("pair_id_hex")
                #expect(PairID.derive(didA, didB) == expected, "derive mismatch: \(testCase.name)")
                #expect(PairID.derive(didB, didA) == expected, "derive is not symmetric: \(testCase.name)")
                // The preimage is published so a port can localise a bug
                // to the sort, the separator or the digest.
                let preimage = try testCase.string("preimage_utf8")
                let digest = SHA256.hash(data: Data(preimage.utf8))
                #expect(hexString(Array(digest)) == expected, "preimage does not hash to pair_id: \(testCase.name)")
                #expect(try PairID.deriveChecked(didA, didB) == expected)
            } else {
                do {
                    _ = try PairID.deriveChecked(didA, didB)
                    Issue.record("case \(testCase.name) should have been rejected")
                } catch let error as PairIDError {
                    #expect(error == .invalidDID)
                    #expect(testCase.reason == "invalid_did")
                } catch {
                    Issue.record("unexpected error for \(testCase.name): \(error)")
                }
            }
        }
    }

    private static func makePairIDVectors() throws -> Data {
        var cases: [JV] = []
        let alice = try Fx.alice().did
        let bob = try Fx.bob().did
        let mallory = try Fx.mallory().did

        func accept(_ name: String, _ note: String, _ a: String, _ b: String) {
            let sorted = [a, b].sorted()
            cases.append(.obj([
                ("name", .str(name)),
                ("note", .str(note)),
                ("expected", .str("accept")),
                ("did_a", .str(a)),
                ("did_b", .str(b)),
                ("preimage_utf8", .str("\(sorted[0])|\(sorted[1])")),
                ("pair_id_hex", .str(PairID.derive(a, b)))
            ]))
        }

        accept(
            "accept_alice_then_bob",
            "pairId = lowercase hex SHA-256 over sorted[0] ‖ '|' ‖ sorted[1], where sorting is plain lexicographic comparison of the two DID strings.",
            alice, bob
        )
        accept(
            "accept_bob_then_alice",
            "The SAME two DIDs in the other argument order. A port that hashes in call order rather than sorted order produces a different pairId here — and since pairId is bound into the envelope key and is an input to the mailbox-address derivation, the two devices would derive different keys and different mailbox addresses and simply never see each other.",
            bob, alice
        )
        accept(
            "accept_alice_then_mallory",
            "A third pairing, so the sort is exercised across more than one boundary.",
            alice, mallory
        )
        accept(
            "accept_self_pair",
            "Both arguments identical. Degenerate but well-defined: sorted gives [x, x] and the preimage contains the separator once.",
            alice, alice
        )

        // Rejects — deriveChecked only.
        func reject(_ name: String, _ note: String, _ a: String, _ b: String) {
            cases.append(.obj([
                ("name", .str(name)),
                ("note", .str(note)),
                ("expected", .str("reject")),
                ("did_a", .str(a)),
                ("did_b", .str(b)),
                ("reason", .str("invalid_did"))
            ]))
        }

        reject(
            "reject_separator_bearing_first_argument",
            "'x|y' is not a did:key. derive() would happily hash it, and derive('x|y','z') collides with derive('x','y|z'); deriveChecked refuses both arguments that are not well-formed DIDs, which is what makes the separator unambiguous.",
            "x|y", "z"
        )
        reject(
            "reject_second_argument_not_a_did",
            "Only one side malformed.",
            alice, "not-a-did"
        )
        reject(
            "reject_small_order_did",
            "A DID for the identity point. It parses as base58 and has the right multicodec, but it names a point nobody owns — a pairId derived from it would identify a pair with a forged identity.",
            alice, didFor(rawKeyBytes: [0x01] + [UInt8](repeating: 0, count: 31))
        )

        return vectorFile(
            set: "pair_id",
            description: "A port proves its pairId derivation is byte-identical to DaywardKit's, including the sorted-DID rule that makes both devices agree without negotiating. The pairId is bound into the envelope key, scopes message deduplication, and is an input to the mailbox-address derivation; it is never itself a mailbox address.",
            cases: cases
        )
    }

    // ---------------------------------------------------------------
    // jws
    // ---------------------------------------------------------------

    /// The purpose's own algorithm: composite for every purpose but
    /// `.connectRequest`, plain EdDSA (Ed25519 key only) for that one.
    private static func verifyForPurpose(_ compact: String, key: CompositeVerifyingKey, purpose: JWSPurpose) throws -> Data {
        purpose.isComposite
            ? try JWS.verify(compact, with: key, purpose: purpose)
            : try JWS.verifyClassical(compact, with: key.ed25519, purpose: purpose)
    }

    @Test("jws.json — verify-only, seven pinned purpose headers")
    func jwsVectors() throws {
        let bytes = try ensureVectorFile(set: "jws", deterministic: false) {
            try Self.makeJWSVectors()
        }

        for testCase in try loadCases(bytes) {
            let compact = try testCase.string("compact_jws")
            let key = CompositeVerifyingKey(
                ed25519: try Curve25519.Signing.PublicKey(rawRepresentation: try testCase.data("public_key_b64")),
                mlDSA65: try MLDSA65.PublicKey(rawRepresentation: try testCase.data("pq_public_key_b64"))
            )
            let purpose = try #require(Self.purpose(named: try testCase.string("purpose")))

            if testCase.accepts {
                do {
                    let payload = try Self.verifyForPurpose(compact, key: key, purpose: purpose)
                    #expect(payload == (try testCase.data("payload_b64")), "payload mismatch: \(testCase.name)")
                } catch {
                    Issue.record("case \(testCase.name) should verify but threw \(error)")
                }
                // The protected header is published as text so a port can
                // compare bytes rather than parse-and-compare-fields.
                let headerSegment = String(compact.split(separator: ".", omittingEmptySubsequences: false)[0])
                let headerBytes = try #require(b64uDecode(headerSegment))
                #expect(
                    String(decoding: headerBytes, as: UTF8.self) == (try testCase.string("protected_header_utf8")),
                    "header mismatch: \(testCase.name)"
                )
            } else {
                do {
                    _ = try Self.verifyForPurpose(compact, key: key, purpose: purpose)
                    Issue.record("case \(testCase.name) should have been rejected (\(testCase.reason))")
                } catch let error as JWSError {
                    #expect(Self.reason(for: error) == testCase.reason, "wrong reason for \(testCase.name)")
                } catch {
                    Issue.record("unexpected error for \(testCase.name): \(error)")
                }
            }
        }
    }

    private static func purpose(named: String) -> JWSPurpose? {
        switch named {
        case "envelope": return .envelope
        case "mandate": return .mandate
        case "connect_request": return .connectRequest
        case "connect_accept": return .connectAccept
        case "connect_ack": return .connectAck
        case "connect_accept_carrier": return .connectAcceptCarrier
        case "connect_ack_carrier": return .connectAckCarrier
        default: return nil
        }
    }

    private static func purposeName(_ purpose: JWSPurpose) -> String {
        switch purpose {
        case .envelope: return "envelope"
        case .mandate: return "mandate"
        case .connectRequest: return "connect_request"
        case .connectAccept: return "connect_accept"
        case .connectAck: return "connect_ack"
        case .connectAcceptCarrier: return "connect_accept_carrier"
        case .connectAckCarrier: return "connect_ack_carrier"
        }
    }

    private static func reason(for error: JWSError) -> String {
        switch error {
        case .wrongPartCount: return "wrong_part_count"
        case .unexpectedPadding: return "unexpected_padding"
        case .malformedBase64: return "malformed_base64"
        case .invalidHeader: return "invalid_header"
        case .invalidSignatureLength: return "invalid_signature_length"
        case .signatureVerificationFailed: return "signature_verification_failed"
        case .legacyProtocol: return "legacy_protocol"
        case .algorithmNotAllowedForPurpose: return "algorithm_not_allowed_for_purpose"
        }
    }

    private static func makeJWSVectors() throws -> Data {
        var cases: [JV] = []
        let alice = try Fx.alice()
        let bob = try Fx.bob()
        let aliceKeyB64 = b64u(alice.signing.publicKey.rawRepresentation)
        let alicePQKeyB64 = b64u(alice.pqSigningPublicKey)

        func accept(_ name: String, _ note: String, purpose: JWSPurpose, payload: Data) throws {
            let compact = purpose.isComposite
                ? try JWS.sign(payload: payload, with: alice.signer, purpose: purpose)
                : try JWS.signClassical(payload: payload, with: alice.signing, purpose: purpose)
            cases.append(.obj([
                ("name", .str(name)),
                ("note", .str(note)),
                ("expected", .str("accept")),
                ("purpose", .str(purposeName(purpose))),
                ("alg", .str(purpose.isComposite ? JWS.compositeAlgorithm : "EdDSA")),
                ("protected_header_utf8", .str(String(decoding: purpose.headerJSON, as: UTF8.self))),
                ("public_key_b64", .str(aliceKeyB64)),
                ("pq_public_key_b64", .str(alicePQKeyB64)),
                ("payload_b64", .str(b64u(payload))),
                ("compact_jws", .str(compact))
            ]))
        }

        func reject(
            _ name: String, _ note: String, purpose: JWSPurpose, compact: String, keyB64: String,
            pqKeyB64: String? = nil, reason: String
        ) {
            cases.append(.obj([
                ("name", .str(name)),
                ("note", .str(note)),
                ("expected", .str("reject")),
                ("purpose", .str(purposeName(purpose))),
                ("protected_header_utf8", .str(String(decoding: purpose.headerJSON, as: UTF8.self))),
                ("public_key_b64", .str(keyB64)),
                ("pq_public_key_b64", .str(pqKeyB64 ?? alicePQKeyB64)),
                ("compact_jws", .str(compact)),
                ("reason", .str(reason))
            ]))
        }

        // --- one accept per pinned purpose ---------------------------
        let payloads: [(JWSPurpose, Data)] = [
            (.envelope, Data(#"{"payload":"envelope"}"#.utf8)),
            (.mandate, Data(#"{"payload":"mandate"}"#.utf8)),
            (.connectRequest, Data(#"{"payload":"connect-request"}"#.utf8)),
            (.connectAccept, Data(#"{"payload":"connect-accept"}"#.utf8)),
            (.connectAck, Data(#"{"payload":"connect-ack"}"#.utf8)),
            (.connectAcceptCarrier, Data(#"{"payload":"connect-accept-carrier"}"#.utf8)),
            (.connectAckCarrier, Data(#"{"payload":"connect-ack-carrier"}"#.utf8))
        ]
        for (purpose, payload) in payloads {
            try accept(
                "accept_\(purposeName(purpose))",
                purpose.isComposite
                    ? "The pinned protected header for this purpose. SI = ASCII(base64url(header) ‖ '.' ‖ base64url(payload)) per RFC 7515 §5.1; L = \"dayward-composite-v1\"; M' = LP([L, ed25519_pk, mldsa65_pk, SI]); signature = ML-DSA-65.Sign(M', ctx = L) ‖ Ed25519(M'), 3309 + 64 bytes. Both halves must verify. alg DW-MLDSA65-Ed25519-v1 is Dayward's own construction, not the IETF draft's."
                    : "A classical purpose: one of the three connect LINK legs (connect_request, connect_accept, connect_ack), which stay small; their post-quantum material rides the composite-signed PQ carriers (connect_accept_carrier, connect_ack_carrier). Plain RFC 8037 EdDSA — a 64-byte Ed25519 signature over SI, verified with the Ed25519 key alone (pq_public_key_b64 is unused). Its -v2 typ differs from the 0.6 literal for the same leg, which is legacy_protocol.",
                purpose: purpose,
                payload: payload
            )
        }

        // --- domain separation and downgrade --------------------------
        let mandateJWS = try JWS.sign(payload: Data(#"{"payload":"mandate"}"#.utf8), with: alice.signer, purpose: .mandate)
        reject(
            "reject_mandate_header_verified_as_envelope",
            "A perfectly valid composite signature by the right keys, over a header for a DIFFERENT purpose. Rejected at the header check, before signature verification even runs. Without this a single JSON payload that decodes as both a SealedEnvelope and a Mandate could be signed once and accepted by both verifiers.",
            purpose: .envelope, compact: mandateJWS, keyB64: aliceKeyB64, reason: "invalid_header"
        )
        let requestJWS = try JWS.signClassical(payload: Data(#"{"payload":"connect-request"}"#.utf8), with: alice.signing, purpose: .connectRequest)
        reject(
            "reject_connect_request_header_verified_as_connect_accept",
            "Leg 1 replayed as leg 2. Only the header tells the roles apart at this layer.",
            purpose: .connectAccept, compact: requestJWS, keyB64: aliceKeyB64, reason: "invalid_header"
        )
        let acceptLinkJWS = try JWS.signClassical(payload: Data(#"{"payload":"connect-accept"}"#.utf8), with: alice.signing, purpose: .connectAccept)
        reject(
            "reject_connect_accept_link_verified_as_accept_carrier",
            "0.7 round 2: a classical accept LINK token presented as the leg's PQ carrier. The carrier purpose pins the composite header rdv-connect-acc-pq+jws, so an Ed25519-only token can never stand in for the carrier.",
            purpose: .connectAcceptCarrier, compact: acceptLinkJWS, keyB64: aliceKeyB64, reason: "invalid_header"
        )
        let ackCarrierJWS = try JWS.sign(payload: Data(#"{"payload":"connect-ack-carrier"}"#.utf8), with: alice.signer, purpose: .connectAckCarrier)
        reject(
            "reject_ack_carrier_verified_as_accept_carrier",
            "A valid leg-3 carrier presented as a leg-2 carrier: the two carrier purposes have distinct typ values (rdv-connect-ack-pq+jws vs rdv-connect-acc-pq+jws).",
            purpose: .connectAcceptCarrier, compact: ackCarrierJWS, keyB64: aliceKeyB64, reason: "invalid_header"
        )
        let legacyAcceptJWS = try JWS.signRaw(
            payload: Data(#"{"payload":"connect-accept"}"#.utf8),
            with: alice.signing,
            headerJSON: Data(#"{"alg":"EdDSA","typ":"rdv-connect-acc+jws"}"#.utf8)
        )
        reject(
            "reject_legacy_connect_accept_header",
            "A 0.6 connect link's leg 2: the same EdDSA the 0.7 accept link uses, but 0.6's typ rdv-connect-acc+jws instead of rdv-connect-acc-v2+jws: legacy_protocol.",
            purpose: .connectAccept, compact: legacyAcceptJWS, keyB64: aliceKeyB64, reason: "legacy_protocol"
        )
        let legacyJWS = try JWS.signRaw(
            payload: Data(#"{"payload":"envelope"}"#.utf8),
            with: alice.signing,
            headerJSON: Data(#"{"alg":"EdDSA","typ":"rdv-env+jws"}"#.utf8)
        )
        reject(
            "reject_legacy_eddsa_envelope_header",
            "The 0.6 (wire 0.1) envelope token: EdDSA header, a valid Ed25519-only signature by the right key. There is no downgrade path. The header is byte-for-byte one of the five 0.6 literals, recognised BEFORE the purpose check and reported as legacy_protocol (\"the other phone must update\") — still a refusal.",
            purpose: .envelope, compact: legacyJWS, keyB64: aliceKeyB64, reason: "legacy_protocol"
        )
        let legacyRequestJWS = try JWS.signRaw(
            payload: Data(#"{"payload":"connect-request"}"#.utf8),
            with: alice.signing,
            headerJSON: Data(#"{"alg":"EdDSA","typ":"rdv-connect-req+jws"}"#.utf8)
        )
        reject(
            "reject_legacy_connect_request_header",
            "A 0.6 connect link's leg 1. Its alg is the same EdDSA the 0.7 leg 1 uses, but its typ is 0.6's rdv-connect-req+jws: legacy_protocol, checked before the header comparison.",
            purpose: .connectRequest, compact: legacyRequestJWS, keyB64: aliceKeyB64, reason: "legacy_protocol"
        )
        let legacyMandateUnderAck = try JWS.signRaw(
            payload: Data(#"{"payload":"mandate"}"#.utf8),
            with: alice.signing,
            headerJSON: Data(#"{"alg":"EdDSA","typ":"rdv-mnd+jws"}"#.utf8)
        )
        reject(
            "reject_legacy_header_of_another_purpose",
            "A 0.6 mandate header presented under the connect_ack purpose: any of the five 0.6 literals is legacy_protocol under any purpose — the legacy check runs before the purpose check.",
            purpose: .connectAck, compact: legacyMandateUnderAck, keyB64: aliceKeyB64, reason: "legacy_protocol"
        )
        let draftAlgJWS = try JWS.signComposite(
            payload: Data(#"{"payload":"envelope"}"#.utf8),
            with: alice.signer,
            headerJSON: Data(#"{"alg":"ML-DSA-65-Ed25519","typ":"rdv-env+jws"}"#.utf8)
        )
        reject(
            "reject_ietf_draft_alg_name",
            "A valid composite signature under a header naming the IETF draft's alg ML-DSA-65-Ed25519. Dayward's construction is not the draft's, so its alg is DW-MLDSA65-Ed25519-v1 and the draft name is simply a wrong header.",
            purpose: .envelope, compact: draftAlgJWS, keyB64: aliceKeyB64, reason: "invalid_header"
        )
        let compositeRequestJWS = try JWS.signComposite(
            payload: Data(#"{"payload":"connect-request"}"#.utf8),
            with: alice.signer,
            headerJSON: JWSPurpose.connectRequest.headerJSON
        )
        reject(
            "reject_composite_signature_under_classical_header",
            "A 3373-byte composite signature under the connect_request header, whose algorithm is pinned to EdDSA. Refused on length: each purpose speaks exactly one algorithm.",
            purpose: .connectRequest, compact: compositeRequestJWS, keyB64: aliceKeyB64, reason: "invalid_signature_length"
        )
        let bareJWS = try JWS.signRaw(
            payload: Data(#"{"payload":"envelope"}"#.utf8), with: alice.signing, headerJSON: JWS.rfc8037BareHeaderJSON
        )
        reject(
            "reject_bare_rfc8037_header",
            #"The plain {"alg":"EdDSA"} header of RFC 8037. Valid JWS, no domain separation, classical only — refused."#,
            purpose: .envelope, compact: bareJWS, keyB64: aliceKeyB64, reason: "invalid_header"
        )
        let reorderedJWS = try JWS.signComposite(
            payload: Data(#"{"payload":"envelope"}"#.utf8),
            with: alice.signer,
            headerJSON: Data(#"{"typ":"rdv-env+jws","alg":"DW-MLDSA65-Ed25519-v1"}"#.utf8)
        )
        reject(
            "reject_header_member_order_swapped",
            "Same two members, same values, VALID composite signature over this exact header — only the key order differs. The header is compared as BYTES, never parsed as JSON.",
            purpose: .envelope, compact: reorderedJWS, keyB64: aliceKeyB64, reason: "invalid_header"
        )
        let spacedJWS = try JWS.signComposite(
            payload: Data(#"{"payload":"envelope"}"#.utf8),
            with: alice.signer,
            headerJSON: Data(#"{"alg": "DW-MLDSA65-Ed25519-v1", "typ": "rdv-env+jws"}"#.utf8)
        )
        reject(
            "reject_header_with_whitespace",
            "Byte comparison again: one space after each colon is a different header.",
            purpose: .envelope, compact: spacedJWS, keyB64: aliceKeyB64, reason: "invalid_header"
        )

        // --- structural ----------------------------------------------
        let envelopeJWS = try JWS.sign(payload: Data(#"{"payload":"envelope"}"#.utf8), with: alice.signer, purpose: .envelope)
        let parts = envelopeJWS.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        let signature = b64uDecode(parts[2]) ?? Data()

        reject(
            "reject_two_segments",
            "RFC 7515 compact serialization is exactly three dot-separated segments.",
            purpose: .envelope, compact: "\(parts[0]).\(parts[1])", keyB64: aliceKeyB64, reason: "wrong_part_count"
        )
        reject(
            "reject_four_segments",
            "A fourth segment (JWE-shaped) is not tolerated.",
            purpose: .envelope, compact: envelopeJWS + ".AA", keyB64: aliceKeyB64, reason: "wrong_part_count"
        )
        reject(
            "reject_padded_segment",
            "base64url on the wire is UNPADDED. A '=' anywhere is refused outright rather than stripped, so a peer cannot smuggle a second encoding of the same bytes.",
            purpose: .envelope, compact: envelopeJWS + "=", keyB64: aliceKeyB64, reason: "unexpected_padding"
        )
        reject(
            "reject_standard_base64_alphabet",
            "'+' belongs to standard base64, not base64url. Translating it instead of rejecting it would make two different strings decode to the same bytes.",
            purpose: .envelope,
            compact: "\(parts[0]).+\(String(parts[1].dropFirst())).\(parts[2])",
            keyB64: aliceKeyB64,
            reason: "malformed_base64"
        )
        reject(
            "reject_ed25519_only_signature",
            "Only the 64-byte Ed25519 half (the suffix) of a valid composite signature. The length is checked before verification: 3373 bytes or nothing.",
            purpose: .envelope,
            compact: "\(parts[0]).\(parts[1]).\(b64u(signature.suffix(PostQuantumSizes.ed25519Signature)))",
            keyB64: aliceKeyB64,
            reason: "invalid_signature_length"
        )
        reject(
            "reject_mldsa_only_signature",
            "Only the 3309-byte ML-DSA-65 half (the prefix) of a valid composite signature. Refused on length.",
            purpose: .envelope,
            compact: "\(parts[0]).\(parts[1]).\(b64u(signature.prefix(PostQuantumSizes.mlDSA65Signature)))",
            keyB64: aliceKeyB64,
            reason: "invalid_signature_length"
        )
        reject(
            "reject_composite_signature_one_byte_short",
            "3372 bytes: the composite length is exact.",
            purpose: .envelope,
            compact: "\(parts[0]).\(parts[1]).\(b64u(signature.prefix(PostQuantumSizes.compositeSignature - 1)))",
            keyB64: aliceKeyB64,
            reason: "invalid_signature_length"
        )

        // --- cryptographic --------------------------------------------
        var tamperedPayload = Array(parts[1])
        tamperedPayload[0] = tamperedPayload[0] == "A" ? "B" : "A"
        reject(
            "reject_tampered_payload",
            "One character changed in the payload segment. The signing input is rebuilt from the transmitted segments, so this fails verification.",
            purpose: .envelope,
            compact: "\(parts[0]).\(String(tamperedPayload)).\(parts[2])",
            keyB64: aliceKeyB64,
            reason: "signature_verification_failed"
        )
        reject(
            "reject_wrong_ed25519_public_key",
            "Valid composite JWS by Alice, verified with Bob's Ed25519 key and Alice's ML-DSA-65 key. The Ed25519 half fails (and, since M' carries both public keys, so does the ML-DSA half).",
            purpose: .envelope,
            compact: envelopeJWS,
            keyB64: b64u(bob.signing.publicKey.rawRepresentation),
            reason: "signature_verification_failed"
        )
        reject(
            "reject_wrong_mldsa_public_key",
            "Valid composite JWS by Alice, verified with Alice's Ed25519 key and Bob's ML-DSA-65 key — a substituted post-quantum key. Refused.",
            purpose: .envelope,
            compact: envelopeJWS,
            keyB64: aliceKeyB64,
            pqKeyB64: b64u(bob.pqSigningPublicKey),
            reason: "signature_verification_failed"
        )
        var flippedPQ = signature
        flippedPQ[0] ^= 0x01
        reject(
            "reject_mldsa_half_tampered",
            "One bit flipped in the ML-DSA-65 half; the Ed25519 half is untouched and valid. Verification requires BOTH halves.",
            purpose: .envelope,
            compact: "\(parts[0]).\(parts[1]).\(b64u(flippedPQ))",
            keyB64: aliceKeyB64,
            reason: "signature_verification_failed"
        )
        // The ML-DSA half made WITHOUT the FIPS 204 context string: a port
        // that forgets ctx = "dayward-composite-v1" fails here.
        let contextlessMessage = JWS.compositeMessage(
            signingInput: Data("\(parts[0]).\(parts[1])".utf8), key: alice.signer.publicKey
        )
        let contextless = try alice.pqSigning.signature(for: contextlessMessage)
            + signature.suffix(PostQuantumSizes.ed25519Signature)
        reject(
            "reject_mldsa_half_without_context",
            "The ML-DSA-65 half signs the right M' but with an EMPTY context instead of ctx = \"dayward-composite-v1\"; the Ed25519 half is the genuine one. Refused: the context is part of the algorithm.",
            purpose: .envelope,
            compact: "\(parts[0]).\(parts[1]).\(b64u(contextless))",
            keyB64: aliceKeyB64,
            reason: "signature_verification_failed"
        )
        var flippedEd = signature
        flippedEd[PostQuantumSizes.mlDSA65Signature] ^= 0x01
        reject(
            "reject_ed25519_half_tampered",
            "One bit flipped in the Ed25519 half; the ML-DSA-65 half is untouched and valid. Verification requires BOTH halves.",
            purpose: .envelope,
            compact: "\(parts[0]).\(parts[1]).\(b64u(flippedEd))",
            keyB64: aliceKeyB64,
            reason: "signature_verification_failed"
        )

        return vectorFile(
            set: "jws",
            description: "VERIFY-ONLY (CryptoKit's Ed25519 and ML-DSA-65 signing are both hedged, so no vector here can be reproduced byte-for-byte). envelope, mandate and the two connect PQ carriers are the composite DW-MLDSA65-Ed25519-v1 (Dayward's own construction, not the IETF draft's); the three connect LINK legs (connect_request, connect_accept, connect_ack) are plain EdDSA. A port proves it accepts each of the seven pinned purpose headers, compares the header as bytes, reports a 0.6 header as legacy_protocol before anything else, refuses a wrong-purpose token before it verifies anything, passes the ML-DSA context, and requires both signature halves.",
            cases: cases
        )
    }

    // ---------------------------------------------------------------
    // wire_encoding
    // ---------------------------------------------------------------

    @Test("wire_encoding.json — canonical JSON is reproducible from a non-canonical input")
    func wireEncodingVectors() throws {
        let bytes = try ensureVectorFile(set: "wire_encoding", deterministic: true) {
            try Self.makeWireEncodingVectors()
        }

        for testCase in try loadCases(bytes) {
            let type = try testCase.string("type")
            let input = Data(try testCase.string("input_json_utf8").utf8)
            if testCase.accepts {
                let expected = try testCase.string("canonical_json_utf8")
                do {
                    let canonical = try Self.recanonicalize(type: type, json: input)
                    #expect(canonical == expected, "canonical mismatch: \(testCase.name)")
                    // Idempotence: re-canonicalizing the canonical form
                    // must be a no-op, or signatures over it are unstable.
                    let again = try Self.recanonicalize(type: type, json: Data(canonical.utf8))
                    #expect(again == expected, "canonical form is not a fixed point: \(testCase.name)")
                } catch {
                    Issue.record("case \(testCase.name) should decode but threw \(error)")
                }
            } else {
                do {
                    _ = try Self.recanonicalize(type: type, json: input)
                    Issue.record("case \(testCase.name) should have been rejected (\(testCase.reason))")
                } catch {
                    #expect(Self.wireRejectReason(error) == testCase.reason, "wrong reason for \(testCase.name): \(error)")
                }
            }
        }
    }

    /// Decodes `json` as `type` through `DaywardWireCoding.decode(_:from:)`
    /// and re-encodes it through `DaywardWireCoding.encoder()` — the
    /// exact operation a port must get right, because every signature and
    /// every hash in this protocol is taken over these bytes.
    private static func recanonicalize(type: String, json: Data) throws -> String {
        let encoder = DaywardWireCoding.encoder()
        let out: Data
        switch type {
        case "message_header":
            out = try encoder.encode(try DaywardWireCoding.decode(DaywardMessageHeader.self, from: json))
        case "protocol_message":
            out = try encoder.encode(try DaywardWireCoding.decode(DaywardProtocolMessage.self, from: json))
        case "sealed_envelope":
            out = try encoder.encode(try DaywardWireCoding.decode(SealedEnvelope.self, from: json))
        case "connect_request":
            out = try encoder.encode(try DaywardWireCoding.decode(ConnectRequest.self, from: json))
        case "connect_accept":
            out = try encoder.encode(try DaywardWireCoding.decode(ConnectAccept.self, from: json))
        case "connect_ack":
            out = try encoder.encode(try DaywardWireCoding.decode(ConnectAck.self, from: json))
        default:
            throw VectorError.missingField("unknown type \(type)")
        }
        return String(decoding: out, as: UTF8.self)
    }

    /// Maps an error thrown by `recanonicalize` (or by a sibling vector
    /// set's own decode path — `keyConfirmationReason` and
    /// `oneScanRejectReason` both fall through to this after their own
    /// specific cases) to the stable reason string the vector file
    /// records and every port's conformance suite is expected to
    /// reproduce.
    ///
    /// Both fallback paths below record an issue. An error type this
    /// function has no case for would otherwise map silently to
    /// `"unknown"`, which the generator's `reject(...)` helper (below)
    /// would write into the committed vector file as
    /// `"reason":"unknown"` — a string no port's decoder can ever
    /// produce. `Issue.record`
    /// here fails whichever `@Test` is currently executing (this
    /// function has callers inside three separate `@Test` functions'
    /// call graphs) without throwing, so generation still completes and
    /// every other vector in the same file is still written — matching
    /// this file's existing "record and continue" posture (see the
    /// `Issue.record` calls in `wireEncodingVectors()` above).
    private static func wireRejectReason(_ error: Error) -> String {
        if let body = error as? MessageBodyError, case .unknownBodyType = body { return "unknown_body_type" }
        if let sealed = error as? SealedEnvelopeError {
            switch sealed {
            case .invalidSenderDID: return "invalid_sender_did"
            case .invalidRecipientDID: return "invalid_recipient_did"
            case .invalidPairId: return "invalid_pair_id"
            }
        }
        if let connect = error as? ConnectError {
            switch connect {
            case .invalidDisplayName: return "invalid_display_name"
            case .invalidAgreementKey: return "invalid_agreement_key"
            case .invalidSigningDID: return "invalid_signing_did"
            case .invalidSessionId: return "invalid_session_id"
            case .invalidRequestHash: return "invalid_request_hash"
            case .invalidAcceptHash: return "invalid_accept_hash"
            case .invalidKeyConfirmation: return "invalid_key_confirmation"
            case .nonCanonicalAgreementKey: return "non_canonical_agreement_key"
            case .invalidQrPayloadHash: return "invalid_qr_payload_hash"
            case .invalidDepositHash: return "invalid_deposit_hash"
            case .invalidPQSigningKey: return "invalid_pq_signing_key"
            case .invalidKEMPublicKey: return "invalid_kem_public_key"
            case .invalidKEMCiphertext: return "invalid_kem_ciphertext"
            case .invalidPQSigningKeyCommitment: return "invalid_pq_signing_key_commitment"
            case .invalidPQCarrierCapability: return "invalid_pq_carrier_capability"
            case .invalidPQCarrierHash: return "invalid_pq_carrier_hash"
            }
        }
        if let negotiation = error as? NegotiationError {
            switch negotiation {
            // Slot-shape failures — matches ports/go's ReasonInvalidSlot,
            // thrown by the same three checks (end-after-start, 1...5
            // count, no duplicates after canonicalization).
            case .invalidTimeSlot, .invalidSlotCount, .duplicateSlots:
                return "invalid_slot"
            // Go's Proposal.validate() throws its equivalent of this
            // ("proposal_id is empty") as ReasonMalformedPayload, not a
            // dedicated proposal-id reason — a decode-shape failure, not
            // a content-validity one.
            case .emptyProposalId:
                return "malformed_payload"
            // title/location/note content validation (empty, a control
            // character, or over its scalar cap) — matches Go's
            // validateDisplayText/validateOptionalText, both
            // ReasonInvalidText.
            case .emptyTitle, .invalidField:
                return "invalid_text"
            // The one this file's round-conformance cases exist to
            // exercise — matches ports/go's ReasonInvalidRound and
            // ports/python's WireReason.INVALID_ROUND, both
            // "invalid_round".
            case .roundLimitExceeded:
                return "invalid_round"
            // NegotiationStateMachine transition/revision-binding
            // failures. Neither is reachable through a bare wire decode
            // (recanonicalize never touches a state machine) — a vector
            // that throws one of these means either a case belongs in a
            // different vector set entirely, or something upstream
            // changed to make wire decoding state-dependent. Either way
            // this is a generation-time bug to see immediately, not a
            // reason string to silently mint.
            case .illegalTransition, .proposalIdMismatch:
                Issue.record(
                    "wireRejectReason: NegotiationError.\(negotiation) is a state-machine error, not reachable via a bare wire decode — this case belongs in a different vector set, or something now makes decode state-dependent"
                )
                return "UNREACHABLE_STATE_MACHINE_ERROR(\(negotiation))"
            }
        }
        if let intent = error as? DaywardIntentTypeError {
            switch intent {
            // Matches ports/go's ReasonUnknownIntent.
            case .unknownIntent: return "unknown_intent"
            }
        }
        if let unpair = error as? UnpairNoticeDecodingError {
            switch unpair {
            // ITS OWN REASON STRING, deliberately not one of the
            // others. `unknown_body_type` would be wrong twice
            // over: the `body_type` here (`unpair_notice`) IS known, and
            // the refusal happens one layer INSIDE the body, after the
            // router already dispatched. `malformed_payload` would be
            // wrong too — the payload is perfectly well-formed JSON with
            // every required member present and correctly typed; what it
            // is, is a body claiming two different identities at once
            // (`body_type: unpair_notice` over `kind: something-else`).
            case .kindMismatch: return "unpair_kind_mismatch"
            }
        }
        if let thread = error as? ThreadMessageError {
            // FOUR NEW REASON STRINGS, and — unlike every arm above
            // — this one does not spell them here.
            // `ThreadMessageError.wireReason` maps each case to a
            // constant in `ThreadMessageWireReason`
            // (`Lifecycle/ThreadMessage.swift`), so the strings a
            // port must reproduce live in `Sources/`, where a port
            // author reading the reference will actually find them,
            // rather than only inside this test file the way
            // `unpair_kind_mismatch` above does. The `switch` there
            // is exhaustive, so a new case breaks the build
            // rather than falling through to a default.
            return thread.wireReason
        }
        if error is DecodingError { return "malformed_payload" }
        Issue.record("wireRejectReason: unmapped error type \(type(of: error)) has no case here — add one: \(error)")
        return "UNMAPPED_ERROR_TYPE(\(type(of: error)))"
    }

    private static func makeWireEncodingVectors() throws -> Data {
        var cases: [JV] = []

        func accept(_ name: String, _ note: String, type: String, input: String) throws {
            let canonical = try recanonicalize(type: type, json: Data(input.utf8))
            cases.append(.obj([
                ("name", .str(name)),
                ("note", .str(note)),
                ("expected", .str("accept")),
                ("type", .str(type)),
                ("input_json_utf8", .str(input)),
                ("canonical_json_utf8", .str(canonical))
            ]))
        }

        func reject(
            _ name: String, _ note: String, type: String, input: String,
            reasonAdvisory: Bool = false
        ) {
            let reason: String
            do {
                _ = try recanonicalize(type: type, json: Data(input.utf8))
                // The input decoded successfully — this case is not
                // exercising a rejection at all. Previously this fell
                // through with `reason` left at its "unknown"
                // initializer, silently baking a reason string no port
                // can ever produce into the committed vector file. Fail
                // the test naming the case instead of writing that.
                Issue.record(
                    "case \(name) was expected to reject but decoded successfully — fix the input, or this case is testing nothing"
                )
                reason = "DID_NOT_REJECT"
            } catch {
                reason = wireRejectReason(error)
            }
            var members: [(String, JV)] = [
                ("name", .str(name)),
                ("note", .str(note)),
                ("expected", .str("reject")),
                ("type", .str(type)),
                ("input_json_utf8", .str(input)),
                ("reason", .str(reason))
            ]
            if reasonAdvisory { members.append(("reason_advisory", .bool(true))) }
            cases.append(.obj(members))
        }

        let alice = try Fx.alice()
        let bob = try Fx.bob()

        try accept(
            "accept_header_keys_out_of_order",
            "Members arrive in a hostile order; the canonical form sorts them. Every signature in this protocol is over the canonical bytes, so a port that preserves input order signs something nobody else can reproduce.",
            type: "message_header",
            input: #"{"sent_at":"2026-08-02T12:34:56Z","message_id":"m-1","protocol_version":"0.2","causation_id":"m-0","context_id":"ctx-vector-0001"}"#
        )
        try accept(
            "accept_header_without_causation",
            "causation_id is OMITTED from the canonical form when absent — never emitted as null. A port that writes \"causation_id\":null produces different bytes and therefore a different signature.",
            type: "message_header",
            input: #"{"protocol_version":"0.2","context_id":"ctx-vector-0001","message_id":"m-1","sent_at":"2026-08-02T12:34:56Z"}"#
        )
        try accept(
            "accept_header_with_explicit_null_causation",
            "An explicit null on the way IN is accepted and collapses to omission on the way OUT. Note the asymmetry: lenient read, strict write.",
            type: "message_header",
            input: #"{"protocol_version":"0.2","context_id":"ctx-vector-0001","message_id":"m-1","causation_id":null,"sent_at":"2026-08-02T12:34:56Z"}"#
        )
        try accept(
            "accept_header_fractional_seconds_floored",
            "Dates are floored to the whole second at DECODE, not only at construction. A port that keeps .789 re-emits a different string, and every hash over the message diverges.",
            type: "message_header",
            input: #"{"protocol_version":"0.2","context_id":"ctx-vector-0001","message_id":"m-1","sent_at":"2026-08-02T12:34:56.789Z"}"#
        )
        try accept(
            "accept_header_non_utc_offset_normalised",
            "+02:00 is accepted on input and normalised to Z on output — same instant, one canonical spelling.",
            type: "message_header",
            input: #"{"protocol_version":"0.2","context_id":"ctx-vector-0001","message_id":"m-1","sent_at":"2026-08-02T14:34:56+02:00"}"#
        )
        reject(
            "reject_header_sent_at_calendar_invalid_date",
            "sent_at is 2026-02-31 — two digits in the DD position, and not a date. PROTOCOL.md §6.1 rule 7 says DD means a day that EXISTS in that month of that year and that a reader MUST reject one that does not; a platform date parser may roll it forward instead (to 2026-03-03T12:00:00Z), so one signed message would get two opposite verdicts. Rolling is not a lenient parse: it substitutes a different instant. THE REASON STRING IS ADVISORY AND THE VERDICT IS NOT. The reference and Go both surface this as malformed_payload (each swallows a timestamp failure into its JSON-decode error), Python and TypeScript name invalid_timestamp; that split is general to EVERY timestamp parse failure in this protocol, not specific to calendar validity, so pinning one spelling here would fail correct ports for an unrelated reason. Sibling values that must reject identically and are not separately cased: 2027-02-29 (a leap day in a non-leap year) and 2026-04-31. Month 13 and day 00 are NOT this case — every implementation already refused those, which is precisely why day-overflow-within-a-real-month was the one that got through.",
            type: "message_header",
            input: #"{"protocol_version":"0.2","context_id":"ctx-vector-0001","message_id":"m-1","sent_at":"2026-02-31T12:00:00Z"}"#,
            reasonAdvisory: true
        )
        try accept(
            "accept_header_sent_at_leap_day_in_a_leap_year",
            "2028-02-29 IS a date, and the guard the case above installs must not eat it. Pinned next to its neighbour deliberately: a port that implements 'reject a day past the end of the month' with a fixed 28 for February, or with the wrong leap rule, passes the reject case and fails here. 2028 is divisible by 4 and not by 100; the proleptic Gregorian rule this protocol means also makes 2000 a leap year and 2100 not one.",
            type: "message_header",
            input: #"{"protocol_version":"0.2","context_id":"ctx-vector-0001","message_id":"m-1","sent_at":"2028-02-29T12:34:56Z"}"#
        )
        try accept(
            "accept_header_ignores_unknown_members",
            "Decoding is lenient about members it does not know, and encoding does not echo them back. Both halves matter: a port that fails on the unknown member cannot talk to a newer peer, and one that echoes it back changes the bytes.",
            type: "message_header",
            input: #"{"protocol_version":"0.2","context_id":"ctx-vector-0001","message_id":"m-1","sent_at":"2026-08-02T12:34:56Z","future_member":{"x":1}}"#
        )

        // A whole protocol message, so the discriminator and the nested
        // body encoding are pinned too.
        let proposal = try Proposal(
            proposalId: "p-1",
            slots: [
                try TimeSlot(start: Fx.sentAt, end: Fx.sentAt.addingTimeInterval(3600)),
                try TimeSlot(start: Fx.sentAt.addingTimeInterval(86400), end: Fx.sentAt.addingTimeInterval(90000))
            ],
            title: "Coffee",
            location: "Kyiv",
            note: nil
        )
        let message = DaywardProtocolMessage(
            header: DaywardMessageHeader(
                protocolVersion: DaywardProtocolMessage.protocolVersion, contextId: Fx.contextId, messageId: "m-1", causationId: nil, sentAt: Fx.sentAt
            ),
            intent: .meetInvite,
            body: .proposal(proposal)
        )
        let messageJSON = String(
            decoding: try DaywardWireCoding.encoder().encode(message), as: UTF8.self
        )
        // `canonical_rules.key_order` claims sorting "at every nesting level",
        // and `messageJSON` itself is ALREADY canonical, top level and nested
        // alike, because it comes straight out of the real encoder. As an
        // input it would exercise nothing: a port that sorts just the
        // outermost object reproduces the same bytes. The INPUT here is
        // hand-shuffled
        // inside the nested `body` object (`title` moved before `proposal_id`)
        // and inside each `slots` entry (`start` before `end`), so only the top
        // level still matches the canonical order coming in. The two
        // `#require`s below prove the shuffle is (a) not a no-op and (b)
        // semantically the SAME message as `messageJSON` — decoding it and
        // re-encoding through the real API must land back on the real encoder's
        // own bytes — before it is published as a vector.
        let shuffledMessageJSON = """
        {"body":{"title":"Coffee","location":"Kyiv","slots":[{"start":"2026-08-02T12:34:56Z","end":"2026-08-02T13:34:56Z"},{"start":"2026-08-03T12:34:56Z","end":"2026-08-03T13:34:56Z"}],"proposal_id":"p-1"},"body_type":"proposal","header":{"context_id":"ctx-vector-0001","message_id":"m-1","protocol_version":"0.2","sent_at":"2026-08-02T12:34:56Z"},"intent":"meet.invite.v1"}
        """
        try #require(
            shuffledMessageJSON != messageJSON,
            "fixture: the hand-shuffled protocol_message input must differ from the canonical form, or the nested-sort case tests nothing"
        )
        try #require(
            Self.recanonicalize(type: "protocol_message", json: Data(shuffledMessageJSON.utf8)) == messageJSON,
            "fixture: the hand-shuffled protocol_message input must decode to the same canonical bytes the real encoder produces"
        )
        try accept(
            "accept_protocol_message_proposal",
            "The full envelope: header, intent wire value, body_type discriminator, body. `note` is nil and therefore absent; `location` is present. body_type must be read BEFORE body — an unrecognised discriminator is refused without decoding the body at all. THE INPUT IS DELIBERATELY SHUFFLED AT A NESTED LEVEL — `title` sits before `proposal_id` in `body`, and `start` sits before `end` in each `slots` entry — so a port that sorts only the outermost object fails this case even though every flat `message_header` case above it already passes.",
            type: "protocol_message",
            input: shuffledMessageJSON
        )
        reject(
            "reject_unknown_body_type",
            "A discriminator this build does not know. Refused before body is looked at, so a hostile body cannot reach any decoder.",
            type: "protocol_message",
            input: shuffledMessageJSON.replacingOccurrences(of: #""body_type":"proposal""#, with: #""body_type":"proposal_v2""#)
        )

        // SealedEnvelope: the one place `Data` reaches the wire, and it
        // is STANDARD padded base64, not base64url.
        let sealedSample = try SealedEnvelope(
            sealed: Data([0x00, 0x01, 0xFB, 0xFF, 0xFE, 0x7F, 0x3E, 0x3F]),
            senderDID: alice.did,
            recipientDID: bob.did,
            pairId: PairID.derive(alice.did, bob.did)
        )
        let sealedJSON = String(decoding: try DaywardWireCoding.encoder().encode(sealedSample), as: UTF8.self)
        try accept(
            "accept_sealed_envelope_data_is_standard_base64",
            "TWO independent traps in one case. (1) Every Data field on the Dayward wire is STANDARD base64 — '+' and '/', WITH '=' padding — not base64url; the chosen bytes contain 0xFB 0xFF and 0x3E 0x3F precisely so both alphabets are exercised. That is the opposite convention from JWS segments and from these vector files' own _b64 fields. (2) The canonical encoder ESCAPES THE FORWARD SLASH as \\/ — look at the canonical output. It is legal but optional JSON escaping, and almost no other JSON writer does it, so a port that emits a bare '/' produces different bytes and therefore a different signature for every message whose base64 happens to contain one. Roughly 1 in 64 base64 characters is a '/'.",
            type: "sealed_envelope",
            input: sealedJSON
        )
        reject(
            "reject_sealed_envelope_with_non_did_sender",
            "sender_did/recipient_did are validated as did:key at DECODE, not merely at construction, so a hand-built JSON cannot smuggle a malformed DID past a peer whose schema validator pins ^did:key:z.",
            type: "sealed_envelope",
            input: sealedJSON.replacingOccurrences(of: #""sender_did":"\#(alice.did)""#, with: #""sender_did":"alice""#)
        )
        reject(
            "reject_sealed_envelope_with_empty_pair_id",
            "An empty pairId is refused. A pairId containing an ASCII control character is a SEPARATE case, reject_sealed_envelope_with_control_character_pair_id below — this one is the empty-string gate only.",
            type: "sealed_envelope",
            input: sealedJSON.replacingOccurrences(
                of: #""pair_id":"\#(PairID.derive(alice.did, bob.did))""#, with: #""pair_id":"""#
            )
        )
        reject(
            "reject_sealed_envelope_with_control_character_pair_id",
            "A pairId containing an ASCII control character — here, a JSON \\u0007 escape (BEL) — is refused by the same gate as the empty-string case: `SealedEnvelope.validate` scans for any scalar < 0x20 or == 0x7F.",
            type: "sealed_envelope",
            input: sealedJSON.replacingOccurrences(
                of: #""pair_id":"\#(PairID.derive(alice.did, bob.did))""#, with: "\"pair_id\":\"\\u0007\""
            )
        )

        reject(
            "reject_sealed_envelope_with_bidi_control_pair_id",
            "SECURITY.md §15.4 on an IDENTIFIER. pair_id carries U+202E, written as a JSON \\u202e escape, and is refused by the same gate as the empty and BEL cases above — same reason string, invalid_pair_id, because the class of rejection did not change, only its membership. A pair_id is a derived SHA-256 hex string that nothing renders to a human, so §15.4's reordering attack does not reach it: the rule is here because a bidi control in an opaque identifier has no legitimate reading at all, and a rule enforced at eight of nine call sites is the rule that gets forgotten at the ninth. No vector anywhere in this set accepts an identifier carrying one.",
            type: "sealed_envelope",
            input: sealedJSON.replacingOccurrences(
                of: #""pair_id":"\#(PairID.derive(alice.did, bob.did))""#, with: "\"pair_id\":\"pair\\u202eab\""
            )
        )

        // Connect leg 2, so key_confirmation's wire shape is pinned.
        let transcriptForWire = try ConnectConfirmationTranscript(
            leg: .accept,
            sessionId: Fx.sessionId,
            bindingHash: String(repeating: "ab", count: 32),
            initiatorDID: alice.did,
            initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
            responderDID: bob.did,
            responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
        )
        // 0.7 fix round: leg 2's tag is X25519-keyed (rdv-kc-v1), so it is
        // deterministic from the fixed agreement keys. Round 2: the PQ keys
        // left the link; pq_carrier_capability / pq_carrier_hash are fixed
        // filler of the right lengths.
        let wireTag = try ConnectKeyConfirmation.tag(
            for: transcriptForWire,
            myAgreementPrivateKey: bob.agreement,
            peerAgreementPublicKey: alice.agreement.publicKey.rawRepresentation
        )
        let accept2 = try ConnectAccept(
            displayName: "Bob",
            signingDID: bob.did,
            agreementPublicKey: bob.agreement.publicKey.rawRepresentation,
            sentAt: Fx.sentAt,
            sessionId: Fx.sessionId,
            requestHash: String(repeating: "ab", count: 32),
            keyConfirmation: wireTag,
            pqCarrierCapability: PQFixture.carrierCapability, pqCarrierHash: PQFixture.carrierHash
        )
        let acceptJSON = String(decoding: try DaywardWireCoding.encoder().encode(accept2), as: UTF8.self)
        try accept(
            "accept_connect_accept",
            "Leg 2's signed payload (0.7 round 2: no PQ keys; pq_carrier_capability and pq_carrier_hash name and pin the leg's PQ carrier). Note key_confirmation is a base64 Data field, not a hex string — it cannot be transposed with the adjacent 64-hex request_hash.",
            type: "connect_accept",
            input: acceptJSON
        )
        reject(
            "reject_connect_accept_without_key_confirmation",
            "key_confirmation is REQUIRED. An accept that omits it fails at decode, before any signature or transcript check — there is no 'older peer' tolerance path.",
            type: "connect_accept",
            input: acceptJSON.replacingOccurrences(
                // NOTE the `\/` escaping: the canonical encoder escapes
                // forward slashes, so a literal built from
                // `base64EncodedString()` would not match the wire text.
                of: #""key_confirmation":"\#(wireTag.base64EncodedString().replacingOccurrences(of: "/", with: "\\/"))","#,
                with: ""
            )
        )

        // --- non-ASCII inside a canonically-encoded payload -----------
        //
        // Every case above this one is pure ASCII in every string field.
        // That leaves the single most consequential question this file
        // answers completely UNDETERMINED: does the canonical encoder
        // write a Cyrillic display_name as raw UTF-8, or as \uXXXX
        // escapes? PROTOCOL.md §6.1 rule 14 states the answer in prose;
        // the four cases below are what actually PINS it in bytes. The
        // first three land in `display_name` specifically because it is
        // a field that is genuinely JWS-signed
        // (JWSPurpose.connectRequest — see jws.json) — the divergence
        // these cases catch breaks a real signature, not just an
        // abstract byte comparison.
        //
        // THE TRAP, NAMED: Python's `json.dumps` defaults to
        // `ensure_ascii=True` — every non-ASCII character escaped to
        // \uXXXX. A Python port written the obvious way (`json.dumps(...,
        // sort_keys=True, separators=(',', ':'))`, forgetting
        // `ensure_ascii=False`) passes every other vector in this suite
        // and is byte-incompatible the instant a real `display_name` or
        // `title` is Cyrillic — exactly this product's primary audience.
        let nonAsciiProbeAgreementKeyB64 = alice.agreement.publicKey.rawRepresentation
            .base64EncodedString().replacingOccurrences(of: "/", with: "\\/")
        // 0.7: a ConnectRequest also carries the SHA-256 commitment to
        // alice's ML-DSA-65 public key (sorted between display_name and
        // sent_at).
        let nonAsciiProbePQFields =
            #""initiator_pq_signing_key_commitment":"\#(alice.pqSigningKeyCommitment.base64EncodedString().replacingOccurrences(of: "/", with: "\\/"))","#
        try accept(
            "accept_display_name_cyrillic_raw_utf8",
            "display_name = Cyrillic 'Оля'. The canonical encoder writes it as raw UTF-8 bytes — NOT \\u041e\\u043b\\u044f. display_name is JWS-signed (JWSPurpose.connectRequest), so a writer that escapes non-ASCII here (Python's json.dumps default, ensure_ascii=True, does exactly this) produces different signed bytes, and every signature over this field then fails to verify against a peer that signed the raw-UTF-8 form.",
            type: "connect_request",
            input: #"{"agreement_public_key":"\#(nonAsciiProbeAgreementKeyB64)","display_name":"Оля",\#(nonAsciiProbePQFields)"sent_at":"2026-08-02T12:34:56Z","session_id":"\#(Fx.sessionId)","signing_did":"\#(alice.did)"}"#
        )
        try accept(
            "accept_display_name_non_bmp_emoji_raw_utf8",
            "display_name = a single non-BMP emoji, U+1F600 (😀) — 4 bytes of UTF-8, one UTF-16 surrogate pair. The canonical encoder writes the 4 raw UTF-8 bytes, never a \\ud83d\\ude00 surrogate-pair escape. A port whose JSON layer defaults to UTF-16-based escaping (common in JS-derived encoders and in naive hand-rolled writers that iterate UTF-16 code units instead of Unicode scalars) must special-case astral characters to avoid emitting the pair here.",
            type: "connect_request",
            input: #"{"agreement_public_key":"\#(nonAsciiProbeAgreementKeyB64)","display_name":"😀",\#(nonAsciiProbePQFields)"sent_at":"2026-08-02T12:34:56Z","session_id":"\#(Fx.sessionId)","signing_did":"\#(alice.did)"}"#
        )
        try accept(
            "accept_display_name_uXXXX_escapes_normalize_to_raw_utf8",
            "The INPUT spells display_name entirely as \\uXXXX escapes — \\u041e\\u043b\\u044f (Cyrillic 'Оля'), a space, then \\ud83d\\ude00 (the UTF-16 surrogate pair for 😀) — exactly the non-canonical-but-legal spelling rule 14 says a reader MUST accept. The canonical OUTPUT collapses all of it to the same raw UTF-8 bytes as the two cases above (this is the README's own worked example, 'Оля 😀', now pinned in bytes rather than asserted in prose). A port that implements only the write direction, and never decodes an incoming \\u escape or surrogate pair back to the scalar it denotes, fails this case even when the two above pass.",
            type: "connect_request",
            input: #"{"agreement_public_key":"\#(nonAsciiProbeAgreementKeyB64)","display_name":"\u041e\u043b\u044f \ud83d\ude00",\#(nonAsciiProbePQFields)"sent_at":"2026-08-02T12:34:56Z","session_id":"\#(Fx.sessionId)","signing_did":"\#(alice.did)"}"#
        )
        // Wire 0.2 spec pass: the display_name cap is 256 UTF-8 BYTES, not
        // 256 Unicode scalars (PROTOCOL.md §8.2), so every connect link fits
        // its 1536-byte ceiling. Both cases are 86 scalars: only a byte count
        // tells them apart.
        let nameAtByteCap = String(repeating: "€", count: 85) + "a"
        let nameOverByteCap = String(repeating: "€", count: 85) + "é"
        try accept(
            "accept_display_name_256_utf8_bytes_multibyte",
            "display_name is 85 × '€' (3 bytes each) + 'a': exactly 256 UTF-8 bytes in 86 Unicode scalars. The cap is 256 UTF-8 BYTES and INCLUSIVE (PROTOCOL.md §8.2, wire 0.2), so this is the largest legal name of this shape. A port that measures scalars, UTF-16 units or graphemes accepts it too, so this case alone proves nothing about the unit; its sibling below does.",
            type: "connect_request",
            input: #"{"agreement_public_key":"\#(nonAsciiProbeAgreementKeyB64)","display_name":"\#(nameAtByteCap)",\#(nonAsciiProbePQFields)"sent_at":"2026-08-02T12:34:56Z","session_id":"\#(Fx.sessionId)","signing_did":"\#(alice.did)"}"#
        )
        reject(
            "reject_display_name_257_utf8_bytes",
            "display_name is 85 × '€' + 'é': 257 UTF-8 bytes, still only 86 Unicode scalars — far under the 0.6 cap of 256 scalars, which accepted it. A receiver MUST refuse a name over 256 UTF-8 bytes as invalid_display_name (PROTOCOL.md §8.2). NOT advisory: this is the reason string every port reports for the byte cap. A sender never sends such a name: it truncates at a grapheme boundary first.",
            type: "connect_request",
            input: #"{"agreement_public_key":"\#(nonAsciiProbeAgreementKeyB64)","display_name":"\#(nameOverByteCap)",\#(nonAsciiProbePQFields)"sent_at":"2026-08-02T12:34:56Z","session_id":"\#(Fx.sessionId)","signing_did":"\#(alice.did)"}"#
        )
        reject(
            "reject_connect_request_session_id_zero_width_space_only",
            "session_id is three U+200B ZERO WIDTH SPACEs. PROTOCOL.md §8.2's row says non-empty after trimming with the 26-scalar trim set, and names str.strip() / strings.TrimSpace / String.prototype.trim() as the wrong sets — every one of which leaves U+200B in place and accepts this. THE POINT OF THIS CASE IS THAT THE §9.8 TRIM AND THE §8.2 TRIM ARE ONE SET. The ask/tell cases below already discriminate the set for thread text; this one pins it for the connect fields. session_id is the field chosen to carry a NON-advisory reason because every implementation names it identically (invalid_session_id); its two siblings below cannot.",
            type: "connect_request",
            input: #"{"agreement_public_key":"\#(nonAsciiProbeAgreementKeyB64)","display_name":"Оля",\#(nonAsciiProbePQFields)"sent_at":"2026-08-02T12:34:56Z","session_id":"​​​","signing_did":"\#(alice.did)"}"#
        )
        reject(
            "reject_connect_request_display_name_zero_width_space_only",
            "display_name is three U+200B ZERO WIDTH SPACEs — the same §8.2 rule as the session_id case above, on the field a human actually reads. A name that renders as nothing must not be presentable as the peer's identity on a consent screen. THE REASON STRING IS ADVISORY AND THE VERDICT IS NOT: the reference and Python say invalid_display_name, Go folds display_name into its general invalid_text, TypeScript into malformed_payload. That split is unrelated to the trim, and pinning one spelling here would fail correct ports for a reason that has nothing to do with what this case tests.",
            type: "connect_request",
            input: #"{"agreement_public_key":"\#(nonAsciiProbeAgreementKeyB64)","display_name":"​​​",\#(nonAsciiProbePQFields)"sent_at":"2026-08-02T12:34:56Z","session_id":"\#(Fx.sessionId)","signing_did":"\#(alice.did)"}"#,
            reasonAdvisory: true
        )
        reject(
            "reject_proposal_title_zero_width_space_only",
            "Proposal.title is three U+200B ZERO WIDTH SPACEs. MESSAGES.md §10.2's row for title says non-empty after trimming, the SAME 26-scalar set §9.8 enumerates, and points at PROTOCOL.md §8.2 for it — three sections, one set. Note what this case does NOT touch: proposal_id, in the same body, is specified non-empty with NO trim at all (§9.2, §10.2), so an id of one U+200B is CONTENT and must be accepted; a port that 'helpfully' routes proposal_id through the same helper as title becomes stricter than the reference in a place the spec never asked for a trim. Reason advisory for the same reason as display_name above: the reference and Go say invalid_text, Python invalid_title, TypeScript malformed_payload, and no vector had ever pinned one.",
            type: "protocol_message",
            input: #"{"body":{"proposal_id":"p-1","slots":[{"end":"2026-08-02T13:34:56Z","start":"2026-08-02T12:34:56Z"}],"title":"​​​"},"body_type":"proposal","header":{"context_id":"ctx-vector-0001","message_id":"m-1","protocol_version":"0.2","sent_at":"2026-08-02T12:34:56Z"},"intent":"meet.invite.v1"}"#,
            reasonAdvisory: true
        )

        // --- SECURITY.md §15.4: the twelve Bidi_Control=Yes scalars ----
        //
        // The rule is a MUST, applied at every peer-supplied field.
        //
        // THE REASON STRINGS ARE SHARED. A bidi rejection reports what the
        // ASCII-control rejection for that field reports
        // — invalid_display_name, invalid_text, thread_text_control_character,
        // invalid_session_id, invalid_pair_id. §9.8 pins the reason as a
        // port-observable CLASS of rejection ("there is an invisible character
        // in this text, remove it"), and a caller acts on both the same way.
        //
        // WHAT THESE CASES DO NOT SAY. They do not widen to Zl/Zp or to
        // the whole Cf category — accept_title_line_separator_not_escaped
        // (below) and the two accept cases at the end of this block are
        // what hold that line. A port that "helpfully" rejects all format
        // characters fails those three and is WRONG, not stricter.
        reject(
            "reject_connect_request_display_name_right_to_left_override",
            "display_name carries U+202E RIGHT-TO-LEFT OVERRIDE between two ordinary words. THIS IS THE CASE §15.4 WAS WRITTEN ABOUT: display_name is the one peer-supplied string this protocol asks an application to interpolate into the application's OWN sentence — \"«name» wants to connect with you.\" — on the screen whose entire job is to state what a human is authorising, and an RLO reorders that sentence before the human reads it. The reason string stays ADVISORY for the same reason reject_connect_request_display_name_zero_width_space_only's does, and that split is unrelated to this case: the reference and Python say invalid_display_name, Go folds display_name into invalid_text, TypeScript into malformed_payload. The VERDICT is not advisory.",
            type: "connect_request",
            input: #"{"agreement_public_key":"\#(nonAsciiProbeAgreementKeyB64)","display_name":"Alex\#u{202E}gpj.exe",\#(nonAsciiProbePQFields)"sent_at":"2026-08-02T12:34:56Z","session_id":"\#(Fx.sessionId)","signing_did":"\#(alice.did)"}"#,
            reasonAdvisory: true
        )
        reject(
            "reject_connect_request_display_name_directional_isolate",
            "display_name carries U+2066 LEFT-TO-RIGHT ISOLATE and U+2069 POP DIRECTIONAL ISOLATE. The isolates are the half of the set an implementation is most likely to miss: an override is the famous one and the isolates were added in Unicode 6.3, so a port that hand-picks \"the RLO/LRO characters\" from memory passes the case above and fails this one. All twelve are Bidi_Control=Yes; the property is what a port reproduces, not a remembered list.",
            type: "connect_request",
            input: #"{"agreement_public_key":"\#(nonAsciiProbeAgreementKeyB64)","display_name":"Alex\#u{2066} Smith\#u{2069}",\#(nonAsciiProbePQFields)"sent_at":"2026-08-02T12:34:56Z","session_id":"\#(Fx.sessionId)","signing_did":"\#(alice.did)"}"#,
            reasonAdvisory: true
        )
        reject(
            "reject_connect_request_session_id_right_to_left_override",
            "THE IDENTIFIER CASE. session_id is not rendered to anyone, so §15.4's reordering attack does not reach it — the rule applies because a bidi control in an opaque handle has no legitimate reading at all, and a rule enforced at eight of nine sites is the rule that gets forgotten at the ninth. session_id is the field chosen to carry this because every implementation names its reason identically (invalid_session_id), so the case can be NON-advisory; its display_name and title siblings above cannot. Note this is the case ports/go fails hardest: its display_name and session_id both go through validateIdentifier, which has no bidi check, while its title/location/note go through validateDisplayText, which does.",
            type: "connect_request",
            input: #"{"agreement_public_key":"\#(nonAsciiProbeAgreementKeyB64)","display_name":"Оля",\#(nonAsciiProbePQFields)"sent_at":"2026-08-02T12:34:56Z","session_id":"6f1d5b2c\#u{202E}0a34-4f7e-9c11-8b2d3e4f5a60","signing_did":"\#(alice.did)"}"#
        )
        try accept(
            "accept_display_name_zero_width_joiner_emoji_sequence",
            "THE LINE THE §15.4 CASES MUST NOT CROSS, half one. display_name is \"👩‍👩‍👧\" — two U+200D ZERO WIDTH JOINERs holding three astral scalars together. U+200D is Unicode general category Cf, exactly like the twelve bidi controls, and §15.4's ORIGINAL SHOULD said \"reject Cf\". Rejecting Cf wholesale refuses every multi-person and skin-tone-modified emoji in a display name for no security value, so the normative rule is Bidi_Control=Yes and NOT Cf. A port that reads the old SHOULD literally passes every reject case in this block and fails here — over-rejection, which drops a legitimate name rather than admitting a hostile one, and is the more dangerous direction.",
            type: "connect_request",
            input: #"{"agreement_public_key":"\#(nonAsciiProbeAgreementKeyB64)","display_name":"👩\#u{200D}👩\#u{200D}👧",\#(nonAsciiProbePQFields)"sent_at":"2026-08-02T12:34:56Z","session_id":"\#(Fx.sessionId)","signing_did":"\#(alice.did)"}"#
        )
        try accept(
            "accept_display_name_zero_width_non_joiner_persian",
            "THE LINE THE §15.4 CASES MUST NOT CROSS, half two. display_name is \"بی‌نظیر\" — ordinary Persian containing U+200C ZERO WIDTH NON-JOINER, which is how Persian, Arabic and several Indic scripts spell a word boundary that must not ligate. U+200C is Cf and is NOT Bidi_Control. Rejecting it refuses correctly-spelled names in the scripts most exposed to the bidi attack in the first place, which is the opposite of what §15.4 is for. Note also that this string is right-to-left WITHOUT carrying a single bidi control: the rule rejects the explicit reordering PRIMITIVES, never RTL text itself.",
            type: "connect_request",
            input: #"{"agreement_public_key":"\#(nonAsciiProbeAgreementKeyB64)","display_name":"بی\#u{200C}نظیر",\#(nonAsciiProbePQFields)"sent_at":"2026-08-02T12:34:56Z","session_id":"\#(Fx.sessionId)","signing_did":"\#(alice.did)"}"#
        )
        reject(
            "reject_proposal_title_right_to_left_override",
            "Proposal.title carries U+202E between two ordinary words. §15.4 names title alongside display_name: a Proposal arrives from a not-yet-fully-trusted counterpart and its title is rendered to a human deciding whether to accept a meeting. Reason advisory for the same pre-existing three-way split as reject_proposal_title_zero_width_space_only — the reference and Go say invalid_text, Python invalid_title, TypeScript malformed_payload. NOTE THE ORDERING THIS CASE DOES NOT DISTURB: ProposalFieldValidation checks emptiness FIRST and the character scan second, the reverse of ask/tell's, and that stays true — none of the twelve is in §9.8's 26-scalar trim set, so no input moved from one reason to the other.",
            type: "protocol_message",
            input: #"{"body":{"proposal_id":"p-1","slots":[{"end":"2026-08-02T13:34:56Z","start":"2026-08-02T12:34:56Z"}],"title":"Coffee\#u{202E}chat"},"body_type":"proposal","header":{"context_id":"ctx-vector-0001","message_id":"m-1","protocol_version":"0.2","sent_at":"2026-08-02T12:34:56Z"},"intent":"meet.invite.v1"}"#,
            reasonAdvisory: true
        )
        reject(
            "reject_proposal_title_directional_isolate",
            "Proposal.title carries U+2067 RIGHT-TO-LEFT ISOLATE and U+2069 POP DIRECTIONAL ISOLATE — the isolate half of the set, on the field ports/go already screens (validateDisplayText). A Go port passes this one and fails its display_name and session_id siblings above; that asymmetry inside a single port is why the set is stated as a Unicode property rather than as a list of fields to remember.",
            type: "protocol_message",
            input: #"{"body":{"proposal_id":"p-1","slots":[{"end":"2026-08-02T13:34:56Z","start":"2026-08-02T12:34:56Z"}],"title":"Coffee\#u{2067}chat\#u{2069}"},"body_type":"proposal","header":{"context_id":"ctx-vector-0001","message_id":"m-1","protocol_version":"0.2","sent_at":"2026-08-02T12:34:56Z"},"intent":"meet.invite.v1"}"#,
            reasonAdvisory: true
        )
        try accept(
            "accept_title_line_separator_not_escaped",
            "Proposal.title contains U+2028 LINE SEPARATOR in the MIDDLE of the text (never at an edge, so field-trimming does not remove it — U+2028 is itself Unicode White_Space, so a trailing/leading one would vanish before this case could exercise anything). This is a DIFFERENT trap from the Cyrillic/emoji cases above: U+2028 is a character several real JSON writers special-case even when they otherwise leave non-ASCII bare. Go's `encoding/json` unconditionally rewrites U+2028 and U+2029 to \\u2028/\\u2029 on every Marshal call (a JS/`<script>`-embedding safety measure with no equivalent opt-out for this specific pair), while the reference encoder and JavaScript's own JSON.stringify do not. The canonical output here MUST carry the raw 3-byte UTF-8 sequence (0xE2 0x80 0xA8), not an escape — a Go port that otherwise correctly avoids ensure_ascii-style escaping can still fail only this one case.",
            type: "protocol_message",
            input: #"{"body":{"proposal_id":"p-1","slots":[{"end":"2026-08-02T13:34:56Z","start":"2026-08-02T12:34:56Z"}],"title":"Meet Us"},"body_type":"proposal","header":{"context_id":"ctx-vector-0001","message_id":"m-1","protocol_version":"0.2","sent_at":"2026-08-02T12:34:56Z"},"intent":"meet.invite.v1"}"#
        )

        // --- round: rule 10's fractional-zero integer tokens -----------
        //
        // `round` is this whole protocol's ONLY canonical-format integer
        // field, and the one PROTOCOL.md §6.1 rule 10 is about: "A conformant
        // reader MUST accept any standard JSON number token whose value
        // is exactly that integer, including a token that carries a
        // decimal point or an exponent, provided the fractional part is
        // exactly zero (1.0, 1e0 and 1E0 all denote the integer 1 and
        // MUST be accepted)". A `counter` body carries `round` and
        // requires it, unlike `proposal` — see the `body_type`-vs-`round`
        // checks in the various ports' decoders — so these cases use
        // `body_type: counter` throughout.
        func counterRoundMessageJSON(round: String) -> String {
            #"{"body":{"proposal_id":"p-1","round":\#(round),"slots":[{"end":"2026-08-02T13:34:56Z","start":"2026-08-02T12:34:56Z"}],"title":"Coffee"},"body_type":"counter","header":{"context_id":"ctx-vector-0001","message_id":"m-1","protocol_version":"0.2","sent_at":"2026-08-02T12:34:56Z"},"intent":"meet.invite.v1"}"#
        }
        try accept(
            "accept_round_decimal_point_zero_fraction",
            "round is written as 1.0 — a JSON number token with a decimal point whose fractional part is exactly zero. Rule 10 requires this decode to the same integer as a bare 1, and canonical_json_utf8 below (computed by the real encoder, like every other case in this file) proves it: re-encoding produces \"round\":1, not \"round\":1.0. A reader that requires round to be `Int`-shaped syntax on the wire (rejecting anything with a `.`) fails this case even though it never emits that form itself.",
            type: "protocol_message",
            input: counterRoundMessageJSON(round: "1.0")
        )
        try accept(
            "accept_round_lowercase_exponent_zero",
            "round is written as 1e0 — an exponent form, still exactly the integer 1. Same rule 10 requirement as the decimal-point case above, different JSON number production (digit-frac?-exp rather than digit-frac).",
            type: "protocol_message",
            input: counterRoundMessageJSON(round: "1e0")
        )
        try accept(
            "accept_round_uppercase_exponent_zero",
            "round is written as 1E0 — same as accept_round_lowercase_exponent_zero but with the uppercase E variant JSON itself permits. A reader that special-cased only lowercase e (e.g. a hand-rolled check for the literal substring \"e0\") fails only this case.",
            type: "protocol_message",
            input: counterRoundMessageJSON(round: "1E0")
        )
        reject(
            "reject_round_nonzero_fractional_part",
            "round is written as 1.5 — a JSON number with a decimal point, same production as the accepted 1.0 above, but a NONZERO fractional part. Rule 10 draws the line here exactly: \"MUST reject a token with a nonzero fractional part\". Verified against the reference decoder (PROTOCOL.md §6.1 rule 10's own honesty note): this is rejected as invalid JSON for the target integer type, not merely as an out-of-range value, hence malformed_payload rather than invalid_round — the same reason a syntactically-broken body gets, because to this decoder that is exactly what a fractional round IS.",
            type: "protocol_message",
            input: counterRoundMessageJSON(round: "1.5")
        )
        reject(
            "reject_round_overflows_integer_width",
            "round is a 40-digit integer literal — syntactically a perfectly valid JSON number, but far past the range any of this protocol's integer fields can represent. Rule 10: \"MUST reject ... one that overflows the field's integer width.\" (The other two forms rule 10 names in the same clause — a leading '+' and a leading zero on a multi-digit value — are not exercised as their own cases here: both are JSON syntax RFC 8259 itself forbids, so a token spelled either way fails to parse as JSON at all rather than reaching round-specific handling, and every port's decoder already refuses those before any field-level code runs.)",
            type: "protocol_message",
            input: counterRoundMessageJSON(round: String(repeating: "9", count: 40))
        )
        reject(
            "reject_round_fractional_zero_out_of_range",
            "round is written as 3.0 — a fractional-zero token, so rule 10 requires it to decode to the integer 3 exactly like 1.0 decodes to 1 above. It is THEN rejected, but for a completely different reason: 3 is not a valid round number (MESSAGES.md's two-rounds rule, round ∈ {1, 2}), so the correct reason is invalid_round, not malformed_payload — proving a fractional-zero token is treated as a genuine integer all the way through to business validation, not merely tolerated at the parse step and flagged some other way.",
            type: "protocol_message",
            input: counterRoundMessageJSON(round: "3.0")
        )

        // --- unpair_notice: the one body with TWO identity claims ------
        //
        // `unpair_notice` is the seventh `body_type` and the only body that
        // carries a discriminator of its own (`kind`) alongside the
        // envelope-level one. Two self-declared identities in one document can
        // disagree, and a port that routes on `body_type` and never looks at
        // `kind` accepts the disagreement silently — which is precisely what
        // `UnpairNotice.init(from:)` refuses at decode.
        let unpairPairId = PairID.derive(alice.did, bob.did)
        let unpairMessage = DaywardProtocolMessage(
            header: DaywardMessageHeader(
                protocolVersion: DaywardProtocolMessage.protocolVersion, contextId: Fx.contextId, messageId: "m-unpair-1",
                causationId: nil, sentAt: Fx.sentAt
            ),
            // `pair.unpair.v1`, not `meet.invite.v1` — a notice belongs to
            // no negotiation. A port whose intent vocabulary still holds
            // one value fails this case on the intent, before it ever
            // reaches the body; that is the intended, loud forward-compat
            // failure and not a defect in this vector.
            intent: .pairUnpair,
            body: .unpairNotice(
                try UnpairNotice(pairId: unpairPairId, sentAt: Fx.sentAt, reason: .userUnpaired)
            )
        )
        let unpairMessageJSON = String(
            decoding: try DaywardWireCoding.encoder().encode(unpairMessage), as: UTF8.self
        )
        // Nested shuffle, same posture as `shuffledMessageJSON` above: the
        // body's four members arrive in reverse-canonical order, and `sent_at`
        // arrives as a +02:00 offset rather than Z. The offset is the point of
        // putting it HERE rather than in the header: a port that normalises the
        // header's timestamp but not the body's — fails this case while passing
        // every header case above it.
        let shuffledUnpairJSON = """
        {"body":{"sent_at":"2026-08-02T14:34:56+02:00","reason":"user_unpaired","pair_id":"\(unpairPairId)","kind":"rdv-unpair-v1"},"body_type":"unpair_notice","header":{"context_id":"ctx-vector-0001","message_id":"m-unpair-1","protocol_version":"0.2","sent_at":"2026-08-02T12:34:56Z"},"intent":"pair.unpair.v1"}
        """
        try #require(
            shuffledUnpairJSON != unpairMessageJSON,
            "unpair fixture: the hand-shuffled input must differ from the canonical form, or the nested-sort case tests nothing"
        )
        try #require(
            Self.recanonicalize(type: "protocol_message", json: Data(shuffledUnpairJSON.utf8)) == unpairMessageJSON,
            "unpair fixture: the hand-shuffled input must decode to the same canonical bytes the real encoder produces"
        )
        try accept(
            "accept_protocol_message_unpair_notice",
            "The pair-lifecycle body: one device telling its peer a human unpaired locally. Three things are pinned here at once. (1) body_type is \"unpair_notice\" and intent is \"pair.unpair.v1\" — a NEW intent, because a notice answers nothing and belongs to no negotiation thread; a port whose intent vocabulary holds only meet.invite.v1 fails on the intent, which DaywardProtocolMessage decodes BEFORE body_type. (2) The body's own \"kind\":\"rdv-unpair-v1\" is a member, not an inference: it round-trips verbatim, so a port that treats it as computed and drops it from the output produces different bytes and therefore a different signature. (3) The INPUT IS SHUFFLED INSIDE the body and its sent_at arrives as +02:00 — this key is an ISO-8601 string like every other timestamp in the canonical format, never the bare Unix integer this body carried for one day, and it normalises to Z exactly like the header's does.",
            type: "protocol_message",
            input: shuffledUnpairJSON
        )
        reject(
            "reject_unpair_notice_kind_disagrees_with_body_type",
            "The document says \"unpair_notice\" at the envelope level and \"rdv-unpair-v2\" inside the body. Everything else is byte-identical to the accepted case: valid JSON, every required member present and correctly typed, a real pair_id, a real ISO-8601 sent_at, a known reason. ONLY the two identity claims disagree. This is the single case unique to this body type — no other body_type has a second tag to contradict — and it must be refused at DECODE, not deferred to a later semantic check: the router dispatches on body_type alone and has no pair context, so a port that defers has already handed the value to consumers that believe body_type. The reason string unpair_kind_mismatch is new; unknown_body_type would be wrong (unpair_notice IS known) and malformed_payload would be wrong (nothing here is malformed).",
            type: "protocol_message",
            input: unpairMessageJSON.replacingOccurrences(
                of: #""kind":"rdv-unpair-v1""#, with: #""kind":"rdv-unpair-v2""#
            )
        )

        // --- thread.message.v1: ask and tell --------------------------
        //
        // The two halves of one free-form exchange, and the FIRST intent
        // in this registry a port cannot infer from a body_type alone:
        // `ask` and `tell` are TWO body types under ONE intent
        // (`thread.message.v1`), the same shape `meet.invite.v1` already
        // has with four. A port that assumes one-body-per-intent — which
        // `pair.unpair.v1` directly above suggests, being the
        // only other non-negotiation intent and carrying exactly one body
        // — wires the second body to a second intent and fails both
        // accept cases below.
        //
        // Note what these bodies do NOT carry, because it is the
        // deliberate opposite of `unpair_notice` above: no `kind`, no
        // `ask_id`, no `thread_id`. The thread is `header.context_id`,
        // the message is `header.message_id`, and a `tell` answers an
        // `ask` by naming that id in `header.causation_id` — which makes
        // the tell case below this file's only `protocol_message` case
        // carrying a `causation_id` at all.
        let askMessage = DaywardProtocolMessage(
            header: DaywardMessageHeader(
                protocolVersion: DaywardProtocolMessage.protocolVersion, contextId: Fx.contextId, messageId: "m-ask-1",
                causationId: nil, sentAt: Fx.sentAt
            ),
            intent: .threadMessage,
            body: .ask(try Ask(text: "Still on for 7?", expiresAt: Fx.sentAt.addingTimeInterval(3600)))
        )
        let askMessageJSON = String(
            decoding: try DaywardWireCoding.encoder().encode(askMessage), as: UTF8.self
        )
        // Nested shuffle plus a hostile spelling of the timestamp, the
        // same posture as the two shuffled cases above: `text` arrives
        // before `expires_at` (canonical order is the reverse), and
        // `expires_at` arrives as a +02:00 offset WITH fractional
        // seconds — so this one case exercises the nested sort, the
        // offset normalisation and the whole-second floor on a BODY
        // field at once. A port that floors the header's timestamp but
        // not the body's fails here while passing every `message_header`
        // case above it.
        let shuffledAskJSON =
            #"{"body":{"text":"Still on for 7?","expires_at":"2026-08-02T15:34:56.500+02:00"},"body_type":"ask","header":{"context_id":"ctx-vector-0001","message_id":"m-ask-1","protocol_version":"0.2","sent_at":"2026-08-02T12:34:56Z"},"intent":"thread.message.v1"}"#
        try #require(
            shuffledAskJSON != askMessageJSON,
            "ask fixture: the hand-shuffled input must differ from the canonical form, or the nested-sort case tests nothing"
        )
        try #require(
            Self.recanonicalize(type: "protocol_message", json: Data(shuffledAskJSON.utf8)) == askMessageJSON,
            "ask fixture: the hand-shuffled input must decode to the same canonical bytes the real encoder produces"
        )
        try accept(
            "accept_protocol_message_ask",
            "The question half of thread.message.v1. Four things at once. (1) body_type is \"ask\" and intent is \"thread.message.v1\" — an intent carrying TWO body types, so a port that keys one body per intent cannot pass both this case and accept_protocol_message_tell below. (2) The body carries NO discriminator of its own — no kind, no id, no thread_id — unlike unpair_notice directly above it in this file; body_type is the only thing that says what it is. (3) expires_at is an OPTIONAL ISO-8601 string, present here, and it is FLOORED to the whole second on the DECODE path: the input spells it with a +02:00 offset AND a .500 fraction, and the canonical output is the same instant as a whole-second Z. (4) The body's two members arrive in reverse-canonical order (text before expires_at), so a port that sorts only the outermost object fails here.",
            type: "protocol_message",
            input: shuffledAskJSON
        )
        try accept(
            "accept_protocol_message_ask_without_expires_at",
            "The same ask with no expiry. expires_at is OMITTED ENTIRELY from both the input and the canonical output — never written as null. This is the rule header.causation_id already lives under (accept_header_without_causation), applied to a BODY field; a port that emits \"expires_at\":null produces different bytes and therefore a different signature.",
            type: "protocol_message",
            input: #"{"body":{"text":"Still on for 7?"},"body_type":"ask","header":{"context_id":"ctx-vector-0001","message_id":"m-ask-1","protocol_version":"0.2","sent_at":"2026-08-02T12:34:56Z"},"intent":"thread.message.v1"}"#
        )
        try accept(
            "accept_protocol_message_ask_with_explicit_null_expires_at",
            "An explicit null expires_at on the way IN is accepted and collapses to OMISSION on the way OUT — lenient read, strict write, the same asymmetry accept_header_with_explicit_null_causation pins for the header. Compare this case's canonical_json_utf8 with accept_protocol_message_ask_without_expires_at's: they are byte-identical, which is the whole point. A port that rejects the null, or that echoes it back, diverges.",
            type: "protocol_message",
            input: #"{"body":{"expires_at":null,"text":"Still on for 7?"},"body_type":"ask","header":{"context_id":"ctx-vector-0001","message_id":"m-ask-1","protocol_version":"0.2","sent_at":"2026-08-02T12:34:56Z"},"intent":"thread.message.v1"}"#
        )
        let tellMessage = DaywardProtocolMessage(
            header: DaywardMessageHeader(
                protocolVersion: DaywardProtocolMessage.protocolVersion, contextId: Fx.contextId, messageId: "m-tell-1",
                // THE ANSWERING CONTRACT, in the one place it is stated:
                // a tell that answers an ask names that ask's message_id
                // HERE. Nothing in the BODY says so, deliberately.
                causationId: "m-ask-1", sentAt: Fx.sentAt
            ),
            intent: .threadMessage,
            body: .tell(try Tell(text: "Yes, table for two at seven."))
        )
        let tellMessageJSON = String(
            decoding: try DaywardWireCoding.encoder().encode(tellMessage), as: UTF8.self
        )
        try #require(
            tellMessageJSON.contains(#""causation_id":"m-ask-1""#),
            "tell fixture: the accepted tell must actually carry the causation_id that binds it to the ask, or the answering contract is unpinned"
        )
        try accept(
            "accept_protocol_message_tell",
            "The answer half, riding THE SAME intent as accept_protocol_message_ask above — thread.message.v1 carries both, and that is the property this pair of cases exists to pin. The tell answers the ask through header.causation_id (\"m-ask-1\", the ask's message_id) and shares its context_id; the body itself says nothing about what it answers, and is byte-identical whether it answers anything or not. This is also the only protocol_message case in this file whose header carries a causation_id, so it is where a port discovers that the header's optional-PRESENT spelling has to be right and not only its optional-absent one.",
            type: "protocol_message",
            input: tellMessageJSON
        )
        reject(
            "reject_ask_empty_text",
            "text is present, correctly typed, and empty. A port that reads \"required\" as \"the key is there\" accepts this. The reason is thread_text_empty, not malformed_payload: nothing about the document is malformed, the value is simply not a question. Note the reason string is SHARED with tell — which body was refused is already stated by body_type, so a port needs four strings across these two bodies, not eight.",
            type: "protocol_message",
            input: #"{"body":{"text":""},"body_type":"ask","header":{"context_id":"ctx-vector-0001","message_id":"m-ask-1","protocol_version":"0.2","sent_at":"2026-08-02T12:34:56Z"},"intent":"thread.message.v1"}"#
        )
        reject(
            "reject_ask_whitespace_only_text",
            "text is three U+0020 SPACEs — non-empty as a JSON string, empty as a question. Reports thread_text_empty exactly like the empty-string case above. A port that checks only a nonzero length accepts it. THIS CASE ALONE PROVES ALMOST NOTHING ABOUT THE TRIM: U+0020 is the one scalar every language's built-in trim agrees on, so a port passes it with Go's strings.TrimSpace, Python's str.strip() or JavaScript's String.prototype.trim() — all three of which are the WRONG SET. The four cases immediately below are the ones that discriminate; see MESSAGES.md §9.8 for the 26-scalar list.",
            type: "protocol_message",
            input: #"{"body":{"text":"   "},"body_type":"ask","header":{"context_id":"ctx-vector-0001","message_id":"m-ask-1","protocol_version":"0.2","sent_at":"2026-08-02T12:34:56Z"},"intent":"thread.message.v1"}"#
        )

        // --- the trim set, pinned scalar by scalar ---------------------
        //
        // The built-in trims of common languages are DIFFERENT sets, and
        // none of them is the set §9.8 pins. The reference
        // trims exactly 26 scalars: Unicode's White_Space=Yes (25) PLUS
        // U+200B, which was removed from White_Space in Unicode 4.0.1
        // and which CharacterSet.whitespacesAndNewlines trims anyway.
        //
        // reject_ask_whitespace_only_text above cannot catch any of
        // this: U+0020 is the one scalar all those trims agree
        // on. These four are the discriminating cases, one per way the
        // built-in trims diverge.
        reject(
            "reject_ask_zero_width_space_only_text",
            "text is three U+200B ZERO WIDTH SPACEs, written as \\u200b JSON escapes so the case stays readable. The reference TRIMS U+200B, so this is thread_text_empty — a message a human would see as blank must not be postable. A language's built-in trim fails this case: Go's strings.TrimSpace, Python's str.strip() and JavaScript's String.prototype.trim() all leave U+200B in place, so a port that uses one sees a three-character question and ACCEPTS it. U+200B is deliberately NOT Unicode White_Space=Yes (removed in 4.0.1), so a port that implements the trim by consulting the White_Space property, rather than by copying the 26-scalar list in MESSAGES.md §9.8, fails here too and looks correct while doing it.",
            type: "protocol_message",
            input: "{\"body\":{\"text\":\"\\u200b\\u200b\\u200b\"},\"body_type\":\"ask\",\"header\":{\"context_id\":\"ctx-vector-0001\",\"message_id\":\"m-ask-1\",\"protocol_version\":\"0.2\",\"sent_at\":\"2026-08-02T12:34:56Z\"},\"intent\":\"thread.message.v1\"}"
        )
        reject(
            "reject_ask_next_line_only_text",
            "text is a single U+0085 NEXT LINE. Two things at once. (1) U+0085 is NOT an ASCII control character — it is above U+007F — so check 1 does not touch it and it reaches check 2, which TRIMS it: the answer is thread_text_empty, not thread_text_control_character. A port that implements check 1 as \"code point < 0x20 or == 0x7F\" agrees; one that implements it as \"any C0 or C1 control\" wrongly reports the control-character reason. (2) JavaScript's String.prototype.trim() does not trim U+0085, so a TypeScript port ACCEPTS this one-character question. Go and Python both trim it and agree with the reference here.",
            type: "protocol_message",
            input: "{\"body\":{\"text\":\"\\u0085\"},\"body_type\":\"ask\",\"header\":{\"context_id\":\"ctx-vector-0001\",\"message_id\":\"m-ask-1\",\"protocol_version\":\"0.2\",\"sent_at\":\"2026-08-02T12:34:56Z\"},\"intent\":\"thread.message.v1\"}"
        )
        try accept(
            "accept_ask_zero_width_no_break_space_is_content",
            "text is a single U+FEFF ZERO WIDTH NO-BREAK SPACE (the scalar that is a BOM only at the start of a FILE; here it is an ordinary character inside a JSON string). ACCEPTED — U+FEFF is NOT in the 26-scalar trim set, so this is content, not emptiness, and it round-trips verbatim as RAW UTF-8 in the canonical form (§6.1 rule 14), never as an escape. THIS CASE PINS THE DIRECTION OF THE WHOLE TRIM DECISION and it is the one that fails a TypeScript port: String.prototype.trim() DOES strip U+FEFF, so a port built on it reports thread_text_empty and REFUSES a message the reference accepts — the dangerous direction, because it silently drops peer traffic rather than merely admitting junk. The set is a pinned finite list for interop, NOT an attempt to enumerate everything that renders blank; U+FEFF, U+2060, U+200C/U+200D, U+180E and U+2800 are all content by the same rule.",
            type: "protocol_message",
            input: "{\"body\":{\"text\":\"\\ufeff\"},\"body_type\":\"ask\",\"header\":{\"context_id\":\"ctx-vector-0001\",\"message_id\":\"m-ask-1\",\"protocol_version\":\"0.2\",\"sent_at\":\"2026-08-02T12:34:56Z\"},\"intent\":\"thread.message.v1\"}"
        )
        try accept(
            "accept_ask_trim_is_validation_only_untrimmed_text_is_signed",
            "text is \\u200b + \"hi\" + \\u200b: the trim set appears at BOTH ends and the value is still non-empty once stripped, so it is ACCEPTED — and the canonical form carries BOTH U+200Bs, raw. The trim is a VALIDATION-ONLY step: the wire carries, and the signature covers, the ORIGINAL UNTRIMMED string. This case exists because the obvious wrong fix for reject_ask_zero_width_space_only_text above is to normalise text to its trimmed form; a port that does that produces different canonical bytes here, and therefore a different signature, for the identical logical input. The scalar cap in check 3 is likewise measured on the untrimmed value.",
            type: "protocol_message",
            input: "{\"body\":{\"text\":\"\\u200bhi\\u200b\"},\"body_type\":\"ask\",\"header\":{\"context_id\":\"ctx-vector-0001\",\"message_id\":\"m-ask-1\",\"protocol_version\":\"0.2\",\"sent_at\":\"2026-08-02T12:34:56Z\"},\"intent\":\"thread.message.v1\"}"
        )
        reject(
            "reject_tell_zero_width_space_only_text",
            "The tell half of reject_ask_zero_width_space_only_text — same three U+200B ZERO WIDTH SPACEs, same thread_text_empty, on the body with the OTHER cap. The trim set is a property of the shared text check, not of either body, so both body types get a case rather than one standing in for the other: a port that fixed ask.text by patching one call site and left tell.text on its language's built-in trim passes exactly one of this pair. (Its header carries the causation_id that binds it to the ask, like every other tell in this file.)",
            type: "protocol_message",
            input: "{\"body\":{\"text\":\"\\u200b\\u200b\\u200b\"},\"body_type\":\"tell\",\"header\":{\"causation_id\":\"m-ask-1\",\"context_id\":\"ctx-vector-0001\",\"message_id\":\"m-tell-1\",\"protocol_version\":\"0.2\",\"sent_at\":\"2026-08-02T12:34:56Z\"},\"intent\":\"thread.message.v1\"}"
        )
        reject(
            "reject_ask_control_character_in_text",
            "text carries a \\u0007 (BEL) between two ordinary words, so trimming cannot remove it. Refused with thread_text_control_character — a DISTINCT reason from thread_text_empty, and the distinction is load-bearing: the reference runs the control-character scan BEFORE the emptiness check precisely so that a tab-and-newline-only value gets one answer rather than two defensible ones. A port that orders those two checks the other way round (as this package's own older ProposalFieldValidation does, for fields whose reasons no vector pins) reports thread_text_empty for a tab-only text and diverges there.",
            type: "protocol_message",
            input: "{\"body\":{\"text\":\"before\\u0007after\"},\"body_type\":\"ask\",\"header\":{\"context_id\":\"ctx-vector-0001\",\"message_id\":\"m-ask-1\",\"protocol_version\":\"0.2\",\"sent_at\":\"2026-08-02T12:34:56Z\"},\"intent\":\"thread.message.v1\"}"
        )
        reject(
            "reject_ask_right_to_left_override_in_text",
            "text carries U+202E RIGHT-TO-LEFT OVERRIDE between two ordinary words, written as a \\u202e JSON escape so the case stays readable. SECURITY.md §15.4, applied to thread text: an ask and a tell are the counterpart's own words, rendered to a human as prose. THE REASON IS thread_text_control_character, THE SAME STRING THE BEL CASE ABOVE GETS, AND THAT IS A DECISION RATHER THAN AN ACCIDENT — §9.8 pins the reason as a port-observable CLASS of rejection (\"there is an invisible character in this text, remove it\"), and only the membership of that class changed. A new reason string would force every port's reason table to change and would tell a caller nothing it could act on differently. It also keeps §9.8's one-input-one-answer guarantee trivially intact, because the bidi scan joins check 1 rather than becoming a fourth check with its own ordering question.",
            type: "protocol_message",
            input: "{\"body\":{\"text\":\"before\\u202eafter\"},\"body_type\":\"ask\",\"header\":{\"context_id\":\"ctx-vector-0001\",\"message_id\":\"m-ask-1\",\"protocol_version\":\"0.2\",\"sent_at\":\"2026-08-02T12:34:56Z\"},\"intent\":\"thread.message.v1\"}"
        )
        reject(
            "reject_ask_directional_isolate_only_text",
            "text is a single U+2069 POP DIRECTIONAL ISOLATE and nothing else. TWO THINGS AT ONCE, and the second is the ordering. (1) It is one of the twelve, so it is refused. (2) None of the twelve is in §9.8's 26-scalar trim set, so this value does NOT trim to empty — and because the bidi scan joined CHECK 1, which runs before the emptiness check, the answer is thread_text_control_character and not thread_text_empty. A port that bolted the bidi rule on as a fourth check AFTER emptiness gets the same verdict here but the wrong reason, and this is the case that catches it. Contrast reject_ask_next_line_only_text above, where U+0085 is deliberately NOT a control character and DOES trim, so the answer is thread_text_empty — the two cases are the two sides of that boundary.",
            type: "protocol_message",
            input: "{\"body\":{\"text\":\"\\u2069\"},\"body_type\":\"ask\",\"header\":{\"context_id\":\"ctx-vector-0001\",\"message_id\":\"m-ask-1\",\"protocol_version\":\"0.2\",\"sent_at\":\"2026-08-02T12:34:56Z\"},\"intent\":\"thread.message.v1\"}"
        )
        reject(
            "reject_tell_arabic_letter_mark_in_text",
            "The tell half, on the least-famous member of the set: U+061C ARABIC LETTER MARK. It is Bidi_Control=Yes, it is invisible, and it is the scalar a hand-picked \"RLO and friends\" list omits most often — a port that greps its source for 202E finds nothing to fix here. Same reason string as the ask case, for the same reason ask and tell already share every other one: which body it was is said by body_type.",
            type: "protocol_message",
            input: "{\"body\":{\"text\":\"before\\u061cafter\"},\"body_type\":\"tell\",\"header\":{\"causation_id\":\"m-ask-1\",\"context_id\":\"ctx-vector-0001\",\"message_id\":\"m-tell-1\",\"protocol_version\":\"0.2\",\"sent_at\":\"2026-08-02T12:34:56Z\"},\"intent\":\"thread.message.v1\"}"
        )
        reject(
            "reject_ask_expires_at_before_the_protocol_epoch",
            "expires_at is 1970-01-01T00:00:00Z — a syntactically perfect ISO-8601 string, and the exact value a writer emits for a timestamp field it never set. Refused with thread_expires_at_out_of_range, against the SAME fixed absolute window unpair_notice's sent_at is verified against (2026-01-01Z through 2100-01-01Z), applied here at DECODE rather than in a separate verification pass — Ask has no verification pass, and unlike the unpair check this one needs nothing but the value itself. THIS IS NOT A FRESHNESS CHECK: an expires_at that has merely passed is ACCEPTED and the ask is simply expired, which is the application's business. A port that consults a clock here rejects perfectly valid late messages.",
            type: "protocol_message",
            input: #"{"body":{"expires_at":"1970-01-01T00:00:00Z","text":"Still on for 7?"},"body_type":"ask","header":{"context_id":"ctx-vector-0001","message_id":"m-ask-1","protocol_version":"0.2","sent_at":"2026-08-02T12:34:56Z"},"intent":"thread.message.v1"}"#
        )
        reject(
            "reject_ask_text_over_cap",
            "text is 2001 Unicode scalars, one past ask's cap of 2000. Refused with thread_text_too_long. The cap is counted in Unicode SCALARS, matching every other length check in this protocol — a port counting UTF-16 code units, or grapheme clusters, agrees with this all-ASCII case and diverges the moment a real message carries an emoji.",
            type: "protocol_message",
            input: #"{"body":{"text":"\#(String(repeating: "a", count: Ask.textMaxLength + 1))"},"body_type":"ask","header":{"context_id":"ctx-vector-0001","message_id":"m-ask-1","protocol_version":"0.2","sent_at":"2026-08-02T12:34:56Z"},"intent":"thread.message.v1"}"#
        )
        reject(
            "reject_tell_text_over_cap",
            "text is 4001 Unicode scalars, one past tell's cap of 4000 — TWICE ask's, and that asymmetry is why both over-cap cases ship rather than one. A port that gives the two bodies a single shared cap passes exactly one of this pair. (A question is a question; an answer can legitimately carry the information the question asked for.) Reason: thread_text_too_long, the same string ask's over-cap case gets, because which body it was is already said by body_type.",
            type: "protocol_message",
            input: #"{"body":{"text":"\#(String(repeating: "a", count: Tell.textMaxLength + 1))"},"body_type":"tell","header":{"causation_id":"m-ask-1","context_id":"ctx-vector-0001","message_id":"m-tell-1","protocol_version":"0.2","sent_at":"2026-08-02T12:34:56Z"},"intent":"thread.message.v1"}"#
        )

        return vectorFile(
            set: "wire_encoding",
            description: "A port proves it produces byte-identical canonical JSON: sorted keys, whole-second ISO-8601 dates normalised to Z, absent optionals omitted rather than nulled, unknown members read but not echoed, Data as standard padded base64, forward slashes escaped, and every non-ASCII character (Cyrillic, non-BMP emoji, U+2028) written as raw UTF-8 rather than escaped. Two ports that disagree here disagree about every signature and every hash.",
            extra: [
                ("canonical_rules", .obj([
                    ("key_order", .str("lexicographic by UTF-8 code unit, at every nesting level")),
                    ("whitespace", .str("none — no spaces after ':' or ','")),
                    ("dates", .str("ISO-8601, always UTC 'Z', always whole seconds; fractional input is FLOORED at decode, not rounded")),
                    ("absent_optionals", .str("omitted entirely; never encoded as null")),
                    ("unknown_members", .str("accepted on decode, dropped on re-encode")),
                    ("binary", .str("standard base64 with '+' and '/' and '=' padding — NOT base64url")),
                    ("solidus_escaping", .str("'/' is written as the two characters backslash-solidus. This is optional in JSON and most writers do not do it; DaywardKit's canonical encoder does, and the signature is over these bytes.")),
                    ("non_ascii", .str("Every non-ASCII Unicode scalar — including astral/non-BMP characters such as emoji — is written as RAW UTF-8 bytes, never a \\uXXXX escape and never a UTF-16 surrogate pair. See PROTOCOL.md §6.1 rule 14. Python's json.dumps default (ensure_ascii=True) does the opposite; this is the single most likely accidental incompatibility for a Russian- or Ukrainian-facing display_name or title, and no case in this file exercised it before accept_display_name_cyrillic_raw_utf8 and its siblings."))
                ]))
            ],
            cases: cases
        )
    }

    // ---------------------------------------------------------------
    // envelope
    // ---------------------------------------------------------------

    @Test("envelope.json — open-only; PairSecret or X25519 bootstrap → HKDF → ChaCha20-Poly1305 with AAD")
    func envelopeVectors() throws {
        let bytes = try ensureVectorFile(set: "envelope", deterministic: false) {
            try Self.makeEnvelopeVectors()
        }

        for testCase in try loadCases(bytes) {
            let pairId = try testCase.string("pair_id")
            let keySource = try testCase.string("key_source")
            #expect(keySource == "pair_secret" || keySource == "bootstrap_x25519", "\(testCase.name)")
            let envelopeJSON = Data(try testCase.string("sealed_envelope_json_utf8").utf8)
            let expectedRecipient = testCase.optionalString("expected_recipient_did")

            do {
                let sealed = try DaywardWireCoding.decode(SealedEnvelope.self, from: envelopeJSON)
                let plaintext: Data
                if keySource == "pair_secret" {
                    plaintext = try Envelope.open(
                        sealed,
                        pairSecret: try PairSecret(rawRepresentation: try testCase.data("pair_secret_b64")),
                        pairId: pairId,
                        expectedRecipientDID: expectedRecipient
                    )
                } else {
                    plaintext = try Envelope.openBootstrap(
                        sealed,
                        with: try Curve25519.KeyAgreement.PrivateKey(
                            rawRepresentation: try testCase.data("recipient_agreement_private_key_b64")
                        ),
                        senderAgreementKey: try Curve25519.KeyAgreement.PublicKey(
                            rawRepresentation: try testCase.data("sender_agreement_public_key_b64")
                        ),
                        pairId: pairId,
                        expectedRecipientDID: expectedRecipient
                    )
                }
                if testCase.accepts {
                    #expect(plaintext == (try testCase.data("plaintext_b64")), "plaintext mismatch: \(testCase.name)")

                    // The published AAD and derived key are not taken on
                    // trust: opening the box by hand with exactly those
                    // two values must reproduce the same plaintext, which
                    // proves they are the values `seal` actually used.
                    let aad = try testCase.data("aad_b64")
                    let key = SymmetricKey(data: try testCase.data("derived_key_b64"))
                    let box = try ChaChaPoly.SealedBox(combined: sealed.sealed)
                    let manual = try ChaChaPoly.open(box, using: key, authenticating: aad)
                    #expect(manual == plaintext, "published aad/derived key do not reproduce the plaintext: \(testCase.name)")
                    #expect(
                        aad == lengthPrefixedLocal([Data(sealed.senderDID.utf8), Data(sealed.recipientDID.utf8)]),
                        "AAD is not LP([sender_did, recipient_did]): \(testCase.name)"
                    )
                } else {
                    Issue.record("case \(testCase.name) should have been rejected (\(testCase.reason))")
                }
            } catch {
                if testCase.accepts {
                    Issue.record("case \(testCase.name) should open but threw \(error)")
                } else {
                    // The vector explicitly permits backend-specific reasons
                    // for low-order keys, but rejection remains mandatory.
                    if !testCase.reasonIsAdvisory {
                        #expect(Self.envelopeReason(error) == testCase.reason, "wrong reason for \(testCase.name): \(error)")
                    } else {
                        #expect(error is CryptoKitError || (error as? EnvelopeError) == .degenerateAgreementKey)
                    }
                }
            }
        }
    }

    private static func envelopeReason(_ error: Error) -> String {
        if let envelope = error as? EnvelopeError {
            switch envelope {
            case .pairIdMismatch: return "pair_id_mismatch"
            case .recipientMismatch: return "recipient_mismatch"
            // NO VECTOR PRODUCES THIS ON APPLE. The all-zero guard in
            // `Envelope.derivedKey` is unreachable here because CryptoKit
            // throws at `sharedSecretFromKeyAgreement` first — which is
            // exactly what `reject_degenerate_sender_agreement_key`'s own
            // note says, and why that case stays
            // `aead_authentication_failed` (a `CryptoKitError`) below.
            // Mapped anyway so this switch stays exhaustive and so a
            // BoringSSL-backed port of the harness, where the guard DOES
            // fire, reports the specific reason rather than "unknown".
            case .degenerateAgreementKey: return "degenerate_agreement_key"
            }
        }
        if let sealed = error as? SealedEnvelopeError {
            switch sealed {
            case .invalidSenderDID: return "invalid_sender_did"
            case .invalidRecipientDID: return "invalid_recipient_did"
            case .invalidPairId: return "invalid_pair_id"
            }
        }
        if error is CryptoKitError { return "aead_authentication_failed" }
        return "unknown"
    }

    private static func makeEnvelopeVectors() throws -> Data {
        var cases: [JV] = []
        let alice = try Fx.alice()
        let bob = try Fx.bob()
        let mallory = try Fx.mallory()
        let pairId = PairID.derive(alice.did, bob.did)
        let plaintext = Data("dayward conformance plaintext".utf8)

        /// The message key, recomputed here from CryptoKit primitives and
        /// then PROVEN correct by the consume half (which opens the box
        /// with it). Nothing is published that has not been checked.
        func derivedKey(
            _ mine: Curve25519.KeyAgreement.PrivateKey,
            _ theirs: Curve25519.KeyAgreement.PublicKey,
            _ pairId: String
        ) throws -> Data {
            let shared = try mine.sharedSecretFromKeyAgreement(with: theirs)
            let key = shared.hkdfDerivedSymmetricKey(
                using: SHA256.self,
                salt: Data("rendezvous-v1".utf8),
                sharedInfo: Data(pairId.utf8),
                outputByteCount: 32
            )
            return key.withUnsafeBytes { Data($0) }
        }

        func emit(
            _ name: String,
            _ note: String,
            expected: String,
            reason: String? = nil,
            reasonAdvisory: Bool = false,
            envelopeJSON: String,
            recipient: Curve25519.KeyAgreement.PrivateKey,
            sender: Curve25519.KeyAgreement.PublicKey,
            openPairId: String,
            expectedRecipientDID: String? = nil,
            aad: Data? = nil,
            key: Data? = nil,
            plaintext: Data? = nil
        ) {
            var members: [(String, JV)] = [
                ("name", .str(name)),
                ("note", .str(note)),
                ("expected", .str(expected)),
                ("key_source", .str("bootstrap_x25519")),
                ("pair_id", .str(openPairId)),
                ("recipient_agreement_private_key_b64", .str(b64u(recipient.rawRepresentation))),
                ("sender_agreement_public_key_b64", .str(b64u(sender.rawRepresentation))),
                ("expected_recipient_did", expectedRecipientDID.map { JV.str($0) } ?? .null),
                ("sealed_envelope_json_utf8", .str(envelopeJSON))
            ]
            if let aad { members.append(("aad_b64", .str(b64u(aad)))) }
            if let key { members.append(("derived_key_b64", .str(b64u(key)))) }
            if let plaintext { members.append(("plaintext_b64", .str(b64u(plaintext)))) }
            if let reason { members.append(("reason", .str(reason))) }
            // See VECTOR_FORMAT.md rule 4: the accept/reject verdict is
            // always normative; this flag says the reason STRING is not,
            // for cases where two independently-correct implementations
            // can legitimately report different reasons for the same
            // input.
            if reasonAdvisory { members.append(("reason_advisory", .bool(true))) }
            cases.append(.obj(members))
        }

        func encodeEnvelope(_ sealed: SealedEnvelope) throws -> String {
            String(decoding: try DaywardWireCoding.encoder().encode(sealed), as: UTF8.self)
        }

        // --- accepts -------------------------------------------------
        let aliceToBob = try Envelope.sealBootstrap(
            plaintext: plaintext, from: alice, to: bob.publicIdentity, pairId: pairId
        )
        emit(
            "accept_alice_to_bob",
            "X25519(alice_agreement_priv, bob_agreement_pub) → HKDF-SHA256(salt: \"rendezvous-v1\", info: pair_id, L: 32) → ChaCha20-Poly1305 open, authenticating LP([sender_did, recipient_did]). `sealed` is nonce ‖ ciphertext ‖ tag, standard base64.",
            expected: "accept",
            envelopeJSON: try encodeEnvelope(aliceToBob),
            recipient: bob.agreement,
            sender: alice.agreement.publicKey,
            openPairId: pairId,
            expectedRecipientDID: bob.did,
            aad: lengthPrefixedLocal([Data(aliceToBob.senderDID.utf8), Data(aliceToBob.recipientDID.utf8)]),
            key: try derivedKey(bob.agreement, alice.agreement.publicKey, pairId),
            plaintext: plaintext
        )

        let bobToAlice = try Envelope.sealBootstrap(
            plaintext: Data("reply".utf8), from: bob, to: alice.publicIdentity, pairId: pairId
        )
        emit(
            "accept_bob_to_alice_same_pair",
            "The reverse direction under the SAME pairId. Both sides derive an identical key from their own private half and the other's public half — if a port's ECDH is not commutative here, the second message of every conversation fails.",
            expected: "accept",
            envelopeJSON: try encodeEnvelope(bobToAlice),
            recipient: alice.agreement,
            sender: bob.agreement.publicKey,
            openPairId: pairId,
            expectedRecipientDID: alice.did,
            aad: lengthPrefixedLocal([Data(bobToAlice.senderDID.utf8), Data(bobToAlice.recipientDID.utf8)]),
            key: try derivedKey(alice.agreement, bob.agreement.publicKey, pairId),
            plaintext: Data("reply".utf8)
        )

        // --- AAD tampering -------------------------------------------
        let tamperedSender = try encodeEnvelope(aliceToBob)
            .replacingOccurrences(of: #""sender_did":"\#(alice.did)""#, with: #""sender_did":"\#(mallory.did)""#)
        emit(
            "reject_tampered_sender_did",
            "sender_did rewritten to a different, perfectly well-formed did:key after sealing. It is AAD, so the tag no longer matches. A port that omits the AAD opens this happily and then attributes the message to Mallory.",
            expected: "reject", reason: "aead_authentication_failed",
            envelopeJSON: tamperedSender,
            recipient: bob.agreement, sender: alice.agreement.publicKey, openPairId: pairId
        )
        let tamperedRecipient = try encodeEnvelope(aliceToBob)
            .replacingOccurrences(of: #""recipient_did":"\#(bob.did)""#, with: #""recipient_did":"\#(mallory.did)""#)
        emit(
            "reject_tampered_recipient_did",
            "Same, on the other AAD field.",
            expected: "reject", reason: "aead_authentication_failed",
            envelopeJSON: tamperedRecipient,
            recipient: bob.agreement, sender: alice.agreement.publicKey, openPairId: pairId
        )

        // --- ciphertext tampering ------------------------------------
        var flipped = [UInt8](aliceToBob.sealed)
        flipped[flipped.count - 1] ^= 0x01
        let flippedEnvelope = try SealedEnvelope(
            sealed: Data(flipped), senderDID: alice.did, recipientDID: bob.did, pairId: pairId
        )
        emit(
            "reject_flipped_tag_bit",
            "One bit of the Poly1305 tag flipped.",
            expected: "reject", reason: "aead_authentication_failed",
            envelopeJSON: try encodeEnvelope(flippedEnvelope),
            recipient: bob.agreement, sender: alice.agreement.publicKey, openPairId: pairId
        )

        // --- pairId binding ------------------------------------------
        emit(
            "reject_pair_id_argument_mismatch",
            "The envelope declares one pairId and the caller passes another. Caught explicitly, BEFORE any key derivation, so the failure is diagnosable rather than surfacing as a generic tag error.",
            expected: "reject", reason: "pair_id_mismatch",
            envelopeJSON: try encodeEnvelope(aliceToBob),
            recipient: bob.agreement, sender: alice.agreement.publicKey,
            openPairId: PairID.derive(alice.did, mallory.did)
        )
        let otherPairId = PairID.derive(alice.did, mallory.did)
        let relabelled = try encodeEnvelope(aliceToBob)
            .replacingOccurrences(of: #""pair_id":"\#(pairId)""#, with: #""pair_id":"\#(otherPairId)""#)
        emit(
            "reject_pair_id_relabelled_consistently",
            "pairId rewritten in the envelope AND passed by the caller, so the cheap equality check passes. It still fails, because pairId is HKDF's info: a different pairId is a different message key. This is what binds a ciphertext to one relationship.",
            expected: "reject", reason: "aead_authentication_failed",
            envelopeJSON: relabelled,
            recipient: bob.agreement, sender: alice.agreement.publicKey, openPairId: otherPairId
        )

        // --- wrong keys ----------------------------------------------
        emit(
            "reject_wrong_sender_agreement_key",
            "Opened with a third party's agreement key as the claimed sender.",
            expected: "reject", reason: "aead_authentication_failed",
            envelopeJSON: try encodeEnvelope(aliceToBob),
            recipient: bob.agreement, sender: mallory.agreement.publicKey, openPairId: pairId
        )
        emit(
            "reject_expected_recipient_did_mismatch",
            "The opt-in recipient check: this device believes it is Mallory, the envelope is addressed to Bob. Refused before decryption is attempted.",
            expected: "reject", reason: "recipient_mismatch",
            envelopeJSON: try encodeEnvelope(aliceToBob),
            recipient: bob.agreement, sender: alice.agreement.publicKey, openPairId: pairId,
            expectedRecipientDID: mallory.did
        )

        // --- malformed envelopes -------------------------------------
        emit(
            "reject_sender_did_not_a_did_key",
            "Rejected at DECODE of the envelope itself, before any crypto — the type cannot exist with a malformed DID.",
            expected: "reject", reason: "invalid_sender_did",
            envelopeJSON: try encodeEnvelope(aliceToBob)
                .replacingOccurrences(of: #""sender_did":"\#(alice.did)""#, with: #""sender_did":"https://example.com""#),
            recipient: bob.agreement, sender: alice.agreement.publicKey, openPairId: pairId
        )
        emit(
            "reject_empty_pair_id_field",
            "An empty pairId is not a legal envelope.",
            expected: "reject", reason: "invalid_pair_id",
            envelopeJSON: try encodeEnvelope(aliceToBob)
                .replacingOccurrences(of: #""pair_id":"\#(pairId)""#, with: #""pair_id":"""#),
            recipient: bob.agreement, sender: alice.agreement.publicKey, openPairId: ""
        )

        // --- degenerate X25519 key -------------------------------
        // key_confirmation.json covers the low-order/degenerate agreement
        // key path (reject_low_order_peer_key); this file never did,
        // though `Envelope.open` takes a peer-supplied agreement key
        // through the identical X25519 operation. Unlike
        // `ConnectKeyConfirmation.confirmationKey`, `Envelope`'s
        // `derivedKey` has no dedicated degenerate-key catch — it relies
        // on `sharedSecretFromKeyAgreement` throwing for this exact
        // input (see that function's doc: CryptoKit throws for every one
        // of the seven canonical low-order u-coordinates), and that raw
        // `CryptoKitError` falls into the same `aead_authentication_failed`
        // bucket every other key/tag mismatch in this file already does.
        emit(
            "reject_degenerate_sender_agreement_key",
            "The claimed sender agreement key is the X25519 identity: the all-zero u-coordinate, the canonical low-order point every X25519 implementation must guard against. `Envelope.open` has no dedicated canonicality/degenerate check on `senderAgreementKey` (contrast key_confirmation.json's reject_low_order_peer_key, whose `ConnectKeyConfirmation.confirmationKey` has an explicit belt-and-suspenders check); it relies on the ECDH call itself throwing for this input, and a port must either throw there too or otherwise refuse to derive a key from it — silently deriving SOME key and failing only at the AEAD tag (rather than at key agreement) is observably different behavior a hostile peer could use to distinguish 'wrong key' from 'degenerate key' timing/error paths. THE REASON STRING IS ADVISORY (reason_advisory: true): this note requires refusing AT KEY AGREEMENT, but `reason` names the AEAD failure — that is what the reference itself actually reports, because it has no dedicated degenerate-key check and its ECDH failure falls into the same generic CryptoKitError catch-all as every other key/tag mismatch in this file (see `envelopeReason` above). A port that DOES add the stricter, note-recommended belt-and-suspenders check at key agreement (mirroring key_confirmation.json's own reject_low_order_peer_key) will legitimately report a different, more specific reason — something like invalid_agreement_key or a key-agreement-specific error — and is MORE correct than the reference for having done so. Only `expected: reject` is normative here; do not fail a port for reporting anything other than exactly aead_authentication_failed on this one case.",
            expected: "reject", reason: "aead_authentication_failed", reasonAdvisory: true,
            envelopeJSON: try encodeEnvelope(aliceToBob),
            recipient: bob.agreement,
            sender: try Curve25519.KeyAgreement.PublicKey(rawRepresentation: Data(repeating: 0, count: 32)),
            openPairId: pairId
        )

        // --- established pairs: the PairSecret key source (0.7) -------------
        let envelopePairSecret = try PairSecret(
            rawRepresentation: Data(SHA256.hash(data: Data("dayward-vector-envelope-pair-secret".utf8)))
        )
        let otherPairSecret = try PairSecret(
            rawRepresentation: Data(SHA256.hash(data: Data("dayward-vector-envelope-other-secret".utf8)))
        )
        func emitPairSecret(
            _ name: String, _ note: String, expected: String, reason: String? = nil,
            envelopeJSON: String, secret: PairSecret, openPairId: String,
            aad: Data? = nil, key: Data? = nil, plaintext: Data? = nil
        ) {
            var members: [(String, JV)] = [
                ("name", .str(name)),
                ("note", .str(note)),
                ("expected", .str(expected)),
                ("key_source", .str("pair_secret")),
                ("pair_id", .str(openPairId)),
                ("pair_secret_b64", .str(b64u(secret.rawRepresentation))),
                ("expected_recipient_did", .null),
                ("sealed_envelope_json_utf8", .str(envelopeJSON))
            ]
            if let aad { members.append(("aad_b64", .str(b64u(aad)))) }
            if let key { members.append(("derived_key_b64", .str(b64u(key)))) }
            if let plaintext { members.append(("plaintext_b64", .str(b64u(plaintext)))) }
            if let reason { members.append(("reason", .str(reason))) }
            cases.append(.obj(members))
        }
        let pairSecretSealed = try Envelope.seal(
            plaintext: plaintext, from: alice, to: bob.publicIdentity, pairSecret: envelopePairSecret, pairId: pairId
        )
        emitPairSecret(
            "accept_pair_secret_alice_to_bob",
            "An ACTIVE pair's envelope: the message key is HKDF-SHA256(IKM: pair_secret, salt: \"dayward-v2\", info: LP([\"dayward/envelope/v2\", pair_id]), L: 32), where pair_secret is the 32-byte hybrid X25519 + X-Wing secret of pairing (PROTOCOL.md 8.9; given here). Same AAD, nonce rule and wire shape as the bootstrap cases; only the key source differs. The same secret serves both directions.",
            expected: "accept",
            envelopeJSON: try encodeEnvelope(pairSecretSealed), secret: envelopePairSecret, openPairId: pairId,
            aad: lengthPrefixedLocal([Data(pairSecretSealed.senderDID.utf8), Data(pairSecretSealed.recipientDID.utf8)]),
            key: Envelope.derivedKey(pairSecret: envelopePairSecret, pairId: pairId).withUnsafeBytes { Data($0) },
            plaintext: plaintext
        )
        emitPairSecret(
            "reject_pair_secret_wrong_secret",
            "Opened under a different pair secret — what a device holds if its KEM step diverged from its peer's (the key confirmation of pairing refuses that pair before any envelope is sent).",
            expected: "reject", reason: "aead_authentication_failed",
            envelopeJSON: try encodeEnvelope(pairSecretSealed), secret: otherPairSecret, openPairId: pairId
        )
        let pairSecretRelabelled = try encodeEnvelope(pairSecretSealed)
            .replacingOccurrences(of: #""pair_id":"\#(pairId)""#, with: #""pair_id":"\#(otherPairId)""#)
        emitPairSecret(
            "reject_pair_secret_pair_id_relabelled_consistently",
            "pair_id rewritten in the envelope AND passed by the caller: pair_id is in the HKDF info, so the key differs and the tag fails.",
            expected: "reject", reason: "aead_authentication_failed",
            envelopeJSON: pairSecretRelabelled, secret: envelopePairSecret, openPairId: otherPairId
        )
        emit(
            "reject_pair_secret_envelope_opened_with_bootstrap_key",
            "A PairSecret-keyed envelope opened through the X25519 bootstrap path with the right agreement keys. The two key sources never coincide, so a port that keeps using raw X25519 for an active pair cannot read 0.7 traffic.",
            expected: "reject", reason: "aead_authentication_failed",
            envelopeJSON: try encodeEnvelope(pairSecretSealed),
            recipient: bob.agreement, sender: alice.agreement.publicKey, openPairId: pairId
        )

        return vectorFile(
            set: "envelope",
            description: "OPEN-ONLY (sealing draws a random AEAD nonce, so no case here can be reproduced). key_source says which key a case uses: pair_secret (an active pair, wire 0.2: HKDF-SHA256 over the given 32-byte PairSecret, salt dayward-v2, info LP([dayward/envelope/v2, pair_id])) or bootstrap_x25519 (the one-scan first-contact path only). A port proves its X25519 → HKDF-SHA256 → ChaCha20-Poly1305 chain matches, including the length-prefixed AAD over sender_did and recipient_did and the binding of pair_id through HKDF's info.",
            extra: [
                ("hkdf_salt_utf8", .str("rendezvous-v1")),
                ("hkdf_info_rule", .str("UTF-8 bytes of pair_id")),
                ("key_source_rule", .str("hkdf_salt_utf8/hkdf_info_rule apply to key_source bootstrap_x25519 (IKM = X25519 shared secret). key_source pair_secret: IKM = pair_secret, salt \"dayward-v2\", info LP([\"dayward/envelope/v2\", pair_id]).")),
                ("aad_rule", .str("for each of [sender_did, recipient_did]: UInt32 big-endian byte length, then the UTF-8 bytes. No separator.")),
                ("sealed_field_rule", .str("standard padded base64 of nonce(12) || ciphertext || tag(16)"))
            ],
            cases: cases
        )
    }

    // ---------------------------------------------------------------
    // key_confirmation
    // ---------------------------------------------------------------

    // DETERMINISTIC since 0.7: the `.accept`/`.ack` tags are keyed from a
    // FIXED 32-byte PairSecret given in the case, so no KEM randomness enters
    // the file. How that secret arises (X25519 + X-Wing, PROTOCOL.md §8.9)
    // is pinned separately by PostQuantumTests' known answers; this set pins
    // the transcript, K_conf and the tag. The X25519-keyed bootstrap legs
    // (deposit, check code, decline, receipt) live in one_scan.json and
    // one_scan_receipt.json.
    @Test("key_confirmation.json — transcript and PairSecret-keyed tag (dayward/kc/v2)")
    func keyConfirmationVectors() throws {
        let bytes = try ensureVectorFile(set: "key_confirmation", deterministic: true) {
            try Self.makeKeyConfirmationVectors()
        }

        for testCase in try loadCases(bytes) {
            let leg: ConnectConfirmationLeg = try testCase.string("leg") == "accept" ? .accept : .ack
            do {
                let transcript = try ConnectConfirmationTranscript(
                    leg: leg,
                    sessionId: try testCase.string("session_id"),
                    bindingHash: try testCase.string("binding_hash"),
                    initiatorDID: try testCase.string("initiator_did"),
                    initiatorAgreementPublicKey: try testCase.data("initiator_agreement_public_key_b64"),
                    responderDID: try testCase.string("responder_did"),
                    responderAgreementPublicKey: try testCase.data("responder_agreement_public_key_b64")
                )
                if leg == .accept {
                    // Leg 2 is X25519-keyed (rdv-kc-v1) since the 0.7 fix round.
                    let mine = try Curve25519.KeyAgreement.PrivateKey(
                        rawRepresentation: try testCase.data("my_agreement_private_key_b64")
                    )
                    let peer = try testCase.data("peer_agreement_public_key_b64")
                    #expect(testCase.accepts, "no X25519-leg reject case is defined here: \(testCase.name)")
                    #expect(transcript.encoded() == (try testCase.data("transcript_b64")), "transcript bytes differ: \(testCase.name)")
                    let tag = try ConnectKeyConfirmation.tag(for: transcript, myAgreementPrivateKey: mine, peerAgreementPublicKey: peer)
                    #expect(tag == (try testCase.data("tag_b64")), "tag mismatch: \(testCase.name)")
                    // The published K_conf: HKDF(Z, salt, info) reproduces it,
                    // and HMAC under it reproduces the tag.
                    let z = try mine.sharedSecretFromKeyAgreement(
                        with: Curve25519.KeyAgreement.PublicKey(rawRepresentation: peer)
                    ).withUnsafeBytes { Data($0) }
                    let info = try testCase.data("hkdf_info_b64")
                    #expect(info == lengthPrefixedLocal([Data("rdv-kc-v1".utf8), Data(transcript.sessionId.utf8)]), "\(testCase.name)")
                    let publishedKey = try testCase.data("confirmation_key_b64")
                    let recomputed = HKDF<SHA256>.deriveKey(
                        inputKeyMaterial: SymmetricKey(data: z),
                        salt: Data((try testCase.string("hkdf_salt_utf8")).utf8), info: info, outputByteCount: 32
                    ).withUnsafeBytes { Data($0) }
                    #expect(recomputed == publishedKey, "HKDF does not reproduce confirmation_key: \(testCase.name)")
                    #expect(Data(HMAC<SHA256>.authenticationCode(
                        for: transcript.encoded(), using: SymmetricKey(data: publishedKey)
                    )) == tag, "published confirmation_key does not produce the tag: \(testCase.name)")
                    #expect(
                        try ConnectKeyConfirmation.verify(tag, for: transcript, myAgreementPrivateKey: mine, peerAgreementPublicKey: peer),
                        "\(testCase.name)"
                    )
                    #expect(throws: ConnectKeyConfirmationError.legRequiresAgreementKeys) {
                        try ConnectKeyConfirmation.tag(for: transcript, pairSecret: PairSecret(rawRepresentation: Data(repeating: 7, count: 32)))
                    }
                    continue
                }
                let pairSecret = try PairSecret(rawRepresentation: try testCase.data("pair_secret_b64"))

                if let expectedTranscript = testCase.optionalData("transcript_b64") {
                    #expect(transcript.encoded() == expectedTranscript, "transcript bytes differ: \(testCase.name)")
                }

                let tag = try ConnectKeyConfirmation.tag(for: transcript, pairSecret: pairSecret)
                let carried = try testCase.data("tag_b64")
                let valid = try ConnectKeyConfirmation.verify(carried, for: transcript, pairSecret: pairSecret)

                if testCase.accepts {
                    #expect(tag == carried, "tag mismatch: \(testCase.name)")
                    #expect(valid, "verify() rejected its own tag: \(testCase.name)")

                    // Cross-check the published K_conf: HMAC under it must
                    // reproduce the package's own tag, and HKDF over the
                    // published salt and info must reproduce K_conf.
                    let publishedKey = try testCase.data("confirmation_key_b64")
                    let mac = Data(HMAC<SHA256>.authenticationCode(
                        for: transcript.encoded(), using: SymmetricKey(data: publishedKey)
                    ))
                    #expect(mac == carried, "published confirmation_key does not produce the tag: \(testCase.name)")

                    let info = try testCase.data("hkdf_info_b64")
                    #expect(
                        info == lengthPrefixedLocal([Data("dayward/kc/v2".utf8), Data(transcript.sessionId.utf8)]),
                        "hkdf info is not LP([\"dayward/kc/v2\", session_id]): \(testCase.name)"
                    )
                    let recomputed = HKDF<SHA256>.deriveKey(
                        inputKeyMaterial: SymmetricKey(data: pairSecret.rawRepresentation),
                        salt: Data((try testCase.string("hkdf_salt_utf8")).utf8),
                        info: info,
                        outputByteCount: 32
                    ).withUnsafeBytes { Data($0) }
                    #expect(recomputed == publishedKey, "HKDF does not reproduce confirmation_key: \(testCase.name)")
                } else {
                    #expect(!valid, "case \(testCase.name) should NOT verify (\(testCase.reason))")
                    #expect(testCase.reason == "tag_mismatch", "unexpected reason for \(testCase.name)")
                }
            } catch {
                if testCase.accepts {
                    Issue.record("case \(testCase.name) should succeed but threw \(error)")
                } else {
                    #expect(Self.keyConfirmationReason(error) == testCase.reason, "wrong reason for \(testCase.name): \(error)")
                }
            }
        }
    }

    private static func keyConfirmationReason(_ error: Error) -> String {
        if let kc = error as? ConnectKeyConfirmationError {
            switch kc {
            case .malformedAgreementKey: return "malformed_agreement_key"
            case .degenerateAgreementKey: return "degenerate_agreement_key"
            case .legRequiresPairSecret: return "leg_requires_pair_secret"
            case .legRequiresAgreementKeys: return "leg_requires_agreement_keys"
            }
        }
        if case .invalidLength? = error as? PairSecretError { return "invalid_pair_secret_length" }
        if case .degenerateSecret? = error as? PairSecretError { return "degenerate_pair_secret" }
        return wireRejectReason(error)
    }

    private static func makeKeyConfirmationVectors() throws -> Data {
        var cases: [JV] = []
        let alice = try Fx.alice()          // initiator — sends leg 1
        let bob = try Fx.bob()              // responder — sends leg 2
        let mallory = try Fx.mallory()
        let requestHash = String(repeating: "ab", count: 32)
        let acceptHash = String(repeating: "cd", count: 32)
        // A fixed PairSecret: SHA-256 of a label, so the file reproduces.
        let secretBytes = Data(SHA256.hash(data: Data("dayward-vector-kc-pair-secret".utf8)))
        let pairSecret = try PairSecret(rawRepresentation: secretBytes)
        let otherSecret = try PairSecret(rawRepresentation: Data(SHA256.hash(data: Data("dayward-vector-kc-other-secret".utf8))))

        func confirmationKeyBytes(_ sessionId: String) -> Data {
            ConnectKeyConfirmation.confirmationKey(pairSecret: pairSecret, sessionId: sessionId)
                .withUnsafeBytes { Data($0) }
        }

        func emit(
            _ name: String,
            _ note: String,
            expected: String,
            reason: String? = nil,
            leg: ConnectConfirmationLeg,
            sessionId: String,
            bindingHash: String,
            initiatorDID: String,
            initiatorKey: Data,
            responderDID: String,
            responderKey: Data,
            secret: Data? = nil,
            tag: Data?,
            transcript: Data?,
            confirmationKey: Data?
        ) {
            var members: [(String, JV)] = [
                ("name", .str(name)),
                ("note", .str(note)),
                ("expected", .str(expected)),
                ("leg", .str(leg == .accept ? "accept" : "ack")),
                ("label_utf8", .str(leg == .accept ? "rdv-kc-accept-v1" : "rdv-kc-ack-v1")),
                ("session_id", .str(sessionId)),
                ("binding_hash", .str(bindingHash)),
                ("initiator_did", .str(initiatorDID)),
                ("initiator_agreement_public_key_b64", .str(b64u(initiatorKey))),
                ("responder_did", .str(responderDID)),
                ("responder_agreement_public_key_b64", .str(b64u(responderKey))),
                ("pair_secret_b64", .str(b64u(secret ?? secretBytes)))
            ]
            if let transcript { members.append(("transcript_b64", .str(b64u(transcript)))) }
            if let confirmationKey {
                members.append(("hkdf_salt_utf8", .str("dayward-v2")))
                members.append(("hkdf_info_b64", .str(b64u(
                    lengthPrefixedLocal([Data("dayward/kc/v2".utf8), Data(sessionId.utf8)])
                ))))
                members.append(("confirmation_key_b64", .str(b64u(confirmationKey))))
            }
            if let tag { members.append(("tag_b64", .str(b64u(tag)))) }
            if let reason { members.append(("reason", .str(reason))) }
            cases.append(.obj(members))
        }

        let aliceKey = alice.agreement.publicKey.rawRepresentation
        let bobKey = bob.agreement.publicKey.rawRepresentation

        // --- leg 2, computed by the responder ------------------------
        let acceptTranscript = try ConnectConfirmationTranscript(
            leg: .accept, sessionId: Fx.sessionId, bindingHash: requestHash,
            initiatorDID: alice.did, initiatorAgreementPublicKey: aliceKey,
            responderDID: bob.did, responderAgreementPublicKey: bobKey
        )
        // Leg 2 is X25519-keyed (rdv-kc-v1) since the 0.7 fix round: the
        // responder has no PairSecret yet when it sends the accept, because
        // the initiator encapsulates to the responder's X-Wing key only after
        // reading it. Published here so a port sees the switch; the rdv-kc-v1
        // key schedule itself is pinned by one_scan.json's deposit cases.
        let acceptTag = try ConnectKeyConfirmation.tag(
            for: acceptTranscript, myAgreementPrivateKey: bob.agreement, peerAgreementPublicKey: aliceKey
        )
        // K_conf of the X25519 leg, published so a port can check the HKDF
        // step on its own (spec pass 2026-12-03): HKDF over Z = X25519(bob,
        // alice) with the rdv-kc-v1 salt and info.
        let acceptZ = try bob.agreement.sharedSecretFromKeyAgreement(
            with: Curve25519.KeyAgreement.PublicKey(rawRepresentation: aliceKey)
        ).withUnsafeBytes { Data($0) }
        let acceptConfirmationKey = try ConnectKeyConfirmation.confirmationKey(
            rawSharedSecret: acceptZ, sessionId: Fx.sessionId
        ).withUnsafeBytes { Data($0) }
        cases.append(.obj([
            ("name", .str("accept_leg2_tag_x25519")),
            ("note", .str("Leg 2 (.accept) is keyed from the raw X25519 shared secret (rdv-kc-v1: K_conf = HKDF-SHA256(IKM: X25519(responder, initiator), salt: \"rendezvous-connect-confirm-v1\", info: LP([\"rdv-kc-v1\", session_id]), L: 32)), NOT from the PairSecret: the responder sends it before the initiator has encapsulated. Consequence (SECURITY.md 15.7): the initiator never receives a PairSecret-keyed tag back; only the responder confirms the PairSecret, via leg 3.")),
            ("expected", .str("accept")),
            ("leg", .str("accept")),
            ("label_utf8", .str("rdv-kc-accept-v1")),
            ("session_id", .str(Fx.sessionId)),
            ("binding_hash", .str(requestHash)),
            ("initiator_did", .str(alice.did)),
            ("initiator_agreement_public_key_b64", .str(b64u(aliceKey))),
            ("responder_did", .str(bob.did)),
            ("responder_agreement_public_key_b64", .str(b64u(bobKey))),
            ("my_agreement_private_key_b64", .str(b64u(bob.agreement.rawRepresentation))),
            ("peer_agreement_public_key_b64", .str(b64u(aliceKey))),
            ("transcript_b64", .str(b64u(acceptTranscript.encoded()))),
            ("hkdf_salt_utf8", .str("rendezvous-connect-confirm-v1")),
            ("hkdf_info_b64", .str(b64u(lengthPrefixedLocal([Data("rdv-kc-v1".utf8), Data(Fx.sessionId.utf8)])))),
            ("confirmation_key_b64", .str(b64u(acceptConfirmationKey))),
            ("tag_b64", .str(b64u(acceptTag)))
        ]))

        // --- leg 3 ----------------------------------------------------
        let ackTranscript = try ConnectConfirmationTranscript(
            leg: .ack, sessionId: Fx.sessionId, bindingHash: acceptHash,
            initiatorDID: alice.did, initiatorAgreementPublicKey: aliceKey,
            responderDID: bob.did, responderAgreementPublicKey: bobKey
        )
        let ackTag = try ConnectKeyConfirmation.tag(for: ackTranscript, pairSecret: pairSecret)
        emit(
            "accept_leg3_tag",
            "T_A binds accept_hash, NOT request_hash — the leg-2 JWS already covers request_hash and the leg-2 tag, so a digest of it transitively covers the whole prior transcript. Same K_conf as leg 2 (same session, same PairSecret); the label alone separates the legs.",
            expected: "accept", leg: .ack, sessionId: Fx.sessionId, bindingHash: acceptHash,
            initiatorDID: alice.did, initiatorKey: aliceKey, responderDID: bob.did, responderKey: bobKey,
            tag: ackTag, transcript: ackTranscript.encoded(),
            confirmationKey: confirmationKeyBytes(Fx.sessionId)
        )

        // --- a different pair secret --------------------------------------
        emit(
            "reject_different_pair_secret",
            "The honest transcript and tag, checked under a different PairSecret — what a swapped or garbled X-Wing ciphertext produces (ML-KEM decapsulation never fails outright: implicit rejection yields an unrelated secret). The tag is the only thing that catches it.",
            expected: "reject", reason: "tag_mismatch", leg: .ack, sessionId: Fx.sessionId, bindingHash: acceptHash,
            initiatorDID: alice.did, initiatorKey: aliceKey, responderDID: bob.did, responderKey: bobKey,
            secret: otherSecret.rawRepresentation,
            tag: ackTag, transcript: nil, confirmationKey: nil
        )

        // --- transcript integrity -----------------------------------------
        emit(
            "reject_initiator_and_responder_slots_swapped",
            "Both role slots swapped at once: the responder's DID and key sit where the initiator's belong, and vice versa. The transcript is role-keyed, so the tag no longer matches.",
            expected: "reject", reason: "tag_mismatch", leg: .ack, sessionId: Fx.sessionId, bindingHash: acceptHash,
            initiatorDID: bob.did, initiatorKey: bobKey, responderDID: alice.did, responderKey: aliceKey,
            tag: ackTag, transcript: nil, confirmationKey: nil
        )
        emit(
            "reject_responder_did_substituted",
            "Slot 6 alone replaced with a relaying attacker's DID, everything else untouched. The tag diverges and the initiator refuses — this single field is what closes the unknown-key-share.",
            expected: "reject", reason: "tag_mismatch", leg: .ack, sessionId: Fx.sessionId, bindingHash: acceptHash,
            initiatorDID: alice.did, initiatorKey: aliceKey, responderDID: mallory.did, responderKey: bobKey,
            tag: ackTag, transcript: nil, confirmationKey: nil
        )
        emit(
            "reject_leg2_tag_replayed_as_leg3",
            "The (X25519-keyed) accept tag presented as an ack tag. Fails on independent grounds: a different key schedule (rdv-kc-v1 vs dayward/kc/v2), a different label and label LENGTH (16 vs 13), and a different binding hash.",
            expected: "reject", reason: "tag_mismatch", leg: .ack, sessionId: Fx.sessionId, bindingHash: acceptHash,
            initiatorDID: alice.did, initiatorKey: aliceKey, responderDID: bob.did, responderKey: bobKey,
            tag: acceptTag, transcript: nil, confirmationKey: nil
        )
        emit(
            "reject_binding_hash_altered",
            "One hex character of the bound previous-leg digest changed.",
            expected: "reject", reason: "tag_mismatch", leg: .ack, sessionId: Fx.sessionId,
            bindingHash: "bb" + String(acceptHash.dropFirst(2)),
            initiatorDID: alice.did, initiatorKey: aliceKey, responderDID: bob.did, responderKey: bobKey,
            tag: ackTag, transcript: nil, confirmationKey: nil
        )
        emit(
            "reject_different_session_id",
            "session_id feeds HKDF's info, so a different handshake derives a different K_conf even under the same PairSecret.",
            expected: "reject", reason: "tag_mismatch", leg: .ack, sessionId: "9d0e2f11-1111-4222-8333-444455556666",
            bindingHash: acceptHash,
            initiatorDID: alice.did, initiatorKey: aliceKey, responderDID: bob.did, responderKey: bobKey,
            tag: ackTag, transcript: nil, confirmationKey: nil
        )

        // --- construction-time rejects --------------------------------
        var highBit = [UInt8](bobKey)
        highBit[31] |= 0x80
        emit(
            "reject_non_canonical_agreement_key_in_slot",
            "The responder slot carries a key with bit 255 set. X25519 masks that bit away, so this 32-byte string produces a shared secret IDENTICAL to the honest key's; the transcript refuses to be built over it.",
            expected: "reject", reason: "non_canonical_agreement_key", leg: .ack, sessionId: Fx.sessionId,
            bindingHash: acceptHash,
            initiatorDID: alice.did, initiatorKey: aliceKey, responderDID: bob.did, responderKey: Data(highBit),
            tag: ackTag, transcript: nil, confirmationKey: nil
        )
        emit(
            "reject_binding_hash_uppercase_hex",
            "64 hex characters, but uppercase. The wire shape is lowercase-only.",
            expected: "reject", reason: "invalid_accept_hash", leg: .ack, sessionId: Fx.sessionId,
            bindingHash: String(repeating: "AB", count: 32),
            initiatorDID: alice.did, initiatorKey: aliceKey, responderDID: bob.did, responderKey: bobKey,
            tag: ackTag, transcript: nil, confirmationKey: nil
        )
        emit(
            "reject_empty_session_id",
            "session_id must be non-empty after trimming, control-character free and at most 256 scalars. No UUID shape is imposed at this layer. The 256-scalar cap itself is pinned by the pair below.",
            expected: "reject", reason: "invalid_session_id", leg: .ack, sessionId: "   ",
            bindingHash: acceptHash,
            initiatorDID: alice.did, initiatorKey: aliceKey, responderDID: bob.did, responderKey: bobKey,
            tag: ackTag, transcript: nil, confirmationKey: nil
        )

        let sessionIdAtCap = String(repeating: "s", count: 256)
        let sessionIdOverCap = String(repeating: "s", count: 257)
        let atCapTranscript = try ConnectConfirmationTranscript(
            leg: .ack, sessionId: sessionIdAtCap, bindingHash: acceptHash,
            initiatorDID: alice.did, initiatorAgreementPublicKey: aliceKey,
            responderDID: bob.did, responderAgreementPublicKey: bobKey
        )
        let atCapTag = try ConnectKeyConfirmation.tag(for: atCapTranscript, pairSecret: pairSecret)
        emit(
            "accept_session_id_at_256_scalar_cap",
            "session_id at exactly 256 Unicode scalars — ConnectValidation.validateSessionId's cap is INCLUSIVE, so this is the largest legal session id and transcript/tag construction succeeds normally.",
            expected: "accept", leg: .ack, sessionId: sessionIdAtCap, bindingHash: acceptHash,
            initiatorDID: alice.did, initiatorKey: aliceKey, responderDID: bob.did, responderKey: bobKey,
            tag: atCapTag, transcript: atCapTranscript.encoded(),
            confirmationKey: confirmationKeyBytes(sessionIdAtCap)
        )
        emit(
            "reject_session_id_257_scalars",
            "257 Unicode scalars — one over the cap. The transcript cannot even be constructed at this length; it fails before any HKDF or HMAC work runs.",
            expected: "reject", reason: "invalid_session_id", leg: .ack, sessionId: sessionIdOverCap,
            bindingHash: acceptHash,
            initiatorDID: alice.did, initiatorKey: aliceKey, responderDID: bob.did, responderKey: bobKey,
            tag: ackTag, transcript: nil, confirmationKey: nil
        )
        emit(
            "reject_pair_secret_wrong_length",
            "A 31-byte pair secret is not a PairSecret; refused before any HKDF work.",
            expected: "reject", reason: "invalid_pair_secret_length", leg: .ack, sessionId: Fx.sessionId,
            bindingHash: acceptHash,
            initiatorDID: alice.did, initiatorKey: aliceKey, responderDID: bob.did, responderKey: bobKey,
            secret: Data(secretBytes.dropLast()),
            tag: ackTag, transcript: nil, confirmationKey: nil
        )
        emit(
            "reject_pair_secret_all_zero",
            "32 zero bytes are never a derived PairSecret (probability 2^-256): a stored or decoded secret of all zeros is a blank or corrupted value and is refused as degenerate_pair_secret before any HKDF work (PROTOCOL.md §8.9).",
            expected: "reject", reason: "degenerate_pair_secret", leg: .ack, sessionId: Fx.sessionId,
            bindingHash: acceptHash,
            initiatorDID: alice.did, initiatorKey: aliceKey, responderDID: bob.did, responderKey: bobKey,
            secret: Data(count: 32),
            tag: ackTag, transcript: nil, confirmationKey: nil
        )

        return vectorFile(
            set: "key_confirmation",
            description: "A port proves it builds the connect-handshake key-confirmation transcript byte-for-byte and derives the same PairSecret-keyed confirmation key (dayward/kc/v2), so both devices agree on a tag that proves both hold the same hybrid X25519 + X-Wing pair secret. The pair secret is given; its derivation is PROTOCOL.md 8.9. Since wire 0.2 the .ack leg keys from the PairSecret; the .accept leg stays X25519-keyed (rdv-kc-v1), see accept_leg2_tag_x25519.",
            extra: [
                ("length_prefix_rule", .str("every field: UInt32 big-endian byte length, then the bytes. No separator, ever, including inside the HKDF info.")),
                ("transcript_field_order", .arr([
                    .str("label"), .str("session_id"), .str("binding_hash"),
                    .str("initiator_did"), .str("initiator_agreement_public_key"),
                    .str("responder_did"), .str("responder_agreement_public_key")
                ])),
                ("confirmation_key_rule", .str("HKDF-SHA256(IKM: pair_secret (32 bytes), salt: \"dayward-v2\", info: LP([\"dayward/kc/v2\", session_id]), L: 32)")),
                ("tag_algorithm", .str("HMAC-SHA256, 32-byte output, compared in constant time"))
            ],
            cases: cases
        )
    }

    // ---------------------------------------------------------------
    // relay_http
    // ---------------------------------------------------------------

    @Test("relay_http.json — DTO shapes, cursor rule, error mapping, preflight")
    func relayHTTPVectors() throws {
        let bytes = try ensureVectorFile(set: "relay_http", deterministic: true) {
            try Self.makeRelayHTTPVectors()
        }

        for testCase in try loadCases(bytes) {
            // The two `endpoint` entries (RelayDTOs.swift's wire contract,
            // transcribed rather than executed) live in the sibling
            // `documented_endpoints` array, not in `cases`: with
            // `expected: "accept"` there, a port that merely counts cases
            // would score two free passes for content it never touched.
            // `loadCases` only reads `cases`, so nothing here iterates them.
            switch try testCase.string("kind") {
            case "append_request_encode":
                let request = RelayAppendRequest(
                    messageId: try testCase.string("message_id"), body: try testCase.string("body")
                )
                let json = String(decoding: try RelayWireCoding.encoder().encode(request), as: UTF8.self)
                #expect(json == (try testCase.string("json_utf8")), "append request encoding: \(testCase.name)")

            case "append_response_decode":
                let json = Data(try testCase.string("json_utf8").utf8)
                let response = try RelayWireCoding.decode(RelayAppendResponse.self, from: json)
                #expect(response.seq == Int64(try testCase.int("expected_seq")))
                #expect(response.duplicate == (try testCase.bool("expected_duplicate")))

            case "cursor":
                let json = Data(try testCase.string("json_utf8").utf8)
                let page = try RelayWireCoding.decode(RelayListResponse.self, from: json)
                let current = Int64(try testCase.int("current_cursor"))
                let next = RelayCursor.next(after: page, current: current)
                if let expected = testCase.optionalInt("expected_next_cursor") {
                    #expect(next == .advance(Int64(expected)), "cursor: \(testCase.name)")
                } else {
                    // The vectors expect either an advance or "caught up"; a
                    // vector that produced `.unreconcilable` fails this
                    // `#expect`.
                    #expect(next == .caughtUp, "cursor should be null: \(testCase.name)")
                }

            case "error_mapping":
                let bodyJSON = testCase.optionalString("body_json_utf8")
                let body = try bodyJSON.map {
                    try RelayWireCoding.decode(RelayErrorBody.self, from: Data($0.utf8))
                }
                let error = RelayError.from(
                    statusCode: try testCase.int("status_code"),
                    body: body,
                    retryAfterSeconds: testCase.optionalInt("retry_after_seconds")
                )
                #expect(Self.relayErrorCase(error) == (try testCase.string("expected_case")), "error case: \(testCase.name)")
                if let retry = testCase.optionalInt("expected_retry_after_seconds") {
                    #expect(Self.relayRetryAfter(error) == retry, "retry-after: \(testCase.name)")
                }
                if let status = testCase.optionalInt("expected_undecodable_status") {
                    #expect(Self.relayUndecodableStatus(error) == status, "undecodable status: \(testCase.name)")
                }

            case "preflight":
                let field = try testCase.string("field")
                let value = try Self.expandedValue(testCase)
                do {
                    switch field {
                    case "pair_id": try RelayPreflight.validate(pairId: value)
                    case "message_id": try RelayPreflight.validate(messageId: value)
                    case "body": try RelayPreflight.validate(body: value)
                    default: throw VectorError.missingField("field \(field)")
                    }
                    #expect(testCase.accepts, "case \(testCase.name) should have been rejected (\(testCase.reason))")
                } catch let error as RelayPreflightError {
                    #expect(!testCase.accepts, "case \(testCase.name) should have been accepted")
                    #expect(Self.preflightReason(error) == testCase.reason, "wrong reason: \(testCase.name)")
                }

            default:
                Issue.record("unknown case kind in relay_http.json: \(testCase.name)")
            }
        }
    }

    /// `value`, or — for the size-boundary cases, whose literal would be
    /// tens of kilobytes of one repeated character — the expansion of
    /// `value_repeat: {"unit": "<string>", "count": <n>}`. The case is
    /// still self-contained: nothing outside it is needed to build the
    /// input, only a `repeat` in whatever language the port is written in.
    private static func expandedValue(_ testCase: VectorCase) throws -> String {
        if let literal = testCase.optionalString("value") { return literal }
        guard let spec = testCase.raw["value_repeat"] as? [String: Any],
              let unit = spec["unit"] as? String,
              let count = (spec["count"] as? NSNumber)?.intValue else {
            throw VectorError.missingField("value or value_repeat")
        }
        return String(repeating: unit, count: count)
    }

    private static func relayErrorCase(_ error: RelayError) -> String {
        switch error {
        case .notFound: return "not_found"
        case .methodNotAllowed: return "method_not_allowed"
        case .badRequest: return "bad_request"
        case .badMessageId: return "bad_message_id"
        case .badCursor: return "bad_cursor"
        case .bodyTooLarge: return "body_too_large"
        case .mailboxFull: return "mailbox_full"
        case .rateLimited: return "rate_limited"
        case .internalError: return "internal_error"
        case .undecodable: return "undecodable"
        }
    }

    private static func relayRetryAfter(_ error: RelayError) -> Int? {
        if case .rateLimited(let seconds, _) = error { return seconds }
        return nil
    }

    private static func relayUndecodableStatus(_ error: RelayError) -> Int? {
        if case .undecodable(let status) = error { return status }
        return nil
    }

    private static func preflightReason(_ error: RelayPreflightError) -> String {
        switch error {
        case .badPairId: return "bad_pair_id"
        case .badMessageId: return "bad_message_id"
        case .bodyTooLarge: return "body_too_large"
        }
    }

    private static func makeRelayHTTPVectors() throws -> Data {
        var cases: [JV] = []
        // `endpoint_append`/`endpoint_list` are pure documentation —
        // transcribed from RelayDTOs.swift's wire contract, not executed by
        // this generator (see `provenance` below) — so they are not in
        // `cases`. A vector in `cases` with `expected: "accept"` and nothing
        // checkable would let a port that just counts pass/fail score two
        // free passes for content it never touched. They are published in
        // the sibling `documented_endpoints` array, with no `expected`
        // field, so nothing about their shape invites being scored as a case.
        var documentedEndpoints: [JV] = []

        func endpoint(_ name: String, _ note: String, method: String, path: String, extra: [(String, JV)] = []) {
            documentedEndpoints.append(.obj([
                ("name", .str(name)),
                ("note", .str(note)),
                ("method", .str(method)),
                ("path_template", .str(path))
            ] + extra))
        }

        endpoint(
            "endpoint_append",
            "First write of a messageId answers 201; an at-least-once retry of the SAME messageId answers 200 with duplicate=true and the original seq. Dedupe is first-writer-wins, which is also why messageId must be unpredictable — a guessable one is squattable by whoever writes it first.",
            method: "POST", path: "/pair/{pairId}/messages",
            extra: [
                ("status_first_write", .int(201)),
                ("status_duplicate", .int(200)),
                ("request_body_shape", .str(#"{"messageId":"<string>","body":"<string>"}"#))
            ]
        )
        endpoint(
            "endpoint_list",
            "`since` is EXCLUSIVE. `latest` is a high-water mark that survives garbage collection and MAY exceed the last row actually returned — it is a gap signal, never a cursor.",
            method: "GET", path: "/pair/{pairId}/messages?since={cursor}&limit={n}",
            extra: [
                ("status_ok", .int(200)),
                ("since_semantics", .str("exclusive")),
                ("response_body_shape", .str(#"{"messages":[{"seq":<int64>,"messageId":"<string>","body":"<string>","receivedAt":<unix seconds>}],"latest":<int64>}"#))
            ]
        )

        // --- DTO encoding ---------------------------------------------
        func appendRequest(_ name: String, _ note: String, messageId: String, body: String) throws {
            let json = String(
                decoding: try RelayWireCoding.encoder().encode(
                    RelayAppendRequest(messageId: messageId, body: body)
                ),
                as: UTF8.self
            )
            cases.append(.obj([
                ("name", .str(name)),
                ("kind", .str("append_request_encode")),
                ("note", .str(note)),
                ("expected", .str("accept")),
                ("message_id", .str(messageId)),
                ("body", .str(body)),
                ("json_utf8", .str(json))
            ]))
        }
        try appendRequest(
            "append_request_camel_case",
            "The relay wire is camelCase — a DIFFERENT convention from the Dayward protocol wire's snake_case. A port that applies one key strategy globally gets `message_id` here and is rejected by the server.",
            messageId: "7a0f8f10-2b3c-4d5e-8f90-a1b2c3d4e5f6",
            body: "eyJhbGciOiJFZERTQSJ9.e30.AA"
        )

        func appendResponse(_ name: String, _ note: String, json: String, seq: Int, duplicate: Bool) {
            cases.append(.obj([
                ("name", .str(name)),
                ("kind", .str("append_response_decode")),
                ("note", .str(note)),
                ("expected", .str("accept")),
                ("json_utf8", .str(json)),
                ("expected_seq", .int(seq)),
                ("expected_duplicate", .bool(duplicate))
            ]))
        }
        appendResponse(
            "append_response_first_write", "201 body.",
            json: #"{"duplicate":false,"seq":1}"#, seq: 1, duplicate: false
        )
        appendResponse(
            "append_response_duplicate",
            "200 body for a retry. duplicate=true is a SUCCESS, not an error — a port that treats it as a failure retries forever.",
            json: #"{"duplicate":true,"seq":1}"#, seq: 1, duplicate: true
        )

        // --- cursor ----------------------------------------------------
        func cursor(_ name: String, _ note: String, json: String, current: Int, next: Int?) {
            var members: [(String, JV)] = [
                ("name", .str(name)),
                ("kind", .str("cursor")),
                ("note", .str(note)),
                ("expected", .str("accept")),
                ("json_utf8", .str(json)),
                ("current_cursor", .int(current))
            ]
            members.append(("expected_next_cursor", next.map { JV.int($0) } ?? .null))
            cases.append(.obj(members))
        }
        cursor(
            "cursor_dense_page",
            "Next cursor is the MAXIMUM returned seq, not `latest`.",
            json: #"{"latest":3,"messages":[{"body":"a","messageId":"m1","receivedAt":1785866728,"seq":1},{"body":"b","messageId":"m2","receivedAt":1785866729,"seq":2},{"body":"c","messageId":"m3","receivedAt":1785866730,"seq":3}]}"#,
            current: 0, next: 3
        )
        cursor(
            "cursor_page_with_gaps_and_higher_latest",
            "Rows 2 and 4-6 were garbage-collected and `latest` is 9, ahead of everything returned. The next cursor is 7 — the highest seq actually delivered. A port that resumes from `latest` silently skips messages 8 and 9 forever, and the loss is invisible.",
            json: #"{"latest":9,"messages":[{"body":"a","messageId":"m1","receivedAt":1785866728,"seq":1},{"body":"c","messageId":"m3","receivedAt":1785866730,"seq":3},{"body":"g","messageId":"m7","receivedAt":1785866740,"seq":7}]}"#,
            current: 0, next: 7
        )
        cursor(
            "cursor_empty_page",
            "Caught up. The answer is null — hold the previous cursor. Returning `latest` here would jump the cursor past rows that have not been read.",
            json: #"{"latest":42,"messages":[]}"#,
            current: 12, next: nil
        )

        // --- error mapping ---------------------------------------------
        func errorCase(
            _ name: String, _ note: String,
            status: Int, bodyJSON: String?, retryAfter: Int?,
            expectedCase: String, expectedRetry: Int? = nil, expectedUndecodableStatus: Int? = nil
        ) {
            var members: [(String, JV)] = [
                ("name", .str(name)),
                ("kind", .str("error_mapping")),
                ("note", .str(note)),
                ("expected", .str("accept")),
                ("status_code", .int(status)),
                ("body_json_utf8", bodyJSON.map { JV.str($0) } ?? .null),
                ("retry_after_seconds", retryAfter.map { JV.int($0) } ?? .null),
                ("expected_case", .str(expectedCase))
            ]
            if let expectedRetry { members.append(("expected_retry_after_seconds", .int(expectedRetry))) }
            if let expectedUndecodableStatus {
                members.append(("expected_undecodable_status", .int(expectedUndecodableStatus)))
            }
            cases.append(.obj(members))
        }

        let codes = [
            ("not_found", 404), ("method_not_allowed", 405), ("bad_request", 400),
            ("bad_message_id", 400), ("bad_cursor", 400), ("body_too_large", 413),
            ("mailbox_full", 507), ("internal_error", 500)
        ]
        for (code, status) in codes {
            errorCase(
                "error_\(code)",
                "The `error` STRING is the source of truth, not the HTTP status.",
                status: status, bodyJSON: #"{"error":"\#(code)","message":"detail"}"#, retryAfter: nil,
                expectedCase: code
            )
        }
        errorCase(
            "error_code_disagrees_with_status",
            "`not_found` riding a 500. The typed error follows the code string; the status is only consulted when there is no usable code. A port that switches on the status code gets this backwards.",
            status: 500, bodyJSON: #"{"error":"not_found"}"#, retryAfter: nil,
            expectedCase: "not_found"
        )
        errorCase(
            "error_rate_limited_with_header",
            "Retry-After comes from the HTTP header, not the body.",
            status: 429, bodyJSON: #"{"error":"rate_limited","message":"slow down"}"#, retryAfter: 30,
            expectedCase: "rate_limited", expectedRetry: 30
        )
        errorCase(
            "error_rate_limited_without_header",
            "No parseable Retry-After: fall back to 60 seconds rather than retrying immediately.",
            status: 429, bodyJSON: #"{"error":"rate_limited"}"#, retryAfter: nil,
            expectedCase: "rate_limited", expectedRetry: 60
        )
        errorCase(
            "error_429_with_undecodable_body",
            "A 429 from an intermediary with no usable JSON body still yields rate_limited, because the backoff signal is a header. Every OTHER status with no usable body becomes undecodable.",
            status: 429, bodyJSON: nil, retryAfter: 15,
            expectedCase: "rate_limited", expectedRetry: 15
        )
        errorCase(
            "error_429_with_unrecognised_code",
            "Same fail-safe for a 429 carrying a code this build does not know.",
            status: 429, bodyJSON: #"{"error":"edge_throttled"}"#, retryAfter: nil,
            expectedCase: "rate_limited", expectedRetry: 60
        )
        errorCase(
            "error_unrecognised_code_on_500",
            "Unrecognised code on any status other than 429 falls to undecodable, carrying the status for diagnosis.",
            status: 500, bodyJSON: #"{"error":"teapot"}"#, retryAfter: nil,
            expectedCase: "undecodable", expectedUndecodableStatus: 500
        )
        errorCase(
            "error_no_body_on_404",
            "No decodable body, not a 429.",
            status: 404, bodyJSON: nil, retryAfter: nil,
            expectedCase: "undecodable", expectedUndecodableStatus: 404
        )

        // --- preflight --------------------------------------------------
        func preflight(
            _ name: String, _ note: String, field: String,
            value: String? = nil, repeatUnit: String? = nil, repeatCount: Int = 0,
            reason: String?
        ) {
            var members: [(String, JV)] = [
                ("name", .str(name)),
                ("kind", .str("preflight")),
                ("note", .str(note)),
                ("expected", .str(reason == nil ? "accept" : "reject")),
                ("field", .str(field))
            ]
            if let value {
                members.append(("value", .str(value)))
            } else if let repeatUnit {
                members.append(("value_repeat", .obj([
                    ("unit", .str(repeatUnit)), ("count", .int(repeatCount))
                ])))
            }
            if let reason { members.append(("reason", .str(reason))) }
            cases.append(.obj(members))
        }

        let validPairId = String(repeating: "a1", count: 32)
        preflight("preflight_pair_id_valid", "64 lowercase hex.", field: "pair_id", value: validPairId, reason: nil)
        preflight(
            "preflight_pair_id_uppercase",
            "Uppercase hex is valid hex and is still REJECTED: the server's pattern is ^[a-f0-9]{64}$, so a client that sends uppercase gets a bad_request round trip. Being more lenient than the server is a bug here.",
            field: "pair_id", value: String(repeating: "A1", count: 32), reason: "bad_pair_id"
        )
        preflight(
            "preflight_pair_id_63_chars", "One character short.",
            field: "pair_id", value: String(validPairId.dropLast()), reason: "bad_pair_id"
        )
        preflight(
            "preflight_pair_id_65_chars", "One character too many — the bound is exact (== 64), not a maximum.",
            field: "pair_id", value: validPairId + "a", reason: "bad_pair_id"
        )
        preflight(
            "preflight_pair_id_non_hex_character",
            "64 characters, right length, but the last one ('g') is outside [a-f0-9]. Length alone is not the check — every character must be lowercase hex.",
            field: "pair_id", value: String(validPairId.dropLast()) + "g", reason: "bad_pair_id"
        )
        preflight(
            "preflight_message_id_empty", "1...256 UTF-8 bytes; empty is out of range.",
            field: "message_id", value: "", reason: "bad_message_id"
        )
        preflight(
            "preflight_message_id_257_bytes", "One byte over the cap.",
            field: "message_id", repeatUnit: "m", repeatCount: 257, reason: "bad_message_id"
        )
        preflight(
            "preflight_message_id_at_cap", "Exactly 256 bytes is accepted — the bound is inclusive.",
            field: "message_id", repeatUnit: "m", repeatCount: 256, reason: nil
        )
        preflight(
            "preflight_body_at_cap", "65536 UTF-8 bytes is accepted.",
            field: "body", repeatUnit: "x", repeatCount: 65536, reason: nil
        )
        preflight(
            "preflight_body_over_cap", "65537 is refused.",
            field: "body", repeatUnit: "x", repeatCount: 65537, reason: "body_too_large"
        )
        preflight(
            "preflight_body_multibyte_counted_in_bytes",
            "16385 four-byte characters is 65540 UTF-8 BYTES but only 16385 characters. A port that counts characters — or UTF-16 units — lets this through; the cap is on BYTES.",
            field: "body", repeatUnit: "𝄞", repeatCount: 16385, reason: "body_too_large"
        )

        return vectorFile(
            set: "relay_http",
            description: "A port proves it speaks the mailbox binding: camelCase DTOs, the maximum-seq-in-page cursor rule, the error-code-over-status mapping with its 429 fail-safe, and the client-side preflight that matches the server's own limits rather than being more lenient than them. `cases` holds only executable, checkable content; see `documented_endpoints` for the transcribed, non-executable HTTP surface.",
            extra: [
                ("value_repeat_rule", .str("A preflight case carries either `value` (a literal) or `value_repeat: {unit, count}`, whose input is `unit` repeated `count` times. Used only for the size-boundary cases, whose literals would be tens of kilobytes. The case remains self-contained — no other case is referenced.")),
                // Every OTHER vector set's `expected` means "was this input
                // accepted or rejected by the thing under test." Four of
                // `relay_http.json`'s five executable KINDS have no reject
                // variant at all — `expected: "accept"` there means only "this
                // encode/decode/mapping ran and produced the value alongside
                // it," an unrelated sense of the same word. `preflight` is the
                // one kind that uses `expected` in the ordinary sense (input
                // accepted/rejected, with a `reason` on reject) — spelled out
                // here rather than left for a port to infer from silence.
                ("expected_field_semantics", .obj([
                    ("preflight", .str("ordinary sense: accept = RelayPreflight accepted the input; reject = it refused, with `reason` naming why.")),
                    ("append_request_encode", .str("always \"accept\" — proves an encode round-trip only; there is no reject variant in this kind.")),
                    ("append_response_decode", .str("always \"accept\" — decode round-trip only; no reject variant.")),
                    ("cursor", .str("always \"accept\" — cursor arithmetic only; no invalid-cursor case exists in this set.")),
                    ("error_mapping", .str("always \"accept\" — proves the HTTP status/body maps to the expected typed RelayError; \"accept\" means the MAPPING ran and matched, not that the underlying HTTP call succeeded (most rows here, e.g. error_not_found, ARE errors)."))
                ])),
                ("documented_endpoints_note", .str("endpoint_append/endpoint_list are transcribed from RelayDTOs.swift's wire contract, not executed by this generator (see `provenance`), and are published in `documented_endpoints` rather than `cases` — nothing in `cases` invites being scored as a pass for content this package never touched.")),
                ("documented_endpoints", .arr(documentedEndpoints)),
                // Independent-verifier gap: TRANSPORT.md §13.4 rule 2 requires
                // a client to clamp an absurd Retry-After value (reference
                // ceiling 3600s) and treat a non-positive or unparseable one as
                // absent. That logic is NOT inside `RelayError.from`, the
                // function every `error_mapping` case below exercises.
                // `RelayError.from` is a pure factory over an ALREADY-PARSED
                // `retryAfterSeconds: Int?` (see RelayError.swift's own doc:
                // this package deliberately owns no URLSession, so it never
                // reads a raw HTTP header) and performs no clamp or sign check
                // of its own — confirmed by reading the function and by
                // MailboxTransportTests.swift, which never exercises one
                // either. It belongs to the HTTP client one layer up, outside
                // this package. An `error_mapping` case that fed an unclamped
                // or negative `retry_after_seconds` and asserted a
                // clamped/defaulted `expected_retry_after_seconds` would
                // therefore be asserting something `RelayError.from` does not
                // do, and would fail this package's own gate — so, per
                // VECTOR_FORMAT.md rule 6, this rule is published here,
                // transcribed and UNEXECUTED, rather than as a `cases` entry
                // with a false `expected`.
                ("retry_after_client_side_handling", .obj([
                    ("note", .str("TRANSPORT.md §13.4 rule 2: a client MUST clamp an absurd Retry-After value (reference ceiling 3600s) and MUST treat a non-positive or unparseable value as absent, falling back to the 60s default. This is implemented in the client application's header reader, NOT inside RelayError.from — the function every error_mapping case in `cases` exercises. RelayError.from receives retryAfterSeconds only after it has already been parsed AND sanitized by that header reader; it performs no clamping or sign check itself. A port that folds header-parsing and error-mapping into one function should still implement both rules — this note is normative guidance from TRANSPORT.md — but no case here can PROVE a port did, because doing so from inside DaywardKit would require asserting a clamped/defaulted output from a call to RelayError.from that the real function does not produce.")),
                    ("max_retry_after_seconds", .int(3600)),
                    ("negative_retry_after_seconds_treated_as", .str("absent — falls back to RelayError.defaultRetryAfterSeconds (60)")),
                    ("implemented_in", .str("a client application, not part of this package")),
                    ("executed_by_generator", .bool(false))
                ])),
                ("provenance", .obj([
                    ("executed_by_generator", .arr([
                        .str("append_request_encode"), .str("append_response_decode"),
                        .str("cursor"), .str("error_mapping"), .str("preflight")
                    ])),
                    ("transcribed_not_executed", .arr([.str("documented_endpoints"), .str("retry_after_client_side_handling")])),
                    ("transcription_source", .str("Sources/DaywardKit/Transport/RelayDTOs.swift header — a relay is not exercised by this package's tests. `retry_after_client_side_handling` describes the HTTP client of a client application, not part of this package."))
                ]))
            ],
            cases: cases
        )
    }

    // ---------------------------------------------------------------
    // links
    // ---------------------------------------------------------------

    @Test("links.json — /i/ and /connect* shapes")
    func linkVectors() throws {
        let bytes = try ensureVectorFile(set: "links", deterministic: false) {
            try Self.makeLinkVectors()
        }

        var connectRequest: ConnectRequest?
        for testCase in try loadCases(bytes) {
            guard testCase.accepts else {
                // The reject semantics belong to a parser this package
                // does not contain — see the file's provenance block.
                #expect(!testCase.reason.isEmpty, "reject case without a reason: \(testCase.name)")
                #expect(
                    testCase.optionalString("url") != nil || testCase.raw["url_repeat"] != nil,
                    "reject case carries neither url nor url_repeat: \(testCase.name)"
                )
                // A 0.6 JWS under a 0.7 connect link: the JWS layer itself must
                // say legacy_protocol (the link parser passes that through).
                if testCase.reason == "legacy_protocol",
                   let url = testCase.optionalString("url"),
                   let fragment = url.split(separator: "#", maxSplits: 1).last, fragment.hasPrefix("j=") {
                    #expect(throws: JWSError.legacyProtocol) {
                        _ = try SignedConnectRequest(jws: String(fragment.dropFirst(2))).verifyAndExtract()
                    }
                }
                continue
            }
            let url = try testCase.string("url")
            let fragment = try #require(url.split(separator: "#", maxSplits: 1).last.map(String.init))
            let payloadType = try testCase.string("payload_type")
            if payloadType == "dayward_protocol_message" {
                // /i/: the fragment payload must be base64url of the
                // canonical wire bytes, and those bytes must re-canonicalize
                // to themselves.
                #expect(fragment.hasPrefix("p="), "fragment must start with p=: \(testCase.name)")
                let payload = try #require(b64uDecode(String(fragment.dropFirst(2))), "payload is not unpadded base64url: \(testCase.name)")
                #expect(payload == (try testCase.data("payload_json_b64")), "payload mismatch: \(testCase.name)")
                let canonical = try Self.recanonicalizeLinkPayload(type: payloadType, json: payload)
                #expect(canonical == payload, "link payload is not canonical wire JSON: \(testCase.name)")
                continue
            }
            // /connect*: the fragment is `j=` + the compact JWS verbatim,
            // every link fits 1.5 KB, and legs 2/3 carry a carrier whose
            // hash, mailbox and composite signature all check.
            let jws = try testCase.string("payload_jws")
            #expect(fragment == "j=" + jws, "connect fragment must be j=<compact JWS>: \(testCase.name)")
            #expect(url.utf8.count <= 1536, "connect link over 1.5 KB: \(testCase.name)")
            #expect(url.utf8.count == (try testCase.int("url_utf8_bytes")), "url_utf8_bytes: \(testCase.name)")
            switch payloadType {
            case "signed_connect_request":
                connectRequest = try SignedConnectRequest(jws: jws).verifyAndExtract()
            case "signed_connect_accept":
                let accept = try SignedConnectAccept(jws: jws).verifyAndExtract()
                let carrier = try Self.checkCarrier(testCase, capability: accept.pqCarrierCapability, hash: accept.pqCarrierHash)
                _ = try ConnectAcceptCarrier.verify(carrier, for: accept)
            case "signed_connect_ack":
                let ack = try SignedConnectAck(jws: jws).verifyAndExtract()
                let carrier = try Self.checkCarrier(testCase, capability: ack.pqCarrierCapability, hash: ack.pqCarrierHash)
                // Self-contained since the spec pass: the case carries leg 1's
                // commitment (§8.10.3 step 6); it must equal the leg-1 case's.
                let commitment = try testCase.data("leg1_initiator_pq_signing_key_commitment_b64")
                let request = try #require(connectRequest, "leg-1 case must precede leg 3")
                #expect(commitment == request.initiatorPQSigningKeyCommitment, "leg-1 commitment: \(testCase.name)")
                _ = try ConnectAckCarrier.verify(
                    carrier, for: ack, initiatorPQSigningKeyCommitment: commitment
                )
            default:
                Issue.record("unknown connect payload type \(payloadType)")
            }
        }
    }

    /// A connect case's carrier: its bytes hash to the link's
    /// pq_carrier_hash (and to the recorded hex / relay messageId), and its
    /// mailbox is derived from the link's capability.
    private static func checkCarrier(_ testCase: VectorCase, capability: Data, hash: Data) throws -> Data {
        let carrier = try #require(b64uDecode(try testCase.string("carrier_b64u")))
        #expect(carrier.count == (try testCase.int("carrier_bytes")))
        #expect(carrier.count <= ConnectPQCarrier.maxCarrierBytes)
        #expect(ConnectPQCarrier.hash(of: carrier) == hash, "carrier hash: \(testCase.name)")
        let hashHex = ConnectPQCarrier.hash(of: carrier).map { String(format: "%02x", $0) }.joined()
        #expect(hashHex == (try testCase.string("carrier_hash_hex")))
        #expect(hashHex == (try testCase.string("carrier_message_id")))
        #expect(try ConnectPQCarrier.mailboxAddress(capability: capability) == (try testCase.string("carrier_mailbox")))
        return carrier
    }

    private static func recanonicalizeLinkPayload(type: String, json: Data) throws -> Data {
        let encoder = DaywardWireCoding.encoder()
        switch type {
        case "dayward_protocol_message":
            return try encoder.encode(try DaywardWireCoding.decode(DaywardProtocolMessage.self, from: json))
        case "signed_connect_request":
            return try encoder.encode(try DaywardWireCoding.decode(SignedConnectRequest.self, from: json))
        case "signed_connect_accept":
            return try encoder.encode(try DaywardWireCoding.decode(SignedConnectAccept.self, from: json))
        case "signed_connect_ack":
            return try encoder.encode(try DaywardWireCoding.decode(SignedConnectAck.self, from: json))
        default:
            throw VectorError.missingField("unknown payload type \(type)")
        }
    }

    private static let linkHost = "share.example.com"
    private static let invitePathPrefix = "/i/"
    private static let maxFragmentCharacters = 32_768
    private static let maxDecodedPayloadBytes = 24_576

    private static func makeLinkVectors() throws -> Data {
        var cases: [JV] = []
        let alice = try Fx.alice()
        let bob = try Fx.bob()

        func emit(
            _ name: String, _ note: String,
            expected: String, reason: String? = nil, rejectedAt: String? = nil,
            url: String? = nil,
            urlPrefix: String? = nil, repeatUnit: String? = nil, repeatCount: Int = 0,
            payload: Data? = nil, payloadType: String? = nil,
            // Every accept case states whether a port can reproduce its `url`
            // byte-for-byte. "full" = yes (no signature inside the fragment) —
            // the default, and correct for accept_invite_link, the one case
            // with no embedded signature. "verify_only" = the fragment embeds a
            // CryptoKit-hedged Ed25519 JWS (see jws.json's file doc); a port
            // can decode, canonicalize and verify the fragment, but will not
            // reproduce this exact URL from the same inputs, because its own
            // signer draws a different (also valid) signature — passed
            // explicitly at each of the three connect-leg call sites below,
            // never left to the default.
            signatureReproducibility: String? = nil,
            reasonAdvisory: Bool = false
        ) {
            var members: [(String, JV)] = [
                ("name", .str(name)),
                ("note", .str(note)),
                ("expected", .str(expected))
            ]
            if let rejectedAt { members.append(("rejected_at", .str(rejectedAt))) }
            if let url {
                members.append(("url", .str(url)))
            } else if let urlPrefix, let repeatUnit {
                members.append(("url_repeat", .obj([
                    ("prefix", .str(urlPrefix)), ("unit", .str(repeatUnit)), ("count", .int(repeatCount))
                ])))
            }
            if let payload { members.append(("payload_json_b64", .str(b64u(payload)))) }
            if let payloadType { members.append(("payload_type", .str(payloadType))) }
            if expected == "accept" {
                members.append(("signature_reproducibility", .str(signatureReproducibility ?? "full")))
            }
            if let reason { members.append(("reason", .str(reason))) }
            if reasonAdvisory { members.append(("reason_advisory", .bool(true))) }
            cases.append(.obj(members))
        }

        // A connect-leg accept case: the fragment is `j=` + the compact
        // JWS; legs 2 and 3 also carry their PQ carrier, its mailbox and
        // its relay messageId.
        func emitConnect(
            _ name: String, _ note: String, url: String, jws: String, payloadType: String,
            carrier: Data? = nil, carrierMailbox: String? = nil, carrierMessageId: String? = nil,
            leg1Commitment: Data? = nil
        ) {
            var members: [(String, JV)] = [
                ("name", .str(name)),
                ("note", .str(note)),
                ("expected", .str("accept")),
                ("url", .str(url)),
                ("url_utf8_bytes", .int(url.utf8.count)),
                ("payload_jws", .str(jws)),
                ("payload_type", .str(payloadType))
            ]
            if let carrier, let carrierMailbox, let carrierMessageId {
                members.append(("carrier_b64u", .str(b64u(carrier))))
                members.append(("carrier_bytes", .int(carrier.count)))
                members.append(("carrier_hash_hex", .str(carrierMessageId)))
                members.append(("carrier_mailbox", .str(carrierMailbox)))
                members.append(("carrier_message_id", .str(carrierMessageId)))
            }
            if let leg1Commitment {
                members.append(("leg1_initiator_pq_signing_key_commitment_b64", .str(b64u(leg1Commitment))))
            }
            members.append(("signature_reproducibility", .str("verify_only")))
            cases.append(.obj(members))
        }

        // --- /i/ invite link -------------------------------------------
        let proposal = try Proposal(
            proposalId: "p-1",
            slots: [try TimeSlot(start: Fx.sentAt, end: Fx.sentAt.addingTimeInterval(3600))],
            title: "Coffee",
            location: nil,
            note: nil
        )
        let message = DaywardProtocolMessage(
            header: DaywardMessageHeader(
                protocolVersion: DaywardProtocolMessage.protocolVersion, contextId: Fx.contextId, messageId: "m-1", causationId: nil, sentAt: Fx.sentAt
            ),
            intent: .meetInvite,
            body: .proposal(proposal)
        )
        let messageJSON = try DaywardWireCoding.encoder().encode(message)
        emit(
            "accept_invite_link",
            "https://<host>/i/<contextId>#p=<base64url, UNPADDED, of the canonical wire JSON>. The whole message rides the FRAGMENT, which browsers never send to a server — opening this link performs no network request, and the payload never touches the host named in it. FULLY reproducible: a meet.invite message carries no signature at this layer, so a port building this URL from the same inputs gets these exact bytes.",
            expected: "accept",
            url: "https://\(linkHost)\(invitePathPrefix)\(Fx.contextId)#p=\(b64u(messageJSON))",
            payload: messageJSON, payloadType: "dayward_protocol_message",
            signatureReproducibility: "full"
        )

        // --- /connect* links -------------------------------------------
        // 0.7 round 2: connect links carry the COMPACT JWS itself in the
        // fragment (`#j=<compact JWS>`), not base64url of {"jws":...} —
        // the JSON wrap and the second base64 layer cost ~35% and pushed
        // the accept link past 1.5 KB. The PQ material rides a PQ CARRIER
        // posted to the relay before the link is shared; legs 2 and 3 name
        // it by pq_carrier_capability and pin it by pq_carrier_hash.
        var generator = SplitMix64(seed: 0x6C69_6E6B_7665_6374)
        let signedRequest = try ConnectFlow.makeRequest(
            initiator: alice, displayName: "Alice", sentAt: Fx.sentAt, sessionId: Fx.sessionId
        )
        let leg1URL = "https://\(linkHost)/connect/\(Fx.sessionId)#j=\(signedRequest.jws)"
        // Every connect link is pasted into chats and rendered as a QR:
        // 1.5 KB is the hard ceiling for all three legs.
        #expect(leg1URL.utf8.count <= 1536, "leg-1 link is \(leg1URL.utf8.count) bytes")
        emitConnect(
            "accept_connect_link_leg1",
            "Leg 1. https://<host>/connect/<session UUID>#j=<compact JWS>. The fragment after the literal 'j=' is the SignedConnectRequest's compact JWS, verbatim (it is already URL-safe: three base64url segments and two dots). The session id also appears INSIDE the signed payload — a receiver must compare the two and refuse a mismatch. It carries the DID, the X25519 key, the session id and initiator_pq_signing_key_commitment (SHA-256 of alice's ML-DSA-65 public key) — never the PQ keys themselves. Signed CLASSICALLY: alg EdDSA, typ rdv-connect-req-v2+jws. VERIFY-ONLY: CryptoKit's Ed25519 signer is hedged.",
            url: leg1URL, jws: signedRequest.jws, payloadType: "signed_connect_request"
        )

        let outgoingAccept = try ConnectFlow.makeAccept(
            answering: signedRequest, responder: bob, displayName: "Bob", sentAt: Fx.sentAt, using: &generator
        )
        let leg2URL = "https://\(linkHost)/connect-accept/\(Fx.sessionId)#j=\(outgoingAccept.link.jws)"
        #expect(leg2URL.utf8.count <= 1536, "leg-2 link is \(leg2URL.utf8.count) bytes")
        emitConnect(
            "accept_connect_accept_link_leg2",
            "Leg 2, /connect-accept/, Ed25519-signed (alg EdDSA, typ rdv-connect-acc-v2+jws). request_hash is the SHA-256 of the exact leg-1 compact JWS string as transmitted. key_confirmation is X25519-keyed (rdv-kc-v1). pq_carrier_capability names the carrier mailbox (carrier_mailbox = hex SHA-256(\"rdv-pq-carrier-v1\" || capability)); pq_carrier_hash pins the exact carrier bytes. The carrier (carrier_b64u, base64url of the UTF-8 compact JWS) is composite-signed under rdv-connect-acc-pq+jws and carries bob's ML-DSA-65 and X-Wing public keys; it was posted with relay messageId carrier_message_id (= hex of the hash) BEFORE the link was shared. VERIFY-ONLY: hedged Ed25519 and ML-DSA signatures.",
            url: leg2URL, jws: outgoingAccept.link.jws, payloadType: "signed_connect_accept",
            carrier: outgoingAccept.carrier, carrierMailbox: outgoingAccept.carrierMailboxAddress,
            carrierMessageId: outgoingAccept.carrierMessageId
        )

        let outgoingAck = try ConnectFlow.makeAck(
            sentRequest: signedRequest, receivedAccept: outgoingAccept.link,
            acceptCarrierCandidates: [outgoingAccept.carrier], initiator: alice, using: &generator
        )
        // The responder's side agrees (sanity, not a vector field).
        let bobEstablished = try ConnectFlow.completeAsResponder(
            receivedRequest: signedRequest, sentAccept: outgoingAccept.link,
            receivedAck: outgoingAck.link, ackCarrierCandidates: [outgoingAck.carrier], responder: bob
        )
        #expect(bobEstablished.pairSecret == outgoingAck.established.pairSecret)
        let signedAccept = outgoingAccept.link
        let leg3URL = "https://\(linkHost)/connect-ack/\(Fx.sessionId)#j=\(outgoingAck.link.jws)"
        #expect(leg3URL.utf8.count <= 1536, "leg-3 link is \(leg3URL.utf8.count) bytes")
        emitConnect(
            "accept_connect_ack_link_leg3",
            "Leg 3, /connect-ack/, Ed25519-signed (alg EdDSA, typ rdv-connect-ack-v2+jws). Three legs, three path prefixes, three distinct JWS purposes. Its key_confirmation is PairSecret-keyed (rdv-kc-v2) over a transcript that binds both carriers' capabilities and hashes. Its carrier (rdv-connect-ack-pq+jws) carries alice's ML-DSA-65 public key — checked against leg 1's initiator_pq_signing_key_commitment BEFORE the signature (PROTOCOL.md §8.10.3 step 6; the commitment is given in this case as leg1_initiator_pq_signing_key_commitment_b64, the value accept_connect_link_leg1 signs) — and the X-Wing ciphertext. VERIFY-ONLY: hedged signatures and a randomized X-Wing ciphertext.",
            url: leg3URL, jws: outgoingAck.link.jws, payloadType: "signed_connect_ack",
            carrier: outgoingAck.carrier, carrierMailbox: outgoingAck.carrierMailboxAddress,
            carrierMessageId: outgoingAck.carrierMessageId,
            leg1Commitment: alice.pqSigningKeyCommitment
        )

        // The largest legal accept link: a display name at the 256-UTF-8-byte
        // cap (PROTOCOL.md §8.2) of 4-byte characters, which canonical JSON
        // writes as raw UTF-8. It still fits the 1536-byte link ceiling.
        let maxName = String(repeating: "😀", count: 64)
        let maxAccept = try ConnectFlow.makeAccept(
            answering: signedRequest, responder: bob, displayName: maxName, sentAt: Fx.sentAt, using: &generator
        )
        let maxLeg2URL = "https://\(linkHost)/connect-accept/\(Fx.sessionId)#j=\(maxAccept.link.jws)"
        #expect(maxLeg2URL.utf8.count <= 1536, "max-name leg-2 link is \(maxLeg2URL.utf8.count) bytes")
        emitConnect(
            "accept_connect_accept_link_max_display_name",
            "Leg 2 with display_name at the cap: 64 × U+1F600 = 256 UTF-8 bytes (PROTOCOL.md §8.2, wire 0.2: the cap is 256 UTF-8 BYTES). Raw UTF-8 in canonical JSON, so the link is as long as a name of non-escaped characters can make it, and it is still at most 1536 UTF-8 bytes (url_utf8_bytes). Only a name dense in the three characters canonical JSON escapes (\", \\ and /, two bytes each) can push an accept link past 1536 bytes; a sender MUST NOT build such a link (link_too_long, TRANSPORT.md §14.4). Its carrier is checked as in accept_connect_accept_link_leg2. VERIFY-ONLY.",
            url: maxLeg2URL, jws: maxAccept.link.jws, payloadType: "signed_connect_accept",
            carrier: maxAccept.carrier, carrierMailbox: maxAccept.carrierMailboxAddress,
            carrierMessageId: maxAccept.carrierMessageId
        )

        // --- rejects ----------------------------------------------------
        let goodFragment = "#p=\(b64u(messageJSON))"
        emit(
            "reject_http_scheme",
            "Scheme is checked FIRST, before host or path, so a link no conformant client mints is refused before any of its other components are trusted.",
            expected: "reject", reason: "wrong_scheme", rejectedAt: "link_parse",
            url: "http://\(linkHost)\(invitePathPrefix)\(Fx.contextId)\(goodFragment)"
        )
        emit(
            "reject_wrong_host",
            "A look-alike host with an otherwise perfect link.",
            expected: "reject", reason: "wrong_host", rejectedAt: "link_parse",
            url: "https://share.example.com.evil.example\(invitePathPrefix)\(Fx.contextId)\(goodFragment)"
        )
        emit(
            "reject_unsupported_path",
            "Right host, wrong prefix.",
            expected: "reject", reason: "unsupported_path", rejectedAt: "link_parse",
            url: "https://\(linkHost)/x/\(Fx.contextId)\(goodFragment)"
        )
        emit(
            "reject_missing_context_id",
            "Prefix present, segment empty.",
            expected: "reject", reason: "missing_context_id", rejectedAt: "link_parse",
            url: "https://\(linkHost)\(invitePathPrefix)\(goodFragment)"
        )
        emit(
            "reject_context_id_with_path_separator",
            "The contextId charset is [A-Za-z0-9._-], at most 128 scalars (now normative — TRANSPORT.md §14.2). A '/' would make the remainder multi-segment.",
            expected: "reject", reason: "invalid_context_id", rejectedAt: "link_parse",
            url: "https://\(linkHost)\(invitePathPrefix)a/b\(goodFragment)"
        )
        emit(
            "reject_context_id_over_max_length",
            "129 'a' characters — one past maxContextIdCharacters (128, TRANSPORT.md §14.2). Every character is individually within the allowed charset; only the LENGTH is wrong, so this is a distinct case from reject_context_id_with_path_separator (wrong charset, right-ish length) rather than a duplicate of it. This bound applies to the URL PATH SEGMENT only, never to the protocol-layer context_id itself, which MESSAGES.md §9.1 leaves uncapped — see TRANSPORT.md §14.2's note on that gap.",
            expected: "reject", reason: "invalid_context_id", rejectedAt: "link_parse",
            url: "https://\(linkHost)\(invitePathPrefix)\(String(repeating: "a", count: 129))\(goodFragment)"
        )
        emit(
            "reject_missing_fragment",
            "No payload at all.",
            expected: "reject", reason: "missing_fragment", rejectedAt: "link_parse",
            url: "https://\(linkHost)\(invitePathPrefix)\(Fx.contextId)"
        )
        emit(
            "reject_fragment_without_p_prefix",
            "The fragment must begin with the literal 'p='.",
            expected: "reject", reason: "invalid_fragment_payload", rejectedAt: "link_parse",
            url: "https://\(linkHost)\(invitePathPrefix)\(Fx.contextId)#\(b64u(messageJSON))"
        )
        emit(
            "reject_connect_session_id_not_a_uuid",
            "The connect path segment must parse as a UUID. Note that the /connect* parser collapses EVERY shape failure into one error, unlike /i/'s parser which distinguishes them — a port should not expect the two to report alike.",
            expected: "reject", reason: "invalid_link", rejectedAt: "link_parse",
            url: "https://\(linkHost)/connect/not-a-uuid#j=\(signedRequest.jws)"
        )
        emit(
            "reject_connect_accept_on_connect_path",
            "A leg-2 payload delivered under the leg-1 path prefix — and THE LINK PARSER ACCEPTS IT. Every connect fragment is a bare compact JWS (#j=), so the payload parses cleanly as the wrong type; only the pinned JWS purpose header catches it, one layer later. The lesson for a port is that the path prefix is NOT a security boundary and must never be treated as one: nothing may be trusted until the purpose header has been checked. RENAMED 2026-08-09: this case's `reason` used to read `wrong_jws_purpose`. At this layer a bad signature, a wrong JWS purpose AND a PoP signer mismatch are ONE reason, `proof_of_possession_failed`: a caller's only correct response to any of them is to reject the link. The other reason strings of the link layer (invalid_link, payload_too_large, malformed_payload, session_mismatch, missing_context_id, invalid_context_id, missing_fragment, invalid_fragment_payload, wrong_scheme, wrong_host, unsupported_path) are unchanged. `wrong_jws_purpose` also collided with jws.json's `invalid_header` for what is, at the JWS-verification layer, the identical underlying refusal (JWSError.invalidHeader — see jws.json's reject_connect_request_header_verified_as_connect_accept, the same purpose-swap scenario tested one layer down). `rejected_at: jws_purpose_check` is UNCHANGED and still accurate: it names the GATE that fails (the purpose-header comparison), not the value the caller-facing API surfaces for it — those are different axes, and only the latter was wrong. SPEC PASS 2026-12-03, NORMATIVE (TRANSPORT.md §14.3): a CONNECT LINK parser reports every failure of the leg's JWS — its header, its signature, its PoP signer binding — as proof_of_possession_failed; the JWS layer underneath (jws.json) keeps its own names (invalid_header here). Carriers are different: a carrier's JWS errors pass through unchanged (PROTOCOL.md §8.10.3).",
            expected: "reject", reason: "proof_of_possession_failed", rejectedAt: "jws_purpose_check",
            url: "https://\(linkHost)/connect/\(Fx.sessionId)#j=\(signedAccept.jws)"
        )
        emit(
            "reject_connect_link_leg1_session_id_mismatch",
            "A genuinely signed leg-1 payload — byte-identical compact JWS to accept_connect_link_leg1, still a valid JWSPurpose.connectRequest signature from alice — placed under a DIFFERENT, but still UUID-shaped, path session id. This case passes every earlier gate: https scheme, right host, right /connect/ prefix, a genuinely valid UUID path segment, a payload that decodes cleanly as SignedConnectRequest, and a JWS whose purpose header is correct. ONLY the path-vs-signed-payload session id comparison refuses it — PROTOCOL.md §8.4 (transcript binding) requires comparing the UNSIGNED path segment against the SIGNED session_id inside the payload and rejecting any mismatch. The SIGNED session_id must agree with the UNSIGNED path it arrived under, or the message is refused with session_mismatch. A port that trusts the path segment alone, without this comparison, accepts this case: a validly-signed message minted for one handshake session could be relabelled under a different session's path and still verify.",
            expected: "reject", reason: "session_mismatch", rejectedAt: "session_id_binding_check",
            url: "https://\(linkHost)/connect/\(Fx.otherSessionId)#j=\(signedRequest.jws)"
        )
        emit(
            "reject_connect_link_with_p_fragment",
            "0.7 round 2: a /connect* link whose fragment uses the 0.6 grammar '#p=<base64url of {\"jws\":...}>' instead of '#j=<compact JWS>'. Connect links accept only 'j='; '/i/' keeps 'p='. Refused at the grammar, before any decode, as legacy_protocol (TRANSPORT.md §14.2): every Dayward 0.6 connect link has this shape, so the person must learn that the other phone needs an update, not that the link is broken. RENAMED in the spec pass (2026-12-03): the reason was invalid_link.",
            expected: "reject", reason: "legacy_protocol", rejectedAt: "link_parse",
            url: "https://\(linkHost)/connect/\(Fx.sessionId)#p=\(b64u(try DaywardWireCoding.encoder().encode(signedRequest)))"
        )
        // A 0.6 JWS in a 0.7-shaped link: leg 1's exact signed payload,
        // re-signed by alice under 0.6's leg-1 header literal.
        let leg1PayloadSegment = try #require(signedRequest.jws.split(separator: ".").dropFirst().first.map(String.init))
        let leg1Payload = try #require(b64uDecode(leg1PayloadSegment))
        let v06RequestJWS = try JWS.signRaw(
            payload: leg1Payload,
            with: alice.signing,
            headerJSON: Data(#"{"alg":"EdDSA","typ":"rdv-connect-req+jws"}"#.utf8)
        )
        emit(
            "reject_connect_link_with_v06_jws",
            "A /connect/ link in the 0.7 grammar ('#j=<compact JWS>') whose JWS is a well-formed 0.6 token: leg 1's exact signed payload, genuinely Ed25519-signed by alice, under 0.6's header literal {\"alg\":\"EdDSA\",\"typ\":\"rdv-connect-req+jws\"} (one of the five 0.6 literals, jws.json reject_legacy_connect_request_header). The JWS layer reports legacy_protocol, and the link parser PASSES IT THROUGH instead of collapsing it into proof_of_possession_failed (TRANSPORT.md §14.3 step 11, decided 2026-12-03): the person must learn that the other phone needs an update. Every other JWS/PoP failure of a link leg still collapses. rejected_at is link_parse, as for every legacy_protocol in this file: the link parser refuses it, whichever layer named the reason. VERIFY-ONLY: hedged Ed25519.",
            expected: "reject", reason: "legacy_protocol", rejectedAt: "link_parse",
            url: "https://\(linkHost)/connect/\(Fx.sessionId)#j=\(v06RequestJWS)"
        )
        emit(
            "reject_connect_link_fragment_not_a_compact_jws",
            "A /connect/ link whose fragment starts with the literal 'j=' but carries no compact JWS (one segment, no dots). Refused at the grammar as invalid_fragment_payload (TRANSPORT.md §14.3): a connect fragment that is missing its 'j=' prefix, empty after it, or not three base64url segments joined by two dots is invalid_fragment_payload, never a JWS or PoP error, because no JWS was found to check.",
            expected: "reject", reason: "invalid_fragment_payload", rejectedAt: "link_parse",
            url: "https://\(linkHost)/connect/\(Fx.sessionId)#j=not-a-compact-jws"
        )
        // A leg-1 link over 1536 bytes. No legal request link is this long,
        // so the payload is signed directly (alice's own key, the real
        // purpose header) around a 900-byte display name that the
        // ConnectRequest initializer itself refuses.
        let longName = String(repeating: "é", count: 450)
        let longAgreementKey = alice.agreement.publicKey.rawRepresentation.base64EncodedString()
            .replacingOccurrences(of: "/", with: "\\/")
        let longCommitment = alice.pqSigningKeyCommitment.base64EncodedString()
            .replacingOccurrences(of: "/", with: "\\/")
        let longPayload = Data(#"{"agreement_public_key":"\#(longAgreementKey)","display_name":"\#(longName)","initiator_pq_signing_key_commitment":"\#(longCommitment)","sent_at":"2026-08-02T12:34:56Z","session_id":"\#(Fx.sessionId)","signing_did":"\#(alice.did)"}"#.utf8)
        let longJWS = try JWS.signClassical(payload: longPayload, with: alice.signer.ed25519, purpose: .connectRequest)
        let longURL = "https://\(linkHost)/connect/\(Fx.sessionId)#j=\(longJWS)"
        #expect(longURL.utf8.count > 1536, "the over-cap link is only \(longURL.utf8.count) bytes")
        emit(
            "reject_connect_link_over_1536_bytes",
            "A /connect/ link of more than 1536 UTF-8 bytes: an otherwise well-formed, genuinely signed leg 1 whose display_name is 900 UTF-8 bytes. A sender MUST NOT build a connect link over 1536 bytes and a receiver SHOULD refuse one before decoding it, as link_too_long (TRANSPORT.md §14.4). REASON ADVISORY: a receiver that skips the SHOULD decodes the payload and refuses the name instead (invalid_display_name, PROTOCOL.md §8.2). The verdict is not advisory.",
            expected: "reject", reason: "link_too_long", rejectedAt: "link_parse",
            url: longURL, reasonAdvisory: true
        )
        emit(
            "reject_fragment_one_byte_over_cap",
            "\(maxFragmentCharacters + 1) UTF-8 bytes after 'p='. The cap is measured in BYTES and enforced BEFORE any base64 or JSON decoding — a port that decodes first has a memory-amplification vector on an untrusted URL, and one that counts characters instead of bytes can be fed a multi-byte fragment many times the cap.",
            expected: "reject", reason: "payload_too_large", rejectedAt: "link_parse",
            urlPrefix: "https://\(linkHost)\(invitePathPrefix)ctx-oversize#p=",
            repeatUnit: "A", repeatCount: maxFragmentCharacters + 1
        )
        emit(
            "reject_fragment_at_cap_but_not_a_message",
            "Exactly \(maxFragmentCharacters) bytes: the size cap is INCLUSIVE, so this one gets PAST the size gate and fails later, on content. The pair of cases pins which side of the boundary is legal. Honest caveat: a parser may surface that later failure as a generic JSON decoding error rather than a named case — `malformed_payload` is the stable name this vector set gives it, and what the case really pins is the boundary, not the spelling. THIS IS ALSO, DELIBERATELY, the max_decoded_payload_bytes boundary: \(maxFragmentCharacters) unpadded base64url characters decode to exactly \(maxDecodedPayloadBytes) bytes (\(maxFragmentCharacters) × 3/4 = \(maxDecodedPayloadBytes)) — see `max_decoded_payload_bytes_note` below for why a case pinning that cap independently of the fragment-character cap is not possible.",
            expected: "reject", reason: "malformed_payload", rejectedAt: "payload_decode",
            urlPrefix: "https://\(linkHost)\(invitePathPrefix)ctx-atcap#p=",
            repeatUnit: "A", repeatCount: maxFragmentCharacters
        )
        emit(
            "reject_fragment_multibyte_under_char_cap_over_byte_cap",
            "8193 repetitions of a 4-byte UTF-8 character (𝄞, U+1D11E — the same non-ASCII probe relay_http.json's preflight_body_multibyte_counted_in_bytes uses). That is 8193 Unicode scalars / grapheme clusters, and 16386 UTF-16 code units — comfortably under the \(maxFragmentCharacters) cap by EITHER of those countings — but 32772 UTF-8 BYTES, 4 over the cap. TRANSPORT.md §14.4 names this exact attack ('a fragment of 4-byte emoji passes a 32768-character check while occupying four times that in memory'), and neither reject_fragment_one_byte_over_cap nor reject_fragment_at_cap_but_not_a_message exercises it: both use unit 'A', single-byte ASCII, where character-count and UTF-8-byte-count always coincide, so a port that counts characters (or UTF-16 units, or Unicode scalars) instead of UTF-8 bytes passes every OTHER size case in this file. Only a UTF-8 byte count rejects this one, at the same link_parse stage and with the same payload_too_large reason as the single-byte boundary case. The fragment's actual base64url-validity is irrelevant to this case — 𝄞 is not even in the base64url alphabet — because the size gate MUST run before any base64 decode is attempted, on the raw untrusted fragment text.",
            expected: "reject", reason: "payload_too_large", rejectedAt: "link_parse",
            urlPrefix: "https://\(linkHost)\(invitePathPrefix)ctx-multibyte#p=",
            repeatUnit: "𝄞", repeatCount: 8193
        )

        return vectorFile(
            set: "links",
            description: "A port proves it builds and parses the carried-link shapes: https-only, one fixed host, three connect path prefixes plus /i/, the payload in the FRAGMENT (/i/: p= + unpadded base64url of canonical wire JSON; /connect*: j= + the compact JWS verbatim), every connect link at most 1536 UTF-8 bytes, the PQ carrier of legs 2 and 3 with its mailbox and hash, and a byte-counted size cap enforced before any decode.",
            extra: [
                ("host", .str(linkHost)),
                ("invite_path_prefix", .str(invitePathPrefix)),
                ("connect_path_prefixes", .obj([
                    ("leg1_request", .str("/connect/")),
                    ("leg2_accept", .str("/connect-accept/")),
                    ("leg3_ack", .str("/connect-ack/"))
                ])),
                ("fragment_prefix", .str("p=")),
                ("connect_fragment_prefix", .str("j=")),
                ("max_connect_link_utf8_bytes", .int(1536)),
                ("pq_carrier_mailbox_label", .str("rdv-pq-carrier-v1")),
                ("max_pq_carrier_bytes", .int(ConnectPQCarrier.maxCarrierBytes)),
                ("max_fragment_utf8_bytes", .int(maxFragmentCharacters)),
                ("max_decoded_payload_bytes", .int(maxDecodedPayloadBytes)),
                // reject_fragment_at_cap_but_not_a_message sits exactly on this
                // boundary and on max_fragment_utf8_bytes' boundary, and that
                // is not an accident: base64url expands 4
                // characters to 3 bytes, and max_fragment_utf8_bytes (32768) is
                // exactly 4/3 × max_decoded_payload_bytes (24576), so the two
                // caps coincide BY CONSTRUCTION at every well-formed base64url
                // length. That also means max_decoded_payload_bytes can never
                // independently bind for a valid fragment — any fragment within
                // the character cap is, by base64 arithmetic, already within
                // the byte cap — so it exists as defense-in-depth (a second
                // gate that would still catch a bug in the character-cap check,
                // or a future change that raised one cap without the other)
                // rather than as a reachable boundary of its own today.
                ("max_decoded_payload_bytes_note", .str("Equal to max_fragment_utf8_bytes * 3/4 (32768 * 3/4 = 24576) — the two caps coincide by construction, so this cap cannot independently bind for any well-formed base64url fragment. reject_fragment_at_cap_but_not_a_message sits on this boundary deliberately, not by accident.")),
                ("rejected_at_values", .obj([
                    ("link_parse", .str("the URL grammar itself refuses it")),
                    ("payload_decode", .str("the URL is well-formed; the fragment's decoded bytes are not a valid message")),
                    ("jws_purpose_check", .str("the URL AND the payload are both well-formed; only the pinned JWS purpose header refuses it — note this names the GATE, not the caller-facing reason string; see reason_string_renames below")),
                    ("session_id_binding_check", .str("the URL, the payload, and the JWS purpose are all well-formed and correctly signed; only the comparison between the path's session id and the SIGNED session_id inside the payload refuses it (PROTOCOL.md §8.4, transcript binding)"))
                ])),
                // The vector file's own record of a reason-string rename, in
                // the format VECTOR_FORMAT.md rule 5 asks for a case RENAME.
                // Part of the frozen vector bytes.
                ("reason_string_renames", .arr([
                    .obj([
                        ("case", .str("reject_connect_accept_on_connect_path")),
                        ("field", .str("reason")),
                        ("old_value", .str("wrong_jws_purpose")),
                        ("new_value", .str("proof_of_possession_failed")),
                        ("changed", .str("2026-08-09")),
                        ("why", .str("wrong_jws_purpose was the one reason string in this file that the link layer does not report. At this layer a bad signature, a wrong JWS purpose and a PoP signer mismatch are ONE reason, proof_of_possession_failed: a caller's only correct response to any of them is to reject the link. jws.json's invalid_header, tested one layer down against the real JWSError enum, is UNCHANGED — it is the correct, more general name for that lower layer and also covers three non-purpose header malformations this file does not exercise. A port that already matches on the string wrong_jws_purpose for this one case needs to accept proof_of_possession_failed instead; nothing else about the case (its name, URL, or rejected_at value) changed."))
                    ]),
                    .obj([
                        ("case", .str("reject_connect_link_with_p_fragment")),
                        ("field", .str("reason")),
                        ("old_value", .str("invalid_link")),
                        ("new_value", .str("legacy_protocol")),
                        ("changed", .str("2026-12-03")),
                        ("why", .str("Every Dayward 0.6 connect link carries '#p='. invalid_link told the person the link was broken; legacy_protocol tells them the other phone needs an update, the same reason a 0.6 QR (one_scan.json reject_qr_legacy_invite) and a 0.6 JWS header (jws.json) already give. TRANSPORT.md §14.2."))
                    ])
                ])),
                ("url_repeat_rule", .str("A case carries either `url` (a literal) or `url_repeat: {prefix, unit, count}`, whose URL is `prefix` followed by `unit` repeated `count` times. Used only for the two fragment size-boundary cases, whose literals would be 32 KB each. The case remains self-contained.")),
                ("provenance", .obj([
                    ("warning", .str("THE LINK GRAMMAR IS NOT IMPLEMENTED IN THE SWIFT PACKAGE. It lives in a client application; these constants and reject reasons are transcribed from it, not executed by the generator. The host is the one these vectors use; a client sets its own.")),
                    ("grammar_source", .arr([
                        .str("a client application, not part of this package")
                    ])),
                    ("executed_by_generator", .arr([
                        .str("the fragment payload bytes (canonical DaywardKit wire JSON; for /connect* the compact JWS)"),
                        .str("the PQ carriers, their hashes and their mailbox addresses (ConnectFlow)"),
                        .str("unpadded base64url encoding of that payload")
                    ])),
                    ("not_executed_by_generator", .arr([
                        .str("reject reason strings"),
                        .str("the order in which the parser applies its checks")
                    ]))
                ]))
            ],
            cases: cases
        )
    }

    // ---------------------------------------------------------------
    // one_scan (one-scan pairing: mailbox derivation, the QR payload,
    // the deposit/confirm messages, and the two new key-confirmation legs)
    // ---------------------------------------------------------------
    //
    // FULLY DETERMINISTIC, byte-comparable, unlike `jws.json`/`envelope.json`
    // — every value here is either a plain SHA-256 (mailbox derivation,
    // qr/deposit hashes), canonical JSON (no signing, no AEAD), or an
    // HMAC-SHA256 tag (`ConnectKeyConfirmation.tag` — deterministic, unlike
    // CryptoKit's hedged Ed25519 signing or `ChaChaPoly.seal`'s random
    // nonce). A separate set rather than part of `key_confirmation.json`,
    // whose consuming test has a two-way
    // `leg == "accept" ? .accept : .ack` mapping.

    @Test("one_scan.json — mailbox derivation, QR payload, deposit/confirm/decline messages, the deposit binding hash, and the one-scan key-confirmation legs")
    func oneScanVectors() throws {
        let bytes = try ensureVectorFile(set: "one_scan", deterministic: true) {
            try Self.makeOneScanVectors()
        }

        for testCase in try loadCases(bytes) {
            switch try testCase.string("kind") {
            case "mailbox_derivation":
                let cap = try OneScanCapability(bytes: [UInt8](try testCase.data("capability_b64")))
                let mid = OneScanMailbox.derive(capability: cap)
                #expect(mid == (try testCase.string("mailbox_id_hex")), "mailbox id mismatch: \(testCase.name)")
                try RelayPreflight.validate(pairId: mid)

            case "invite_canonical_encoding":
                try Self.runCanonicalEncodingCase(testCase) { json in
                    try DaywardWireCoding.encoder().encode(
                        try DaywardWireCoding.decode(OneScanInvite.self, from: json)
                    )
                } rejectReason: { error in Self.oneScanRejectReason(error) }

            case "deposit_canonical_encoding":
                try Self.runCanonicalEncodingCase(testCase) { json in
                    try DaywardWireCoding.encoder().encode(
                        try DaywardWireCoding.decode(OneScanDeposit.self, from: json)
                    )
                } rejectReason: { error in Self.oneScanRejectReason(error) }

            case "confirm_canonical_encoding":
                try Self.runCanonicalEncodingCase(testCase) { json in
                    try DaywardWireCoding.encoder().encode(
                        try DaywardWireCoding.decode(OneScanConfirm.self, from: json)
                    )
                } rejectReason: { error in Self.oneScanRejectReason(error) }

            case "decline_canonical_encoding":
                try Self.runCanonicalEncodingCase(testCase) { json in
                    try DaywardWireCoding.encoder().encode(
                        try DaywardWireCoding.decode(OneScanDecline.self, from: json)
                    )
                } rejectReason: { error in Self.oneScanRejectReason(error) }

            case "deposit_binding_hash":
                // The same message, transmitted two ways, must hash to one
                // value. A port that hashes what it received instead of the
                // signed JWS gets `wrapper_canonical_hash_hex` and strands the
                // pair.
                let canonical = try DaywardWireCoding.decode(
                    OneScanFirstContactMessage.self, from: try testCase.data("wrapper_json_b64")
                )
                let reserialized = try DaywardWireCoding.decode(
                    OneScanFirstContactMessage.self, from: try testCase.data("reserialized_wrapper_json_b64")
                )
                let expectedHash = try testCase.string("deposit_hash_hex")
                let wrapperHash = try testCase.string("wrapper_canonical_hash_hex")
                #expect(canonical.envelope.jws == (try testCase.string("jws")), "jws mismatch: \(testCase.name)")
                #expect(canonical.envelope.jws == reserialized.envelope.jws, "the two wrappers carry different JWS: \(testCase.name)")
                #expect(canonical.depositBindingHash() == expectedHash, "deposit hash mismatch: \(testCase.name)")
                #expect(
                    reserialized.depositBindingHash() == expectedHash,
                    "a reserialized wrapper produced a DIFFERENT deposit hash: \(testCase.name)"
                )
                #expect(
                    OneScanHashing.sha256Hex(try testCase.data("wrapper_json_b64")) == wrapperHash,
                    "published wrapper hash is not the hash of the published wrapper: \(testCase.name)"
                )
                #expect(expectedHash != wrapperHash, "the case cannot tell the two derivations apart: \(testCase.name)")

            case "qr_code":
                let text = try testCase.string("qr_text")
                if testCase.accepts {
                    let scanned = try OneScanQRCode.decode(text)
                    #expect(
                        (try scanned.invite.canonicalEncoded()) == (try testCase.data("canonical_bytes_b64")),
                        "canonical bytes mismatch: \(testCase.name)"
                    )
                    #expect(try OneScanQRCode.encode(scanned.invite) == text, "re-encode mismatch: \(testCase.name)")
                } else {
                    do {
                        _ = try OneScanQRCode.decode(text)
                        Issue.record("case \(testCase.name) should have been rejected (\(testCase.reason))")
                    } catch {
                        #expect(Self.oneScanRejectReason(error) == testCase.reason, "wrong reason for \(testCase.name): \(error)")
                    }
                }

            case "key_confirmation":
                let leg: ConnectConfirmationLeg
                switch try testCase.string("leg") {
                case "one_scan_deposit": leg = .oneScanDeposit
                case "one_scan_claim": leg = .oneScanClaim
                case "check_code": leg = .checkCode
                case "one_scan_decline": leg = .oneScanDecline
                default: leg = .oneScanClaim
                }
                let transcript = try ConnectConfirmationTranscript(
                    leg: leg,
                    sessionId: try testCase.string("session_id"),
                    bindingHash: try testCase.string("binding_hash"),
                    initiatorDID: try testCase.string("initiator_did"),
                    initiatorAgreementPublicKey: try testCase.data("initiator_agreement_public_key_b64"),
                    responderDID: try testCase.string("responder_did"),
                    responderAgreementPublicKey: try testCase.data("responder_agreement_public_key_b64")
                )
                if leg.usesPairSecret {
                    // 0.7: the claim leg is keyed from the given PairSecret.
                    let pairSecret = try PairSecret(rawRepresentation: try testCase.data("pair_secret_b64"))
                    let tag = try ConnectKeyConfirmation.tag(for: transcript, pairSecret: pairSecret)
                    #expect(testCase.accepts, "no PairSecret-leg reject case is defined here: \(testCase.name)")
                    #expect(tag == (try testCase.data("tag_b64")), "tag mismatch: \(testCase.name)")
                    #expect(try ConnectKeyConfirmation.verify(tag, for: transcript, pairSecret: pairSecret), "\(testCase.name)")
                    continue
                }
                let mine = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: try testCase.data("my_agreement_private_key_b64"))
                let peer = try testCase.data("peer_agreement_public_key_b64")
                let tag = try ConnectKeyConfirmation.tag(for: transcript, myAgreementPrivateKey: mine, peerAgreementPublicKey: peer)
                if testCase.accepts {
                    #expect(tag == (try testCase.data("tag_b64")), "tag mismatch: \(testCase.name)")
                    let valid = try ConnectKeyConfirmation.verify(tag, for: transcript, myAgreementPrivateKey: mine, peerAgreementPublicKey: peer)
                    #expect(valid, "verify() rejected its own tag: \(testCase.name)")
                    // Cases carrying a `check_code` field ALSO pin the
                    // RENDERING step (tag -> 6 decimal digits), not merely the
                    // tag itself.
                    if let expectedCheckCode = testCase.optionalString("check_code") {
                        #expect(OneScanCheckCode.render(tag) == expectedCheckCode, "check_code mismatch: \(testCase.name)")
                    }
                } else {
                    let carried = try testCase.data("tag_b64")
                    let wrongPeer = try testCase.data("wrong_peer_agreement_public_key_b64")
                    let valid = try ConnectKeyConfirmation.verify(carried, for: transcript, myAgreementPrivateKey: mine, peerAgreementPublicKey: wrongPeer)
                    #expect(!valid, "case \(testCase.name) should NOT verify against the substituted key")
                }

            case "check_code_digits":
                // The RENDERING step in isolation: a 32-byte HMAC tag reduced
                // mod 10^6 and zero-padded to 6 digits, vectorized independent
                // of a full ECDH so a port can check this step alone.
                let material = try testCase.data("material_b64")
                #expect(
                    OneScanCheckCode.render(material) == (try testCase.string("check_code")),
                    "check_code_digits mismatch: \(testCase.name)"
                )

            default:
                Issue.record("unknown case kind in one_scan.json: \(testCase.name)")
            }
        }
    }

    private static func runCanonicalEncodingCase(
        _ testCase: VectorCase,
        recanonicalize: (Data) throws -> Data,
        rejectReason: (Error) -> String
    ) throws {
        let input = try testCase.data("input_json_b64")
        if testCase.accepts {
            let out = try recanonicalize(input)
            #expect(out == (try testCase.data("canonical_bytes_b64")), "canonical bytes mismatch: \(testCase.name)")
        } else {
            do {
                _ = try recanonicalize(input)
                Issue.record("case \(testCase.name) should have been rejected (\(testCase.reason))")
            } catch {
                #expect(rejectReason(error) == testCase.reason, "wrong reason for \(testCase.name): \(error)")
            }
        }
    }

    private static func oneScanRejectReason(_ error: Error) -> String {
        if let capability = error as? OneScanCapabilityError {
            switch capability {
            case .invalidLength: return "invalid_capability_length"
            case .invalidHexString: return "invalid_capability_hex_string"
            }
        }
        if let qr = error as? OneScanQRCodeError {
            switch qr {
            case .invalidScheme: return "invalid_scheme"
            case .payloadTooLarge: return "payload_too_large"
            case .malformedBase64: return "malformed_base64"
            case .malformedPayload: return "malformed_payload"
            case .legacyProtocol: return "legacy_protocol"
            }
        }
        return wireRejectReason(error)
    }

    private static func makeOneScanVectors() throws -> Data {
        var cases: [JV] = []
        let alice = try Fx.alice()
        let bob = try Fx.bob()
        let mallory = try Fx.mallory()
        let sessionId = "one-scan-vector-session-0001"
        let expiresAt = "2026-08-10T09:05:00Z"

        // --- mailbox_derivation -----------------------------------------
        func mailboxCase(_ name: String, _ note: String, capBytes: [UInt8]) throws {
            let cap = try OneScanCapability(bytes: capBytes)
            cases.append(.obj([
                ("name", .str(name)), ("kind", .str("mailbox_derivation")), ("note", .str(note)),
                ("expected", .str("accept")),
                ("capability_b64", .str(b64u(Data(capBytes)))),
                ("mailbox_id_hex", .str(OneScanMailbox.derive(capability: cap)))
            ]))
        }
        try mailboxCase(
            "accept_all_zero_capability",
            "mid = lowercase-hex SHA-256 over the ASCII bytes \"rdv-mbox-v1\" concatenated with the raw 16 capability bytes — no length prefix, no separator (see OneScanMailbox.derive's doc for why that is safe here specifically: both operands have a fixed, pinned length).",
            capBytes: [UInt8](repeating: 0x00, count: 16)
        )
        try mailboxCase("accept_all_ff_capability", "Same construction, opposite byte pattern.", capBytes: [UInt8](repeating: 0xFF, count: 16))
        try mailboxCase("accept_ascending_capability", "A non-repeating byte pattern.", capBytes: Array(0..<16).map(UInt8.init))

        // --- invite_canonical_encoding ------------------------------------
        let invite = try OneScanInvite(
            initiatorDisplayName: "Alice's iPhone",
            capability: try OneScanCapability(bytes: [UInt8](repeating: 0x42, count: 16)),
            initiatorDID: alice.did,
            initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
            initiatorPQSigningKeyCommitment: alice.pqSigningKeyCommitment,
            sessionId: sessionId,
            expiresAt: try #require(dateFromISO8601(expiresAt))
        )
        let inviteJSON = try DaywardWireCoding.encoder().encode(invite)
        cases.append(.obj([
            ("name", .str("accept_alice_invite")), ("kind", .str("invite_canonical_encoding")),
            ("note", .str("A genuine OneScanInvite, canonical DaywardWireCoding bytes (snake_case keys, sorted, whole-second expires_at). Round-tripping this through decode->encode in any port must reproduce these exact bytes, since B hashes them for qr_payload_hash.")),
            ("expected", .str("accept")),
            ("input_json_b64", .str(b64u(inviteJSON))),
            ("canonical_bytes_b64", .str(b64u(inviteJSON)))
        ]))
        let qrPayloadHash = OneScanHashing.sha256Hex(inviteJSON)
        cases.append(.obj([
            ("name", .str("qr_payload_hash_of_alice_invite")), ("kind", .str("mailbox_derivation")),
            ("note", .str("Not a mailbox — reuses this case's shape to publish the qr_payload_hash a port should get when hashing accept_alice_invite's own canonical_bytes_b64, so a deposit/confirm implementation can cross-check independently of this file's other cases.")),
            ("expected", .str("accept")),
            ("capability_b64", .str(b64u(Data(invite.capability.bytes)))),
            ("mailbox_id_hex", .str(invite.mailboxId))
        ]))
        _ = qrPayloadHash // published separately below, in the deposit case

        func inviteReject(_ name: String, _ note: String, json: String, reason: String) {
            cases.append(.obj([
                ("name", .str(name)), ("kind", .str("invite_canonical_encoding")), ("note", .str(note)),
                ("expected", .str("reject")),
                ("input_json_b64", .str(b64u(Data(json.utf8)))),
                ("reason", .str(reason))
            ]))
        }
        let aliceKeyB64 = alice.agreement.publicKey.rawRepresentation.base64EncodedString()
        let aliceCommitB64 = alice.pqSigningKeyCommitment.base64EncodedString()
        inviteReject(
            "reject_empty_display_name",
            "initiator_display_name is empty after trimming.",
            json: #"{"capability":"\#(String(repeating: "0", count: 32))","expires_at":"\#(expiresAt)","initiator_agreement_public_key":"\#(aliceKeyB64)","initiator_did":"\#(alice.did)","initiator_display_name":"   ","initiator_pq_signing_key_commitment":"\#(aliceCommitB64)","session_id":"\#(sessionId)"}"#,
            reason: "invalid_display_name"
        )
        inviteReject(
            "reject_bidi_control_display_name",
            "initiator_display_name carries U+202E RIGHT-TO-LEFT OVERRIDE (a \\u202e JSON escape) between two ordinary words. SECURITY.md §15.4, on the flow whose confirmation prompt is literally \"Connect with «name»?\" — see §15.4a for why that sentence is already the weakest link in this flow, and why an attacker-chosen name that can also REORDER it is worse than one that merely lies. THE REASON IS invalid_display_name, the same string reject_empty_display_name above carries. The shared display-name check runs first, so the reason string is the same one the three-leg flow gives.",
            json: #"{"capability":"\#(String(repeating: "0", count: 32))","expires_at":"\#(expiresAt)","initiator_agreement_public_key":"\#(aliceKeyB64)","initiator_did":"\#(alice.did)","initiator_display_name":"Alice\#u{202E}ecilA","initiator_pq_signing_key_commitment":"\#(aliceCommitB64)","session_id":"\#(sessionId)"}"#,
            reason: "invalid_display_name"
        )
        inviteReject(
            "reject_invite_display_name_over_256_utf8_bytes",
            "initiator_display_name is 85 × '€' + 'é': 257 UTF-8 bytes in 86 Unicode scalars. The display_name cap is 256 UTF-8 BYTES since wire 0.2 (PROTOCOL.md §8.2; TRANSPORT.md §13.10.2 uses the same rule), so a 0.6 scanner, which counted scalars, accepted this invite and a 0.7 one refuses it as invalid_display_name.",
            json: #"{"capability":"\#(String(repeating: "0", count: 32))","expires_at":"\#(expiresAt)","initiator_agreement_public_key":"\#(aliceKeyB64)","initiator_did":"\#(alice.did)","initiator_display_name":"\#(String(repeating: "€", count: 85) + "é")","initiator_pq_signing_key_commitment":"\#(aliceCommitB64)","session_id":"\#(sessionId)"}"#,
            reason: "invalid_display_name"
        )
        inviteReject(
            "reject_wrong_length_agreement_key",
            "initiator_agreement_public_key is 31 bytes, not 32.",
            json: #"{"capability":"\#(String(repeating: "0", count: 32))","expires_at":"\#(expiresAt)","initiator_agreement_public_key":"\#(Data(repeating: 1, count: 31).base64EncodedString())","initiator_did":"\#(alice.did)","initiator_display_name":"A","initiator_pq_signing_key_commitment":"\#(aliceCommitB64)","session_id":"\#(sessionId)"}"#,
            reason: "invalid_agreement_key"
        )
        inviteReject(
            "reject_malformed_capability_hex",
            "capability is not 32 lowercase-hex characters.",
            json: #"{"capability":"not-hex","expires_at":"\#(expiresAt)","initiator_agreement_public_key":"\#(aliceKeyB64)","initiator_did":"\#(alice.did)","initiator_display_name":"A","initiator_pq_signing_key_commitment":"\#(aliceCommitB64)","session_id":"\#(sessionId)"}"#,
            reason: "invalid_capability_hex_string"
        )
        inviteReject(
            "reject_wrong_length_pq_signing_key_commitment",
            "initiator_pq_signing_key_commitment is 31 bytes, not 32. It is SHA-256 of the initiator's ML-DSA-65 public key; the scanner compares it with the key the first-contact message carries before pinning anything.",
            json: #"{"capability":"\#(String(repeating: "0", count: 32))","expires_at":"\#(expiresAt)","initiator_agreement_public_key":"\#(aliceKeyB64)","initiator_did":"\#(alice.did)","initiator_display_name":"A","initiator_pq_signing_key_commitment":"\#(Data(repeating: 1, count: 31).base64EncodedString())","session_id":"\#(sessionId)"}"#,
            reason: "invalid_pq_signing_key_commitment"
        )
        inviteReject(
            "reject_invite_without_pq_signing_key_commitment",
            "A Dayward 0.6 invite: every other field is valid but initiator_pq_signing_key_commitment is absent. As a bare invite this is a decode failure; through OneScanQRCode.decode it is reported as legacy_protocol (see reject_qr_legacy_invite).",
            json: #"{"capability":"\#(String(repeating: "0", count: 32))","expires_at":"\#(expiresAt)","initiator_agreement_public_key":"\#(aliceKeyB64)","initiator_did":"\#(alice.did)","initiator_display_name":"A","session_id":"\#(sessionId)"}"#,
            reason: "malformed_payload"
        )

        // --- deposit_canonical_encoding -----------------------------------
        let depositTranscript = try ConnectConfirmationTranscript(
            leg: .oneScanDeposit, sessionId: sessionId, bindingHash: qrPayloadHash,
            initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
            responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
        )
        let depositTag = try ConnectKeyConfirmation.tag(
            for: depositTranscript, myAgreementPrivateKey: bob.agreement, peerAgreementPublicKey: alice.agreement.publicKey.rawRepresentation
        )
        let deposit = try OneScanDeposit(
            responderDisplayName: "Bob's iPad", sessionId: sessionId, qrPayloadHash: qrPayloadHash,
            responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation,
            keyConfirmation: depositTag,
            responderPQSigningPublicKey: bob.pqSigningPublicKey, responderKEMPublicKey: bob.kemPublicKey
        )
        let depositJSON = try DaywardWireCoding.encoder().encode(deposit)
        cases.append(.obj([
            ("name", .str("accept_bob_deposit")), ("kind", .str("deposit_canonical_encoding")),
            ("note", .str("A genuine OneScanDeposit answering accept_alice_invite, carrying a REAL rdv-kc-v1 .oneScanDeposit tag (see this file's key_confirmation cases below for the tag's own transcript/derivation).")),
            ("expected", .str("accept")),
            ("input_json_b64", .str(b64u(depositJSON))),
            ("canonical_bytes_b64", .str(b64u(depositJSON)))
        ]))
        cases.append(.obj([
            ("name", .str("reject_deposit_wrong_length_qr_payload_hash")), ("kind", .str("deposit_canonical_encoding")),
            ("note", .str("qr_payload_hash is 8 hex characters, not 64.")),
            ("expected", .str("reject")),
            ("input_json_b64", .str(b64u(Data(
                #"{"key_confirmation":"\#(depositTag.base64EncodedString())","qr_payload_hash":"deadbeef","responder_agreement_public_key":"\#(bob.agreement.publicKey.rawRepresentation.base64EncodedString())","responder_did":"\#(bob.did)","responder_display_name":"Bob","responder_kem_public_key":"\#(bob.kemPublicKey.base64EncodedString())","responder_pq_signing_public_key":"\#(bob.pqSigningPublicKey.base64EncodedString())","session_id":"\#(sessionId)"}"#.utf8
            )))),
            ("reason", .str("invalid_qr_payload_hash"))
        ]))

        // --- confirm_canonical_encoding ------------------------------------
        let depositJWSHash = OneScanHashing.sha256Hex(depositJSON) // stand-in for a real SignedEnvelope.jws hash
        let claimTranscript = try ConnectConfirmationTranscript(
            leg: .oneScanClaim, sessionId: sessionId, bindingHash: depositJWSHash,
            initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
            responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
        )
        // 0.7: the claim leg is keyed from the PairSecret. A FIXED secret
        // keeps this file deterministic; the X-Wing ciphertext carried in the
        // confirm is fixed filler of the right length (a real one is
        // randomized — its derivation is pinned by PostQuantumTests).
        let claimPairSecret = try PairSecret(rawRepresentation: Data(SHA256.hash(data: Data("dayward-vector-one-scan-pair-secret".utf8))))
        let claimTag = try ConnectKeyConfirmation.tag(for: claimTranscript, pairSecret: claimPairSecret)
        let fillerCiphertext = Data(repeating: 0x42, count: PostQuantumSizes.kemCiphertext)
        let confirm = try OneScanConfirm(sessionId: sessionId, depositHash: depositJWSHash, keyConfirmation: claimTag, kemCiphertext: fillerCiphertext)
        let confirmJSON = try DaywardWireCoding.encoder().encode(confirm)
        cases.append(.obj([
            ("name", .str("accept_alice_confirm")), ("kind", .str("confirm_canonical_encoding")),
            ("note", .str("A OneScanConfirm answering accept_bob_deposit, carrying a REAL .oneScanClaim tag keyed from the PairSecret of accept_one_scan_claim_tag, and a fixed 1120-byte filler kem_ciphertext (a real ciphertext is randomized).")),
            ("expected", .str("accept")),
            ("input_json_b64", .str(b64u(confirmJSON))),
            ("canonical_bytes_b64", .str(b64u(confirmJSON)))
        ]))
        cases.append(.obj([
            ("name", .str("reject_confirm_short_deposit_hash")), ("kind", .str("confirm_canonical_encoding")),
            ("note", .str("deposit_hash is too short to be a SHA-256 hex digest.")),
            ("expected", .str("reject")),
            ("input_json_b64", .str(b64u(Data(
                #"{"deposit_hash":"short","kem_ciphertext":"\#(fillerCiphertext.base64EncodedString())","key_confirmation":"\#(claimTag.base64EncodedString())","session_id":"\#(sessionId)"}"#.utf8
            )))),
            ("reason", .str("invalid_deposit_hash"))
        ]))

        // --- qr_code ---------------------------------------------------
        let qrText = try OneScanQRCode.encode(invite)
        cases.append(.obj([
            ("name", .str("accept_alice_invite_qr")), ("kind", .str("qr_code")),
            ("note", .str("scheme + base64url(canonical OneScanInvite bytes) — the literal string A's QR carries.")),
            ("expected", .str("accept")),
            ("qr_text", .str(qrText)),
            ("canonical_bytes_b64", .str(b64u(inviteJSON)))
        ]))
        cases.append(.obj([
            ("name", .str("reject_qr_wrong_scheme")), ("kind", .str("qr_code")),
            ("note", .str("Right payload, wrong scheme tag — `rdv2p:` instead of `rdv1p:`.")),
            ("expected", .str("reject")),
            ("qr_text", .str("rdv2p:" + qrText.dropFirst(OneScanQRCode.scheme.count))),
            ("reason", .str("invalid_scheme"))
        ]))
        let legacyInviteJSON = Data(#"{"capability":"\#(String(repeating: "4", count: 32))","expires_at":"\#(expiresAt)","initiator_agreement_public_key":"\#(aliceKeyB64)","initiator_did":"\#(alice.did)","initiator_display_name":"Alice's iPhone","session_id":"\#(sessionId)"}"#.utf8)
        cases.append(.obj([
            ("name", .str("reject_qr_legacy_invite")), ("kind", .str("qr_code")),
            ("note", .str("A Dayward 0.6 QR: the right scheme and a well-formed invite with no initiator_pq_signing_key_commitment. Refused as legacy_protocol (not malformed_payload), so an app can tell the user the other phone must update.")),
            ("expected", .str("reject")),
            ("qr_text", .str(OneScanQRCode.scheme + b64u(legacyInviteJSON))),
            ("reason", .str("legacy_protocol"))
        ]))

        // --- key_confirmation (the two one-scan legs, worked examples) ---------
        cases.append(.obj([
            ("name", .str("accept_one_scan_deposit_tag")), ("kind", .str("key_confirmation")),
            ("note", .str("B's rdv-kc-v1 tag for leg .oneScanDeposit — SAME construction as .accept, binding the QR's own canonical-bytes hash instead of a requestHash.")),
            ("expected", .str("accept")), ("leg", .str("one_scan_deposit")),
            ("session_id", .str(sessionId)), ("binding_hash", .str(qrPayloadHash)),
            ("initiator_did", .str(alice.did)),
            ("initiator_agreement_public_key_b64", .str(b64u(alice.agreement.publicKey.rawRepresentation))),
            ("responder_did", .str(bob.did)),
            ("responder_agreement_public_key_b64", .str(b64u(bob.agreement.publicKey.rawRepresentation))),
            ("my_agreement_private_key_b64", .str(b64u(bob.agreement.rawRepresentation))),
            ("peer_agreement_public_key_b64", .str(b64u(alice.agreement.publicKey.rawRepresentation))),
            ("tag_b64", .str(b64u(depositTag)))
        ]))
        cases.append(.obj([
            ("name", .str("accept_one_scan_claim_tag")), ("kind", .str("key_confirmation")),
            ("note", .str("A's tag for leg .oneScanClaim — SAME construction as .ack (keyed from the PairSecret: HKDF-SHA256(pair_secret, salt \"dayward-v2\", info LP([\"dayward/kc/v2\", session_id]))), binding the deposit's transmitted-bytes hash instead of an acceptHash. The pair secret is given; the other legs in this file stay X25519-keyed (rdv-kc-v1).")),
            ("expected", .str("accept")), ("leg", .str("one_scan_claim")),
            ("session_id", .str(sessionId)), ("binding_hash", .str(depositJWSHash)),
            ("initiator_did", .str(alice.did)),
            ("initiator_agreement_public_key_b64", .str(b64u(alice.agreement.publicKey.rawRepresentation))),
            ("responder_did", .str(bob.did)),
            ("responder_agreement_public_key_b64", .str(b64u(bob.agreement.publicKey.rawRepresentation))),
            ("pair_secret_b64", .str(b64u(claimPairSecret.rawRepresentation))),
            ("tag_b64", .str(b64u(claimTag)))
        ]))
        cases.append(.obj([
            ("name", .str("reject_one_scan_deposit_tag_against_substituted_key")), ("kind", .str("key_confirmation")),
            ("note", .str("Bob's genuine deposit tag, checked by Alice against MALLORY's agreement key instead of Bob's real one (an unknown-key-share style substitution) — must not verify.")),
            ("expected", .str("reject")), ("leg", .str("one_scan_deposit")), ("reason", .str("tag_mismatch")),
            ("session_id", .str(sessionId)), ("binding_hash", .str(qrPayloadHash)),
            ("initiator_did", .str(alice.did)),
            ("initiator_agreement_public_key_b64", .str(b64u(alice.agreement.publicKey.rawRepresentation))),
            ("responder_did", .str(bob.did)),
            ("responder_agreement_public_key_b64", .str(b64u(mallory.agreement.publicKey.rawRepresentation))),
            ("my_agreement_private_key_b64", .str(b64u(bob.agreement.rawRepresentation))),
            ("peer_agreement_public_key_b64", .str(b64u(alice.agreement.publicKey.rawRepresentation))),
            ("tag_b64", .str(b64u(depositTag))),
            ("wrong_peer_agreement_public_key_b64", .str(b64u(mallory.agreement.publicKey.rawRepresentation)))
        ]))

        // --- key_confirmation / check_code_digits (the CheckCode) ---
        //
        // SAME sessionId/qrPayloadHash/DIDs/keys as accept_one_scan_deposit_tag
        // above — deliberately, so a port can cross-check that K_conf (which
        // depends only on the ECDH + sessionId, never the leg label) is
        // IDENTICAL across `.oneScanDeposit` and `.checkCode` for the same
        // session, and only the transcript's label/bindingHash differ.
        let checkCodeTranscript = try ConnectConfirmationTranscript(
            leg: .checkCode, sessionId: sessionId, bindingHash: qrPayloadHash,
            initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
            responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
        )
        let checkCodeTag = try ConnectKeyConfirmation.tag(
            for: checkCodeTranscript, myAgreementPrivateKey: bob.agreement, peerAgreementPublicKey: alice.agreement.publicKey.rawRepresentation
        )
        let checkCode = OneScanCheckCode.render(checkCodeTag)
        cases.append(.obj([
            ("name", .str("accept_one_scan_checkcode_tag")), ("kind", .str("key_confirmation")),
            ("note", .str("The human-compared CheckCode tag for leg .checkCode: SAME K_conf as accept_one_scan_deposit_tag (same session_id, same ECDH keys — K_conf depends on neither the leg label nor binding_hash), only the transcript's label and this case's own check_code differ. Both roles derive the IDENTICAL tag/digits — see OneScanCheckCodeTests.computeIsSymmetricBetweenBothSides.")),
            ("expected", .str("accept")), ("leg", .str("check_code")),
            ("session_id", .str(sessionId)), ("binding_hash", .str(qrPayloadHash)),
            ("initiator_did", .str(alice.did)),
            ("initiator_agreement_public_key_b64", .str(b64u(alice.agreement.publicKey.rawRepresentation))),
            ("responder_did", .str(bob.did)),
            ("responder_agreement_public_key_b64", .str(b64u(bob.agreement.publicKey.rawRepresentation))),
            ("my_agreement_private_key_b64", .str(b64u(bob.agreement.rawRepresentation))),
            ("peer_agreement_public_key_b64", .str(b64u(alice.agreement.publicKey.rawRepresentation))),
            ("tag_b64", .str(b64u(checkCodeTag))),
            ("check_code", .str(checkCode))
        ]))
        cases.append(.obj([
            ("name", .str("check_code_digits_all_zero")), ("kind", .str("check_code_digits")),
            ("note", .str("The RENDERING step alone (32-byte material -> 6 decimal digits), vectorized independent of any ECDH: an all-zero tag reduces to remainder 0, rendered as \"000000\" — proves the zero-pad, not merely the modulus arithmetic.")),
            ("expected", .str("accept")),
            ("material_b64", .str(b64u(Data(repeating: 0x00, count: 32)))),
            ("check_code", .str(OneScanCheckCode.render(Data(repeating: 0x00, count: 32))))
        ]))
        cases.append(.obj([
            ("name", .str("check_code_digits_all_ff")), ("kind", .str("check_code_digits")),
            ("note", .str("All-0xFF material: (2^256 - 1) mod 1_000_000, big-endian base-256 — the opposite byte pattern from the all-zero case.")),
            ("expected", .str("accept")),
            ("material_b64", .str(b64u(Data(repeating: 0xFF, count: 32)))),
            ("check_code", .str(OneScanCheckCode.render(Data(repeating: 0xFF, count: 32))))
        ]))
        cases.append(.obj([
            ("name", .str("check_code_digits_from_checkcode_tag")), ("kind", .str("check_code_digits")),
            ("note", .str("The SAME 32-byte tag accept_one_scan_checkcode_tag carries, run through the rendering step alone — a port that vectorizes the two steps separately can cross-check them here.")),
            ("expected", .str("accept")),
            ("material_b64", .str(b64u(checkCodeTag))),
            ("check_code", .str(checkCode))
        ]))

        // --- deposit_binding_hash ----------------------------- ----------
        //
        // WHAT THIS CASE EXISTS TO STOP. `OneScanConfirm.depositHash` binds
        // the deposit. If it bound the TRANSMITTED
        // `OneScanFirstContactMessage` JSON, which carries no signature of
        // its own, any hop that re-encodes that JSON would fork the value
        // between the two devices: every signature would verify, A would
        // activate, and B would reject A's confirm forever. The
        // same wrapper appears here twice — once canonically encoded, once
        // reserialized with different key order and whitespace — and both
        // must produce the IDENTICAL hash, which is only true if a port
        // hashes `envelope.jws` rather than the bytes it received.
        //
        // The JWS here is OPAQUE and is never verified: this case pins a
        // hash INPUT, not a signature. Fixed bytes keep the whole file
        // deterministic (CryptoKit's Ed25519 signing is hedged — see this
        // file's header on why no reproducible set may contain a fresh
        // signature).
        let opaqueJWS = [
            b64u(JWSPurpose.envelope.headerJSON),
            b64u(Data(#"{"pinned":"deposit-binding-hash-vector"}"#.utf8)),
            b64u(Data(repeating: 0x5A, count: PostQuantumSizes.compositeSignature))
        ].joined(separator: ".")
        let firstContact = try OneScanFirstContactMessage(
            senderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation,
            senderPQSigningPublicKey: bob.pqSigningPublicKey,
            envelope: try SignedEnvelope(jws: opaqueJWS)
        )
        let canonicalWrapper = try DaywardWireCoding.encoder().encode(firstContact)
        let bobKeyBase64 = bob.agreement.publicKey.rawRepresentation.base64EncodedString()
        // Key order reversed, whitespace added, newline inside — a JSON
        // re-encoder's ordinary output, semantically identical.
        let reserializedWrapper = Data("""
            { "envelope" : { "jws" : "\(opaqueJWS)" } ,
              "sender_agreement_public_key" : "\(bobKeyBase64)" ,
              "sender_pq_signing_public_key" : "\(bob.pqSigningPublicKey.base64EncodedString())" }
            """.utf8)
        cases.append(.obj([
            ("name", .str("deposit_hash_survives_wrapper_reserialization")),
            ("kind", .str("deposit_binding_hash")),
            ("note", .str("deposit_hash is SHA-256 over the UTF-8 bytes of the SIGNED envelope.jws, never over the unsigned OneScanFirstContactMessage wrapper that carries it. The two wrappers here differ byte-for-byte (key order, whitespace) and MUST yield the same deposit_hash_hex; wrapper_canonical_hash_hex is published as the WRONG answer a port gets if it hashes what it received. The jws is opaque and is not verified by this case.")),
            ("expected", .str("accept")),
            ("wrapper_json_b64", .str(b64u(canonicalWrapper))),
            ("reserialized_wrapper_json_b64", .str(b64u(reserializedWrapper))),
            ("jws", .str(opaqueJWS)),
            ("deposit_hash_hex", .str(OneScanHashing.sha256Hex(Data(opaqueJWS.utf8)))),
            ("wrapper_canonical_hash_hex", .str(OneScanHashing.sha256Hex(canonicalWrapper)))
        ]))

        // --- decline_canonical_encoding + its leg -------------
        //
        // A decline answers ONE locked deposit, so it binds the SAME
        // deposit hash a confirm does — and is deliberately NOT shaped like
        // one: `declined_deposit_hash` has that name so the encoding of a
        // confirm never decodes as a decline or the reverse (this flow has
        // no message type field; a recipient decides what a sealed body is
        // by decoding it and verifying the tag under that type's leg).
        let declineTranscript = try ConnectConfirmationTranscript(
            leg: .oneScanDecline, sessionId: sessionId, bindingHash: depositJWSHash,
            initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
            responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
        )
        let declineTag = try ConnectKeyConfirmation.tag(
            for: declineTranscript, myAgreementPrivateKey: bob.agreement,
            peerAgreementPublicKey: alice.agreement.publicKey.rawRepresentation
        )
        let decline = try OneScanDecline(
            sessionId: sessionId, declinedDepositHash: depositJWSHash, keyConfirmation: declineTag
        )
        let declineJSON = try DaywardWireCoding.encoder().encode(decline)
        cases.append(.obj([
            ("name", .str("accept_bob_decline")), ("kind", .str("decline_canonical_encoding")),
            ("note", .str("B's human tapped \"Not a match\". A genuine OneScanDecline answering accept_bob_deposit, carrying a REAL rdv-kc-v1 .oneScanDecline tag (see accept_one_scan_decline_tag below).")),
            ("expected", .str("accept")),
            ("input_json_b64", .str(b64u(declineJSON))),
            ("canonical_bytes_b64", .str(b64u(declineJSON)))
        ]))
        cases.append(.obj([
            ("name", .str("reject_decline_shaped_like_a_confirm")), ("kind", .str("decline_canonical_encoding")),
            ("note", .str("A CONFIRM's exact bytes (accept_alice_confirm) offered as a decline. A port MUST reject: the two types are decode-disjoint on purpose — deposit_hash is not declined_deposit_hash — so \"they said yes\" can never be read as \"they said no\" by a recipient that guesses wrong about which message it is holding.")),
            ("expected", .str("reject")),
            ("input_json_b64", .str(b64u(confirmJSON))),
            ("reason", .str("malformed_payload"))
        ]))
        cases.append(.obj([
            ("name", .str("accept_one_scan_decline_tag")), ("kind", .str("key_confirmation")),
            ("note", .str("The rdv-kc-v1 tag for leg .oneScanDecline. SAME transcript as accept_one_scan_claim_tag (same session, same binding hash, same role slots) — only the leg label differs, which is the ONLY thing separating \"they confirmed\" from \"they declined\". Like .checkCode this tag is symmetric (either role may decline and both derive the same 32 bytes); the enclosing SignedEnvelope's signature, not this tag, says who sent it.")),
            ("expected", .str("accept")), ("leg", .str("one_scan_decline")),
            ("session_id", .str(sessionId)), ("binding_hash", .str(depositJWSHash)),
            ("initiator_did", .str(alice.did)),
            ("initiator_agreement_public_key_b64", .str(b64u(alice.agreement.publicKey.rawRepresentation))),
            ("responder_did", .str(bob.did)),
            ("responder_agreement_public_key_b64", .str(b64u(bob.agreement.publicKey.rawRepresentation))),
            ("my_agreement_private_key_b64", .str(b64u(bob.agreement.rawRepresentation))),
            ("peer_agreement_public_key_b64", .str(b64u(alice.agreement.publicKey.rawRepresentation))),
            ("tag_b64", .str(b64u(declineTag)))
        ]))

        return vectorFile(
            set: "one_scan",
            description: "A port proves it derives the one-scan mailbox id the same way, canonical-encodes the QR/deposit/confirm/decline messages byte-identically, encodes/decodes the same QR string, computes the new rdv-kc-v1 legs (.oneScanDeposit/.oneScanClaim/.oneScanDecline) identically to DaywardKit, computes the human-compared CheckCode (leg .checkCode, tag reduced mod 10^6 and zero-padded to 6 digits) identically too — both the ECDH+HMAC step and the rendering step in isolation — and binds deposit_hash to the SIGNED envelope.jws rather than to the unsigned wrapper that carries it, so a relay that reserializes that JSON cannot fork the two devices' views of the same deposit.",
            cases: cases
        )
    }
}

// ============================================================
// MARK: - timestamps, one_scan_receipt, and the pinned manifest
// ============================================================

extension ConformanceVectorsTests {

    // ---------------------------------------------------------------
    // timestamps (PROTOCOL.md §6.1 rule 7 — the one receive grammar)
    // ---------------------------------------------------------------
    //
    // DETERMINISTIC. The verdict column below is the grammar written down
    // by hand (it is what rule 7 says); the test asserts the Swift decoder
    // agrees with every row before it emits anything, and `epoch_seconds`
    // is what the live `DaywardWireCoding` decoder computed. Inputs go in
    // as the DECODED string (`input`), so a newline or a non-ASCII digit
    // is the real character, escaped only by JSON.

    private static let timestampRows: [(name: String, input: String, accept: Bool, note: String)] = [
        ("accept_canonical_utc", "2026-08-02T12:34:56Z", true, "The only form a conformant writer emits (rule 5)."),
        ("accept_fraction_one_digit", "2026-08-02T12:34:56.7Z", true, "Fractional seconds are accepted and floored (rule 6)."),
        ("accept_fraction_nine_digits", "2026-08-02T12:34:56.123456789Z", true, "Nine fraction digits is the cap."),
        ("accept_fraction_floored_not_rounded", "2026-08-02T12:34:56.999999999Z", true, "Floor, never round: still :56."),
        ("accept_positive_offset", "2026-08-02T14:34:56+02:00", true, "A numeric ±HH:MM offset is accepted and applied."),
        ("accept_negative_offset", "2026-08-02T10:34:56-02:00", true, "Negative offsets too."),
        ("accept_negative_zero_offset", "2026-08-02T12:34:56-00:00", true, "-00:00 matches the grammar and means UTC here."),
        ("accept_offset_max", "2026-08-03T12:33:56+23:59", true, "+23:59 is the largest offset."),
        ("accept_offset_min", "2026-08-01T12:35:56-23:59", true, "-23:59 is the smallest offset."),
        ("accept_offset_crosses_midnight", "2026-08-03T00:30:00+01:00", true, "Applying the offset moves the instant to the previous day."),
        ("accept_offset_with_fraction", "2026-08-02T14:34:56.5+02:00", true, "Fraction and offset together."),
        ("accept_leap_day", "2028-02-29T00:00:00Z", true, "Divisible by 4, not by 100."),
        ("accept_leap_day_divisible_by_400", "2000-02-29T12:00:00Z", true, "Divisible by 400, so a leap year."),
        ("accept_last_second_of_day", "2026-12-31T23:59:59Z", true, "23:59:59 is the last second; there is no :60."),
        ("accept_unix_epoch", "1970-01-01T00:00:00Z", true, "Epoch zero."),
        ("accept_before_unix_epoch", "1969-12-31T23:59:59Z", true, "Negative Unix time is a valid instant."),
        ("accept_earliest_instant", "0001-01-01T00:00:00Z", true, "Year 0001 is the first representable year."),
        ("accept_latest_instant", "9999-12-31T23:59:59Z", true, "Year 9999 is the last representable year."),
        ("accept_latest_instant_with_fraction", "9999-12-31T23:59:59.999999999Z", true, "The fraction floors, so this is still in range."),
        ("reject_no_zone", "2026-08-02T12:34:56", false, "No zone designator."),
        ("reject_lowercase_z", "2026-08-02T12:34:56z", false, "Only an uppercase Z."),
        ("reject_lowercase_t", "2026-08-02t12:34:56Z", false, "Only an uppercase T."),
        ("reject_space_separator", "2026-08-02 12:34:56Z", false, "The separator is T."),
        ("reject_offset_hours_only", "2026-08-02T14:34:56+02", false, "An offset is ±HH:MM, never ±HH."),
        ("reject_offset_without_colon", "2026-08-02T14:34:56+0200", false, "An offset is ±HH:MM, never ±HHMM."),
        ("reject_offset_hour_24", "2026-08-02T12:34:56+24:00", false, "Offset hours are 00–23."),
        ("reject_offset_hour_99", "2026-08-02T12:34:56+99:00", false, "Offset hours are 00–23."),
        ("reject_offset_minute_60", "2026-08-02T12:34:56+02:60", false, "Offset minutes are 00–59."),
        ("reject_unicode_minus_offset", "2026-08-02T12:34:56\u{2212}02:00", false, "U+2212 MINUS SIGN is not '-'."),
        ("reject_hour_24", "2026-08-02T24:00:00Z", false, "Hours are 00–23; 24:00 is not rolled to the next day."),
        ("reject_hour_25", "2026-08-02T25:00:00Z", false, "Hours are 00–23."),
        ("reject_minute_60", "2026-08-02T12:60:00Z", false, "Minutes are 00–59."),
        ("reject_minute_61", "2026-08-02T12:61:00Z", false, "Minutes are 00–59."),
        ("reject_leap_second", "2026-12-31T23:59:60Z", false, "Seconds are 00–59: the specification names no leap second, so none is accepted or rolled."),
        ("reject_second_61", "2026-08-02T12:34:61Z", false, "Seconds are 00–59."),
        ("reject_month_00", "2026-00-01T12:00:00Z", false, "Months are 01–12."),
        ("reject_month_13", "2026-13-01T12:00:00Z", false, "Months are 01–12."),
        ("reject_day_00", "2026-08-00T12:00:00Z", false, "Days start at 01."),
        ("reject_april_31", "2026-04-31T12:00:00Z", false, "A day that does not exist in its month is refused, never rolled."),
        ("reject_february_29_non_leap_year", "2027-02-29T12:00:00Z", false, "2027 is not a leap year."),
        ("reject_february_29_1900", "1900-02-29T12:00:00Z", false, "1900 is divisible by 100 and not by 400."),
        ("reject_year_0000", "0000-01-01T00:00:00Z", false, "Years are 0001–9999."),
        ("reject_two_digit_year", "26-08-02T12:34:56Z", false, "The year is exactly four digits."),
        ("reject_five_digit_year", "12026-08-02T12:34:56Z", false, "The year is exactly four digits."),
        ("reject_signed_year", "+2026-08-02T12:34:56Z", false, "No sign before the year."),
        ("reject_single_digit_month", "2026-8-02T12:34:56Z", false, "Every field is zero-padded."),
        ("reject_missing_seconds", "2026-08-02T12:34Z", false, "Seconds are required."),
        ("reject_empty_fraction", "2026-08-02T12:34:56.Z", false, "A decimal point needs at least one digit."),
        ("reject_fraction_ten_digits", "2026-08-02T12:34:56.1234567890Z", false, "At most nine fraction digits."),
        ("reject_comma_fraction", "2026-08-02T12:34:56,5Z", false, "The decimal mark is '.'."),
        ("reject_trailing_newline", "2026-08-02T12:34:56Z\n", false, "Fully anchored: not even a final newline."),
        ("reject_leading_space", " 2026-08-02T12:34:56Z", false, "Fully anchored at the start."),
        ("reject_trailing_text", "2026-08-02T12:34:56Ztrailing", false, "Fully anchored at the end."),
        ("reject_arabic_indic_digits", "\u{0662}\u{0660}\u{0662}\u{0666}-08-02T12:34:56Z", false, "ASCII digits only."),
        ("reject_fullwidth_digit", "2026-08-02T12:34:5\u{FF16}Z", false, "ASCII digits only."),
        ("reject_empty", "", false, "Empty string."),
        ("reject_before_earliest_instant", "0001-01-01T00:00:00+00:01", false, "The instant after the offset is before 0001-01-01T00:00:00Z."),
        ("reject_after_latest_instant", "9999-12-31T23:59:59-00:01", false, "The instant after the offset is after 9999-12-31T23:59:59Z.")
    ]

    /// The live decode path: `DaywardWireCoding.decoder()`'s date strategy.
    private static func decodeTimestamp(_ text: String) throws -> Date {
        let json = try JSONEncoder().encode([text])
        return try DaywardWireCoding.decode([Date].self, from: json)[0]
    }

    @Test("timestamps.json — the one rule-7 receive grammar, accept and reject")
    func timestampVectors() throws {
        let bytes = try ensureVectorFile(set: "timestamps", deterministic: true) {
            try Self.makeTimestampVectors()
        }
        let cases = try loadCases(bytes)
        #expect(cases.count == Self.timestampRows.count)
        for testCase in cases {
            let input = try testCase.string("input")
            if testCase.accepts {
                let date = try Self.decodeTimestamp(input)
                #expect(Int64(date.timeIntervalSince1970) == Int64(try testCase.int("epoch_seconds")), "\(testCase.name)")
            } else {
                #expect(testCase.reason == "invalid_timestamp")
                #expect(throws: (any Error).self, "\(testCase.name)") { try Self.decodeTimestamp(input) }
            }
        }
    }

    private static func makeTimestampVectors() throws -> Data {
        var cases: [JV] = []
        for row in timestampRows {
            var members: [(String, JV)] = [
                ("name", .str(row.name)),
                ("note", .str(row.note)),
                ("expected", .str(row.accept ? "accept" : "reject")),
                ("input", .str(row.input))
            ]
            if row.accept {
                let date = try decodeTimestamp(row.input)
                members.append(("epoch_seconds", .int64(Int64(date.timeIntervalSince1970))))
            } else {
                #expect(throws: (any Error).self, "grammar says reject: \(row.name)") { try decodeTimestamp(row.input) }
                members.append(("reason", .str("invalid_timestamp")))
            }
            cases.append(.obj(members))
        }
        return vectorFile(
            set: "timestamps",
            description: "A port proves it implements exactly the PROTOCOL.md §6.1 rule 7 receive grammar: YYYY-MM-DDTHH:MM:SS(.f{1,9})?(Z|[+-]HH:MM), ASCII digits only, fully anchored, uppercase T and Z, year 0001-9999, a day that exists in its month, hour 00-23, minute 00-59, second 00-59, offset hours 00-23 and minutes 00-59, the resulting instant within 0001-01-01T00:00:00Z..9999-12-31T23:59:59Z, and the fraction floored. Each accept case gives the whole-second Unix time it decodes to.",
            cases: cases
        )
    }

    // ---------------------------------------------------------------
    // one_scan_receipt — the receipt leg and the first-contact wrapper
    // ---------------------------------------------------------------
    //
    // DETERMINISTIC, emitted by the Swift reference with the same
    // fixtures and the same case kinds as `one_scan.json` (which stays
    // byte-identical), so every port runs it with its existing one-scan
    // handler. The first-contact wrapper carries an OPAQUE jws, exactly as
    // `deposit_binding_hash` does: a hedged Ed25519 signature cannot sit in
    // a reproducible set.

    @Test("one_scan_receipt.json — the .oneScanReceipt leg, the lock receipt and the first-contact wrapper")
    func oneScanReceiptVectors() throws {
        let bytes = try ensureVectorFile(set: "one_scan_receipt", deterministic: true) {
            try Self.makeOneScanReceiptVectors()
        }
        for testCase in try loadCases(bytes) {
            switch try testCase.string("kind") {
            case "key_confirmation":
                #expect(try testCase.string("leg") == "one_scan_receipt")
                let transcript = try ConnectConfirmationTranscript(
                    leg: .oneScanReceipt,
                    sessionId: try testCase.string("session_id"),
                    bindingHash: try testCase.string("binding_hash"),
                    initiatorDID: try testCase.string("initiator_did"),
                    initiatorAgreementPublicKey: try testCase.data("initiator_agreement_public_key_b64"),
                    responderDID: try testCase.string("responder_did"),
                    responderAgreementPublicKey: try testCase.data("responder_agreement_public_key_b64")
                )
                let mine = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: try testCase.data("my_agreement_private_key_b64"))
                let peer = try testCase.optionalData("wrong_peer_agreement_public_key_b64")
                    ?? (try testCase.data("peer_agreement_public_key_b64"))
                let carried = try testCase.data("tag_b64")
                let valid = try ConnectKeyConfirmation.verify(carried, for: transcript, myAgreementPrivateKey: mine, peerAgreementPublicKey: peer)
                if testCase.accepts {
                    #expect(valid, "\(testCase.name)")
                    let tag = try ConnectKeyConfirmation.tag(for: transcript, myAgreementPrivateKey: mine, peerAgreementPublicKey: peer)
                    #expect(tag == carried, "\(testCase.name)")
                } else {
                    #expect(!valid, "\(testCase.name) must not verify")
                }
            case "receipt_canonical_encoding":
                try Self.runCanonicalEncodingCase(testCase) { json in
                    try DaywardWireCoding.encoder().encode(
                        try DaywardWireCoding.decode(OneScanLockReceipt.self, from: json)
                    )
                } rejectReason: { error in Self.oneScanRejectReason(error) }
            case "first_contact_canonical_encoding":
                try Self.runCanonicalEncodingCase(testCase) { json in
                    try DaywardWireCoding.encoder().encode(
                        try DaywardWireCoding.decode(OneScanFirstContactMessage.self, from: json)
                    )
                } rejectReason: { error in Self.oneScanRejectReason(error) }
            default:
                Issue.record("unknown case kind in one_scan_receipt.json: \(testCase.name)")
            }
        }
    }

    private static func makeOneScanReceiptVectors() throws -> Data {
        var cases: [JV] = []
        let alice = try Fx.alice()
        let bob = try Fx.bob()
        let mallory = try Fx.mallory()
        let sessionId = "one-scan-vector-session-0001"
        // The deposit A locked: the SHA-256 of an opaque, fixed jws (the
        // binding hash is a hash input here, not a signature check).
        let opaqueJWS = [
            b64u(JWSPurpose.envelope.headerJSON),
            b64u(Data(#"{"pinned":"one-scan-receipt-vector"}"#.utf8)),
            b64u(Data(repeating: 0x5B, count: PostQuantumSizes.compositeSignature))
        ].joined(separator: ".")
        let depositHash = OneScanHashing.sha256Hex(Data(opaqueJWS.utf8))

        func slots() -> [(String, JV)] {
            [
                ("session_id", .str(sessionId)), ("binding_hash", .str(depositHash)),
                ("initiator_did", .str(alice.did)),
                ("initiator_agreement_public_key_b64", .str(b64u(alice.agreement.publicKey.rawRepresentation))),
                ("responder_did", .str(bob.did)),
                ("responder_agreement_public_key_b64", .str(b64u(bob.agreement.publicKey.rawRepresentation)))
            ]
        }
        let receiptTranscript = try ConnectConfirmationTranscript(
            leg: .oneScanReceipt, sessionId: sessionId, bindingHash: depositHash,
            initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
            responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
        )
        // A (the shower, initiator) sends the receipt; B verifies it.
        let receiptTag = try ConnectKeyConfirmation.tag(
            for: receiptTranscript, myAgreementPrivateKey: alice.agreement,
            peerAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
        )
        let claimTag = try ConnectKeyConfirmation.tag(
            for: try ConnectConfirmationTranscript(
                leg: .oneScanClaim, sessionId: sessionId, bindingHash: depositHash,
                initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
                responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation
            ),
            pairSecret: try PairSecret(rawRepresentation: Data(SHA256.hash(data: Data("dayward-vector-one-scan-pair-secret".utf8))))
        )

        cases.append(.obj([
            ("name", .str("accept_one_scan_receipt_tag")), ("kind", .str("key_confirmation")),
            ("note", .str("The rdv-kc-v1 tag for leg .oneScanReceipt (label rdv-kc-oslockreceipt-v1), verified by B with B's private key and A's public key. The binding hash is the locked deposit's jws hash.")),
            ("expected", .str("accept")), ("leg", .str("one_scan_receipt"))
        ] + slots() + [
            ("my_agreement_private_key_b64", .str(b64u(bob.agreement.rawRepresentation))),
            ("peer_agreement_public_key_b64", .str(b64u(alice.agreement.publicKey.rawRepresentation))),
            ("tag_b64", .str(b64u(receiptTag)))
        ]))
        cases.append(.obj([
            ("name", .str("reject_one_scan_receipt_tag_against_substituted_key")), ("kind", .str("key_confirmation")),
            ("note", .str("The genuine receipt tag checked against a substituted peer key (Mallory's) must not verify.")),
            ("expected", .str("reject")), ("reason", .str("key_confirmation_mismatch")), ("reason_advisory", .bool(true)),
            ("leg", .str("one_scan_receipt"))
        ] + slots() + [
            ("my_agreement_private_key_b64", .str(b64u(bob.agreement.rawRepresentation))),
            ("peer_agreement_public_key_b64", .str(b64u(alice.agreement.publicKey.rawRepresentation))),
            ("wrong_peer_agreement_public_key_b64", .str(b64u(mallory.agreement.publicKey.rawRepresentation))),
            ("tag_b64", .str(b64u(receiptTag)))
        ]))
        cases.append(.obj([
            ("name", .str("reject_claim_tag_presented_as_receipt")), ("kind", .str("key_confirmation")),
            ("note", .str("The .oneScanClaim tag over the SAME session, binding hash and keys must not verify as a .oneScanReceipt tag. Since 0.7 the claim tag is keyed from the PairSecret (the one-scan.json accept_one_scan_claim_tag secret) and the receipt from X25519, so the key differs as well as the leg label.")),
            ("expected", .str("reject")), ("reason", .str("key_confirmation_mismatch")), ("reason_advisory", .bool(true)),
            ("leg", .str("one_scan_receipt"))
        ] + slots() + [
            ("my_agreement_private_key_b64", .str(b64u(bob.agreement.rawRepresentation))),
            ("peer_agreement_public_key_b64", .str(b64u(alice.agreement.publicKey.rawRepresentation))),
            ("tag_b64", .str(b64u(claimTag)))
        ]))

        let receipt = try OneScanLockReceipt(sessionId: sessionId, acceptedDepositHash: depositHash, keyConfirmation: receiptTag)
        let receiptJSON = try DaywardWireCoding.encoder().encode(receipt)
        let receiptReordered = Data("""
            { "key_confirmation" : "\(receiptTag.base64EncodedString())",
              "accepted_deposit_hash" : "\(depositHash)", "session_id" : "\(sessionId)" }
            """.utf8)
        cases.append(.obj([
            ("name", .str("accept_lock_receipt")), ("kind", .str("receipt_canonical_encoding")),
            ("note", .str("A OneScanLockReceipt carrying the genuine .oneScanReceipt tag, received with reordered keys and whitespace; it re-encodes to canonical bytes.")),
            ("expected", .str("accept")),
            ("input_json_b64", .str(b64u(receiptReordered))),
            ("canonical_bytes_b64", .str(b64u(receiptJSON)))
        ]))
        let receiptUppercase = Data("""
            {"accepted_deposit_hash":"\(depositHash.uppercased())","key_confirmation":"\(receiptTag.base64EncodedString())","session_id":"\(sessionId)"}
            """.utf8)
        cases.append(.obj([
            ("name", .str("reject_lock_receipt_uppercase_deposit_hash")), ("kind", .str("receipt_canonical_encoding")),
            ("note", .str("accepted_deposit_hash is lowercase hex only; B compares it byte-for-byte with its own deposit hash.")),
            ("expected", .str("reject")), ("reason", .str("invalid_deposit_hash")),
            ("input_json_b64", .str(b64u(receiptUppercase)))
        ]))

        let firstContact = try OneScanFirstContactMessage(
            senderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation,
            senderPQSigningPublicKey: bob.pqSigningPublicKey,
            envelope: try SignedEnvelope(jws: opaqueJWS)
        )
        let canonicalWrapper = try DaywardWireCoding.encoder().encode(firstContact)
        let reserializedWrapper = Data("""
            { "envelope" : { "jws" : "\(opaqueJWS)" } ,
              "sender_agreement_public_key" : "\(bob.agreement.publicKey.rawRepresentation.base64EncodedString())" ,
              "sender_pq_signing_public_key" : "\(bob.pqSigningPublicKey.base64EncodedString())" }
            """.utf8)
        cases.append(.obj([
            ("name", .str("accept_first_contact_wrapper")), ("kind", .str("first_contact_canonical_encoding")),
            ("note", .str("B's OneScanFirstContactMessage, received reserialized, re-encodes to canonical bytes. The jws is opaque and is not verified by this case.")),
            ("expected", .str("accept")),
            ("input_json_b64", .str(b64u(reserializedWrapper))),
            ("canonical_bytes_b64", .str(b64u(canonicalWrapper)))
        ]))
        let wrapperWithoutEnvelope = Data("""
            {"sender_agreement_public_key":"\(bob.agreement.publicKey.rawRepresentation.base64EncodedString())","sender_pq_signing_public_key":"\(bob.pqSigningPublicKey.base64EncodedString())"}
            """.utf8)
        cases.append(.obj([
            ("name", .str("reject_first_contact_without_envelope")), ("kind", .str("first_contact_canonical_encoding")),
            ("note", .str("A wrapper with no signed envelope carries nothing to open.")),
            ("expected", .str("reject")), ("reason", .str("malformed_payload")), ("reason_advisory", .bool(true)),
            ("input_json_b64", .str(b64u(wrapperWithoutEnvelope)))
        ]))

        return vectorFile(
            set: "one_scan_receipt",
            description: "A port proves it computes and verifies the rdv-kc-v1 .oneScanReceipt leg identically to DaywardKit (and refuses a substituted key and a claim tag presented as a receipt), canonical-encodes the OneScanLockReceipt and the OneScanFirstContactMessage wrapper byte-identically, and refuses a malformed receipt and wrapper. Additive to one_scan.json, which is unchanged.",
            cases: cases
        )
    }

    // ---------------------------------------------------------------
    // mailbox_address — the secret long-term mailbox address
    // ---------------------------------------------------------------
    //
    // DETERMINISTIC: HKDF only, no signature, no nonce. Since 0.7 the input
    // is the pair's 32-byte `PairSecret` (the hybrid X25519 + X-Wing secret
    // of pairing), not a raw X25519 output. `MailboxAddressTests` pins the
    // known answer independently of this file, so the emitter cannot
    // confirm a wrong derivation by writing it down.

    private struct MailboxRow {
        let name: String
        let note: String
        let secret: Data
        let pairId: String
        let reason: String?       // nil = accept
    }

    private static func mailboxRows() throws -> [MailboxRow] {
        let counting = Data((0..<32).map { UInt8($0) })
        let other = Data(SHA256.hash(data: Data("dayward-vector-pair-secret".utf8)))
        let pid = String(repeating: "0123456789abcdef", count: 4)
        let fxPid = PairID.derive(try Fx.alice().did, try Fx.bob().did)
        return [
            MailboxRow(name: "accept_counting_pair_secret",
                       note: "PairSecret bytes 0x00..0x1f, pairId \"0123456789abcdef\" x4. The address is lowercase hex of HKDF-SHA256(IKM: pair_secret, salt: \"dayward-v2\", info: \"dayward/mailbox-address/v2|\" + pair_id, L: 32). Both peers hold the same PairSecret, so there is no per-side case.",
                       secret: counting, pairId: pid, reason: nil),
            MailboxRow(name: "accept_second_pair",
                       note: "A second secret (SHA-256 of a fixed label) under the real pairId of envelope.json's alice and bob.",
                       secret: other, pairId: fxPid, reason: nil),
            MailboxRow(name: "accept_same_secret_other_pair_id",
                       note: "The counting secret under a different pairId gives a different address: the pairId is bound in through the HKDF info.",
                       secret: counting, pairId: fxPid, reason: nil),
            MailboxRow(name: "reject_short_pair_secret",
                       note: "A 31-byte pair secret is not a PairSecret; refused before any derivation.",
                       secret: Data(counting.dropLast()), pairId: pid, reason: "invalid_pair_secret_length"),
            MailboxRow(name: "reject_uppercase_pair_id",
                       note: "The pairId must be exactly 64 lowercase hex characters; this one is uppercase.",
                       secret: counting, pairId: pid.uppercased(), reason: "invalid_pair_id"),
            MailboxRow(name: "reject_short_pair_id",
                       note: "63 characters.",
                       secret: counting, pairId: String(pid.dropLast()), reason: "invalid_pair_id"),
            MailboxRow(name: "reject_pair_id_trailing_newline",
                       note: "64 hex characters followed by a line feed. A pattern whose end anchor also matches before a final newline accepts this; the derivation must not.",
                       secret: counting, pairId: pid + "\n", reason: "invalid_pair_id"),
            MailboxRow(name: "reject_empty_pair_id",
                       note: "An empty pairId.",
                       secret: counting, pairId: "", reason: "invalid_pair_id"),
        ]
    }

    private static func mailboxAddress(secret: Data, pairId: String) throws -> String {
        try MailboxAddress.derive(pairSecret: try PairSecret(rawRepresentation: secret), pairId: pairId)
    }

    private static func mailboxReason(_ error: Error) -> String {
        if case .invalidLength? = error as? PairSecretError { return "invalid_pair_secret_length" }
        switch error as? MailboxAddressError {
        case .invalidPairId: return "invalid_pair_id"
        case nil: return "unexpected: \(type(of: error))"
        }
    }

    private static func makeMailboxAddressVectors() throws -> Data {
        var cases: [JV] = []
        for row in try mailboxRows() {
            var members: [(String, JV)] = [
                ("name", .str(row.name)),
                ("note", .str(row.note)),
                ("expected", .str(row.reason == nil ? "accept" : "reject")),
                ("pair_secret_b64", .str(b64u(row.secret))),
                ("pair_id", .str(row.pairId))
            ]
            if let reason = row.reason {
                do {
                    _ = try mailboxAddress(secret: row.secret, pairId: row.pairId)
                    Issue.record("\(row.name): the reference derived an address the row says to refuse")
                } catch {
                    #expect(mailboxReason(error) == reason, "\(row.name)")
                }
                members.append(("reason", .str(reason)))
            } else {
                members.append(("hkdf_info_utf8", .str(MailboxAddress.infoPrefix + row.pairId)))
                members.append(("mailbox_address", .str(try mailboxAddress(secret: row.secret, pairId: row.pairId))))
            }
            cases.append(.obj(members))
        }
        return vectorFile(
            set: "mailbox_address",
            description: "A port proves it derives an active pair's secret long-term mailbox address byte-identically from the pair's 32-byte PairSecret (HKDF-SHA256 with the v2 salt and a distinct info), and refuses a malformed secret or pairId. Both peers hold the same PairSecret after pairing (PROTOCOL.md, the pair secret), so one derivation covers both sides.",
            extra: [
                ("hkdf_salt_utf8", .str("dayward-v2")),
                ("hkdf_info_rule", .str(#"UTF-8 bytes of "dayward/mailbox-address/v2|" immediately followed by pair_id. No length prefix, no terminator."#)),
                ("pair_secret_rule", .str("exactly 32 bytes")),
                ("pair_id_rule", .str("exactly 64 lowercase ASCII hex characters, checked before derivation")),
                ("output_rule", .str("lowercase hex of the 32-byte HKDF output: 64 characters"))
            ],
            cases: cases
        )
    }

    @Test("mailbox_address.json — the secret long-term mailbox address from the PairSecret, and its refusals")
    func mailboxAddressVectors() throws {
        let bytes = try ensureVectorFile(set: "mailbox_address", deterministic: true) {
            try Self.makeMailboxAddressVectors()
        }
        let cases = try loadCases(bytes)
        #expect(cases.count == (try Self.mailboxRows()).count)
        for testCase in cases {
            let pairId = try testCase.string("pair_id")
            let secret = try testCase.data("pair_secret_b64")
            if testCase.accepts {
                let address = try Self.mailboxAddress(secret: secret, pairId: pairId)
                #expect(address == (try testCase.string("mailbox_address")), "\(testCase.name)")
                #expect(MailboxAddress.infoPrefix + pairId == (try testCase.string("hkdf_info_utf8")), "\(testCase.name)")
            } else {
                do {
                    _ = try Self.mailboxAddress(secret: secret, pairId: pairId)
                    Issue.record("\(testCase.name): derived an address the vector says to refuse")
                } catch {
                    #expect(Self.mailboxReason(error) == testCase.reason, "\(testCase.name)")
                }
            }
        }
    }

    // ---------------------------------------------------------------
    // The pinned manifest
    // ---------------------------------------------------------------

    @Test("vector_manifest.json pins every set's case count and the digest of every vector file")
    func vectorManifestIsPinned() throws {
        let manifest = try #require(
            try JSONSerialization.jsonObject(with: Data(contentsOf: VectorIO.manifest)) as? [String: Any]
        )
        let pinnedSets = try #require(manifest["sets"] as? [String: Int])
        let pinnedDigest = try #require(manifest["vectors_sha256"] as? String)

        let files = try FileManager.default.contentsOfDirectory(atPath: VectorIO.directory.path)
            .filter { $0.hasSuffix(".json") }
            .sorted { Array($0.utf8).lexicographicallyPrecedes(Array($1.utf8)) }
        var hasher = SHA256()
        var counts: [String: Int] = [:]
        for file in files {
            let raw = try Data(contentsOf: VectorIO.directory.appendingPathComponent(file))
            for part in [Data(file.utf8), raw] {
                var size = UInt64(part.count).bigEndian
                hasher.update(data: Data(bytes: &size, count: 8))
                hasher.update(data: part)
            }
            let root = try #require(try JSONDecoder().decode(VectorJSON.self, from: raw).value as? [String: Any])
            let name = try #require(root["vector_set"] as? String)
            counts[name] = try loadCases(raw).count
        }
        let digest = hexString(Array(hasher.finalize()))
        #expect(counts == pinnedSets, "per-set case counts differ from Spec/vector_manifest.json; run python3 tools/interop/pin_vectors.py on purpose")
        #expect(digest == pinnedDigest, "vector digest differs from Spec/vector_manifest.json; run python3 tools/interop/pin_vectors.py on purpose")
    }
}

/// `2026-08-10T09:05:00Z`-shaped ISO-8601 parse, used only to build the
/// `expires_at` fixture above from the same literal string published in
/// the vector JSON (so the generator and the published field can never
/// silently diverge).
private func dateFromISO8601(_ text: String) -> Date? {
    let formatter = ISO8601DateFormatter()
    formatter.formatOptions = [.withInternetDateTime]
    return formatter.date(from: text)
}

// ============================================================
// MARK: - fixture reader regressions
// ============================================================

@Suite("Conformance fixture reader")
struct ConformanceFixtureReaderTests {
    @Test("only a JSON Boolean true makes a reason advisory")
    func reasonAdvisoryIsBooleanOnly() throws {
        for (flag, advisory) in [("true", true), ("false", false), ("1", false), ("0", false),
                                 (#""true""#, false), ("null", false)] {
            let json = #"{"cases":[{"name":"c","expected":"reject","reason":"r","reason_advisory":"# + flag + "}]}"
            let testCase = try #require(try loadCases(Data(json.utf8)).first)
            #expect(testCase.reasonIsAdvisory == advisory, "reason_advisory: \(flag)")
        }
        let absent = try #require(try loadCases(Data(#"{"cases":[{"name":"c"}]}"#.utf8)).first)
        #expect(!absent.reasonIsAdvisory)
        // Boolean fields read through `bool(_:)` refuse a number posing as a Boolean.
        let numeric = try #require(try loadCases(Data(#"{"cases":[{"flag":1,"real":true}]}"#.utf8)).first)
        #expect(throws: (any Error).self) { try numeric.bool("flag") }
        #expect(try numeric.bool("real"))
        #expect(try numeric.int("flag") == 1)
    }
}

// ============================================================
// MARK: - pair_secret.json and pq_keys.json (0.7 fix round)
// ============================================================

extension ConformanceVectorsTests {

    // ---- pair_secret.json -------------------------------------------

    /// The draft-connolly-cfrg-xwing-kem-09 Appendix C vector 1 seed. Its
    /// public key and the draft's ciphertext could not be fetched verbatim
    /// for this round, so only the seed is reused; see VECTOR_FORMAT.md.
    static let xwingDraftVector1Seed = "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"

    private static let pairSecretTranscriptFieldNames = [
        "label", "initiator_did", "initiator_agreement_public_key", "initiator_pq_signing_public_key",
        "initiator_pq_signing_key_commitment", "responder_did", "responder_agreement_public_key",
        "responder_pq_signing_public_key", "responder_kem_public_key", "kem_ciphertext"
    ]

    /// 0.7 round 2: the connect flow's fourteen-field transcript — the ten
    /// above (with its own label) plus the two PQ carriers' capabilities
    /// and hashes.
    private static let connectTranscriptFieldNames = pairSecretTranscriptFieldNames + [
        "accept_carrier_capability", "accept_carrier_hash", "ack_carrier_capability", "ack_carrier_hash"
    ]

    @Test("pair_secret.json — hybrid PairSecret from Z, ss and the ten-field (one-scan) or fourteen-field (connect) transcript")
    func pairSecretVectors() throws {
        let bytes = try ensureVectorFile(set: "pair_secret", deterministic: true) {
            try Self.makePairSecretVectors()
        }
        for testCase in try loadCases(bytes) {
            let z = hexToData(try testCase.string("z_hex"))
            let ss = hexToData(try testCase.string("ss_hex"))
            let pairId = try testCase.string("pair_id")
            let transcript = hexToData(try testCase.string("transcript_hex"))
            if testCase.accepts {
                // The transcript is LP over the published fields, in order.
                let fields = try #require(testCase.raw["transcript_fields"] as? [[String: Any]])
                let isConnect = fields.count == Self.connectTranscriptFieldNames.count
                #expect(
                    fields.compactMap { $0["name"] as? String }
                        == (isConnect ? Self.connectTranscriptFieldNames : Self.pairSecretTranscriptFieldNames),
                    "\(testCase.name)"
                )
                let fieldBytes = try fields.map { hexToData(try #require($0["hex"] as? String)) }
                #expect(lengthPrefixedLocal(fieldBytes) == transcript, "transcript is not LP(fields): \(testCase.name)")
                // ...and the package builds the same bytes from the parties.
                let parties = try PairSecretParties(
                    initiatorDID: String(decoding: fieldBytes[1], as: UTF8.self),
                    initiatorAgreementPublicKey: fieldBytes[2],
                    initiatorPQSigningPublicKey: fieldBytes[3],
                    responderDID: String(decoding: fieldBytes[5], as: UTF8.self),
                    responderAgreementPublicKey: fieldBytes[6],
                    responderPQSigningPublicKey: fieldBytes[7],
                    responderKEMPublicKey: fieldBytes[8]
                )
                if isConnect {
                    #expect(fieldBytes[0] == Data(PairSecretParties.connectTranscriptLabel.utf8), "\(testCase.name)")
                    let carriers = try ConnectCarrierBinding(
                        acceptCarrierCapability: fieldBytes[10], acceptCarrierHash: fieldBytes[11],
                        ackCarrierCapability: fieldBytes[12], ackCarrierHash: fieldBytes[13]
                    )
                    #expect(parties.transcript(kemCiphertext: fieldBytes[9], connectCarriers: carriers) == transcript, "\(testCase.name)")
                } else {
                    #expect(parties.transcript(kemCiphertext: fieldBytes[9]) == transcript, "\(testCase.name)")
                }
                #expect(parties.pairId == pairId, "\(testCase.name)")
                #expect(fieldBytes[4] == Data(SHA256.hash(data: fieldBytes[3])), "commitment is not SHA-256(pk): \(testCase.name)")
                let digest = Data(SHA256.hash(data: transcript))
                #expect(hexString(Array(digest)) == (try testCase.string("transcript_sha256_hex")), "\(testCase.name)")
                // Independent HKDF over the published salt and info.
                let info = hexToData(try testCase.string("hkdf_info_hex"))
                #expect(info == lengthPrefixedLocal([Data("dayward/pair-secret/v2".utf8), Data(pairId.utf8), digest]), "\(testCase.name)")
                let independent = HKDF<SHA256>.deriveKey(
                    inputKeyMaterial: SymmetricKey(data: z + ss),
                    salt: Data((try testCase.string("hkdf_salt_utf8")).utf8),
                    info: info, outputByteCount: 32
                ).withUnsafeBytes { Data($0) }
                let expected = hexToData(try testCase.string("pair_secret_hex"))
                #expect(independent == expected, "independent HKDF differs: \(testCase.name)")
                let derived = try PairSecret.derive(x25519SharedSecret: z, xwingSharedSecret: ss, pairId: pairId, transcript: transcript)
                #expect(derived.rawRepresentation == expected, "package derivation differs: \(testCase.name)")
            } else {
                do {
                    _ = try PairSecret.derive(x25519SharedSecret: z, xwingSharedSecret: ss, pairId: pairId, transcript: transcript)
                    Issue.record("\(testCase.name) should have been refused (\(testCase.reason))")
                } catch {
                    #expect(Self.pairSecretReason(error) == testCase.reason, "wrong reason for \(testCase.name): \(error)")
                }
            }
        }
    }

    private static func pairSecretReason(_ error: Error) -> String {
        switch error as? PairSecretError {
        case .degenerateAgreementKey?: return "degenerate_agreement_key"
        case .decapsulationFailed?: return "decapsulation_failed"
        case .degenerateSecret?: return "degenerate_secret"
        default: return "unexpected: \(error)"
        }
    }

    private static func makePairSecretVectors() throws -> Data {
        var cases: [JV] = []
        let alice = try Fx.alice()
        let bob = try Fx.bob()
        // Fixed stand-ins for the two KEM outputs, so the file reproduces:
        // ss and ct come from labels, not from a (randomized) encapsulation.
        let ss = Data(SHA256.hash(data: Data("dayward-vector-pair-secret-xwing-ss".utf8)))
        var ct = Data()
        var counter: UInt32 = 0
        while ct.count < PostQuantumSizes.kemCiphertext {
            var be = counter.bigEndian
            ct.append(contentsOf: SHA256.hash(data: Data("dayward-vector-pair-secret-ct".utf8) + Data(bytes: &be, count: 4)))
            counter += 1
        }
        ct = ct.prefix(PostQuantumSizes.kemCiphertext)

        func emit(
            _ name: String, _ note: String, initiator: PairIdentity, responder: PairIdentity,
            carriers: ConnectCarrierBinding? = nil
        ) throws {
            let parties = try PairSecretParties(
                initiatorDID: initiator.did, initiatorAgreementPublicKey: initiator.agreement.publicKey.rawRepresentation,
                initiatorPQSigningPublicKey: initiator.pqSigningPublicKey,
                responderDID: responder.did, responderAgreementPublicKey: responder.agreement.publicKey.rawRepresentation,
                responderPQSigningPublicKey: responder.pqSigningPublicKey, responderKEMPublicKey: responder.kemPublicKey
            )
            let z = try initiator.agreement.sharedSecretFromKeyAgreement(with: responder.agreement.publicKey)
                .withUnsafeBytes { Data($0) }
            var fields: [Data] = [
                Data((carriers == nil ? "dayward/pair-secret-transcript/v2" : PairSecretParties.connectTranscriptLabel).utf8),
                Data(initiator.did.utf8), initiator.agreement.publicKey.rawRepresentation,
                initiator.pqSigningPublicKey, initiator.pqSigningKeyCommitment,
                Data(responder.did.utf8), responder.agreement.publicKey.rawRepresentation,
                responder.pqSigningPublicKey, responder.kemPublicKey, ct
            ]
            if let carriers {
                fields += [
                    carriers.acceptCarrierCapability, carriers.acceptCarrierHash,
                    carriers.ackCarrierCapability, carriers.ackCarrierHash
                ]
            }
            let transcript = carriers.map { parties.transcript(kemCiphertext: ct, connectCarriers: $0) }
                ?? parties.transcript(kemCiphertext: ct)
            #expect(transcript == lengthPrefixedLocal(fields), "\(name): transcript is not LP(fields)")
            let fieldNames = carriers == nil ? Self.pairSecretTranscriptFieldNames : Self.connectTranscriptFieldNames
            let digest = Data(SHA256.hash(data: transcript))
            let info = lengthPrefixedLocal([Data("dayward/pair-secret/v2".utf8), Data(parties.pairId.utf8), digest])
            let secret = try PairSecret.derive(x25519SharedSecret: z, xwingSharedSecret: ss, pairId: parties.pairId, transcript: transcript)
            cases.append(.obj([
                ("name", .str(name)), ("note", .str(note)), ("expected", .str("accept")),
                ("z_hex", .str(hexString(Array(z)))),
                ("ss_hex", .str(hexString(Array(ss)))),
                ("pair_id", .str(parties.pairId)),
                ("transcript_fields", .arr(zip(fieldNames, fields).map {
                    .obj([("name", .str($0.0)), ("hex", .str(hexString(Array($0.1))))])
                })),
                ("transcript_hex", .str(hexString(Array(transcript)))),
                ("transcript_sha256_hex", .str(hexString(Array(digest)))),
                ("hkdf_salt_utf8", .str("dayward-v2")),
                ("hkdf_info_hex", .str(hexString(Array(info)))),
                ("pair_secret_hex", .str(hexString(Array(secret.rawRepresentation))))
            ]))
        }
        try emit(
            "accept_alice_initiator_bob_responder",
            "IKM = Z ‖ ss (32 + 32 bytes; Z = X25519(initiator, responder), ss = the X-Wing shared secret, here a fixed stand-in). transcript = LP of the ten transcript_fields in order; the commitment field is SHA-256 of the initiator's ML-DSA-65 public key; responder_kem_public_key is the key the initiator encapsulated to and kem_ciphertext the result (a fixed stand-in here). PairSecret = HKDF-SHA256(IKM, salt \"dayward-v2\", info LP([\"dayward/pair-secret/v2\", pair_id, SHA-256(transcript)]), 32).",
            initiator: alice, responder: bob
        )
        try emit(
            "accept_roles_swapped",
            "The same two identities with the roles swapped. Z is symmetric, but the transcript is role-keyed (and responder_kem_public_key is now alice's), so the PairSecret differs.",
            initiator: bob, responder: alice
        )
        // The connect flow (PROTOCOL.md 8.9, 0.7 round 2): the same key
        // schedule over a fourteen-field transcript with its own label; the
        // last four fields bind the two PQ carriers. Fixed stand-ins.
        func standIn(_ label: String, _ count: Int) -> Data {
            Data(SHA256.hash(data: Data(label.utf8))).prefix(count)
        }
        let connectCarriers = try ConnectCarrierBinding(
            acceptCarrierCapability: standIn("dayward-vector-accept-carrier-capability", 16),
            acceptCarrierHash: standIn("dayward-vector-accept-carrier", 32),
            ackCarrierCapability: standIn("dayward-vector-ack-carrier-capability", 16),
            ackCarrierHash: standIn("dayward-vector-ack-carrier", 32)
        )
        try emit(
            "connect_flow_alice_initiator_bob_responder",
            "The connect flow: label \"dayward/pair-secret-transcript/connect/v2\" and fourteen transcript_fields — the ten of the one-scan transcript, then accept_carrier_capability (16), accept_carrier_hash (32), ack_carrier_capability (16) and ack_carrier_hash (32): the pq_carrier_capability and pq_carrier_hash of legs 2 and 3 (fixed stand-ins here). The key schedule is unchanged. A connect transcript can never equal a one-scan one (different label and field count), and the PairSecret exists only for the exact carriers both sides used.",
            initiator: alice, responder: bob, carriers: connectCarriers
        )
        let swappedCarriers = try ConnectCarrierBinding(
            acceptCarrierCapability: connectCarriers.ackCarrierCapability,
            acceptCarrierHash: connectCarriers.ackCarrierHash,
            ackCarrierCapability: connectCarriers.acceptCarrierCapability,
            ackCarrierHash: connectCarriers.acceptCarrierHash
        )
        try emit(
            "connect_flow_carriers_swapped",
            "The same parties and inputs as connect_flow_alice_initiator_bob_responder with the two carriers' capability/hash pairs exchanged: a different transcript, so a different PairSecret. The carrier slots are role-keyed.",
            initiator: alice, responder: bob, carriers: swappedCarriers
        )

        let parties = try PairSecretParties(
            initiatorDID: alice.did, initiatorAgreementPublicKey: alice.agreement.publicKey.rawRepresentation,
            initiatorPQSigningPublicKey: alice.pqSigningPublicKey,
            responderDID: bob.did, responderAgreementPublicKey: bob.agreement.publicKey.rawRepresentation,
            responderPQSigningPublicKey: bob.pqSigningPublicKey, responderKEMPublicKey: bob.kemPublicKey
        )
        let transcript = parties.transcript(kemCiphertext: ct)
        func reject(_ name: String, _ note: String, z: Data, ss: Data, reason: String) {
            cases.append(.obj([
                ("name", .str(name)), ("note", .str(note)), ("expected", .str("reject")),
                ("z_hex", .str(hexString(Array(z)))),
                ("ss_hex", .str(hexString(Array(ss)))),
                ("pair_id", .str(parties.pairId)),
                ("transcript_hex", .str(hexString(Array(transcript)))),
                ("reason", .str(reason))
            ]))
        }
        let goodZ = try alice.agreement.sharedSecretFromKeyAgreement(with: bob.agreement.publicKey).withUnsafeBytes { Data($0) }
        reject(
            "reject_all_zero_z",
            "An all-zero X25519 output (a low-order peer key) is refused before HKDF, even though ss alone would still carry entropy: a classical leg that contributes nothing is a protocol error, never silently tolerated.",
            z: Data(count: 32), ss: ss, reason: "degenerate_agreement_key"
        )
        reject(
            "reject_ss_wrong_length",
            "An X-Wing shared secret that is not exactly 32 bytes is refused.",
            z: goodZ, ss: Data(ss.prefix(31)), reason: "decapsulation_failed"
        )
        return vectorFile(
            set: "pair_secret",
            description: "A port proves it derives the hybrid PairSecret (PROTOCOL.md 8.9) from the X25519 output Z, the X-Wing shared secret ss and the role-keyed transcript (ten fields for one-scan, fourteen for the connect flow, whose last four bind the PQ carriers), byte-for-byte. Every input is given in hex, so this set needs no X25519 or X-Wing implementation, only SHA-256 and HKDF-SHA256.",
            extra: [
                ("length_prefix_rule", .str("every field: UInt32 big-endian byte length, then the bytes")),
                ("ikm_rule", .str("Z ‖ ss, 64 bytes; Z and ss must each be 32 bytes and Z must not be all zero"))
            ],
            cases: cases
        )
    }

    // ---- pq_carrier.json --------------------------------------------
    //
    // 0.7 round 2: the connect PQ carrier's mailbox derivation and the
    // hash binding between a link and its carrier (`ConnectPQCarrier`).
    // FULLY DETERMINISTIC: SHA-256 only. The carrier bytes here are fixed
    // stand-ins — what is pinned is the selection rule, not the carrier's
    // content (links.json carries real, signed carriers).

    @Test("pq_carrier.json — carrier mailbox derivation and link-to-carrier hash binding")
    func pqCarrierVectors() throws {
        let bytes = try ensureVectorFile(set: "pq_carrier", deterministic: true) {
            try Self.makePQCarrierVectors()
        }
        for testCase in try loadCases(bytes) {
            if let capabilityHex = testCase.optionalString("capability_hex") {
                let capability = hexToData(capabilityHex)
                if testCase.accepts {
                    #expect(try ConnectPQCarrier.mailboxAddress(capability: capability) == (try testCase.string("mailbox")), "\(testCase.name)")
                } else {
                    #expect(throws: ConnectError.self) { _ = try ConnectPQCarrier.mailboxAddress(capability: capability) }
                }
                continue
            }
            let candidates = try Self.carrierCandidates(testCase)
            let expectedHash = hexToData(try testCase.string("expected_hash_hex"))
            if testCase.accepts {
                let picked = try ConnectPQCarrier.select(from: candidates, expectedHash: expectedHash)
                #expect(picked == candidates[try testCase.int("selected_index")], "\(testCase.name)")
            } else {
                do {
                    _ = try ConnectPQCarrier.select(from: candidates, expectedHash: expectedHash)
                    Issue.record("\(testCase.name) should have been refused")
                } catch {
                    #expect(Self.carrierReason(error) == testCase.reason, "\(testCase.name): \(error)")
                }
            }
        }
    }

    private static func carrierCandidates(_ testCase: VectorCase) throws -> [Data] {
        let raw = try #require(testCase.raw["candidates"] as? [[String: Any]])
        return try raw.map { item in
            if let hex = item["hex"] as? String { return hexToData(hex) }
            let unit = try #require(item["repeat_unit_utf8"] as? String)
            let count = try #require(item["repeat_count"] as? Int)
            return Data(String(repeating: unit, count: count).utf8)
        }
    }

    private static func carrierReason(_ error: Error) -> String {
        switch error as? ConnectFlowError {
        case .carrierMissing?: return "carrier_missing"
        case .carrierTooLarge?: return "carrier_too_large"
        case .carrierHashMismatch?: return "carrier_hash_mismatch"
        default: return "unexpected: \(error)"
        }
    }

    private static func makePQCarrierVectors() throws -> Data {
        var cases: [JV] = []
        func mailboxCase(_ name: String, _ note: String, capability: Data) {
            var members: [(String, JV)] = [
                ("name", .str(name)), ("note", .str(note)),
                ("expected", .str(capability.count == ConnectPQCarrier.capabilityByteCount ? "accept" : "reject")),
                ("capability_hex", .str(hexString(Array(capability))))
            ]
            if let mailbox = try? ConnectPQCarrier.mailboxAddress(capability: capability) {
                members.append(("mailbox", .str(mailbox)))
            } else {
                members.append(("reason", .str("invalid_pq_carrier_capability")))
            }
            cases.append(.obj(members))
        }
        mailboxCase(
            "accept_mailbox_capability_00_to_0f",
            "mid = lowercase-hex(SHA-256(\"rdv-pq-carrier-v1\" || capability)), plain concatenation (both operands fixed-length). 64 lowercase hex characters, the relay's pairId shape.",
            capability: Data(0x00...0x0F)
        )
        mailboxCase(
            "accept_mailbox_capability_c0_to_cf",
            "A second capability, so a port cannot pass on one lucky value.",
            capability: Data(0xC0...0xCF)
        )
        let oneScanLookalike = Data(0x00...0x0F)
        var oneScanPreimage = Data("rdv-mbox-v1".utf8)
        oneScanPreimage.append(oneScanLookalike)
        #expect(
            try ConnectPQCarrier.mailboxAddress(capability: oneScanLookalike)
                != Data(SHA256.hash(data: oneScanPreimage)).map { String(format: "%02x", $0) }.joined(),
            "carrier and one-scan mailboxes must differ for the same 16 bytes"
        )
        mailboxCase("reject_capability_15_bytes", "The capability is exactly 16 bytes.", capability: Data(repeating: 0xAB, count: 15))
        mailboxCase("reject_capability_17_bytes", "The capability is exactly 16 bytes.", capability: Data(repeating: 0xAB, count: 17))

        // Hash binding: the receiver selects, from every body the carrier
        // mailbox returned, the one whose SHA-256 is the link's
        // pq_carrier_hash. Oversize bodies are skipped UNHASHED.
        let carrier = Data("eyJhbGciOiJEVy1NTERTQTY1LUVkMjU1MTktdjEiLCJ0eXAiOiJyZHYtY29ubmVjdC1hY2MtcHErandzIn0.c3RhbmQtaW4.c2lnbmF0dXJl".utf8)
        let carrierHash = ConnectPQCarrier.hash(of: carrier)
        var tampered = carrier
        tampered[tampered.count - 1] ^= 0x01
        let junk = Data("anyone holding the link can append to the carrier mailbox".utf8)
        func selectCase(
            _ name: String, _ note: String, candidates: [JV], selected: Int? = nil, reason: String? = nil
        ) {
            var members: [(String, JV)] = [
                ("name", .str(name)), ("note", .str(note)),
                ("expected", .str(reason == nil ? "accept" : "reject")),
                ("candidates", .arr(candidates)),
                ("expected_hash_hex", .str(hexString(Array(carrierHash))))
            ]
            if let selected { members.append(("selected_index", .int(selected))) }
            if let reason { members.append(("reason", .str(reason))) }
            cases.append(.obj(members))
        }
        func hexItem(_ data: Data) -> JV { .obj([("hex", .str(hexString(Array(data))))]) }
        func repeatItem(_ count: Int) -> JV { .obj([("repeat_unit_utf8", .str("A")), ("repeat_count", .int(count))]) }
        selectCase(
            "accept_carrier_hash_matches",
            "The one body hashes to the link's pq_carrier_hash: SHA-256 over the EXACT bytes posted (the UTF-8 compact JWS), never a re-serialization.",
            candidates: [hexItem(carrier)], selected: 0
        )
        selectCase(
            "accept_carrier_after_appended_junk",
            "A body appended to the mailbox before the carrier is skipped: the receiver never assumes the first message is the carrier.",
            candidates: [hexItem(junk), hexItem(carrier)], selected: 1
        )
        selectCase(
            "accept_carrier_after_oversize_body",
            "An oversize body (16385 bytes, one past max_carrier_bytes) is skipped without hashing; the real carrier after it is still found.",
            candidates: [repeatItem(ConnectPQCarrier.maxCarrierBytes + 1), hexItem(carrier)], selected: 1
        )
        selectCase(
            "reject_carrier_missing",
            "The carrier mailbox is empty (never posted, or expired after the relay's 30-day retention): a specific error, so the app can say \"ask for a new link\".",
            candidates: [], reason: "carrier_missing"
        )
        selectCase(
            "reject_carrier_hash_mismatch",
            "One bit flipped in the last byte: the body does not hash to pq_carrier_hash. Refused BEFORE anything in it is decoded or verified.",
            candidates: [hexItem(tampered)], reason: "carrier_hash_mismatch"
        )
        selectCase(
            "reject_carrier_too_large",
            "Every body is over max_carrier_bytes (16384): refused unhashed.",
            candidates: [repeatItem(ConnectPQCarrier.maxCarrierBytes + 1)], reason: "carrier_too_large"
        )
        selectCase(
            "reject_carrier_at_cap_but_wrong",
            "Exactly 16384 bytes: the size cap is INCLUSIVE, so this body is hashed — and fails the hash binding.",
            candidates: [repeatItem(ConnectPQCarrier.maxCarrierBytes)], reason: "carrier_hash_mismatch"
        )
        return vectorFile(
            set: "pq_carrier",
            description: "A port proves it derives the connect PQ carrier's relay mailbox from the link's 16-byte pq_carrier_capability and selects the carrier by the link's pq_carrier_hash (TRANSPORT.md 13.12). SHA-256 only; fully deterministic.",
            extra: [
                ("mailbox_label_utf8", .str("rdv-pq-carrier-v1")),
                ("mailbox_rule", .str("lowercase-hex(SHA-256(UTF-8(\"rdv-pq-carrier-v1\") || capability)); capability exactly 16 bytes")),
                ("hash_rule", .str("SHA-256 of the exact carrier bytes (the UTF-8 compact JWS as posted); 32 bytes")),
                ("max_carrier_bytes", .int(ConnectPQCarrier.maxCarrierBytes)),
                ("selection_rule", .str("empty list -> carrier_missing; skip every body over max_carrier_bytes unhashed; return the first body whose SHA-256 equals the expected hash; none hashed -> carrier_too_large; else carrier_hash_mismatch")),
                ("relay_message_id_rule", .str("the carrier is posted with messageId = lowercase-hex(SHA-256(carrier)), so a re-post is idempotent"))
            ],
            cases: cases
        )
    }

    // ---- pq_keys.json -----------------------------------------------

    @Test("pq_keys.json — ML-DSA-65 and X-Wing key generation from seeds, X-Wing decapsulation, one composite signature")
    func pqKeyVectors() throws {
        let bytes = try ensureVectorFile(set: "pq_keys", deterministic: false) {
            try Self.makePQKeyVectors()
        }
        for testCase in try loadCases(bytes) {
            switch try testCase.string("kind") {
            case "mldsa65_keygen":
                let key = try MLDSA65.PrivateKey(seedRepresentation: hexToData(try testCase.string("seed_hex")), publicKey: nil)
                #expect(hexString(Array(key.publicKey.rawRepresentation)) == (try testCase.string("public_key_hex")), "\(testCase.name)")
            case "xwing_keygen":
                let key = try XWingMLKEM768X25519.PrivateKey(seedRepresentation: hexToData(try testCase.string("seed_hex")), publicKey: nil)
                #expect(hexString(Array(key.publicKey.rawRepresentation)) == (try testCase.string("public_key_hex")), "\(testCase.name)")
            case "xwing_decapsulate":
                let key = try XWingMLKEM768X25519.PrivateKey(seedRepresentation: hexToData(try testCase.string("seed_hex")), publicKey: nil)
                let ciphertext = hexToData(try testCase.string("ciphertext_hex"))
                if testCase.accepts {
                    let ss = try XWingInputChecks.decapsulate(ciphertext, with: key).withUnsafeBytes { Data($0) }
                    #expect(hexString(Array(ss)) == (try testCase.string("shared_secret_hex")), "\(testCase.name)")
                } else {
                    #expect(testCase.reason == "decapsulation_failed", "\(testCase.name)")
                    #expect(throws: PairSecretError.decapsulationFailed, "\(testCase.name)") {
                        _ = try XWingInputChecks.decapsulate(ciphertext, with: key)
                    }
                }
            case "xwing_public_key_check":
                let publicKey = hexToData(try testCase.string("public_key_hex"))
                if testCase.accepts {
                    #expect(throws: Never.self, "\(testCase.name)") { try ConnectValidation.validateKEMPublicKey(publicKey) }
                } else {
                    #expect(testCase.reason == "invalid_kem_public_key", "\(testCase.name)")
                    #expect(throws: ConnectError.invalidKEMPublicKey(publicKey.count), "\(testCase.name)") {
                        try ConnectValidation.validateKEMPublicKey(publicKey)
                    }
                }
            case "composite_signature":
                let ed = try Curve25519.Signing.PrivateKey(rawRepresentation: hexToData(try testCase.string("ed25519_seed_hex")))
                let ml = try MLDSA65.PrivateKey(seedRepresentation: hexToData(try testCase.string("mldsa65_seed_hex")), publicKey: nil)
                let edPK = ed.publicKey.rawRepresentation
                let mlPK = ml.publicKey.rawRepresentation
                #expect(hexString(Array(edPK)) == (try testCase.string("ed25519_public_key_hex")), "\(testCase.name)")
                #expect(hexString(Array(mlPK)) == (try testCase.string("mldsa65_public_key_hex")), "\(testCase.name)")
                let label = Data((try testCase.string("label_utf8")).utf8)
                let signingInput = Data((try testCase.string("signing_input_utf8")).utf8)
                let message = lengthPrefixedLocal([label, edPK, mlPK, signingInput])
                #expect(hexString(Array(message)) == (try testCase.string("m_prime_hex")), "M' differs: \(testCase.name)")
                #expect(hexToData(try testCase.string("mldsa65_context_hex")) == label, "\(testCase.name)")
                let signature = hexToData(try testCase.string("signature_hex"))
                #expect(signature.count == PostQuantumSizes.compositeSignature)
                let mlHalf = signature.prefix(PostQuantumSizes.mlDSA65Signature)
                let edHalf = signature.suffix(PostQuantumSizes.ed25519Signature)
                #expect(ml.publicKey.isValidSignature(mlHalf, for: message, context: label), "ML-DSA half: \(testCase.name)")
                #expect(!ml.publicKey.isValidSignature(mlHalf, for: message), "ML-DSA half verified WITHOUT the context: \(testCase.name)")
                #expect(ed.publicKey.isValidSignature(edHalf, for: message), "Ed25519 half: \(testCase.name)")
                // And the package's own verifier accepts the compact token.
                let compact = String(decoding: signingInput, as: UTF8.self) + "." + b64u(signature)
                let key = CompositeVerifyingKey(ed25519: ed.publicKey, mlDSA65: ml.publicKey)
                #expect(throws: Never.self) { try JWS.verify(compact, with: key, purpose: .envelope) }
            default:
                Issue.record("unknown kind in pq_keys.json: \(testCase.name)")
            }
        }
    }

    private static func makePQKeyVectors() throws -> Data {
        var cases: [JV] = []
        func keygen(_ kind: String, _ name: String, _ note: String, seed: String, publicKey: Data) {
            cases.append(.obj([
                ("name", .str(name)), ("kind", .str(kind)), ("note", .str(note)), ("expected", .str("accept")),
                ("seed_hex", .str(seed)), ("public_key_hex", .str(hexString(Array(publicKey))))
            ]))
        }
        for (name, seed) in [("accept_mldsa65_alice_seed", Fx.aliceMLDSASeed), ("accept_mldsa65_bob_seed", Fx.bobMLDSASeed)] {
            let key = try MLDSA65.PrivateKey(seedRepresentation: hexToData(seed), publicKey: nil)
            keygen("mldsa65_keygen", name, "FIPS 204 ML-DSA-65 KeyGen_internal from the 32-byte seed ξ; the 1952-byte public key. The same seeds as the identities in every other set.", seed: seed, publicKey: key.publicKey.rawRepresentation)
        }
        for (name, seed, note) in [
            ("accept_xwing_draft09_vector1_seed", Self.xwingDraftVector1Seed, "X-Wing KeyGen from the 32-byte seed of draft-connolly-cfrg-xwing-kem-09 Appendix C, vector 1. Generated by CryptoKit; the public key EQUALS the draft's vector-1 pk (checked by the TypeScript, Python and Rust ports, 2026-12-03; see VECTOR_FORMAT.md)."),
            ("accept_xwing_alice_seed", Fx.aliceKEMSeed, "X-Wing KeyGen from alice's KEM seed."),
            ("accept_xwing_bob_seed", Fx.bobKEMSeed, "X-Wing KeyGen from bob's KEM seed (the responder key the link flow encapsulates to).")
        ] {
            let key = try XWingMLKEM768X25519.PrivateKey(seedRepresentation: hexToData(seed), publicKey: nil)
            keygen("xwing_keygen", name, note, seed: seed, publicKey: key.publicKey.rawRepresentation)
        }
        // Decapsulation: CryptoKit's encapsulation is randomized, so the
        // ciphertext was generated once and recorded; decapsulation of a
        // given (seed, ct) is deterministic and checked on every run.
        let bobKEM = try XWingMLKEM768X25519.PrivateKey(seedRepresentation: hexToData(Fx.bobKEMSeed), publicKey: nil)
        let encapsulated = try bobKEM.publicKey.encapsulate()
        let ct = encapsulated.encapsulated
        cases.append(.obj([
            ("name", .str("accept_xwing_decapsulate_bob")), ("kind", .str("xwing_decapsulate")),
            ("note", .str("X-Wing Decaps(seed, ct) -> ss. The ciphertext is a CryptoKit encapsulation recorded once (encapsulation is randomized, so this set is generated with deterministic: false); decapsulation is deterministic.")),
            ("expected", .str("accept")),
            ("seed_hex", .str(Fx.bobKEMSeed)),
            ("ciphertext_hex", .str(hexString(Array(ct)))),
            ("shared_secret_hex", .str(hexString(Array(encapsulated.sharedSecret.withUnsafeBytes { Data($0) }))))
        ]))
        var garbled = [UInt8](ct)
        garbled[0] ^= 0x01
        let implicit = try bobKEM.decapsulate(Data(garbled)).withUnsafeBytes { Data($0) }
        cases.append(.obj([
            ("name", .str("accept_xwing_decapsulate_garbled_ciphertext")), ("kind", .str("xwing_decapsulate")),
            ("note", .str("The ciphertext above with its first bit flipped. ML-KEM's implicit rejection returns an unrelated shared secret instead of an error; this pins that value, so a port that errors (or returns the honest secret) is caught. The key-confirmation tag is what refuses such a pairing.")),
            ("expected", .str("accept")),
            ("seed_hex", .str(Fx.bobKEMSeed)),
            ("ciphertext_hex", .str(hexString(garbled))),
            ("shared_secret_hex", .str(hexString(Array(implicit))))
        ]))
        // Spec pass 2026-12-03 (PROTOCOL.md §8.9): an X-Wing ciphertext whose
        // X25519 part is a low-order point is refused as decapsulation_failed,
        // explicitly, whatever the library does with it. The ML-KEM part is the
        // honest one above.
        for (name, pointHex, what) in [
            ("reject_xwing_decapsulate_x25519_part_zero", "0000000000000000000000000000000000000000000000000000000000000000", "u = 0, the identity"),
            ("reject_xwing_decapsulate_x25519_part_order_8", "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800", "a point of order 8"),
            ("reject_xwing_decapsulate_x25519_part_p_plus_1_high_bit", "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "p + 1 (= 1, non-canonical) with the top bit set, which X25519 masks")
        ] {
            let lowOrder = Data(ct.prefix(PostQuantumSizes.kemCiphertext - 32)) + hexToData(pointHex)
            cases.append(.obj([
                ("name", .str(name)), ("kind", .str("xwing_decapsulate")),
                ("note", .str("The ciphertext of accept_xwing_decapsulate_bob with its last 32 bytes (the X25519 part, ct_X) replaced by \(what). X25519 of a low-order point is 32 zero bytes for EVERY private key, so the classical half of the combiner would contribute nothing. Some X-Wing libraries raise here, others return a shared secret built on zeros; the protocol does not leave it to them: a receiver MUST refuse it as decapsulation_failed before (or instead of) decapsulating, comparing ct_X with byte 31's top bit cleared against the seven low-order u-coordinates (PROTOCOL.md §8.9).")),
                ("expected", .str("reject")),
                ("seed_hex", .str(Fx.bobKEMSeed)),
                ("ciphertext_hex", .str(hexString(Array(lowOrder)))),
                ("reason", .str("decapsulation_failed"))
            ]))
        }
        // FIPS 203 §7.2 modulus check on the ML-KEM part of an X-Wing public
        // key: every 12-bit coefficient of t below q = 3329.
        func withFirstCoefficient(_ value: Int) -> Data {
            var bytes = [UInt8](bobKEM.publicKey.rawRepresentation)
            bytes[0] = UInt8(value & 0xFF)
            bytes[1] = (bytes[1] & 0xF0) | UInt8((value >> 8) & 0x0F)
            return Data(bytes)
        }
        cases.append(.obj([
            ("name", .str("accept_xwing_public_key_coefficient_q_minus_1")), ("kind", .str("xwing_public_key_check")),
            ("note", .str("Bob's X-Wing public key with the first 12-bit coefficient of its ML-KEM t vector set to 3328 = q - 1 (bytes 0-1: low 8 bits, then the low nibble of byte 1). Still reduced, so it passes the FIPS 203 modulus check and is a well-formed key (it is not Bob's any more, which no check here can see).")),
            ("expected", .str("accept")),
            ("public_key_hex", .str(hexString(Array(withFirstCoefficient(3328)))))
        ]))
        cases.append(.obj([
            ("name", .str("reject_xwing_public_key_coefficient_q")), ("kind", .str("xwing_public_key_check")),
            ("note", .str("The same key with that coefficient set to 3329 = q. ByteEncode12(ByteDecode12(t)) no longer reproduces the bytes, so the FIPS 203 §7.2 encapsulation-key modulus check fails and the key MUST be refused as invalid_kem_public_key (PROTOCOL.md §3.6) — at decode of kem_public_key / responder_kem_public_key, and before any encapsulation.")),
            ("expected", .str("reject")),
            ("public_key_hex", .str(hexString(Array(withFirstCoefficient(3329))))),
            ("reason", .str("invalid_kem_public_key"))
        ]))
        // One composite signature from fixed seeds (verify-only).
        let alice = try Fx.alice()
        let compact = try JWS.sign(payload: Data(#"{"vector":"pq_keys"}"#.utf8), with: alice.signer, purpose: .envelope)
        let parts = compact.split(separator: ".", omittingEmptySubsequences: false)
        let signingInput = Data("\(parts[0]).\(parts[1])".utf8)
        let signature = try #require(b64uDecode(String(parts[2])))
        let label = Data("dayward-composite-v1".utf8)
        let mPrime = lengthPrefixedLocal([
            label, alice.signer.ed25519.publicKey.rawRepresentation, alice.pqSigningPublicKey, signingInput
        ])
        cases.append(.obj([
            ("name", .str("accept_composite_signature_alice")), ("kind", .str("composite_signature")),
            ("note", .str("DW-MLDSA65-Ed25519-v1 (Dayward's own construction, not the IETF draft's). M' = LP([label, ed25519_pk, mldsa65_pk, signing_input]); signature = ML-DSA-65.Sign(sk, M', ctx = label) ‖ Ed25519.Sign(sk, M'), 3309 + 64 bytes. VERIFY-ONLY: both signers are hedged. A port checks M' byte-for-byte, then both halves; the ML-DSA half must NOT verify with an empty context.")),
            ("expected", .str("accept")),
            ("ed25519_seed_hex", .str(Fx.aliceSigningSeed)),
            ("mldsa65_seed_hex", .str(Fx.aliceMLDSASeed)),
            ("ed25519_public_key_hex", .str(hexString(Array(alice.signer.ed25519.publicKey.rawRepresentation)))),
            ("mldsa65_public_key_hex", .str(hexString(Array(alice.pqSigningPublicKey)))),
            ("label_utf8", .str("dayward-composite-v1")),
            ("mldsa65_context_hex", .str(hexString(Array(label)))),
            ("signing_input_utf8", .str(String(decoding: signingInput, as: UTF8.self))),
            ("m_prime_hex", .str(hexString(Array(mPrime)))),
            ("signature_hex", .str(hexString(Array(signature))))
        ]))
        return vectorFile(
            set: "pq_keys",
            description: "The post-quantum primitives in isolation: ML-DSA-65 seed -> public key, X-Wing seed -> public key, X-Wing (seed, ciphertext) -> shared secret (including implicit rejection, and the refusal of a low-order X25519 ciphertext part), the FIPS 203 modulus check on an X-Wing public key, and one composite DW-MLDSA65-Ed25519-v1 signature with M' in hex. Generated by CryptoKit with deterministic: false (the ciphertext and the signature are randomized); keygen and decapsulation are re-checked on every run. Independently cross-checked against draft-connolly-cfrg-xwing-kem-09 Appendix C, FIPS 203 and FIPS 204 known answers and five other libraries (see VECTOR_FORMAT.md).",
            cases: cases
        )
    }
}
