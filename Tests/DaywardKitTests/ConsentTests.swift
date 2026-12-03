// ConsentTests.swift
// DaywardKitTests
//
// Swift Testing suite for the consent & delegation-mandate types:
// ReadScope/DiscloseScope/ContactTier/AutonomyDial (ConsentScopes.swift),
// ConsentGrant/Mandate/MandateRevocationList (Mandate.swift), and AuditLine
// (AuditLine.swift). All fixtures use fixed, hand-constructed values (no
// Date()/UUID()) so encodings are byte-for-byte reproducible, mirroring
// LifecycleWireTests.swift's golden-JSON idiom via DaywardWireCoding.
//
// `Mandate.issuerDID`/`subjectDID` require a full `did:key` parse
// (`DIDKey.decode`), so the
// `Mandate` fixtures below use REAL `did:key` strings
// (`did:key:z6MkovJ72De5cDPYw4vLs6FpFRfdh18Lkyx46PKH9j7QekKz` /
// `did:key:z6MksqMR3hRk6hLGgt1MX3qAAgxWDrTpBVbed5xKbkshXCBA`), derived from
// fixed repeating-byte Ed25519 key material (seeds 0x91/0x92 — never
// generated).

import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import Testing
@testable import DaywardKit

/// 2026-08-02T12:34:56Z — same fixed instant LifecycleWireTests uses,
/// built from components rather than `Date()`.
private func issuedAtFixture() -> Date {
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
}

/// 2026-09-02T12:34:56Z — one month after `issuedAtFixture()`, used as a
/// fixed `expiresAt`.
private func expiresAtFixture() -> Date {
    var components = DateComponents()
    components.year = 2026
    components.month = 9
    components.day = 2
    components.hour = 12
    components.minute = 34
    components.second = 56
    var calendar = Calendar(identifier: .gregorian)
    calendar.timeZone = TimeZone(identifier: "UTC")!
    return calendar.date(from: components)!
}

/// A minimal, valid grant: read = {freeBusy, preferences}, disclose =
/// {coarseReason} (whose requiredReadScopes = {freeBusy, preferences} is
/// exactly covered).
private func minimalGrant() throws -> ConsentGrant {
    try ConsentGrant(
        pairId: "pair-1",
        read: [.freeBusy, .preferences],
        disclose: [.coarseReason],
        tier: .friend,
        dial: .prepareDrafts
    )
}

@Suite("ReadScope / DiscloseScope / ContactTier / AutonomyDial")
struct ConsentScopeTests {
    @Test("ReadScope decode rejects an unknown wire string")
    func readScopeDecodeRejectsUnknown() {
        let json = try! JSONEncoder().encode("mood")
        #expect(throws: (any Error).self) {
            try DaywardWireCoding.decoder().decode(ReadScope.self, from: json)
        }
    }

    @Test("DiscloseScope decode rejects an unknown wire string")
    func discloseScopeDecodeRejectsUnknown() {
        let json = try! JSONEncoder().encode("full_reason")
        #expect(throws: (any Error).self) {
            try DaywardWireCoding.decoder().decode(DiscloseScope.self, from: json)
        }
    }

    @Test(
        "requiredReadScopes matches the documented mapping",
        arguments: [
            (DiscloseScope.slotsOnly, Set<ReadScope>([.freeBusy])),
            (DiscloseScope.coarseReason, Set<ReadScope>([.freeBusy, .preferences])),
            (DiscloseScope.neverReason, Set<ReadScope>([.freeBusy]))
        ]
    )
    func requiredReadScopesMapping(scope: DiscloseScope, expected: Set<ReadScope>) {
        #expect(scope.requiredReadScopes == expected)
    }

    @Test("ReadScope Comparable orders by wire string, not declaration order")
    func readScopeOrdersByWireString() {
        let sorted = ReadScope.allCases.sorted()
        #expect(sorted == [.freeBusy, .preferences, .roughLocation])
    }

    @Test("every DiscloseScope case has a non-empty requiredReadScopes (guards future cases from silently requiring nothing)")
    func everyDiscloseScopeHasNonEmptyRequiredReadScopes() {
        for scope in DiscloseScope.allCases {
            #expect(!scope.requiredReadScopes.isEmpty, "\(scope) has an empty requiredReadScopes")
        }
    }
}

@Suite("ConsentGrant wire format and invariant enforcement")
struct ConsentGrantTests {
    @Test("encodes to the exact pinned golden JSON with sorted scope arrays")
    func encodesGoldenFixture() throws {
        let grant = try minimalGrant()
        let data = try DaywardWireCoding.encoder().encode(grant)
        let encoded = String(decoding: data, as: UTF8.self)
        let golden = "{\"dial\":\"prepare_drafts\",\"disclose\":[\"coarse_reason\"]," +
            "\"pair_id\":\"pair-1\",\"read\":[\"free_busy\",\"preferences\"],\"tier\":\"friend\"}"
        #expect(encoded == golden)
    }

    @Test("decoding the golden fixture round-trips to an equal grant")
    func decodesGoldenFixtureBackToEquality() throws {
        let grant = try minimalGrant()
        let encoder = DaywardWireCoding.encoder()
        let decoder = DaywardWireCoding.decoder()
        let data = try encoder.encode(grant)
        let decoded = try decoder.decode(ConsentGrant.self, from: data)
        #expect(decoded == grant)
    }

    @Test("all three read scopes and two non-contradictory disclose scopes sort into the pinned array order")
    func fullScopeSetGoldenOrder() throws {
        // .coarseReason + .neverReason together would be contradictory
        // (see initThrowsOnContradictoryDisclosure below), so this
        // "biggest legal grant" fixture uses .slotsOnly + .coarseReason.
        let grant = try ConsentGrant(
            pairId: "pair-2",
            read: [.roughLocation, .freeBusy, .preferences],
            disclose: [.slotsOnly, .coarseReason],
            tier: .close,
            dial: .autoNegotiate
        )
        let data = try DaywardWireCoding.encoder().encode(grant)
        let encoded = String(decoding: data, as: UTF8.self)
        let golden = "{\"dial\":\"auto_negotiate\"," +
            "\"disclose\":[\"coarse_reason\",\"slots_only\"]," +
            "\"pair_id\":\"pair-2\"," +
            "\"read\":[\"free_busy\",\"preferences\",\"rough_location\"],\"tier\":\"close\"}"
        #expect(encoded == golden)
    }

    @Test("scope-array encoding is deterministic regardless of Set insertion order")
    func scopeArrayEncodingIsDeterministic() throws {
        let readA: Set<ReadScope> = [.freeBusy, .preferences, .roughLocation]
        let readB: Set<ReadScope> = [.roughLocation, .preferences, .freeBusy]
        let discloseA: Set<DiscloseScope> = [.slotsOnly, .neverReason]
        let discloseB: Set<DiscloseScope> = [.neverReason, .slotsOnly]

        let grantA = try ConsentGrant(pairId: "p", read: readA, disclose: discloseA, tier: .acquaintance, dial: .suggestOnly)
        let grantB = try ConsentGrant(pairId: "p", read: readB, disclose: discloseB, tier: .acquaintance, dial: .suggestOnly)

        let encoder = DaywardWireCoding.encoder()
        #expect(try encoder.encode(grantA) == encoder.encode(grantB))
    }

    @Test("init throws ConsentError.discloseExceedsRead when disclose requires an unread scope")
    func initThrowsOnSubsetViolation() {
        do {
            _ = try ConsentGrant(
                pairId: "pair-1",
                read: [.freeBusy], // missing .preferences
                disclose: [.coarseReason], // requires [.freeBusy, .preferences]
                tier: .friend,
                dial: .prepareDrafts
            )
            Issue.record("expected ConsentError.discloseExceedsRead but init succeeded")
        } catch let error as ConsentError {
            #expect(error == .discloseExceedsRead(disclose: .coarseReason, missing: [.preferences]))
        } catch {
            Issue.record("expected ConsentError, got \(error)")
        }
    }

    @Test("decode throws on a hand-crafted JSON payload that violates the subset invariant")
    func decodeThrowsOnCraftedViolation() {
        // read only has free_busy; disclose claims coarse_reason, which
        // also requires preferences — decode must refuse this, not just
        // the in-process `init`.
        let json = Data("""
        {"dial":"prepare_drafts","disclose":["coarse_reason"],"pair_id":"pair-1",\
        "read":["free_busy"],"tier":"friend"}
        """.utf8)
        do {
            _ = try DaywardWireCoding.decoder().decode(ConsentGrant.self, from: json)
            Issue.record("expected decode to throw ConsentError.discloseExceedsRead")
        } catch let error as ConsentError {
            #expect(error == .discloseExceedsRead(disclose: .coarseReason, missing: [.preferences]))
        } catch {
            Issue.record("expected ConsentError, got \(error)")
        }
    }

    @Test("decode throws on an unknown scope string inside the read array")
    func decodeThrowsOnUnknownScopeInReadArray() {
        let json = Data("""
        {"dial":"suggest_only","disclose":["slots_only"],"pair_id":"pair-1",\
        "read":["mood"],"tier":"acquaintance"}
        """.utf8)
        #expect(throws: (any Error).self) {
            try DaywardWireCoding.decoder().decode(ConsentGrant.self, from: json)
        }
    }

    // MARK: - .coarseReason + .neverReason is a contradictory disclosure posture

    @Test(
        "init throws ConsentError.contradictoryDisclosure when coarseReason and neverReason are both present, in either literal order",
        arguments: [
            Set<DiscloseScope>([.coarseReason, .neverReason]),
            Set<DiscloseScope>([.neverReason, .coarseReason])
        ]
    )
    func initThrowsOnContradictoryDisclosure(disclose: Set<DiscloseScope>) {
        do {
            _ = try ConsentGrant(
                pairId: "pair-1",
                read: [.freeBusy, .preferences], // satisfies both scopes' requiredReadScopes
                disclose: disclose,
                tier: .friend,
                dial: .prepareDrafts
            )
            Issue.record("expected ConsentError.contradictoryDisclosure but init succeeded")
        } catch let error as ConsentError {
            #expect(error == .contradictoryDisclosure)
        } catch {
            Issue.record("expected ConsentError, got \(error)")
        }
    }

    @Test("decode throws ConsentError.contradictoryDisclosure on a hand-crafted JSON payload with both coarse_reason and never_reason")
    func decodeThrowsOnContradictoryDisclosure() {
        let json = Data("""
        {"dial":"prepare_drafts","disclose":["coarse_reason","never_reason"],"pair_id":"pair-1",\
        "read":["free_busy","preferences"],"tier":"friend"}
        """.utf8)
        do {
            _ = try DaywardWireCoding.decoder().decode(ConsentGrant.self, from: json)
            Issue.record("expected decode to throw ConsentError.contradictoryDisclosure")
        } catch let error as ConsentError {
            #expect(error == .contradictoryDisclosure)
        } catch {
            Issue.record("expected ConsentError, got \(error)")
        }
    }

    // MARK: - PairId nonempty + control-char-free at init and decode

    @Test("init throws ConsentError.invalidPairId when pairId is empty")
    func initThrowsOnEmptyPairId() throws {
        #expect(throws: ConsentError.invalidPairId) {
            _ = try ConsentGrant(
                pairId: "", read: [.freeBusy], disclose: [.slotsOnly], tier: .friend, dial: .prepareDrafts
            )
        }
    }

    @Test("init throws ConsentError.invalidPairId when pairId contains an ASCII control character")
    func initThrowsOnControlCharacterPairId() throws {
        #expect(throws: ConsentError.invalidPairId) {
            _ = try ConsentGrant(
                pairId: "pair\u{0007}1", read: [.freeBusy], disclose: [.slotsOnly], tier: .friend, dial: .prepareDrafts
            )
        }
    }

    /// IDENTIFIER — same reasoning as `SealedEnvelope`'s `pairId`, and
    /// through the same `WireTextValidation` predicate, so the two cannot
    /// drift.
    @Test("init throws ConsentError.invalidPairId when pairId contains a bidi control (§15.4, identifier)")
    func initThrowsOnBidiControlPairId() throws {
        for value: UInt32 in [0x061C, 0x200E, 0x202E, 0x2066, 0x2069] {
            #expect(
                throws: ConsentError.invalidPairId,
                "U+\(String(format: "%04X", value)) must be refused"
            ) {
                _ = try ConsentGrant(
                    pairId: "pair\(Unicode.Scalar(value)!)1", read: [.freeBusy],
                    disclose: [.slotsOnly], tier: .friend, dial: .prepareDrafts
                )
            }
        }
    }

    @Test("decode throws ConsentError.invalidPairId on a hand-crafted JSON payload with an empty pair_id")
    func decodeThrowsOnEmptyPairId() throws {
        let json = Data("""
        {"dial":"prepare_drafts","disclose":["slots_only"],"pair_id":"",\
        "read":["free_busy"],"tier":"friend"}
        """.utf8)
        #expect(throws: ConsentError.invalidPairId) {
            _ = try DaywardWireCoding.decoder().decode(ConsentGrant.self, from: json)
        }
    }

    @Test("decode throws ConsentError.invalidPairId on a hand-crafted JSON payload with a control-character pair_id")
    func decodeThrowsOnControlCharacterPairId() throws {
        let json = Data("""
        {"dial":"prepare_drafts","disclose":["slots_only"],"pair_id":"pair\\u0007id",\
        "read":["free_busy"],"tier":"friend"}
        """.utf8)
        #expect(throws: ConsentError.invalidPairId) {
            _ = try DaywardWireCoding.decoder().decode(ConsentGrant.self, from: json)
        }
    }
}

@Suite("Mandate wire format")
struct MandateTests {
    private func mandateWithExpiry() throws -> Mandate {
        try Mandate(
            id: "mandate-0001",
            issuerDID: "did:key:z6MkovJ72De5cDPYw4vLs6FpFRfdh18Lkyx46PKH9j7QekKz",
            subjectDID: "did:key:z6MksqMR3hRk6hLGgt1MX3qAAgxWDrTpBVbed5xKbkshXCBA",
            grant: minimalGrant(),
            issuedAt: issuedAtFixture(),
            expiresAt: expiresAtFixture(),
            revocationId: "revoke-0001"
        )
    }

    private func mandateWithoutExpiry() throws -> Mandate {
        try Mandate(
            id: "mandate-0002",
            issuerDID: "did:key:z6MkovJ72De5cDPYw4vLs6FpFRfdh18Lkyx46PKH9j7QekKz",
            subjectDID: "did:key:z6MksqMR3hRk6hLGgt1MX3qAAgxWDrTpBVbed5xKbkshXCBA",
            grant: minimalGrant(),
            issuedAt: issuedAtFixture(),
            revocationId: "revoke-0002"
        )
    }

    @Test("encodes to the exact pinned golden JSON when expires_at is present")
    func encodesGoldenFixtureWithExpiry() throws {
        let data = try DaywardWireCoding.encoder().encode(mandateWithExpiry())
        let encoded = String(decoding: data, as: UTF8.self)
        let grantJSON = "{\"dial\":\"prepare_drafts\",\"disclose\":[\"coarse_reason\"]," +
            "\"pair_id\":\"pair-1\",\"read\":[\"free_busy\",\"preferences\"],\"tier\":\"friend\"}"
        let golden = "{\"expires_at\":\"2026-09-02T12:34:56Z\",\"grant\":\(grantJSON)," +
            "\"id\":\"mandate-0001\",\"issued_at\":\"2026-08-02T12:34:56Z\"," +
            "\"issuer_did\":\"did:key:z6MkovJ72De5cDPYw4vLs6FpFRfdh18Lkyx46PKH9j7QekKz\",\"revocation_id\":\"revoke-0001\"," +
            "\"subject_did\":\"did:key:z6MksqMR3hRk6hLGgt1MX3qAAgxWDrTpBVbed5xKbkshXCBA\"}"
        #expect(encoded == golden)
    }

    @Test("expires_at key is omitted (not encoded as null) when nil")
    func omitsExpiresAtKeyWhenNil() throws {
        let data = try DaywardWireCoding.encoder().encode(mandateWithoutExpiry())
        let encoded = String(decoding: data, as: UTF8.self)
        #expect(!encoded.contains("expires_at"))
        #expect(!encoded.contains("null"))

        let decoded = try DaywardWireCoding.decoder().decode(Mandate.self, from: data)
        #expect(decoded.expiresAt == nil)
    }

    @Test("decoding the golden fixture (with expiry) round-trips to an equal mandate")
    func decodesGoldenFixtureWithExpiryBackToEquality() throws {
        let mandate = try mandateWithExpiry()
        let encoder = DaywardWireCoding.encoder()
        let decoder = DaywardWireCoding.decoder()
        let data = try encoder.encode(mandate)
        let decoded = try decoder.decode(Mandate.self, from: data)
        #expect(decoded == mandate)
    }

    @Test("decoding the golden fixture (without expiry) round-trips to an equal mandate")
    func decodesGoldenFixtureWithoutExpiryBackToEquality() throws {
        let mandate = try mandateWithoutExpiry()
        let encoder = DaywardWireCoding.encoder()
        let decoder = DaywardWireCoding.decoder()
        let data = try encoder.encode(mandate)
        let decoded = try decoder.decode(Mandate.self, from: data)
        #expect(decoded == mandate)
    }

    @Test("issuedAt and expiresAt are canonicalized (floored) to the whole second at construction")
    func datesAreCanonicalizedAtConstruction() throws {
        let wholeIssued = issuedAtFixture()
        let wholeExpires = expiresAtFixture()
        let mandate = try Mandate(
            id: "mandate-0003",
            issuerDID: "did:key:z6MkovJ72De5cDPYw4vLs6FpFRfdh18Lkyx46PKH9j7QekKz",
            subjectDID: "did:key:z6MksqMR3hRk6hLGgt1MX3qAAgxWDrTpBVbed5xKbkshXCBA",
            grant: minimalGrant(),
            issuedAt: wholeIssued.addingTimeInterval(0.999),
            expiresAt: wholeExpires.addingTimeInterval(0.999),
            revocationId: "revoke-0003"
        )
        #expect(mandate.issuedAt == wholeIssued)
        #expect(mandate.expiresAt == wholeExpires)
    }

    // MARK: - Decode floors fractional issuedAt/expiresAt exactly like init

    @Test("decode floors a peer's fractional issued_at and expires_at to the whole second")
    func decodeFloorsFractionalDates() throws {
        let grantJSON = "{\"dial\":\"prepare_drafts\",\"disclose\":[\"coarse_reason\"]," +
            "\"pair_id\":\"pair-1\",\"read\":[\"free_busy\",\"preferences\"],\"tier\":\"friend\"}"
        let json = Data("""
        {"expires_at":"2026-09-02T12:34:56.999Z","grant":\(grantJSON),\
        "id":"mandate-0004","issued_at":"2026-08-02T12:34:56.001Z",\
        "issuer_did":"did:key:z6MkovJ72De5cDPYw4vLs6FpFRfdh18Lkyx46PKH9j7QekKz","revocation_id":"revoke-0004",\
        "subject_did":"did:key:z6MksqMR3hRk6hLGgt1MX3qAAgxWDrTpBVbed5xKbkshXCBA"}
        """.utf8)
        let decoded = try DaywardWireCoding.decoder().decode(Mandate.self, from: json)
        #expect(decoded.issuedAt == issuedAtFixture())
        #expect(decoded.expiresAt == expiresAtFixture())

        // Byte-stability: re-encoding must match a directly-constructed,
        // already-whole-second mandate — a peer's fractional seconds
        // cannot leak into what this library re-emits.
        let directlyConstructed = try Mandate(
            id: "mandate-0004", issuerDID: "did:key:z6MkovJ72De5cDPYw4vLs6FpFRfdh18Lkyx46PKH9j7QekKz", subjectDID: "did:key:z6MksqMR3hRk6hLGgt1MX3qAAgxWDrTpBVbed5xKbkshXCBA",
            grant: minimalGrant(), issuedAt: issuedAtFixture(), expiresAt: expiresAtFixture(),
            revocationId: "revoke-0004"
        )
        let encoder = DaywardWireCoding.encoder()
        #expect(try encoder.encode(decoded) == encoder.encode(directlyConstructed))
    }

    // MARK: - Identity-field shape hygiene and issued/expiry ordering

    @Test(
        "init throws ConsentError.invalidIdentityField for an empty id/revocationId",
        arguments: ["id", "revocationId"]
    )
    func initThrowsOnEmptyIdentityField(fieldName: String) throws {
        func makeMandate(id: String, revocationId: String) throws -> Mandate {
            try Mandate(
                id: id,
                issuerDID: "did:key:z6MkovJ72De5cDPYw4vLs6FpFRfdh18Lkyx46PKH9j7QekKz",
                subjectDID: "did:key:z6MksqMR3hRk6hLGgt1MX3qAAgxWDrTpBVbed5xKbkshXCBA",
                grant: minimalGrant(), issuedAt: issuedAtFixture(), revocationId: revocationId
            )
        }
        do {
            switch fieldName {
            case "id":
                _ = try makeMandate(id: "", revocationId: "revoke-1")
            default:
                _ = try makeMandate(id: "mandate-1", revocationId: "")
            }
            Issue.record("expected ConsentError.invalidIdentityField(name: \(fieldName)) but init succeeded")
        } catch let error as ConsentError {
            #expect(error == .invalidIdentityField(name: fieldName))
        } catch {
            Issue.record("expected ConsentError, got \(error)")
        }
    }

    // MARK: - issuerDID/subjectDID are full did:key parses

    @Test("init throws ConsentError.invalidIssuerDID when issuerDID is empty")
    func initThrowsOnEmptyIssuerDID() throws {
        #expect(throws: ConsentError.invalidIssuerDID) {
            _ = try Mandate(
                id: "mandate-1", issuerDID: "",
                subjectDID: "did:key:z6MksqMR3hRk6hLGgt1MX3qAAgxWDrTpBVbed5xKbkshXCBA",
                grant: minimalGrant(), issuedAt: issuedAtFixture(), revocationId: "revoke-1"
            )
        }
    }

    @Test("init throws ConsentError.invalidSubjectDID when subjectDID is empty")
    func initThrowsOnEmptySubjectDID() throws {
        #expect(throws: ConsentError.invalidSubjectDID) {
            _ = try Mandate(
                id: "mandate-1",
                issuerDID: "did:key:z6MkovJ72De5cDPYw4vLs6FpFRfdh18Lkyx46PKH9j7QekKz",
                subjectDID: "",
                grant: minimalGrant(), issuedAt: issuedAtFixture(), revocationId: "revoke-1"
            )
        }
    }

    @Test("init throws ConsentError.invalidIssuerDID when issuerDID doesn't parse as a well-formed did:key")
    func initThrowsOnMalformedIssuerDID() throws {
        #expect(throws: ConsentError.invalidIssuerDID) {
            _ = try Mandate(
                id: "mandate-1", issuerDID: "not-a-did",
                subjectDID: "did:key:z6MksqMR3hRk6hLGgt1MX3qAAgxWDrTpBVbed5xKbkshXCBA",
                grant: minimalGrant(), issuedAt: issuedAtFixture(), revocationId: "revoke-1"
            )
        }
    }

    @Test("init throws ConsentError.invalidSubjectDID when subjectDID doesn't parse as a well-formed did:key")
    func initThrowsOnMalformedSubjectDID() throws {
        #expect(throws: ConsentError.invalidSubjectDID) {
            _ = try Mandate(
                id: "mandate-1",
                issuerDID: "did:key:z6MkovJ72De5cDPYw4vLs6FpFRfdh18Lkyx46PKH9j7QekKz",
                subjectDID: "not-a-did",
                grant: minimalGrant(), issuedAt: issuedAtFixture(), revocationId: "revoke-1"
            )
        }
    }

    @Test("decode throws ConsentError.invalidIssuerDID on a hand-crafted JSON payload with a malformed issuer_did")
    func decodeThrowsOnMalformedIssuerDID() throws {
        let grantJSON = "{\"dial\":\"prepare_drafts\",\"disclose\":[\"coarse_reason\"]," +
            "\"pair_id\":\"pair-1\",\"read\":[\"free_busy\",\"preferences\"],\"tier\":\"friend\"}"
        let json = Data("""
        {"grant":\(grantJSON),"id":"mandate-1","issued_at":"2026-08-02T12:34:56Z",\
        "issuer_did":"not-a-did","revocation_id":"revoke-1",\
        "subject_did":"did:key:z6MksqMR3hRk6hLGgt1MX3qAAgxWDrTpBVbed5xKbkshXCBA"}
        """.utf8)
        #expect(throws: ConsentError.invalidIssuerDID) {
            _ = try DaywardWireCoding.decoder().decode(Mandate.self, from: json)
        }
    }

    @Test("init throws ConsentError.invalidIdentityField when an identity field contains an ASCII control character")
    func initThrowsOnControlCharacterInIdentityField() throws {
        do {
            _ = try Mandate(
                id: "mandate-\u{0007}bad", // BEL, an ASCII control character
                issuerDID: "did:key:z6MkovJ72De5cDPYw4vLs6FpFRfdh18Lkyx46PKH9j7QekKz",
                subjectDID: "did:key:z6MksqMR3hRk6hLGgt1MX3qAAgxWDrTpBVbed5xKbkshXCBA",
                grant: minimalGrant(),
                issuedAt: issuedAtFixture(),
                revocationId: "revoke-1"
            )
            Issue.record("expected ConsentError.invalidIdentityField but init succeeded")
        } catch let error as ConsentError {
            #expect(error == .invalidIdentityField(name: "id"))
        } catch {
            Issue.record("expected ConsentError, got \(error)")
        }
    }

    /// IDENTIFIERS — a mandate `id` and a `revocationId` are opaque
    /// handles compared for equality against a revocation list, never
    /// rendered, so §15.4's reordering attack does not reach them. The
    /// rule applies for the closing-the-class reason, and reports the
    /// same `invalidIdentityField(name:)` the empty and ASCII-control
    /// cases report.
    @Test("init throws ConsentError.invalidIdentityField for a bidi control in id or revocationId (§15.4)")
    func initThrowsOnBidiControlInIdentityField() throws {
        for value: UInt32 in [0x061C, 0x200E, 0x202E, 0x2066, 0x2069] {
            let tainted = "mandate\(Unicode.Scalar(value)!)bad"
            let label = "U+\(String(format: "%04X", value))"
            #expect(throws: ConsentError.invalidIdentityField(name: "id"), "\(label) in id") {
                _ = try Mandate(
                    id: tainted,
                    issuerDID: "did:key:z6MkovJ72De5cDPYw4vLs6FpFRfdh18Lkyx46PKH9j7QekKz",
                    subjectDID: "did:key:z6MksqMR3hRk6hLGgt1MX3qAAgxWDrTpBVbed5xKbkshXCBA",
                    grant: minimalGrant(), issuedAt: issuedAtFixture(), revocationId: "revoke-1"
                )
            }
            #expect(
                throws: ConsentError.invalidIdentityField(name: "revocationId"),
                "\(label) in revocationId"
            ) {
                _ = try Mandate(
                    id: "mandate-1",
                    issuerDID: "did:key:z6MkovJ72De5cDPYw4vLs6FpFRfdh18Lkyx46PKH9j7QekKz",
                    subjectDID: "did:key:z6MksqMR3hRk6hLGgt1MX3qAAgxWDrTpBVbed5xKbkshXCBA",
                    grant: minimalGrant(), issuedAt: issuedAtFixture(), revocationId: tainted
                )
            }
        }
    }

    @Test("decode throws ConsentError.invalidIdentityField on a hand-crafted JSON payload with an empty id")
    func decodeThrowsOnEmptyIdentityField() throws {
        let grantJSON = "{\"dial\":\"prepare_drafts\",\"disclose\":[\"coarse_reason\"]," +
            "\"pair_id\":\"pair-1\",\"read\":[\"free_busy\",\"preferences\"],\"tier\":\"friend\"}"
        let json = Data("""
        {"grant":\(grantJSON),"id":"","issued_at":"2026-08-02T12:34:56Z",\
        "issuer_did":"did:key:z6MkovJ72De5cDPYw4vLs6FpFRfdh18Lkyx46PKH9j7QekKz","revocation_id":"revoke-1","subject_did":"did:key:z6MksqMR3hRk6hLGgt1MX3qAAgxWDrTpBVbed5xKbkshXCBA"}
        """.utf8)
        do {
            _ = try DaywardWireCoding.decoder().decode(Mandate.self, from: json)
            Issue.record("expected decode to throw ConsentError.invalidIdentityField")
        } catch let error as ConsentError {
            #expect(error == .invalidIdentityField(name: "id"))
        } catch {
            Issue.record("expected ConsentError, got \(error)")
        }
    }

    @Test("init throws ConsentError.expiryBeforeIssue when expiresAt is earlier than issuedAt")
    func initThrowsOnExpiryBeforeIssue() throws {
        do {
            _ = try Mandate(
                id: "mandate-1",
                issuerDID: "did:key:z6MkovJ72De5cDPYw4vLs6FpFRfdh18Lkyx46PKH9j7QekKz",
                subjectDID: "did:key:z6MksqMR3hRk6hLGgt1MX3qAAgxWDrTpBVbed5xKbkshXCBA",
                grant: minimalGrant(),
                issuedAt: issuedAtFixture(),
                expiresAt: issuedAtFixture().addingTimeInterval(-1),
                revocationId: "revoke-1"
            )
            Issue.record("expected ConsentError.expiryBeforeIssue but init succeeded")
        } catch let error as ConsentError {
            #expect(error == .expiryBeforeIssue)
        } catch {
            Issue.record("expected ConsentError, got \(error)")
        }
    }

    @Test("expiresAt exactly equal to issuedAt is valid (not expiryBeforeIssue)")
    func expiresAtEqualToIssuedAtIsAccepted() throws {
        let mandate = try Mandate(
            id: "mandate-1",
            issuerDID: "did:key:z6MkovJ72De5cDPYw4vLs6FpFRfdh18Lkyx46PKH9j7QekKz",
            subjectDID: "did:key:z6MksqMR3hRk6hLGgt1MX3qAAgxWDrTpBVbed5xKbkshXCBA",
            grant: minimalGrant(),
            issuedAt: issuedAtFixture(),
            expiresAt: issuedAtFixture(),
            revocationId: "revoke-1"
        )
        #expect(mandate.expiresAt == mandate.issuedAt)
    }
}

@Suite("MandateRevocationList")
struct MandateRevocationListTests {
    private func fixtureMandate(expiresAt: Date?) throws -> Mandate {
        try Mandate(
            id: "mandate-rl",
            issuerDID: "did:key:z6MkovJ72De5cDPYw4vLs6FpFRfdh18Lkyx46PKH9j7QekKz",
            subjectDID: "did:key:z6MksqMR3hRk6hLGgt1MX3qAAgxWDrTpBVbed5xKbkshXCBA",
            grant: minimalGrant(),
            issuedAt: issuedAtFixture(),
            expiresAt: expiresAt,
            revocationId: "revoke-rl"
        )
    }

    @Test("a mandate not on the list and not expired is valid")
    func notRevokedNotExpiredIsValid() throws {
        let mandate = try fixtureMandate(expiresAt: nil)
        let list = MandateRevocationList()
        #expect(list.isValid(mandate, now: issuedAtFixture()) == .valid)
    }

    @Test("a mandate whose revocationId is on the list is revoked, even with no expiry")
    func onListIsRevoked() throws {
        let mandate = try fixtureMandate(expiresAt: nil)
        let list = MandateRevocationList(revokedIds: ["revoke-rl"])
        #expect(list.isValid(mandate, now: issuedAtFixture()) == .revoked)
    }

    @Test("a mandate checked strictly after its expiresAt is expired")
    func afterExpiryIsExpired() throws {
        let mandate = try fixtureMandate(expiresAt: expiresAtFixture())
        let list = MandateRevocationList()
        let after = expiresAtFixture().addingTimeInterval(1)
        #expect(list.isValid(mandate, now: after) == .expired)
    }

    @Test("a mandate checked exactly at its expiresAt instant is still valid (strict > boundary)")
    func exactlyAtExpiryIsValid() throws {
        let mandate = try fixtureMandate(expiresAt: expiresAtFixture())
        let list = MandateRevocationList()
        #expect(list.isValid(mandate, now: expiresAtFixture()) == .valid)
    }

    @Test("a mandate that is both revoked and expired reports revoked (precedence)")
    func bothRevokedAndExpiredReportsRevoked() throws {
        let mandate = try fixtureMandate(expiresAt: expiresAtFixture())
        let list = MandateRevocationList(revokedIds: ["revoke-rl"])
        let after = expiresAtFixture().addingTimeInterval(1)
        #expect(list.isValid(mandate, now: after) == .revoked)
    }

    // MARK: - The CRL keys on revocation_id, NEVER on id

    @Test("revoking by Mandate.id does NOT invalidate the mandate; revoking by Mandate.revocationId does")
    func revocationKeysOnRevocationIdNeverOnId() throws {
        let mandate = try fixtureMandate(expiresAt: nil)
        // Fixture sanity check: id and revocationId must actually differ,
        // otherwise this test couldn't distinguish the two keying schemes.
        #expect(mandate.id != mandate.revocationId)

        let listKeyedOnId = MandateRevocationList(revokedIds: [mandate.id])
        #expect(listKeyedOnId.isValid(mandate, now: issuedAtFixture()) == .valid)

        let listKeyedOnRevocationId = MandateRevocationList(revokedIds: [mandate.revocationId])
        #expect(listKeyedOnRevocationId.isValid(mandate, now: issuedAtFixture()) == .revoked)
    }
}

// MARK: - MandateAuthorizer

/// Real signed fixtures: unlike most of this file (which only needs
/// `Mandate` values, never a real JWS), `MandateAuthorizer.authorize`
/// verifies a signature, so these tests need an actual signing key
/// behind the fixed issuer DID (`did:key:z6MkovJ72De5cDPYw4vLs6FpFRfdh18Lkyx46PKH9j7QekKz`,
/// seed `0x91` — see this file's header comment).
@Suite("MandateAuthorizer")
struct MandateAuthorizerTests {
    private static let issuerDID = "did:key:z6MkovJ72De5cDPYw4vLs6FpFRfdh18Lkyx46PKH9j7QekKz"
    private static let subjectDID = "did:key:z6MksqMR3hRk6hLGgt1MX3qAAgxWDrTpBVbed5xKbkshXCBA"

    private func issuerIdentity() throws -> PairIdentity {
        try PairIdentity(
            signing: Curve25519.Signing.PrivateKey(rawRepresentation: Data(repeating: 0x91, count: 32)),
            agreement: Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data(repeating: 0x92, count: 32))
        )
    }

    private func issuerSigningKey() throws -> CompositeSigningKey { try issuerIdentity().signer }

    private func issuerPQKey() throws -> Data { try issuerIdentity().pqSigningPublicKey }

    /// A minimal valid, SIGNED mandate: `grant.pairId` defaults to
    /// "pair-1" (matching `minimalGrant()`'s convention elsewhere in this
    /// file), `expiresAt` defaults to `nil` (no expiry).
    private func mandateFixture(pairId: String = "pair-1", expiresAt: Date? = nil) throws -> (mandate: Mandate, jws: String) {
        let grant = try ConsentGrant(
            pairId: pairId, read: [.freeBusy, .preferences], disclose: [.coarseReason],
            tier: .friend, dial: .prepareDrafts
        )
        let mandate = try Mandate(
            id: "mandate-auth-1", issuerDID: Self.issuerDID, subjectDID: Self.subjectDID,
            grant: grant, issuedAt: issuedAtFixture(), expiresAt: expiresAt, revocationId: "revoke-auth-1"
        )
        let jws = try MandateSigner.sign(mandate, with: try issuerSigningKey())
        return (mandate, jws)
    }

    @Test("authorize succeeds and returns the mandate when every check passes")
    func authorizeSucceeds() throws {
        let (mandate, jws) = try mandateFixture()
        let authorized = try MandateAuthorizer.authorize(
            jws: jws, expectedIssuerDID: Self.issuerDID, issuerPQSigningPublicKey: try issuerPQKey(), expectedSubjectDID: Self.subjectDID,
            pairId: "pair-1", now: issuedAtFixture(), crl: MandateRevocationList()
        )
        #expect(authorized == mandate)
    }

    @Test("authorize propagates MandateSignerError.didMismatch when expectedIssuerDID isn't a well-formed did:key")
    func authorizePropagatesDidMismatch() throws {
        let (_, jws) = try mandateFixture()
        #expect(throws: MandateSignerError.didMismatch) {
            _ = try MandateAuthorizer.authorize(
                jws: jws, expectedIssuerDID: "not-a-did", issuerPQSigningPublicKey: try issuerPQKey(), expectedSubjectDID: Self.subjectDID,
                pairId: "pair-1", now: issuedAtFixture(), crl: MandateRevocationList()
            )
        }
    }

    @Test("authorize propagates a signature-verification JWSError when expectedIssuerDID is well-formed but wrong")
    func authorizePropagatesSignatureFailureForWrongIssuer() throws {
        let (_, jws) = try mandateFixture()
        // subjectDID is a well-formed did:key, but NOT the key that
        // actually signed this JWS -- MandateSigner.verify's signature
        // check (under the WRONG derived key) fails before this
        // function's own subject/pairId/CRL checks ever run.
        #expect(throws: JWSError.self) {
            _ = try MandateAuthorizer.authorize(
                jws: jws, expectedIssuerDID: Self.subjectDID, issuerPQSigningPublicKey: try issuerPQKey(), expectedSubjectDID: Self.subjectDID,
                pairId: "pair-1", now: issuedAtFixture(), crl: MandateRevocationList()
            )
        }
    }

    @Test("authorize throws subjectMismatch when expectedSubjectDID disagrees with the mandate's own subjectDID")
    func authorizeThrowsSubjectMismatch() throws {
        let (_, jws) = try mandateFixture()
        #expect(throws: MandateAuthorizationError.subjectMismatch(expected: Self.issuerDID, got: Self.subjectDID)) {
            _ = try MandateAuthorizer.authorize(
                // Deliberately wrong: passing issuerDID as the expected subject.
                jws: jws, expectedIssuerDID: Self.issuerDID, issuerPQSigningPublicKey: try issuerPQKey(), expectedSubjectDID: Self.issuerDID,
                pairId: "pair-1", now: issuedAtFixture(), crl: MandateRevocationList()
            )
        }
    }

    @Test("authorize throws pairIdMismatch when pairId disagrees with the mandate's grant.pairId")
    func authorizeThrowsPairIdMismatch() throws {
        let (_, jws) = try mandateFixture(pairId: "pair-1")
        #expect(throws: MandateAuthorizationError.pairIdMismatch(expected: "<redacted>", got: "<redacted>")) {
            _ = try MandateAuthorizer.authorize(
                jws: jws, expectedIssuerDID: Self.issuerDID, issuerPQSigningPublicKey: try issuerPQKey(), expectedSubjectDID: Self.subjectDID,
                pairId: "pair-2", now: issuedAtFixture(), crl: MandateRevocationList()
            )
        }
    }

    @Test("pairId mismatch errors never retain either bearer capability")
    func pairIdMismatchRedactsBothValues() throws {
        let expected = String(repeating: "a", count: 64)
        let actual = String(repeating: "b", count: 64)
        let (_, jws) = try mandateFixture(pairId: actual)

        do {
            _ = try MandateAuthorizer.authorize(
                jws: jws, expectedIssuerDID: Self.issuerDID, issuerPQSigningPublicKey: try issuerPQKey(), expectedSubjectDID: Self.subjectDID,
                pairId: expected, now: issuedAtFixture(), crl: MandateRevocationList()
            )
            Issue.record("authorization unexpectedly succeeded")
        } catch let error as MandateAuthorizationError {
            guard case let .pairIdMismatch(redactedExpected, redactedGot) = error else {
                Issue.record("unexpected authorization error: \(error)")
                return
            }
            #expect(redactedExpected == "<redacted>")
            #expect(redactedGot == "<redacted>")
            #expect(!String(describing: error).contains(expected))
            #expect(!String(describing: error).contains(actual))
        }
    }

    @Test("authorize throws revoked when the mandate's revocationId is on the CRL")
    func authorizeThrowsRevoked() throws {
        let (mandate, jws) = try mandateFixture()
        let crl = MandateRevocationList(revokedIds: [mandate.revocationId])
        #expect(throws: MandateAuthorizationError.revoked) {
            _ = try MandateAuthorizer.authorize(
                jws: jws, expectedIssuerDID: Self.issuerDID, issuerPQSigningPublicKey: try issuerPQKey(), expectedSubjectDID: Self.subjectDID,
                pairId: "pair-1", now: issuedAtFixture(), crl: crl
            )
        }
    }

    @Test("authorize throws expired when now is strictly after the mandate's expiresAt")
    func authorizeThrowsExpired() throws {
        let (_, jws) = try mandateFixture(expiresAt: issuedAtFixture().addingTimeInterval(3600))
        let after = issuedAtFixture().addingTimeInterval(3601)
        #expect(throws: MandateAuthorizationError.expired) {
            _ = try MandateAuthorizer.authorize(
                jws: jws, expectedIssuerDID: Self.issuerDID, issuerPQSigningPublicKey: try issuerPQKey(), expectedSubjectDID: Self.subjectDID,
                pairId: "pair-1", now: after, crl: MandateRevocationList()
            )
        }
    }

    /// Pins the "valid through expires_at INCLUSIVE" boundary
    /// at the `MandateAuthorizer` level too, not just at
    /// `MandateRevocationList.isValid` directly.
    @Test("authorize succeeds exactly AT expiresAt (valid-through-inclusive boundary)")
    func authorizeSucceedsExactlyAtExpiry() throws {
        let expiresAt = issuedAtFixture().addingTimeInterval(3600)
        let (mandate, jws) = try mandateFixture(expiresAt: expiresAt)
        let authorized = try MandateAuthorizer.authorize(
            jws: jws, expectedIssuerDID: Self.issuerDID, issuerPQSigningPublicKey: try issuerPQKey(), expectedSubjectDID: Self.subjectDID,
            pairId: "pair-1", now: expiresAt, crl: MandateRevocationList()
        )
        #expect(authorized == mandate)
    }
}

@Suite("AuditLine")
struct AuditLineTests {
    @Test("singular window count, no withheld kinds")
    func singularWindowNoWithheld() {
        let line = AuditLine.render(disclosedWindowCount: 1, withheld: [])
        #expect(line == "They saw: 1 available window.")
    }

    @Test("plural window count, empty withheld produces no second sentence")
    func pluralWindowEmptyWithheld() {
        let line = AuditLine.render(disclosedWindowCount: 3, withheld: [])
        #expect(line == "They saw: 3 available windows.")
    }

    @Test("the exact normative shape: 3 windows, all three withheld kinds")
    func normativeShapeAllWithheld() {
        let line = AuditLine.render(
            disclosedWindowCount: 3,
            withheld: [.eventTitles, .locations, .reasons]
        )
        #expect(line == "They saw: 3 available windows. They did NOT see: event titles, locations, reasons.")
    }

    @Test(
        "shuffled withheld input always normalizes to canonical order",
        arguments: [
            [WithheldKind.reasons, .locations, .eventTitles],
            [WithheldKind.locations, .eventTitles, .reasons],
            [WithheldKind.eventTitles, .reasons, .locations]
        ]
    )
    func shuffledWithheldNormalizesToCanonicalOrder(withheld: [WithheldKind]) {
        let line = AuditLine.render(disclosedWindowCount: 2, withheld: withheld)
        #expect(line == "They saw: 2 available windows. They did NOT see: event titles, locations, reasons.")
    }

    @Test("a single withheld kind renders without extraneous separators")
    func singleWithheldKind() {
        let line = AuditLine.render(disclosedWindowCount: 5, withheld: [.reasons])
        #expect(line == "They saw: 5 available windows. They did NOT see: reasons.")
    }

    @Test("zero disclosed windows is plural, not singular")
    func zeroWindowsIsPlural() {
        let line = AuditLine.render(disclosedWindowCount: 0, withheld: [])
        #expect(line == "They saw: 0 available windows.")
    }

    @Test("a negative disclosedWindowCount clamps to 0 rather than rendering a negative number")
    func negativeCountClampsToZero() {
        let line = AuditLine.render(disclosedWindowCount: -5, withheld: [])
        #expect(line == "They saw: 0 available windows.")
    }
}
