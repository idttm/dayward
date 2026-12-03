// SchemaConformanceTests.swift
// DaywardKitTests
//
// Structural conformance between DaywardKit's committed wire types and the
// hand-written JSON Schema documents in Sources/DaywardKit/Schemas/ (loaded
// here via Bundle.module, per the `resources: [.copy("Schemas")]` target
// resource in Package.swift).
//
// This package has no JSON Schema validator dependency (Foundation and the
// CryptoKit API only), so these are NOT full schema validation. Each check
// is a targeted structural assertion instead:
//   (a) every schema "required" key is present in a canonical fixture's
//       encoded top-level JSON,
//   (b) every fixture top-level key is declared in the schema's
//       "properties" (no undeclared wire field slips through
//       undetected),
//   (c) for the two enum-bearing schemas (consent_grant,
//       negotiation_outcome), the schema's enum vocabulary, a
//       hand-pinned array in this file, and the Swift wire vocabulary
//       (CaseIterable.allCases.rawValue where the backing type is
//       CaseIterable; each case's actual encoded wire string for
//       NegotiationOutcome, whose discriminator is a private,
//       non-CaseIterable enum) all agree — three independent statements
//       of the same vocabulary, on purpose.
// Plus a resource-count sanity check (exactly 22 *.schema.json + README)
// and a JSON-validity pass over every schema file.
// (`containsExactlyTwentyTwoSchemasPlusReadme`; the test's NAME is part of the
// pin, so it is renamed with the number.)
//
// All fixtures use fixed, hand-constructed dates/ids (no Date()/UUID()),
// mirroring LifecycleWireTests.swift / NegotiationTests.swift's idiom.
// SealedEnvelope/SignedEnvelope fixtures use real crypto over fixed
// (never Date()/UUID()-derived) key material — see IdentityTests.swift
// for the same pattern; Ed25519 signing is itself non-deterministic
// (hedged nonce), which is fine here because these tests assert JSON
// STRUCTURE, never signature bytes.

import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import Testing
@testable import DaywardKit

// MARK: - Shared fixed fixtures

/// 2026-08-02T12:34:56Z, built from components — same fixed instant the
/// rest of the suite uses.
private func fixedSentAt() -> Date {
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

/// One hour after `fixedSentAt()` — used wherever a second, later instant
/// is needed (a TimeSlot's `end`, a Mandate's `expiresAt`).
private func laterFixedDate() -> Date {
    fixedSentAt().addingTimeInterval(3600)
}

/// A fixed-key `PairIdentity`, built from repeating-byte raw key material
/// (never generated) so encode/decode fixtures stay reproducible. Mirrors
/// IdentityTests.swift's aliceIdentity()/bobIdentity() pattern with its
/// own seed byte so the two suites' fixtures never collide.
private func schemaFixtureIdentity(seed: UInt8) throws -> PairIdentity {
    try PairIdentity(
        signing: Curve25519.Signing.PrivateKey(rawRepresentation: Data(repeating: seed, count: 32)),
        agreement: Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data(repeating: seed &+ 1, count: 32))
    )
}

/// `rdv-kc-v1`: a GENUINE key-confirmation tag for a fixture, not 32
/// arbitrary bytes. `ConnectValidation.validateKeyConfirmation` only checks
/// length, so a filler value would pass — but these fixtures exist to state
/// what a real message looks like, and a real message's tag is produced by
/// `ConnectKeyConfirmation.tag` over a role-keyed transcript. Building it
/// the honest way also means the base64 STRING shape these schemas pin
/// (`^[A-Za-z0-9+/]{43}=$`) is asserted against something the production
/// path actually emits.
///
/// Signed by whichever side owns the leg — the responder on leg 2, the
/// initiator on leg 3 — which is exactly the asymmetry the role slots
/// encode.
private func schemaFixtureKeyConfirmation(
    leg: ConnectConfirmationLeg,
    sessionId: String,
    bindingHash: String,
    initiator: PairIdentity,
    responder: PairIdentity
) throws -> Data {
    let initiatorKey = Data(initiator.agreement.publicKey.rawRepresentation)
    let responderKey = Data(responder.agreement.publicKey.rawRepresentation)
    let transcript = try ConnectConfirmationTranscript(
        leg: leg, sessionId: sessionId, bindingHash: bindingHash,
        initiatorDID: initiator.did, initiatorAgreementPublicKey: initiatorKey,
        responderDID: responder.did, responderAgreementPublicKey: responderKey
    )
    // 0.7: `.accept`, `.ack` and `.oneScanClaim` are keyed from the pair's
    // `PairSecret`; the fixture secret comes from a real pairing between
    // the two identities.
    if leg.usesPairSecret {
        return try ConnectKeyConfirmation.tag(
            for: transcript, pairSecret: try PairFixture.pairSecret(initiator: initiator, responder: responder)
        )
    }
    switch leg {
    case .accept, .oneScanDeposit:
        // Both legs are the RESPONDER proving possession to the
        // initiator — `.oneScanDeposit` is the one-scan flow's structural
        // twin of `.accept` (see `ConnectConfirmationLeg.oneScanDeposit`'s
        // doc). No JSON schema exists for one-scan messages (they are not
        // part of the `Schemas/` fixture set this file conformance-tests
        // against), so this case is unreached by any test in this file
        // today — kept here only so the switch stays exhaustive as
        // `ConnectConfirmationLeg` grows, with the behaviorally correct
        // answer rather than a `fatalError`.
        return try ConnectKeyConfirmation.tag(
            for: transcript, myAgreementPrivateKey: responder.agreement,
            peerAgreementPublicKey: initiatorKey
        )
    case .ack, .oneScanClaim, .oneScanReceipt:
        // All three legs are the INITIATOR proving possession back to the
        // responder — `.oneScanClaim` is `.ack`'s one-scan twin, and
        // `.oneScanReceipt` is emitted ONLY by the shower, which always
        // occupies the initiator slot in this flow. Same "unreached today, kept
        // for exhaustiveness" note as above.
        return try ConnectKeyConfirmation.tag(
            for: transcript, myAgreementPrivateKey: initiator.agreement,
            peerAgreementPublicKey: responderKey
        )
    case .checkCode, .oneScanDecline:
        // Unlike every other leg, `.checkCode` has no "sender" at all: it is
        // never a wire message, only a value BOTH sides compute independently
        // and a human compares (see that case's own doc) —
        // `ConnectKeyConfirmation.tag`/`.verify` are symmetric for it
        // (`OneScanCheckCodeTests.computeIsSymmetricBetweenBothSides` pins
        // this), so which side's key this branch uses is arbitrary.
        // `.oneScanDecline` shares that symmetry for the same reason (both
        // roles may decline, and the enclosing signature — not the tag — says
        // which one did), so it shares this branch. No JSON schema covers these
        // legs either — same "unreached today, kept for exhaustiveness" note as
        // the other two branches.
        return try ConnectKeyConfirmation.tag(
            for: transcript, myAgreementPrivateKey: responder.agreement,
            peerAgreementPublicKey: initiatorKey
        )
    }
}

private func fixedFinalizeNonce() throws -> FinalizeNonce {
    try FinalizeNonce(bytes: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15])
}

private func encode<T: Encodable>(_ value: T) throws -> Data {
    try DaywardWireCoding.encoder().encode(value)
}

// MARK: - Schema resource loading

private enum SchemaLoadError: Error, CustomStringConvertible {
    case resourceNotFound(String)
    case notAnObject(String)

    var description: String {
        switch self {
        case .resourceNotFound(let name): return "resource not found: \(name)"
        case .notAnObject(let name): return "not a JSON object: \(name)"
        }
    }
}

/// Locates the copied `Schemas` resource directory inside the test
/// bundle. Tries the resource-name lookup first (the usual SPM
/// `.copy(...)` pattern); falls back to a direct path under
/// `Bundle.module.resourceURL` so a lookup-API quirk on any given
/// toolchain doesn't make every test in this file fail opaquely.
private func schemasDirectory() throws -> URL {
    if let url = Bundle.module.url(forResource: "Schemas", withExtension: nil) {
        return url
    }
    guard let resourceRoot = Bundle.module.resourceURL else {
        throw SchemaLoadError.resourceNotFound("Bundle.module.resourceURL")
    }
    let fallback = resourceRoot.appendingPathComponent("Schemas", isDirectory: true)
    guard FileManager.default.fileExists(atPath: fallback.path) else {
        throw SchemaLoadError.resourceNotFound("Schemas directory")
    }
    return fallback
}

private func schemaFileURLs() throws -> [URL] {
    try FileManager.default.contentsOfDirectory(
        at: try schemasDirectory(), includingPropertiesForKeys: nil
    )
}

private func loadSchema(_ name: String) throws -> [String: Any] {
    let url = try schemasDirectory().appendingPathComponent("\(name).schema.json")
    let data = try Data(contentsOf: url)
    guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
        throw SchemaLoadError.notAnObject(name)
    }
    return object
}

private func requiredKeys(_ schema: [String: Any]) -> Set<String> {
    Set(schema["required"] as? [String] ?? [])
}

private func propertyKeys(_ schema: [String: Any]) -> Set<String> {
    guard let properties = schema["properties"] as? [String: Any] else { return [] }
    return Set(properties.keys)
}

/// The `enum` vocabulary for a schema property, whether declared directly
/// on the property (a plain string enum, e.g. `tier`) or on `items` (an
/// array-of-enum property, e.g. `read`).
private func enumValues(_ schema: [String: Any], property: String) -> Set<String>? {
    guard let properties = schema["properties"] as? [String: Any],
          let field = properties[property] as? [String: Any] else { return nil }
    if let enumArray = field["enum"] as? [String] {
        return Set(enumArray)
    }
    if let items = field["items"] as? [String: Any], let enumArray = items["enum"] as? [String] {
        return Set(enumArray)
    }
    return nil
}

/// Encodes `value` via the shared wire recipe and returns its top-level
/// JSON object's keys.
private func encodedTopLevelKeys<T: Encodable>(_ value: T) throws -> Set<String> {
    let data = try encode(value)
    guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
        throw SchemaLoadError.notAnObject("encoded fixture")
    }
    return Set(object.keys)
}

// MARK: - Resource integrity

@Suite("Schema resources")
struct SchemaResourceTests {
    private static let expectedSchemaFileNames: Set<String> = [
        "message_header.schema.json", "time_slot.schema.json", "proposal.schema.json",
        "counter_proposal.schema.json", "negotiation_outcome.schema.json",
        "consent_grant.schema.json", "mandate.schema.json", "sealed_envelope.schema.json",
        "signed_envelope.schema.json", "connect_request.schema.json", "connect_accept.schema.json",
        "connect_ack.schema.json",
        "protocol_message.schema.json", "finalize_body.schema.json",
        "signed_connect_request.schema.json", "signed_connect_accept.schema.json",
        "signed_connect_ack.schema.json",
        "connect_accept_carrier.schema.json", "connect_ack_carrier.schema.json",
        "unpair_notice.schema.json",
        "ask.schema.json", "tell.schema.json"
    ]

    @Test("Schemas bundle contains exactly the 22 pinned *.schema.json files, plus README.md")
    func containsExactlyTwentyTwoSchemasPlusReadme() throws {
        let urls = try schemaFileURLs()
        let schemaFiles = urls.filter { $0.lastPathComponent.hasSuffix(".schema.json") }
        #expect(schemaFiles.count == 22)
        #expect(Set(schemaFiles.map(\.lastPathComponent)) == Self.expectedSchemaFileNames)
        #expect(urls.contains { $0.lastPathComponent == "README.md" })
    }

    @Test("every *.schema.json file is valid JSON and a top-level object")
    func everySchemaFileIsValidJSON() throws {
        let urls = try schemaFileURLs().filter { $0.lastPathComponent.hasSuffix(".schema.json") }
        #expect(!urls.isEmpty)
        for url in urls {
            let data = try Data(contentsOf: url)
            let object = try JSONSerialization.jsonObject(with: data)
            #expect(object is [String: Any], "\(url.lastPathComponent) did not parse to a JSON object")
        }
    }

    private static let identifierPrefix =
        "https://raw.githubusercontent.com/idttm/dayward/main/Sources/DaywardKit/Schemas/"

    @Test("every schema declares draft 2020-12, the $id named after its own file, and type: object")
    func everySchemaDeclaresCoreMetadata() throws {
        let urls = try schemaFileURLs().filter { $0.lastPathComponent.hasSuffix(".schema.json") }
        for url in urls {
            let data = try Data(contentsOf: url)
            let schema = try JSONSerialization.jsonObject(with: data) as? [String: Any]
            #expect(schema?["$schema"] as? String == "https://json-schema.org/draft/2020-12/schema")
            #expect(schema?["$id"] as? String == Self.identifierPrefix + url.lastPathComponent)
            #expect(schema?["type"] as? String == "object")
            #expect(schema?["additionalProperties"] as? Bool == true)
        }
    }
}

// MARK: - Per-type required/property coverage (checks a + b)

@Suite("Schema conformance — required/property coverage")
struct SchemaConformanceTests {
    @Test("message_header: fixture covers every required key and no undeclared top-level field")
    func messageHeaderFixtureConforms() throws {
        let header = DaywardMessageHeader(
            protocolVersion: DaywardProtocolMessage.protocolVersion, contextId: "ctx-1", messageId: "msg-2",
            causationId: "msg-1", sentAt: fixedSentAt()
        )
        let schema = try loadSchema("message_header")
        let fixtureKeys = try encodedTopLevelKeys(header)
        #expect(requiredKeys(schema).isSubset(of: fixtureKeys))
        #expect(fixtureKeys.isSubset(of: propertyKeys(schema)))
    }

    @Test("message_header: causation_id-omitted fixture still covers every required key")
    func messageHeaderFixtureWithoutCausationConforms() throws {
        let header = DaywardMessageHeader(
            protocolVersion: DaywardProtocolMessage.protocolVersion, contextId: "ctx-1", messageId: "msg-1", sentAt: fixedSentAt()
        )
        let schema = try loadSchema("message_header")
        let fixtureKeys = try encodedTopLevelKeys(header)
        #expect(!fixtureKeys.contains("causation_id"))
        #expect(requiredKeys(schema).isSubset(of: fixtureKeys))
        #expect(fixtureKeys.isSubset(of: propertyKeys(schema)))
    }

    @Test("time_slot: fixture covers every required key and no undeclared top-level field")
    func timeSlotFixtureConforms() throws {
        let slot = try TimeSlot(start: fixedSentAt(), end: laterFixedDate())
        let schema = try loadSchema("time_slot")
        let fixtureKeys = try encodedTopLevelKeys(slot)
        #expect(requiredKeys(schema).isSubset(of: fixtureKeys))
        #expect(fixtureKeys.isSubset(of: propertyKeys(schema)))
    }

    @Test("proposal: fixture covers every required key and no undeclared top-level field")
    func proposalFixtureConforms() throws {
        let slot = try TimeSlot(start: fixedSentAt(), end: laterFixedDate())
        let proposal = try Proposal(
            proposalId: "proposal-1", slots: [slot], title: "Coffee",
            location: "Cafe Corner", note: "bring laptop"
        )
        let schema = try loadSchema("proposal")
        let fixtureKeys = try encodedTopLevelKeys(proposal)
        #expect(requiredKeys(schema).isSubset(of: fixtureKeys))
        #expect(fixtureKeys.isSubset(of: propertyKeys(schema)))
    }

    @Test("counter_proposal: fixture covers every required key and no undeclared top-level field")
    func counterProposalFixtureConforms() throws {
        let slot = try TimeSlot(start: fixedSentAt(), end: laterFixedDate())
        let counter = try CounterProposal(
            proposalId: "proposal-1", slots: [slot], title: "Coffee",
            location: "Cafe Corner", note: "bring laptop", round: 1
        )
        let schema = try loadSchema("counter_proposal")
        let fixtureKeys = try encodedTopLevelKeys(counter)
        #expect(requiredKeys(schema).isSubset(of: fixtureKeys))
        #expect(fixtureKeys.isSubset(of: propertyKeys(schema)))
    }

    @Test("negotiation_outcome: finalized fixture encodes exactly outcome+slot+nonce, covering the schema's if/then rule")
    func negotiationOutcomeFinalizedFixtureConforms() throws {
        let slot = try TimeSlot(start: fixedSentAt(), end: laterFixedDate())
        let outcome = NegotiationOutcome.finalized(slot: slot, nonce: try fixedFinalizeNonce())
        let schema = try loadSchema("negotiation_outcome")
        let fixtureKeys = try encodedTopLevelKeys(outcome)
        #expect(fixtureKeys == ["outcome", "slot", "nonce"])
        #expect(requiredKeys(schema).isSubset(of: fixtureKeys))
        #expect(fixtureKeys.isSubset(of: propertyKeys(schema)))
    }

    @Test("negotiation_outcome: declined/expired/cancelled encode only the outcome key (no slot/nonce)")
    func negotiationOutcomeNonFinalizedOmitSlotAndNonce() throws {
        let schema = try loadSchema("negotiation_outcome")
        for outcome: NegotiationOutcome in [.declined, .expired, .cancelled] {
            let fixtureKeys = try encodedTopLevelKeys(outcome)
            #expect(fixtureKeys == ["outcome"])
            #expect(requiredKeys(schema).isSubset(of: fixtureKeys))
            #expect(fixtureKeys.isSubset(of: propertyKeys(schema)))
        }
    }

    @Test("negotiation_outcome: the schema's allOf if/then rule gates slot+nonce on outcome == finalized only")
    func negotiationOutcomeIfThenRuleShapeIsPinned() throws {
        let schema = try loadSchema("negotiation_outcome")
        guard let allOf = schema["allOf"] as? [[String: Any]], let rule = allOf.first,
              let thenClause = rule["then"] as? [String: Any],
              let extraRequired = thenClause["required"] as? [String] else {
            Issue.record("expected negotiation_outcome schema to declare an allOf if/then rule with a then.required")
            return
        }
        #expect(Set(extraRequired) == ["slot", "nonce"])

        guard let ifClause = rule["if"] as? [String: Any],
              let ifProperties = ifClause["properties"] as? [String: Any],
              let outcomeConst = ifProperties["outcome"] as? [String: Any],
              let constValue = outcomeConst["const"] as? String else {
            Issue.record("expected the if clause to gate on an outcome const")
            return
        }
        #expect(constValue == "finalized")
    }

    @Test("consent_grant: fixture covers every required key and no undeclared top-level field")
    func consentGrantFixtureConforms() throws {
        let grant = try ConsentGrant(
            pairId: "pair-1", read: [.freeBusy, .preferences], disclose: [.coarseReason],
            tier: .friend, dial: .prepareDrafts
        )
        let schema = try loadSchema("consent_grant")
        let fixtureKeys = try encodedTopLevelKeys(grant)
        #expect(requiredKeys(schema).isSubset(of: fixtureKeys))
        #expect(fixtureKeys.isSubset(of: propertyKeys(schema)))
        // Every ConsentGrant field is non-optional, so the two sets are
        // exactly equal here — a strictly stronger check than the
        // generic subset assertions above.
        #expect(requiredKeys(schema) == fixtureKeys)
    }

    @Test("mandate: fixture without expires_at covers every required key, and expires_at is declared but not required")
    func mandateFixtureWithoutExpiryConforms() throws {
        let grant = try ConsentGrant(
            pairId: "pair-1", read: [.freeBusy], disclose: [.slotsOnly], tier: .friend, dial: .prepareDrafts
        )
        let alice = try schemaFixtureIdentity(seed: 0xD1)
        let bob = try schemaFixtureIdentity(seed: 0xD5)
        let mandate = try Mandate(
            id: "mandate-1", issuerDID: alice.did, subjectDID: bob.did, grant: grant,
            issuedAt: fixedSentAt(), revocationId: "revocation-1"
        )
        let schema = try loadSchema("mandate")
        let fixtureKeys = try encodedTopLevelKeys(mandate)
        #expect(!fixtureKeys.contains("expires_at"))
        #expect(requiredKeys(schema).isSubset(of: fixtureKeys))
        #expect(fixtureKeys.isSubset(of: propertyKeys(schema)))
        #expect(!requiredKeys(schema).contains("expires_at"))
        #expect(propertyKeys(schema).contains("expires_at"))
    }

    @Test("mandate: fixture with expires_at set encodes the optional key, still no undeclared top-level field")
    func mandateFixtureWithExpiryConforms() throws {
        let grant = try ConsentGrant(
            pairId: "pair-1", read: [.freeBusy], disclose: [.slotsOnly], tier: .friend, dial: .prepareDrafts
        )
        let alice = try schemaFixtureIdentity(seed: 0xD1)
        let bob = try schemaFixtureIdentity(seed: 0xD5)
        let mandate = try Mandate(
            id: "mandate-1", issuerDID: alice.did, subjectDID: bob.did, grant: grant,
            issuedAt: fixedSentAt(), expiresAt: laterFixedDate(), revocationId: "revocation-1"
        )
        let schema = try loadSchema("mandate")
        let fixtureKeys = try encodedTopLevelKeys(mandate)
        #expect(fixtureKeys.contains("expires_at"))
        #expect(requiredKeys(schema).isSubset(of: fixtureKeys))
        #expect(fixtureKeys.isSubset(of: propertyKeys(schema)))
    }

    @Test("sealed_envelope: fixture covers every required key and no undeclared top-level field")
    func sealedEnvelopeFixtureConforms() throws {
        let alice = try schemaFixtureIdentity(seed: 0xE1)
        let bob = try schemaFixtureIdentity(seed: 0xE5)
        let sealed = try Envelope.sealBootstrap(
            plaintext: Data("hello dayward".utf8), from: alice, to: bob.publicIdentity, pairId: "pair-1"
        )
        let schema = try loadSchema("sealed_envelope")
        let fixtureKeys = try encodedTopLevelKeys(sealed)
        #expect(requiredKeys(schema).isSubset(of: fixtureKeys))
        #expect(fixtureKeys.isSubset(of: propertyKeys(schema)))
        // Every SealedEnvelope field is non-optional, so equality holds.
        #expect(requiredKeys(schema) == fixtureKeys)
    }

    @Test("signed_envelope: fixture covers every required key and no undeclared top-level field")
    func signedEnvelopeFixtureConforms() throws {
        let alice = try schemaFixtureIdentity(seed: 0xE1)
        let bob = try schemaFixtureIdentity(seed: 0xE5)
        let sealed = try Envelope.sealBootstrap(
            plaintext: Data("hello dayward".utf8), from: alice, to: bob.publicIdentity, pairId: "pair-1"
        )
        let signed = try SignedEnvelope.sign(sealed, with: alice.signer)
        let schema = try loadSchema("signed_envelope")
        let fixtureKeys = try encodedTopLevelKeys(signed)
        #expect(requiredKeys(schema) == fixtureKeys)
        #expect(fixtureKeys.isSubset(of: propertyKeys(schema)))
    }

    @Test("connect_request: fixture covers every required key and no undeclared top-level field")
    func connectRequestFixtureConforms() throws {
        let alice = try schemaFixtureIdentity(seed: 0xF1)
        let request = try ConnectRequest(
            displayName: "Alice", signingDID: alice.did,
            agreementPublicKey: Data(alice.agreement.publicKey.rawRepresentation), sentAt: fixedSentAt(),
            sessionId: "session-f1",
            initiatorPQSigningKeyCommitment: alice.pqSigningKeyCommitment
        )
        let schema = try loadSchema("connect_request")
        let fixtureKeys = try encodedTopLevelKeys(request)
        #expect(requiredKeys(schema) == fixtureKeys)
        #expect(fixtureKeys.isSubset(of: propertyKeys(schema)))
    }

    @Test("connect_accept: fixture covers every required key and no undeclared top-level field")
    func connectAcceptFixtureConforms() throws {
        let alice = try schemaFixtureIdentity(seed: 0xF1)
        let bob = try schemaFixtureIdentity(seed: 0xF5)
        let requestHash = String(repeating: "9", count: 64)
        let accept = try ConnectAccept(
            displayName: "Bob", signingDID: bob.did,
            agreementPublicKey: Data(bob.agreement.publicKey.rawRepresentation), sentAt: fixedSentAt(),
            sessionId: "session-f1", requestHash: requestHash,
            keyConfirmation: try schemaFixtureKeyConfirmation(
                leg: .accept, sessionId: "session-f1", bindingHash: requestHash,
                initiator: alice, responder: bob
            ),
            pqCarrierCapability: PQFixture.carrierCapability, pqCarrierHash: PQFixture.carrierHash
        )
        let schema = try loadSchema("connect_accept")
        let fixtureKeys = try encodedTopLevelKeys(accept)
        #expect(requiredKeys(schema) == fixtureKeys)
        #expect(fixtureKeys.isSubset(of: propertyKeys(schema)))
    }

    /// `key_confirmation` is REQUIRED in the schema, so it must be required
    /// in the Swift decoder too — the exact-set-equality gate above proves
    /// the fixture CARRIES it, and this proves a payload WITHOUT it is
    /// refused. `DecodingError`, not a verification result: the field is
    /// gone before there is anything to verify. No code path may treat an
    /// absent confirmation as acceptable.
    @Test("connect_accept: a payload missing key_confirmation is rejected at DECODE, not merely unverified")
    func connectAcceptWithoutKeyConfirmationFailsToDecode() throws {
        let bob = try schemaFixtureIdentity(seed: 0xF5)
        let json = Data("""
        {"agreement_public_key":"\(Data(bob.agreement.publicKey.rawRepresentation).base64EncodedString())",\
        "display_name":"Bob","request_hash":"\(String(repeating: "9", count: 64))",\
        "sent_at":"2026-08-02T12:34:56Z","session_id":"session-f1","signing_did":"\(bob.did)"}
        """.utf8)
        #expect(throws: DecodingError.self) {
            _ = try DaywardWireCoding.decoder().decode(ConnectAccept.self, from: json)
        }
    }

    @Test("connect_ack: fixture covers every required key and no undeclared top-level field")
    func connectAckFixtureConforms() throws {
        let alice = try schemaFixtureIdentity(seed: 0xF1)
        let bob = try schemaFixtureIdentity(seed: 0xF5)
        let acceptHash = String(repeating: "7", count: 64)
        let ack = try ConnectAck(
            sessionId: "session-f1", signingDID: alice.did, acceptHash: acceptHash,
            keyConfirmation: try schemaFixtureKeyConfirmation(
                leg: .ack, sessionId: "session-f1", bindingHash: acceptHash,
                initiator: alice, responder: bob
            ),
            pqCarrierCapability: PQFixture.carrierCapability, pqCarrierHash: PQFixture.carrierHash
        )
        let schema = try loadSchema("connect_ack")
        let fixtureKeys = try encodedTopLevelKeys(ack)
        // Every ConnectAck field is non-optional, so the two sets are
        // exactly equal — the strictly stronger check.
        #expect(requiredKeys(schema) == fixtureKeys)
        #expect(fixtureKeys.isSubset(of: propertyKeys(schema)))
    }

    /// The leg-3 mirror of `connectAcceptWithoutKeyConfirmationFailsToDecode`.
    @Test("connect_ack: a payload missing key_confirmation is rejected at DECODE, not merely unverified")
    func connectAckWithoutKeyConfirmationFailsToDecode() throws {
        let alice = try schemaFixtureIdentity(seed: 0xF1)
        let json = Data("""
        {"accept_hash":"\(String(repeating: "7", count: 64))","session_id":"session-f1",\
        "signing_did":"\(alice.did)"}
        """.utf8)
        #expect(throws: DecodingError.self) {
            _ = try DaywardWireCoding.decoder().decode(ConnectAck.self, from: json)
        }
    }

    /// The encoded `key_confirmation` string must satisfy the base64
    /// PATTERN both connect schemas pin (`^[A-Za-z0-9+/]{43}=$`) — 44
    /// characters, one pad, standard (not URL-safe) alphabet. This is the
    /// one property about that field a JSON Schema validator COULD check,
    /// so it is checked here against a tag the production path actually
    /// produced, rather than merely described in prose.
    @Test("connect_accept / connect_ack: the encoded key_confirmation matches each schema's pinned base64 pattern")
    func keyConfirmationEncodesToTheSchemaPinnedBase64Shape() throws {
        let alice = try schemaFixtureIdentity(seed: 0xF1)
        let bob = try schemaFixtureIdentity(seed: 0xF5)
        let tag = try schemaFixtureKeyConfirmation(
            leg: .accept, sessionId: "session-f1", bindingHash: String(repeating: "9", count: 64),
            initiator: alice, responder: bob
        )
        let encoded = tag.base64EncodedString()
        #expect(encoded.count == 44)
        #expect(encoded.hasSuffix("="))
        let standardBase64Alphabet = Set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
        let isStandardBase64 = encoded.dropLast().allSatisfy { standardBase64Alphabet.contains($0) }
        #expect(isStandardBase64)

        for name in ["connect_accept", "connect_ack"] {
            let schema = try loadSchema(name)
            guard let properties = schema["properties"] as? [String: Any],
                  let field = properties["key_confirmation"] as? [String: Any],
                  let pattern = field["pattern"] as? String else {
                Issue.record("expected \(name) to declare a key_confirmation pattern")
                continue
            }
            #expect(pattern == "^[A-Za-z0-9+/]{43}=$")
        }
    }

    // MARK: - Protocol_message

    @Test("protocol_message: a proposal-bodied fixture covers every required key and no undeclared top-level field")
    func protocolMessageProposalFixtureConforms() throws {
        let slot = try TimeSlot(start: fixedSentAt(), end: laterFixedDate())
        let proposal = try Proposal(proposalId: "proposal-1", slots: [slot], title: "Coffee")
        let header = DaywardMessageHeader(
            protocolVersion: DaywardProtocolMessage.protocolVersion, contextId: "ctx-1", messageId: "msg-1", sentAt: fixedSentAt()
        )
        let message = DaywardProtocolMessage(header: header, intent: .meetInvite, body: .proposal(proposal))
        let schema = try loadSchema("protocol_message")
        let fixtureKeys = try encodedTopLevelKeys(message)
        #expect(fixtureKeys == ["header", "intent", "body_type", "body"])
        #expect(requiredKeys(schema).isSubset(of: fixtureKeys))
        #expect(fixtureKeys.isSubset(of: propertyKeys(schema)))
    }

    @Test("protocol_message: body_type enum == every MessageBody case's actual encoded wire value == pinned vocab")
    func protocolMessageBodyTypeVocabAgrees() throws {
        let pinned: Set<String> = [
            "proposal", "counter", "finalize", "outcome", "connect_request", "connect_accept",
            "unpair_notice", "ask", "tell"
        ]
        let schema = try loadSchema("protocol_message")
        #expect(enumValues(schema, property: "body_type") == pinned)

        let slot = try TimeSlot(start: fixedSentAt(), end: laterFixedDate())
        let header = DaywardMessageHeader(
            protocolVersion: DaywardProtocolMessage.protocolVersion, contextId: "ctx-1", messageId: "msg-1", sentAt: fixedSentAt()
        )
        let alice = try schemaFixtureIdentity(seed: 0x11)
        let bob = try schemaFixtureIdentity(seed: 0x15)
        let requestHash = String(repeating: "9", count: 64)
        let bodies: [MessageBody] = [
            .proposal(try Proposal(proposalId: "p-1", slots: [slot], title: "Coffee")),
            .counter(try CounterProposal(proposalId: "p-1", slots: [slot], title: "Coffee", round: 1)),
            .finalize(try FinalizeBody(proposalId: "p-1", slot: slot, nonce: try fixedFinalizeNonce())),
            .outcome(.declined),
            .connectRequest(try ConnectRequest(
                displayName: "Alice", signingDID: alice.did,
                agreementPublicKey: Data(alice.agreement.publicKey.rawRepresentation), sentAt: fixedSentAt(),
                sessionId: "session-11",
                initiatorPQSigningKeyCommitment: alice.pqSigningKeyCommitment
            )),
            .connectAccept(try ConnectAccept(
                displayName: "Bob", signingDID: bob.did,
                agreementPublicKey: Data(bob.agreement.publicKey.rawRepresentation), sentAt: fixedSentAt(),
                sessionId: "session-11", requestHash: requestHash,
                keyConfirmation: try schemaFixtureKeyConfirmation(
                    leg: .accept, sessionId: "session-11", bindingHash: requestHash,
                    initiator: alice, responder: bob
                ),
                pqCarrierCapability: PQFixture.carrierCapability, pqCarrierHash: PQFixture.carrierHash
            )),
            .unpairNotice(try UnpairNotice(
                pairId: String(repeating: "a", count: 64), sentAt: fixedSentAt(), reason: .userUnpaired
            )),
            .ask(try Ask(text: "Can you bring the projector?")),
            .tell(try Tell(text: "Yes — it is in the hall cupboard."))
        ]
        var encodedWireValues = Set<String>()
        for body in bodies {
            // `.meetInvite` for every body here on purpose: this test is
            // about the `body_type` vocabulary alone, and pinning the
            // discriminator must not depend on which intent carries it.
            // The intent a conformant sender pairs with `.unpairNotice`
            // is `.pairUnpair` — pinned separately in
            // `protocolMessageIntentVocabAgrees` below.
            let message = DaywardProtocolMessage(header: header, intent: .meetInvite, body: body)
            let data = try encode(message)
            let object = try JSONSerialization.jsonObject(with: data) as? [String: Any]
            guard let wireValue = object?["body_type"] as? String else {
                Issue.record("expected a \"body_type\" string key in the encoded fixture")
                continue
            }
            encodedWireValues.insert(wireValue)
        }
        #expect(encodedWireValues == pinned)
    }

    @Test("protocol_message: intent enum == every DaywardIntentType case's encoded wire value == pinned vocab")
    func protocolMessageIntentVocabAgrees() throws {
        // Keeps the schema's `intent` enum and `DaywardIntentType` in step.
        // Three statements of one vocabulary, same posture as
        // `protocolMessageBodyTypeVocabAgrees` above.
        //
        // HONEST LIMIT ON WHAT THE COMPILER ENFORCES HERE:
        // `DaywardIntentType` is not `CaseIterable`, so `allIntents`
        // is a hand-written list and nothing forces a new case into it.
        // `wireValueOf`'s `switch` IS exhaustive, so a new case does
        // break the build in this file — that is the tripwire; the list
        // below is what you then have to remember to extend, and the
        // schema comparison is what fails if you extend one and not the
        // other.
        func wireValueOf(_ intent: DaywardIntentType) -> String {
            switch intent {
            case .meetInvite: return "meet.invite.v1"
            case .pairUnpair: return "pair.unpair.v1"
            case .threadMessage: return "thread.message.v1"
            }
        }
        let allIntents: [DaywardIntentType] = [.meetInvite, .pairUnpair, .threadMessage]
        let pinned: Set<String> = ["meet.invite.v1", "pair.unpair.v1", "thread.message.v1"]

        let schema = try loadSchema("protocol_message")
        #expect(enumValues(schema, property: "intent") == pinned)
        #expect(Set(allIntents.map(wireValueOf)) == pinned)

        // …and the same values as they actually reach the wire, encoded
        // rather than asserted.
        let slot = try TimeSlot(start: fixedSentAt(), end: laterFixedDate())
        let header = DaywardMessageHeader(
            protocolVersion: DaywardProtocolMessage.protocolVersion, contextId: "ctx-1", messageId: "msg-1", sentAt: fixedSentAt()
        )
        var encodedWireValues = Set<String>()
        for intent in allIntents {
            let message = DaywardProtocolMessage(
                header: header,
                intent: intent,
                body: .proposal(try Proposal(proposalId: "p-1", slots: [slot], title: "Coffee"))
            )
            let object = try JSONSerialization.jsonObject(with: try encode(message)) as? [String: Any]
            guard let wireValue = object?["intent"] as? String else {
                Issue.record("expected an \"intent\" string key in the encoded fixture")
                continue
            }
            encodedWireValues.insert(wireValue)
        }
        #expect(encodedWireValues == pinned)
    }

    @Test("protocol_message: decoding an unrecognized body_type throws MessageBodyError.unknownBodyType")
    func protocolMessageUnknownBodyTypeThrows() throws {
        let json = Data("""
        {"header":{"context_id":"ctx-1","message_id":"msg-1","protocol_version":"0.2",\
        "sent_at":"2026-08-02T12:34:56Z"},"intent":"meet.invite.v1","body_type":"bogus","body":{}}
        """.utf8)
        do {
            _ = try DaywardWireCoding.decoder().decode(DaywardProtocolMessage.self, from: json)
            Issue.record("expected MessageBodyError.unknownBodyType but decode succeeded")
        } catch let error as MessageBodyError {
            #expect(error == .unknownBodyType("bogus"))
        } catch {
            Issue.record("expected MessageBodyError, got \(error)")
        }
    }

    @Test("protocol_message: round-trips through Codable to an equal value for every body case")
    func protocolMessageRoundTrips() throws {
        let slot = try TimeSlot(start: fixedSentAt(), end: laterFixedDate())
        let header = DaywardMessageHeader(
            protocolVersion: DaywardProtocolMessage.protocolVersion, contextId: "ctx-1", messageId: "msg-1", sentAt: fixedSentAt()
        )
        let bodies: [MessageBody] = [
            .proposal(try Proposal(proposalId: "p-1", slots: [slot], title: "Coffee")),
            .counter(try CounterProposal(proposalId: "p-1", slots: [slot], title: "Coffee", round: 1)),
            .finalize(try FinalizeBody(proposalId: "p-1", slot: slot, nonce: try fixedFinalizeNonce())),
            .outcome(.finalized(slot: slot, nonce: try fixedFinalizeNonce())),
            .outcome(.expired),
            .outcome(.cancelled),
            .unpairNotice(try UnpairNotice(
                pairId: String(repeating: "a", count: 64), sentAt: fixedSentAt(), reason: .userUnpaired
            )),
            .ask(try Ask(text: "Can you bring the projector?")),
            .ask(try Ask(text: "Still on for 7?", expiresAt: fixedSentAt())),
            .tell(try Tell(text: "Yes — it is in the hall cupboard."))
        ]
        for body in bodies {
            let message = DaywardProtocolMessage(header: header, intent: .meetInvite, body: body)
            let data = try encode(message)
            let decoded = try DaywardWireCoding.decoder().decode(DaywardProtocolMessage.self, from: data)
            #expect(decoded == message)
        }
    }

    @Test("unpair_notice: fixture covers every required key and no undeclared top-level field")
    func unpairNoticeFixtureConforms() throws {
        let notice = try UnpairNotice(
            pairId: String(repeating: "a", count: 64), sentAt: fixedSentAt(), reason: .userUnpaired
        )
        let schema = try loadSchema("unpair_notice")
        let fixtureKeys = try encodedTopLevelKeys(notice)
        #expect(fixtureKeys == ["kind", "pair_id", "sent_at", "reason"])
        #expect(requiredKeys(schema).isSubset(of: fixtureKeys))
        #expect(fixtureKeys.isSubset(of: propertyKeys(schema)))
    }

    @Test("unpair_notice: the schema's reason enum == UnpairReason.allCases == the pinned vocab")
    func unpairNoticeReasonVocabAgrees() throws {
        let pinned: Set<String> = ["user_unpaired"]
        let schema = try loadSchema("unpair_notice")
        #expect(enumValues(schema, property: "reason") == pinned)
        #expect(Set(UnpairReason.allCases.map(\.rawValue)) == pinned)
    }

    // MARK: - thread.message.v1: ask / tell

    @Test("ask: a fixture WITH expires_at covers every required key and no undeclared top-level field")
    func askFixtureConforms() throws {
        let ask = try Ask(text: "Can you bring the projector?", expiresAt: fixedSentAt())
        let schema = try loadSchema("ask")
        let fixtureKeys = try encodedTopLevelKeys(ask)
        #expect(fixtureKeys == ["text", "expires_at"])
        #expect(requiredKeys(schema).isSubset(of: fixtureKeys))
        #expect(fixtureKeys.isSubset(of: propertyKeys(schema)))
    }

    @Test("ask: the no-expiry fixture OMITS expires_at entirely, and still satisfies required")
    func askWithoutExpiryOmitsTheKey() throws {
        // The half `askFixtureConforms` cannot see: `expires_at` is
        // optional, so the fixture that carries it proves the key is
        // DECLARED, and only this one proves the key is ABSENT rather
        // than `null` when there is no expiry — the §6.1 rule that
        // `causation_id` already lives under.
        let ask = try Ask(text: "Can you bring the projector?")
        let schema = try loadSchema("ask")
        let fixtureKeys = try encodedTopLevelKeys(ask)
        #expect(fixtureKeys == ["text"])
        #expect(requiredKeys(schema).isSubset(of: fixtureKeys))
        #expect(requiredKeys(schema) == ["text"])
    }

    @Test("tell: fixture covers every required key and no undeclared top-level field")
    func tellFixtureConforms() throws {
        let tell = try Tell(text: "Yes — it is in the hall cupboard.")
        let schema = try loadSchema("tell")
        let fixtureKeys = try encodedTopLevelKeys(tell)
        #expect(fixtureKeys == ["text"])
        #expect(requiredKeys(schema).isSubset(of: fixtureKeys))
        #expect(fixtureKeys.isSubset(of: propertyKeys(schema)))
    }

    @Test("ask/tell: the schemas' maxLength == the Swift scalar caps, and the two are NOT equal")
    func threadMessageCapsAgreeWithTheSchemas() throws {
        // Three statements of two numbers, same posture as the enum
        // vocab checks above. The inequality assertion is the one that
        // catches a copy-paste: `ask.schema.json` and `tell.schema.json`
        // are near-identical documents, and the single thing that must
        // differ between them is exactly this.
        func maxLength(_ schemaName: String) throws -> Int? {
            let schema = try loadSchema(schemaName)
            let properties = schema["properties"] as? [String: Any]
            let text = properties?["text"] as? [String: Any]
            return text?["maxLength"] as? Int
        }
        let askCap = try maxLength("ask")
        let tellCap = try maxLength("tell")
        #expect(askCap == Ask.textMaxLength)
        #expect(tellCap == Tell.textMaxLength)
        #expect(Ask.textMaxLength == 2000)
        #expect(Tell.textMaxLength == 4000)
        #expect(Ask.textMaxLength != Tell.textMaxLength)
    }

    // MARK: - Finalize_body

    @Test("finalize_body: fixture covers every required key and no undeclared top-level field")
    func finalizeBodyFixtureConforms() throws {
        let slot = try TimeSlot(start: fixedSentAt(), end: laterFixedDate())
        let body = try FinalizeBody(proposalId: "proposal-1", slot: slot, nonce: try fixedFinalizeNonce())
        let schema = try loadSchema("finalize_body")
        let fixtureKeys = try encodedTopLevelKeys(body)
        #expect(requiredKeys(schema) == fixtureKeys)
        #expect(fixtureKeys.isSubset(of: propertyKeys(schema)))
    }

    // MARK: - SignedConnectRequest / SignedConnectAccept

    @Test("signed_connect_request: fixture covers every required key and no undeclared top-level field")
    func signedConnectRequestFixtureConforms() throws {
        let alice = try schemaFixtureIdentity(seed: 0x21)
        let request = try ConnectRequest(
            displayName: "Alice", signingDID: alice.did,
            agreementPublicKey: Data(alice.agreement.publicKey.rawRepresentation), sentAt: fixedSentAt(),
            sessionId: "session-21",
            initiatorPQSigningKeyCommitment: alice.pqSigningKeyCommitment
        )
        let signed = try SignedConnectRequest.sign(request, with: alice.signer)
        let schema = try loadSchema("signed_connect_request")
        let fixtureKeys = try encodedTopLevelKeys(signed)
        #expect(requiredKeys(schema) == fixtureKeys)
        #expect(fixtureKeys.isSubset(of: propertyKeys(schema)))
    }

    @Test("signed_connect_accept: fixture covers every required key and no undeclared top-level field")
    func signedConnectAcceptFixtureConforms() throws {
        let alice = try schemaFixtureIdentity(seed: 0x21)
        let bob = try schemaFixtureIdentity(seed: 0x25)
        let requestHash = String(repeating: "9", count: 64)
        let accept = try ConnectAccept(
            displayName: "Bob", signingDID: bob.did,
            agreementPublicKey: Data(bob.agreement.publicKey.rawRepresentation), sentAt: fixedSentAt(),
            sessionId: "session-21", requestHash: requestHash,
            keyConfirmation: try schemaFixtureKeyConfirmation(
                leg: .accept, sessionId: "session-21", bindingHash: requestHash,
                initiator: alice, responder: bob
            ),
            pqCarrierCapability: PQFixture.carrierCapability, pqCarrierHash: PQFixture.carrierHash
        )
        let signed = try SignedConnectAccept.sign(accept, with: bob.signer)
        let schema = try loadSchema("signed_connect_accept")
        let fixtureKeys = try encodedTopLevelKeys(signed)
        #expect(requiredKeys(schema) == fixtureKeys)
        #expect(fixtureKeys.isSubset(of: propertyKeys(schema)))
    }

    /// Mirrors `signedConnectAcceptFixtureConforms` exactly.
    @Test("signed_connect_ack: fixture covers every required key and no undeclared top-level field")
    func signedConnectAckFixtureConforms() throws {
        let alice = try schemaFixtureIdentity(seed: 0x21)
        let bob = try schemaFixtureIdentity(seed: 0x25)
        let acceptHash = String(repeating: "7", count: 64)
        let ack = try ConnectAck(
            sessionId: "session-21", signingDID: alice.did, acceptHash: acceptHash,
            keyConfirmation: try schemaFixtureKeyConfirmation(
                leg: .ack, sessionId: "session-21", bindingHash: acceptHash,
                initiator: alice, responder: bob
            ),
            pqCarrierCapability: PQFixture.carrierCapability, pqCarrierHash: PQFixture.carrierHash
        )
        let signed = try SignedConnectAck.sign(ack, with: alice.signer)
        let schema = try loadSchema("signed_connect_ack")
        let fixtureKeys = try encodedTopLevelKeys(signed)
        #expect(requiredKeys(schema) == fixtureKeys)
        #expect(fixtureKeys.isSubset(of: propertyKeys(schema)))
    }

    /// The `typ` each signed-connect schema pins in its `jws`
    /// description is the same domain separator `JWSPurpose` produces.
    /// Added with `signed_connect_ack` so the new file's header claim is
    /// checked rather than merely asserted in prose.
    @Test("signed_connect_ack: the schema's documented protected header matches the purpose JWS.sign actually emits")
    func signedConnectAckSchemaPinsTheRealProtectedHeader() throws {
        let alice = try schemaFixtureIdentity(seed: 0x21)
        let bob = try schemaFixtureIdentity(seed: 0x25)
        let acceptHash = String(repeating: "7", count: 64)
        let ack = try ConnectAck(
            sessionId: "session-21", signingDID: alice.did, acceptHash: acceptHash,
            keyConfirmation: try schemaFixtureKeyConfirmation(
                leg: .ack, sessionId: "session-21", bindingHash: acceptHash,
                initiator: alice, responder: bob
            ),
            pqCarrierCapability: PQFixture.carrierCapability, pqCarrierHash: PQFixture.carrierHash
        )
        let signed = try SignedConnectAck.sign(ack, with: alice.signer)
        let headerSegment = String(signed.jws.split(separator: ".")[0])
        guard let headerBytes = Base64URL.decode(headerSegment) else {
            Issue.record("expected the protected header segment to base64url-decode")
            return
        }
        let header = String(decoding: headerBytes, as: UTF8.self)
        #expect(header.contains("rdv-connect-ack-v2+jws"))

        let schema = try loadSchema("signed_connect_ack")
        guard let properties = schema["properties"] as? [String: Any],
              let jwsProperty = properties["jws"] as? [String: Any],
              let description = jwsProperty["description"] as? String else {
            Issue.record("expected signed_connect_ack to declare a jws description")
            return
        }
        #expect(description.contains("rdv-connect-ack-v2+jws"))
    }

    /// 0.7 round 2: each PQ carrier schema's documented header is the one
    /// `ConnectAcceptCarrier.sign` / `ConnectAckCarrier.sign` emit, and a
    /// fixture carrier payload covers exactly the schema's required keys.
    @Test("connect_accept_carrier / connect_ack_carrier: fixtures match required keys and the pinned composite header")
    func carrierSchemasMatchTheRealPayloadAndHeader() throws {
        let alice = try schemaFixtureIdentity(seed: 0x31)
        let bob = try schemaFixtureIdentity(seed: 0x35)
        let acceptCarrier = try ConnectAcceptCarrier(
            sessionId: "session-31", signingDID: bob.did, requestHash: String(repeating: "9", count: 64),
            pqCarrierCapability: PQFixture.carrierCapability,
            pqSigningPublicKey: bob.pqSigningPublicKey, kemPublicKey: bob.kemPublicKey
        )
        let encapsulated = try PairSecret.encapsulateKEM(to: bob.kemPublicKey)
        let ackCarrier = try ConnectAckCarrier(
            sessionId: "session-31", signingDID: alice.did, acceptHash: String(repeating: "7", count: 64),
            pqCarrierCapability: PQFixture.carrierCapability,
            pqSigningPublicKey: alice.pqSigningPublicKey, kemCiphertext: encapsulated.kemCiphertext
        )
        let cases: [(name: String, keys: Set<String>, bytes: Data, typ: String)] = [
            ("connect_accept_carrier", try encodedTopLevelKeys(acceptCarrier),
             try ConnectAcceptCarrier.sign(acceptCarrier, with: bob.signer), "rdv-connect-acc-pq+jws"),
            ("connect_ack_carrier", try encodedTopLevelKeys(ackCarrier),
             try ConnectAckCarrier.sign(ackCarrier, with: alice.signer), "rdv-connect-ack-pq+jws")
        ]
        for item in cases {
            let schema = try loadSchema(item.name)
            #expect(requiredKeys(schema) == item.keys, "\(item.name)")
            #expect(item.keys.isSubset(of: propertyKeys(schema)), "\(item.name)")
            let jws = String(decoding: item.bytes, as: UTF8.self)
            let headerSegment = String(jws.split(separator: ".")[0])
            let header = Base64URL.decode(headerSegment).map { String(decoding: $0, as: UTF8.self) } ?? ""
            #expect(header == #"{"alg":"DW-MLDSA65-Ed25519-v1","typ":"\#(item.typ)"}"#, "\(item.name)")
            let description = schema["description"] as? String ?? ""
            #expect(description.contains(item.typ), "\(item.name)")
        }
    }
}

// MARK: - Enum vocabulary (check c): three independent statements per vocab

@Suite("Schema conformance — enum vocabulary (three independent statements)")
struct SchemaEnumVocabularyTests {
    @Test("consent_grant.read enum == ReadScope.allCases wire strings == pinned vocab")
    func readScopeVocabAgrees() throws {
        let pinned: Set<String> = ["free_busy", "rough_location", "preferences"]
        let schema = try loadSchema("consent_grant")
        #expect(enumValues(schema, property: "read") == pinned)
        #expect(Set(ReadScope.allCases.map(\.rawValue)) == pinned)
    }

    @Test("consent_grant.disclose enum == DiscloseScope.allCases wire strings == pinned vocab")
    func discloseScopeVocabAgrees() throws {
        let pinned: Set<String> = ["slots_only", "coarse_reason", "never_reason"]
        let schema = try loadSchema("consent_grant")
        #expect(enumValues(schema, property: "disclose") == pinned)
        #expect(Set(DiscloseScope.allCases.map(\.rawValue)) == pinned)
    }

    @Test("consent_grant.tier enum == ContactTier.allCases wire strings == pinned vocab")
    func contactTierVocabAgrees() throws {
        let pinned: Set<String> = ["acquaintance", "friend", "close"]
        let schema = try loadSchema("consent_grant")
        #expect(enumValues(schema, property: "tier") == pinned)
        #expect(Set(ContactTier.allCases.map(\.rawValue)) == pinned)
    }

    @Test("consent_grant.dial enum == AutonomyDial.allCases wire strings == pinned vocab")
    func autonomyDialVocabAgrees() throws {
        let pinned: Set<String> = ["suggest_only", "prepare_drafts", "auto_negotiate"]
        let schema = try loadSchema("consent_grant")
        #expect(enumValues(schema, property: "dial") == pinned)
        #expect(Set(AutonomyDial.allCases.map(\.rawValue)) == pinned)
    }

    @Test("negotiation_outcome.outcome enum == each case's actual encoded wire string == pinned vocab")
    func negotiationOutcomeVocabAgrees() throws {
        let pinned: Set<String> = ["finalized", "declined", "expired", "cancelled"]
        let schema = try loadSchema("negotiation_outcome")
        #expect(enumValues(schema, property: "outcome") == pinned)

        // NegotiationOutcome's discriminator is a private, non-CaseIterable
        // enum — there is no public allCases to compare against, so this
        // instead round-trips each of the four constructed cases through
        // the real encoder and reads back its actual "outcome" wire value.
        let slot = try TimeSlot(start: fixedSentAt(), end: laterFixedDate())
        let cases: [NegotiationOutcome] = [
            .finalized(slot: slot, nonce: try fixedFinalizeNonce()), .declined, .expired, .cancelled
        ]
        var encodedWireValues = Set<String>()
        for outcome in cases {
            let data = try encode(outcome)
            let object = try JSONSerialization.jsonObject(with: data) as? [String: Any]
            guard let wireValue = object?["outcome"] as? String else {
                Issue.record("expected an \"outcome\" string key in the encoded fixture")
                continue
            }
            encodedWireValues.insert(wireValue)
        }
        #expect(encodedWireValues == pinned)
    }
}
