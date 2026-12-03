// ProtocolFlowTests.swift
// DaywardKitTests
//
// THE PACKAGE'S INTEROP PROOF. Every other test suite in this package
// exercises one layer at a time (Identity, Lifecycle, Negotiation, Consent,
// ICS) against its own internals. This suite is the one place that walks a
// single negotiation end to end, through EVERY layer, using ONLY the public
// API a real consumer would call — no `@testable`-only internals (`Base58`,
// `Curve25519` byte-fiddling beyond what a real caller does, etc.) are
// touched, even though this file (like every test file in this target)
// imports `@testable`. If this test breaks, something in how the layers
// COMPOSE broke, not just one layer in isolation:
//
//   two PairIdentity → ConnectRequest/ConnectAccept → build a
//   DaywardProtocolMessage(proposal) → Envelope.seal(message:) →
//   SignedEnvelope.sign → verifyAndExtract → Envelope.openMessage → drive
//   NegotiationStateMachine (proposalReceived(id:) → a counter round → both
//   confirms) → round-trip a DaywardProtocolMessage (finalize/FinalizeBody)
//   driving finalizeReceived(proposalId:), bound to the amended (counter)
//   revision → round-trip an outcome DaywardProtocolMessage the other
//   direction → map the finalized TimeSlot through FinalizedEventMapper →
//   ICSWriter REQUEST text contains the slot's UTC times.
//
// All fixtures use fixed, hand-constructed key material and dates (no
// `Date()`/`UUID()`, no key generation) — mirroring every other suite's
// idiom.

import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import Testing
@testable import DaywardKit

@Suite("End-to-end protocol flow (package interop proof)")
struct ProtocolFlowTests {
    /// 2026-08-02T12:00:00Z — the fixed instant every timestamp in this
    /// flow is built from or relative to.
    private static func fixedSentAt() -> Date {
        var components = DateComponents()
        components.year = 2026
        components.month = 8
        components.day = 2
        components.hour = 12
        components.minute = 0
        components.second = 0
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "UTC")!
        return calendar.date(from: components)!
    }

    /// Fixed, distinct pair identities — repeating-byte raw key material,
    /// never generated, so this test is fully reproducible. Seeds chosen
    /// distinct from every other suite's fixtures (0x61/0x62 for the
    /// initiator, 0x71/0x72 for the responder).
    private func initiatorIdentity() throws -> PairIdentity {
        try PairIdentity(
            signing: Curve25519.Signing.PrivateKey(rawRepresentation: Data(repeating: 0x61, count: 32)),
            agreement: Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data(repeating: 0x62, count: 32))
        )
    }

    private func responderIdentity() throws -> PairIdentity {
        try PairIdentity(
            signing: Curve25519.Signing.PrivateKey(rawRepresentation: Data(repeating: 0x71, count: 32)),
            agreement: Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data(repeating: 0x72, count: 32))
        )
    }

    @Test("full happy path: connect handshake, sealed proposal, negotiation to finalize, outcome round-trip, .ics artifact")
    func fullHappyPathToICSArtifact() throws {
        let pairId = "pair-flow-1"
        let sentAt = Self.fixedSentAt()

        // MARK: Two PairIdentity

        let initiator = try initiatorIdentity()
        let responder = try responderIdentity()

        // MARK: ConnectRequest / ConnectAccept (the double gate)

        let handshakeSessionId = "session-flow-1"
        let connectRequest = try ConnectRequest(
            displayName: "Ada", signingDID: initiator.did,
            agreementPublicKey: Data(initiator.agreement.publicKey.rawRepresentation), sentAt: sentAt,
            sessionId: handshakeSessionId,
            initiatorPQSigningKeyCommitment: initiator.pqSigningKeyCommitment
        )
        let signedConnectRequest = try SignedConnectRequest.sign(connectRequest, with: initiator.signer)

        // Responder: verify leg 1 (classical PoP under the DID's Ed25519
        // key), pin the ML-DSA-65 key COMMITMENT, and answer with its own
        // post-quantum keys. Leg 2's tag is keyed from X25519 alone — no KEM
        // secret exists yet. Role-keyed slots: the initiator is whoever sent
        // leg 1, regardless of who is computing.
        let verifiedRequest = try SignedConnectRequest(jws: signedConnectRequest.jws).verifyAndExtract()
        let acceptTranscript = try ConnectConfirmationTranscript(
            leg: .accept,
            sessionId: handshakeSessionId,
            bindingHash: signedConnectRequest.requestHash,
            initiatorDID: initiator.did,
            initiatorAgreementPublicKey: Data(initiator.agreement.publicKey.rawRepresentation),
            responderDID: responder.did,
            responderAgreementPublicKey: Data(responder.agreement.publicKey.rawRepresentation)
        )
        let responderConfirmation = try ConnectKeyConfirmation.tag(
            for: acceptTranscript, myAgreementPrivateKey: responder.agreement,
            peerAgreementPublicKey: verifiedRequest.agreementPublicKey
        )
        let connectAccept = try ConnectAccept(
            displayName: "Bex", signingDID: responder.did,
            agreementPublicKey: Data(responder.agreement.publicKey.rawRepresentation), sentAt: sentAt,
            sessionId: handshakeSessionId, requestHash: signedConnectRequest.requestHash,
            keyConfirmation: responderConfirmation,
            pqSigningPublicKey: responder.pqSigningPublicKey, kemPublicKey: responder.kemPublicKey
        )
        let signedConnectAccept = try SignedConnectAccept.sign(connectAccept, with: responder.signer)

        // Initiator: verify leg 2 (composite, under the key it advertises),
        // check the X25519 tag, then ENCAPSULATE to the responder's X-Wing
        // key and derive the pair secret before signing leg 3.
        let verifiedAccept = try SignedConnectAccept(jws: signedConnectAccept.jws).verifyAndExtract()
        #expect(try ConnectKeyConfirmation.verify(
            verifiedAccept.keyConfirmation, for: acceptTranscript, myAgreementPrivateKey: initiator.agreement,
            peerAgreementPublicKey: verifiedAccept.agreementPublicKey
        ))
        let initiatorParties = try PairSecretParties(
            initiatorDID: initiator.did,
            initiatorAgreementPublicKey: Data(initiator.agreement.publicKey.rawRepresentation),
            initiatorPQSigningPublicKey: initiator.pqSigningPublicKey,
            responderDID: verifiedAccept.signingDID,
            responderAgreementPublicKey: verifiedAccept.agreementPublicKey,
            responderPQSigningPublicKey: verifiedAccept.pqSigningPublicKey,
            responderKEMPublicKey: verifiedAccept.kemPublicKey
        )
        let (initiatorSecret, kemCiphertext) = try PairSecret.encapsulate(
            for: initiatorParties, myAgreementKey: initiator.agreement
        )
        let ackTranscript = try ConnectConfirmationTranscript(
            leg: .ack, sessionId: handshakeSessionId, bindingHash: signedConnectAccept.acceptHash,
            initiatorDID: initiator.did,
            initiatorAgreementPublicKey: Data(initiator.agreement.publicKey.rawRepresentation),
            responderDID: responder.did,
            responderAgreementPublicKey: Data(responder.agreement.publicKey.rawRepresentation)
        )
        let connectAck = try ConnectAck(
            sessionId: handshakeSessionId, signingDID: initiator.did, acceptHash: signedConnectAccept.acceptHash,
            keyConfirmation: try ConnectKeyConfirmation.tag(for: ackTranscript, pairSecret: initiatorSecret),
            pqSigningPublicKey: initiator.pqSigningPublicKey, kemCiphertext: kemCiphertext
        )
        let signedConnectAck = try SignedConnectAck.sign(connectAck, with: initiator.signer)

        // Responder: the ack's ML-DSA key must match the pinned commitment,
        // its composite signature must verify, then DECAPSULATE, derive the
        // same secret, and only then check the tag.
        let verifiedAck = try SignedConnectAck(jws: signedConnectAck.jws).verifyAndExtract(
            initiatorPQSigningKeyCommitment: verifiedRequest.initiatorPQSigningKeyCommitment
        )
        let responderParties = try PairSecretParties(
            initiatorDID: verifiedRequest.signingDID,
            initiatorAgreementPublicKey: verifiedRequest.agreementPublicKey,
            initiatorPQSigningPublicKey: verifiedAck.pqSigningPublicKey,
            responderDID: responder.did,
            responderAgreementPublicKey: Data(responder.agreement.publicKey.rawRepresentation),
            responderPQSigningPublicKey: responder.pqSigningPublicKey,
            responderKEMPublicKey: responder.kemPublicKey
        )
        #expect(responderParties == initiatorParties)
        let responderSecret = try PairSecret.decapsulate(
            verifiedAck.kemCiphertext, for: responderParties, myIdentity: responder
        )
        #expect(initiatorSecret == responderSecret)
        #expect(try ConnectKeyConfirmation.verify(
            verifiedAck.keyConfirmation, for: ackTranscript, pairSecret: responderSecret
        ))
        let pairSecret = initiatorSecret

        // Each side derives the OTHER's PairPublicIdentity from what the
        // connect handshake carried — DID, agreement key and the PINNED
        // ML-DSA-65 key — exactly what a receiving application does with
        // these messages before ever calling Envelope.seal/open for this pair.
        let responderPublicFromHandshake = try PairPublicIdentity(
            did: verifiedAccept.signingDID,
            agreementPublicKey: verifiedAccept.agreementPublicKey,
            pqSigningPublicKey: verifiedAccept.pqSigningPublicKey
        )
        let initiatorPublicFromHandshake = try PairPublicIdentity(
            did: verifiedRequest.signingDID,
            agreementPublicKey: verifiedRequest.agreementPublicKey,
            pqSigningPublicKey: verifiedAck.pqSigningPublicKey
        )
        #expect(responderPublicFromHandshake == responder.publicIdentity)
        #expect(initiatorPublicFromHandshake == initiator.publicIdentity)

        // MARK: L2/Build the opening DaywardProtocolMessage(proposal)

        let openingSlot = try TimeSlot(
            start: sentAt.addingTimeInterval(2 * 3600), // 14:00Z
            end: sentAt.addingTimeInterval(3 * 3600)    // 15:00Z
        )
        let proposal = try Proposal(
            proposalId: "proposal-1", slots: [openingSlot], title: "Coffee catch-up", location: "Blue Bottle"
        )
        let contextId = "ctx-flow-1"
        let proposalHeader = DaywardMessageHeader(
            protocolVersion: DaywardProtocolMessage.protocolVersion, contextId: contextId, messageId: "msg-1", sentAt: sentAt
        )
        let proposalMessage = DaywardProtocolMessage(
            header: proposalHeader, intent: .meetInvite, body: .proposal(proposal)
        )

        // MARK: Seal, sign (initiator → responder)

        let sealedProposal = try Envelope.seal(
            message: proposalMessage, from: initiator, to: responderPublicFromHandshake, pairSecret: pairSecret, pairId: pairId
        )
        let signedProposal = try SignedEnvelope.sign(sealedProposal, with: initiator.signer)

        // MARK: Verify, open (responder side)

        let initiatorSigningPublicKey = initiatorPublicFromHandshake.verifier
        let verifiedSealedProposal = try signedProposal.verifyAndExtract(with: initiatorSigningPublicKey)
        let openedProposalMessage = try Envelope.openMessage(
            verifiedSealedProposal, pairSecret: pairSecret, pairId: pairId
        )
        #expect(openedProposalMessage == proposalMessage)

        guard case .proposal(let receivedProposal) = openedProposalMessage.body else {
            Issue.record("expected openedProposalMessage.body to be .proposal")
            return
        }
        #expect(receivedProposal == proposal)

        // MARK: Drive NegotiationStateMachine: proposalReceived(id:) → a
        // counter round → both confirms

        var responderMachine = NegotiationStateMachine(role: .responder)
        responderMachine = try responderMachine.receiving(.proposalReceived(id: proposal.proposalId))
        #expect(responderMachine.hasActiveProposal)
        #expect(responderMachine.state == .working)
        #expect(responderMachine.currentProposalId == proposal.proposalId)

        // The responder counters with a different slot — the negotiation amends
        // the open offer. The counter reuses the SAME proposal_id (one
        // negotiation thread, amended in place) — currentProposalId stays bound
        // to it, which is what makes the later finalize message's proposal_id
        // match.
        let counterSlot = try TimeSlot(
            start: sentAt.addingTimeInterval(4 * 3600), // 16:00Z
            end: sentAt.addingTimeInterval(4.5 * 3600)  // 16:30Z
        )
        let counter = try CounterProposal(
            proposalId: "proposal-1", slots: [counterSlot], title: "Coffee catch-up", round: 1
        )
        responderMachine = try responderMachine.receiving(.counterSent(round: 1, id: counter.proposalId))
        #expect(responderMachine.counterRoundsUsed == 1)
        #expect(responderMachine.state == .working)
        #expect(responderMachine.currentProposalId == counter.proposalId)

        responderMachine = try responderMachine.receiving(.humanConfirmed(side: .responder))
        #expect(responderMachine.state == .inputRequired)
        responderMachine = try responderMachine.receiving(.humanConfirmed(side: .initiator))
        #expect(responderMachine.initiatorConfirmed && responderMachine.responderConfirmed)

        // MARK: Build, seal, and round-trip the finalize MARK: message
        // (initiator → responder), bound to the counter's MARK: proposal_id —
        // this is what proposalId flows into MARK:
        // finalizeReceived(proposalId:) below.

        let finalizeNonce = try FinalizeNonce(bytes: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16])
        let finalizeBody = try FinalizeBody(proposalId: counter.proposalId, slot: counterSlot, nonce: finalizeNonce)
        let finalizeHeader = DaywardMessageHeader(
            protocolVersion: DaywardProtocolMessage.protocolVersion, contextId: contextId, messageId: "msg-1b", causationId: "msg-1", sentAt: sentAt
        )
        let finalizeMessage = DaywardProtocolMessage(
            header: finalizeHeader, intent: .meetInvite, body: .finalize(finalizeBody)
        )
        let sealedFinalize = try Envelope.seal(
            message: finalizeMessage, from: initiator, to: responderPublicFromHandshake, pairSecret: pairSecret, pairId: pairId
        )
        let signedFinalize = try SignedEnvelope.sign(sealedFinalize, with: initiator.signer)
        let verifiedSealedFinalize = try signedFinalize.verifyAndExtract(with: initiatorSigningPublicKey)
        let openedFinalizeMessage = try Envelope.openMessage(
            verifiedSealedFinalize, pairSecret: pairSecret, pairId: pairId
        )
        #expect(openedFinalizeMessage == finalizeMessage)

        guard case .finalize(let receivedFinalizeBody) = openedFinalizeMessage.body else {
            Issue.record("expected openedFinalizeMessage.body to be .finalize")
            return
        }
        #expect(receivedFinalizeBody == finalizeBody)

        // MARK: Drive finalizeReceived(proposalId:) using the MARK:
        // WIRE-EXTRACTED proposal_id, not a local variable — this MARK: is what
        // actually proves revision binding end to end.

        responderMachine = try responderMachine.receiving(.finalizeReceived(proposalId: receivedFinalizeBody.proposalId))
        #expect(responderMachine.state == .completed)
        #expect(responderMachine.terminalCause == .finalized)

        let outcome = NegotiationOutcome.finalized(slot: receivedFinalizeBody.slot, nonce: receivedFinalizeBody.nonce)

        // MARK: L1/L2/Round-trip the outcome message the OTHER direction
        // (responder → initiator)

        let outcomeHeader = DaywardMessageHeader(
            protocolVersion: DaywardProtocolMessage.protocolVersion, contextId: contextId, messageId: "msg-2", causationId: "msg-1", sentAt: sentAt
        )
        let outcomeMessage = DaywardProtocolMessage(
            header: outcomeHeader, intent: .meetInvite, body: .outcome(outcome)
        )
        let sealedOutcome = try Envelope.seal(
            message: outcomeMessage, from: responder, to: initiatorPublicFromHandshake, pairSecret: pairSecret, pairId: pairId
        )
        let signedOutcome = try SignedEnvelope.sign(sealedOutcome, with: responder.signer)

        let responderSigningPublicKey = responderPublicFromHandshake.verifier
        let verifiedSealedOutcome = try signedOutcome.verifyAndExtract(with: responderSigningPublicKey)
        let openedOutcomeMessage = try Envelope.openMessage(
            verifiedSealedOutcome, pairSecret: pairSecret, pairId: pairId
        )
        #expect(openedOutcomeMessage == outcomeMessage)

        guard case .outcome(let receivedOutcome) = openedOutcomeMessage.body else {
            Issue.record("expected openedOutcomeMessage.body to be .outcome")
            return
        }
        #expect(receivedOutcome == outcome)

        // MARK: Terminal artifact: outcome → FinalizedEventMapper →
        // ICSWriter REQUEST

        let event = try FinalizedEventMapper.icsEvent(
            outcome: receivedOutcome,
            title: "Coffee catch-up",
            organizerEmail: "ada@example.com",
            attendees: [try ICSAttendee(email: "bex@example.com", commonName: "Bex")],
            uid: "ctx-flow-1@dayward.example",
            dtStamp: sentAt
        )
        let icsText = try ICSWriter.calendar(method: .request, events: [event], prodID: "-//Dayward//EN")

        // The REQUEST text must reflect the FINALIZED (counter) slot's
        // UTC instants, not the original opening proposal's slot —
        // proving the whole chain (proposal → counter → finalize →
        // outcome → .ics) carried the right slot through to the end.
        #expect(icsText.contains("DTSTART:20260802T160000Z"))
        #expect(icsText.contains("DTEND:20260802T163000Z"))
        #expect(!icsText.contains("DTSTART:20260802T140000Z")) // the SUPERSEDED opening slot must not appear
        #expect(icsText.contains("METHOD:REQUEST"))
        #expect(icsText.contains("ORGANIZER:mailto:ada@example.com"))
    }
}
