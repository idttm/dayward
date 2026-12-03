package dayward

import dayward.internal.*
import java.security.SecureRandom

/** Which side of a pairing this device is (§8.5.4): the initiator sent leg 1, the responder leg 2. */
enum class PairRole { INITIATOR, RESPONDER }

/** An active pair as the application stores it: the peer's pinned keys, the PairSecret and the derived ids. */
class EstablishedPair(val role: PairRole, val peer: PairPublicIdentity, val pairSecret: PairSecret, val pairId: String) {
    /** The long-term relay mailbox (TRANSPORT §13.11), never the bare pairId. */
    val mailboxAddress: String get() = deriveMailboxAddress(pairSecret, pairId)
}

/** Leg 1 as sent; the initiator persists it (with [requestHash]) until leg 2 arrives. */
class ConnectOutgoingRequest(val request: ConnectRequest, val jws: String) {
    val requestHash: String get() = compactJwsHash(jws)
    fun link(host: String = LINK_HOST): String = buildConnectLink(LinkKind.CONNECT_REQUEST, request.sessionId, jws, host)
}

/** Leg 2 as sent, with the verified leg 1 it answers; the responder persists both until leg 3. */
class ConnectOutgoingAccept(val receivedRequest: ConnectRequest, val accept: ConnectAccept, val jws: String, val carrier: OutgoingCarrier) {
    val acceptHash: String get() = compactJwsHash(jws)
    /** POST [carrier] first; share this link only after the POST succeeded (§8.10.2). */
    fun link(host: String = LINK_HOST): String = buildConnectLink(LinkKind.CONNECT_ACCEPT, accept.sessionId, jws, host)
}

/** Leg 3 as sent, and the pair the initiator activates once [carrier] is posted and the link persisted (§8.8). */
class ConnectOutgoingAck(val ack: ConnectAck, val jws: String, val carrier: OutgoingCarrier, val pair: EstablishedPair) {
    fun link(host: String = LINK_HOST): String = buildConnectLink(LinkKind.CONNECT_ACK, ack.sessionId, jws, host)
}

/**
 * The three-leg connect handshake of PROTOCOL.md §8.6 with the PQ carriers of §8.10. Each call is a
 * pure function of persisted state and the received leg: nothing is returned (so nothing can be
 * written) unless every check up to and including key confirmation passed. Freshness (§8.7) runs
 * when the caller passes `now`.
 */
object ConnectFlow {
    private fun freshCapability(random: SecureRandom): ByteArray = ByteArray(PQ_CARRIER_CAPABILITY_BYTES).also { random.nextBytes(it) }

    private fun outgoing(capability: ByteArray, carrierJws: String): OutgoingCarrier =
        OutgoingCarrier(pqCarrierMailbox(capability), toHexLower(pqCarrierHash(carrierJws)), carrierJws)

    /** Leg 1: signs a ConnectRequest carrying the initiator's ML-DSA-65 key commitment. */
    fun makeRequest(initiator: PairIdentity, displayName: String, sentAt: Instant, sessionId: String): ConnectOutgoingRequest {
        val request = ConnectRequest(truncatedDisplayName(displayName), initiator.did, initiator.agreementPublicKey, sentAt, sessionId, initiator.pqSigningKeyCommitment)
        return ConnectOutgoingRequest(request, signConnectRequest(request, initiator.signingPrivateKey).jws)
    }

    /**
     * Leg 1 received by the responder (§8.6 steps 3–5, then 8): proof of possession, the path's
     * session id, freshness. The human's consent (step 6) happens before this call. Builds and signs
     * the leg-2 carrier, then the accept; the caller POSTs the carrier, then shares the link.
     */
    fun makeAccept(
        requestJws: String,
        responder: PairIdentity,
        displayName: String,
        sentAt: Instant,
        pathSessionId: String? = null,
        now: Instant? = null,
        random: SecureRandom = SecureRandom()
    ): ConnectOutgoingAccept {
        val request = verifyConnectRequestPossession(requestJws)
        if (pathSessionId != null && pathSessionId != request.sessionId) throw DaywardError("session_mismatch", "signed session_id != path segment")
        if (now != null) checkFreshness(request.sentAt, now)
        if (request.signingDid == responder.did) throw DaywardError("peer_mismatch", "a request from this device's own DID")
        val requestHash = compactJwsHash(requestJws)
        val capability = freshCapability(random)
        val carrier = ConnectAcceptCarrier(request.sessionId, responder.did, requestHash, capability, responder.pqSigningPublicKey, responder.kemPublicKey)
        val carrierJws = signConnectAcceptCarrier(carrier, responder.compositeKey)
        // Leg 2, produce (§8.5.4): initiator slots from the persisted leg 1, responder slots own.
        val slots = RoleSlots(request.signingDid, request.agreementPublicKey, responder.did, responder.agreementPublicKey)
        val tag = confirmationTag(ConfirmationLeg.ACCEPT, request.sessionId, requestHash, slots, responder.agreementPrivateKey, request.agreementPublicKey)
        val accept = ConnectAccept(truncatedDisplayName(displayName), responder.did, responder.agreementPublicKey, sentAt, request.sessionId, requestHash, tag, capability, pqCarrierHash(carrierJws))
        val jws = signConnectAccept(accept, responder.signingPrivateKey).jws
        return ConnectOutgoingAccept(request, accept, jws, outgoing(capability, carrierJws))
    }

    /**
     * Leg 2 received by the initiator (§8.6 leg 2, steps 3–12). [acceptCarrierCandidates] are the
     * bodies listed from the accept's carrier mailbox. Returns leg 3, its carrier, and the pair; POST
     * the carrier and persist the ack link BEFORE activating (§8.8).
     */
    fun makeAck(
        sentRequest: ConnectOutgoingRequest,
        acceptJws: String,
        acceptCarrierCandidates: List<String>,
        initiator: PairIdentity,
        pathSessionId: String? = null,
        now: Instant? = null,
        random: SecureRandom = SecureRandom()
    ): ConnectOutgoingAck {
        if (sentRequest.request.signingDid != initiator.did) throw DaywardError("not_own_message", "the stored request is not this identity's")
        val accept = verifyConnectAcceptPossession(acceptJws)
        if (pathSessionId != null && pathSessionId != accept.sessionId) throw DaywardError("session_mismatch", "signed session_id != path segment")
        if (now != null) checkFreshness(accept.sentAt, now)
        if (accept.sessionId != sentRequest.request.sessionId) throw DaywardError("session_mismatch", "an accept for another session")
        if (accept.signingDid == initiator.did) throw DaywardError("peer_mismatch", "a self-connect")
        // The cheap gate before the ECDH, against the STORED value (§8.6 step 8).
        if (!constantTimeEqual(utf8(accept.requestHash), utf8(sentRequest.requestHash))) throw DaywardError("request_hash_mismatch", "the accept answers another request")
        // Leg 2, verify (§8.5.4): initiator slots own, responder slots from the accept.
        val acceptSlots = RoleSlots(initiator.did, initiator.agreementPublicKey, accept.signingDid, accept.agreementPublicKey)
        verifyConfirmationTag(accept.keyConfirmation, ConfirmationLeg.ACCEPT, accept.sessionId, sentRequest.requestHash, acceptSlots, initiator.agreementPrivateKey, accept.agreementPublicKey)
        // The leg-2 carrier (§8.10.3).
        val acceptCarrier = verifyConnectAcceptCarrier(selectPqCarrier(acceptCarrierCandidates, accept.pqCarrierHash), accept)
        val parties = PairSecretParties(
            initiator.did, initiator.agreementPublicKey, initiator.pqSigningPublicKey,
            accept.signingDid, accept.agreementPublicKey, acceptCarrier.pqSigningPublicKey, acceptCarrier.kemPublicKey
        )
        val acceptHash = compactJwsHash(acceptJws)
        val ackCapability = freshCapability(random)
        var ackCarrierJws = ""
        val (_, pairSecret) = parties.encapsulate(initiator) { ciphertext ->
            val ackCarrier = ConnectAckCarrier(accept.sessionId, initiator.did, acceptHash, ackCapability, initiator.pqSigningPublicKey, ciphertext)
            ackCarrierJws = signConnectAckCarrier(ackCarrier, initiator.compositeKey)
            ConnectCarrierBinding(accept.pqCarrierCapability, accept.pqCarrierHash, ackCapability, pqCarrierHash(ackCarrierJws))
        }
        // Leg 3, produce: initiator slots own, responder slots from the accept just verified.
        val tag = confirmationTag(ConfirmationLeg.ACK, accept.sessionId, acceptHash, acceptSlots, pairSecret)
        val ack = ConnectAck(accept.sessionId, initiator.did, acceptHash, tag, ackCapability, pqCarrierHash(ackCarrierJws))
        val jws = signConnectAck(ack, initiator.signingPrivateKey).jws
        val peer = PairPublicIdentity(accept.signingDid, accept.agreementPublicKey, acceptCarrier.pqSigningPublicKey)
        return ConnectOutgoingAck(ack, jws, outgoing(ackCapability, ackCarrierJws), EstablishedPair(PairRole.INITIATOR, peer, pairSecret, parties.pairId))
    }

    /**
     * Leg 3 received by the responder (§8.6 leg 3). Every slot and stored value comes from
     * [sentAccept] (the row), never from the ack. Returns the pair to activate.
     */
    fun completeAsResponder(
        sentAccept: ConnectOutgoingAccept,
        ackJws: String,
        ackCarrierCandidates: List<String>,
        responder: PairIdentity,
        pathSessionId: String? = null
    ): EstablishedPair {
        val request = sentAccept.receivedRequest
        if (sentAccept.accept.signingDid != responder.did) throw DaywardError("not_own_message", "the stored accept is not this identity's")
        val ack = verifyConnectAckPossession(ackJws)
        if (pathSessionId != null && pathSessionId != ack.sessionId) throw DaywardError("session_mismatch", "signed session_id != path segment")
        if (ack.sessionId != request.sessionId) throw DaywardError("session_mismatch", "an ack for another session")
        if (ack.signingDid != request.signingDid) throw DaywardError("peer_mismatch", "the ack is not from the peer recorded at leg 1")
        if (ack.signingDid == responder.did) throw DaywardError("peer_mismatch", "a self-ack")
        val storedAcceptHash = sentAccept.acceptHash
        if (!constantTimeEqual(utf8(ack.acceptHash), utf8(storedAcceptHash))) throw DaywardError("accept_hash_mismatch", "the ack answers another accept")
        val ackCarrier = verifyConnectAckCarrier(selectPqCarrier(ackCarrierCandidates, ack.pqCarrierHash), ack, request.initiatorPqSigningKeyCommitment)
        val parties = PairSecretParties(
            request.signingDid, request.agreementPublicKey, ackCarrier.pqSigningPublicKey,
            responder.did, responder.agreementPublicKey, responder.pqSigningPublicKey, responder.kemPublicKey
        )
        val binding = ConnectCarrierBinding(sentAccept.accept.pqCarrierCapability, sentAccept.accept.pqCarrierHash, ack.pqCarrierCapability, ack.pqCarrierHash)
        val pairSecret = parties.decapsulate(responder, ackCarrier.kemCiphertext, binding)
        // Leg 3, verify (§8.5.4): initiator slots from the row, responder slots own, binding hash stored.
        val slots = RoleSlots(request.signingDid, request.agreementPublicKey, responder.did, responder.agreementPublicKey)
        verifyConfirmationTag(ack.keyConfirmation, ConfirmationLeg.ACK, request.sessionId, storedAcceptHash, slots, pairSecret)
        val peer = PairPublicIdentity(request.signingDid, request.agreementPublicKey, ackCarrier.pqSigningPublicKey)
        return EstablishedPair(PairRole.RESPONDER, peer, pairSecret, parties.pairId)
    }
}
