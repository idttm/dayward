package dayward

import dayward.internal.*

/** TRANSPORT.md §13.12: the connect PQ carrier mailbox. */
const val PQ_CARRIER_MAILBOX_LABEL = "rdv-pq-carrier-v1"
const val PQ_CARRIER_CAPABILITY_BYTES = 16
/** Bodies over this many bytes are skipped unhashed (PROTOCOL.md §8.10.3). */
const val MAX_PQ_CARRIER_BYTES = 16384

/** `lowercase-hex(SHA-256("rdv-pq-carrier-v1" ‖ capability))`; the capability is 16 bytes. */
fun pqCarrierMailbox(capability: ByteArray): String {
    if (capability.size != PQ_CARRIER_CAPABILITY_BYTES) throw DaywardError("invalid_pq_carrier_capability", "a carrier capability is 16 bytes")
    return toHexLower(sha256(concat(utf8(PQ_CARRIER_MAILBOX_LABEL), capability)))
}

/** SHA-256 of the carrier bytes (the UTF-8 of its compact JWS): the link's `pq_carrier_hash`. */
fun pqCarrierHash(carrierBytes: ByteArray): ByteArray = sha256(carrierBytes)
fun pqCarrierHash(carrierJws: String): ByteArray = sha256(utf8(carrierJws))

/**
 * Selection by hash (§8.10.3 step 2): returns the index of the first body whose SHA-256 equals
 * [expectedHash], skipping unhashed every body over [MAX_PQ_CARRIER_BYTES]. Nothing in a body is
 * decoded. Empty: `carrier_missing`; nothing hashed: `carrier_too_large`; no match: `carrier_hash_mismatch`.
 */
fun selectPqCarrierIndex(candidates: List<ByteArray>, expectedHash: ByteArray): Int {
    if (expectedHash.size != 32) throw DaywardError("invalid_pq_carrier_hash", "a carrier hash is 32 bytes")
    if (candidates.isEmpty()) throw DaywardError("carrier_missing", "the carrier mailbox is empty")
    var hashedAny = false
    for ((i, body) in candidates.withIndex()) {
        if (body.size > MAX_PQ_CARRIER_BYTES) continue
        hashedAny = true
        if (constantTimeEqual(sha256(body), expectedHash)) return i
    }
    if (!hashedAny) throw DaywardError("carrier_too_large", "every body is over $MAX_PQ_CARRIER_BYTES bytes")
    throw DaywardError("carrier_hash_mismatch", "no body has the link's carrier hash")
}

/** [selectPqCarrierIndex] over relay bodies (strings); returns the selected compact JWS. */
fun selectPqCarrier(candidates: List<String>, expectedHash: ByteArray): String {
    val bytes = candidates.map { utf8(it) }
    return candidates[selectPqCarrierIndex(bytes, expectedHash)]
}

/**
 * Verifies a leg-2 carrier against the VERIFIED accept it belongs to (§8.10.3 steps 3–7): header,
 * signer, binding, then the composite signature under the DID's Ed25519 key and the carrier's
 * ML-DSA-65 key. The caller selected [carrierJws] by the accept's `pq_carrier_hash`.
 */
fun verifyConnectAcceptCarrier(carrierJws: String, accept: ConnectAccept): ConnectAcceptCarrier {
    val carrier = ConnectAcceptCarrier.fromWire(asObject(parseJson(peekPayload(carrierJws, JwsPurpose.CONNECT_ACCEPT_CARRIER))))
    if (carrier.signingDid != accept.signingDid) throw DaywardError("carrier_signer_mismatch", "the carrier's signer is not the accept's")
    if (carrier.sessionId != accept.sessionId || carrier.requestHash != accept.requestHash ||
        !carrier.pqCarrierCapability.contentEquals(accept.pqCarrierCapability)) {
        throw DaywardError("carrier_binding_mismatch", "the carrier belongs to another link")
    }
    verifyCompact(carrierJws, JwsPurpose.CONNECT_ACCEPT_CARRIER, decodeDidKey(carrier.signingDid), carrier.pqSigningPublicKey)
    return carrier
}

/**
 * Verifies a leg-3 carrier against the VERIFIED ack and leg 1's commitment: the commitment is
 * checked BEFORE the signature (`pq_signing_key_commitment_mismatch`).
 */
fun verifyConnectAckCarrier(carrierJws: String, ack: ConnectAck, initiatorPqSigningKeyCommitment: ByteArray): ConnectAckCarrier {
    val carrier = ConnectAckCarrier.fromWire(asObject(parseJson(peekPayload(carrierJws, JwsPurpose.CONNECT_ACK_CARRIER))))
    if (carrier.signingDid != ack.signingDid) throw DaywardError("carrier_signer_mismatch", "the carrier's signer is not the ack's")
    if (carrier.sessionId != ack.sessionId || carrier.acceptHash != ack.acceptHash ||
        !carrier.pqCarrierCapability.contentEquals(ack.pqCarrierCapability)) {
        throw DaywardError("carrier_binding_mismatch", "the carrier belongs to another link")
    }
    if (!constantTimeEqual(sha256(carrier.pqSigningPublicKey), initiatorPqSigningKeyCommitment)) {
        throw DaywardError("pq_signing_key_commitment_mismatch", "the ML-DSA-65 key is not the one leg 1 committed to")
    }
    verifyCompact(carrierJws, JwsPurpose.CONNECT_ACK_CARRIER, decodeDidKey(carrier.signingDid), carrier.pqSigningPublicKey)
    return carrier
}

/**
 * The relay operations a carrier needs (TRANSPORT §13.3): an append keyed by `messageId` and a
 * list. [InMemoryCarrierRelay] is a test double; a client wires its real relay here.
 */
interface CarrierRelay {
    /** Appends; a repeated `messageId` is a deduplicated no-op. */
    fun post(mailbox: String, messageId: String, body: String)
    fun list(mailbox: String): List<String>
}

class InMemoryCarrierRelay : CarrierRelay {
    private val boxes = mutableMapOf<String, MutableList<Pair<String, String>>>()
    override fun post(mailbox: String, messageId: String, body: String) {
        RelayPreflight.checkPairId(mailbox)
        RelayPreflight.checkMessageId(messageId)
        RelayPreflight.checkBody(body)
        val box = boxes.getOrPut(mailbox) { mutableListOf() }
        if (box.none { it.first == messageId }) box.add(Pair(messageId, body))
    }
    override fun list(mailbox: String): List<String> = boxes[mailbox]?.map { it.second } ?: emptyList()
}

/** A carrier ready to POST: the mailbox, `messageId` = hex of its hash, and the body. */
class OutgoingCarrier(val mailbox: String, val messageId: String, val body: String) {
    fun post(relay: CarrierRelay) = relay.post(mailbox, messageId, body)
}
