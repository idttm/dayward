package dayward

import dayward.internal.*
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters

// The connect handshake's messages, PROTOCOL.md §8.2 (link legs) and §8.10.1 (PQ carriers).

internal fun b64Field(o: JsonObject, key: String, size: Int, reason: String): ByteArray {
    val text = requireString(o, key)
    val bytes = try { fromBase64Std(text) } catch (e: DaywardError) { throw DaywardError("malformed_payload", "$key is not base64") }
    if (bytes.size != size) throw DaywardError(reason, "$key must be $size bytes")
    return bytes
}

internal fun requireKeyConfirmation(o: JsonObject): ByteArray {
    // Required, never optional (§8.2): an absent tag is a decode failure, not a skip.
    val kc = o.map["key_confirmation"] ?: throw DaywardError("malformed_payload", "missing key_confirmation")
    if (kc !is JsonString) throw DaywardError("malformed_payload", "key_confirmation must be a string")
    val bytes = try { fromBase64Std(kc.value) } catch (e: DaywardError) { throw DaywardError("malformed_payload") }
    if (bytes.size != 32) throw DaywardError("malformed_payload", "key_confirmation must be 32 bytes")
    return bytes
}

internal fun requireLength(bytes: ByteArray, size: Int, reason: String) {
    if (bytes.size != size) throw DaywardError(reason, "expected $size bytes")
}

private fun decodeAgreementKey(o: JsonObject, key: String): ByteArray {
    val text = requireString(o, key)
    val bytes = try { fromBase64Std(text) } catch (e: DaywardError) { throw DaywardError("malformed_payload", e.message) }
    if (bytes.size != 32 || !isCanonicalX25519(bytes)) throw DaywardError("malformed_payload", "invalid agreement key")
    return bytes
}

private fun decodeSigningDid(o: JsonObject): String {
    val did = requireString(o, "signing_did")
    if (!isValidDidKey(did)) throw DaywardError("malformed_payload", "invalid signing_did")
    return did
}

/** Leg 1. Carries the initiator's ML-DSA-65 key commitment, never the key (§3.6). */
class ConnectRequest(
    val displayName: String,
    val signingDid: String,
    agreementPublicKey: ByteArray,
    val sentAt: Instant,
    val sessionId: String,
    initiatorPqSigningKeyCommitment: ByteArray
) {
    val agreementPublicKey = agreementPublicKey.copyOf()
    val initiatorPqSigningKeyCommitment = initiatorPqSigningKeyCommitment.copyOf()

    init {
        checkedDisplayName(displayName)
        if (!isValidDidKey(signingDid)) throw DaywardError("invalid_sender_did")
        if (this.agreementPublicKey.size != 32 || !isCanonicalX25519(this.agreementPublicKey)) throw DaywardError("invalid_agreement_key")
        checkedText(sessionId, 256, true, "invalid_session_id")
        requireLength(this.initiatorPqSigningKeyCommitment, PQ_SIGNING_KEY_COMMITMENT_BYTES, "invalid_pq_signing_key_commitment")
    }

    fun toWire(): JsonObject = jsonObjectOf(
        "agreement_public_key" to toBase64Std(agreementPublicKey),
        "display_name" to displayName,
        "initiator_pq_signing_key_commitment" to toBase64Std(initiatorPqSigningKeyCommitment),
        "sent_at" to sentAt.toISOString(),
        "session_id" to sessionId,
        "signing_did" to signingDid
    )
    fun toCanonicalBytes(): ByteArray = canonicalBytes(toWire())

    companion object {
        fun fromWire(o: JsonObject): ConnectRequest {
            val displayName = requireString(o, "display_name")
            checkedDisplayName(displayName)
            val signingDid = decodeSigningDid(o)
            val agreement = decodeAgreementKey(o, "agreement_public_key")
            val sentAt = Instant.parse(requireString(o, "sent_at"))
            val sessionId = requireString(o, "session_id")
            checkedText(sessionId, 256, true, "invalid_session_id")
            val commitment = b64Field(o, "initiator_pq_signing_key_commitment", PQ_SIGNING_KEY_COMMITMENT_BYTES, "invalid_pq_signing_key_commitment")
            return ConnectRequest(displayName, signingDid, agreement, sentAt, sessionId, commitment)
        }
        fun fromWireGeneric(v: JsonValue): ConnectRequest = fromWire(asObject(v))
        fun fromCanonicalBytes(bytes: ByteArray): ConnectRequest = fromWire(asObject(parseJson(bytes)))
        fun fromJsonString(s: String): ConnectRequest = fromWire(asObject(parseJson(s)))
    }
}

/** Leg 2. Its key confirmation is X25519-keyed (rdv-kc-v1); its PQ material rides the leg-2 carrier. */
class ConnectAccept(
    val displayName: String,
    val signingDid: String,
    agreementPublicKey: ByteArray,
    val sentAt: Instant,
    val sessionId: String,
    val requestHash: String,
    keyConfirmation: ByteArray,
    pqCarrierCapability: ByteArray,
    pqCarrierHash: ByteArray
) {
    val agreementPublicKey = agreementPublicKey.copyOf()
    val keyConfirmation = keyConfirmation.copyOf()
    val pqCarrierCapability = pqCarrierCapability.copyOf()
    val pqCarrierHash = pqCarrierHash.copyOf()

    init {
        checkedDisplayName(displayName)
        if (!isValidDidKey(signingDid)) throw DaywardError("invalid_sender_did")
        if (this.agreementPublicKey.size != 32 || !isCanonicalX25519(this.agreementPublicKey)) throw DaywardError("invalid_agreement_key")
        checkedText(sessionId, 256, true, "invalid_session_id")
        checkedLowercaseSha256Hex(requestHash, "invalid_request_hash")
        requireLength(this.keyConfirmation, 32, "invalid_key_confirmation")
        requireLength(this.pqCarrierCapability, PQ_CARRIER_CAPABILITY_BYTES, "invalid_pq_carrier_capability")
        requireLength(this.pqCarrierHash, 32, "invalid_pq_carrier_hash")
    }

    /** The relay mailbox of this leg's carrier (TRANSPORT §13.12). */
    val pqCarrierMailboxAddress: String get() = pqCarrierMailbox(pqCarrierCapability)

    fun toWire(): JsonObject = jsonObjectOf(
        "agreement_public_key" to toBase64Std(agreementPublicKey),
        "display_name" to displayName,
        "key_confirmation" to toBase64Std(keyConfirmation),
        "pq_carrier_capability" to toBase64Std(pqCarrierCapability),
        "pq_carrier_hash" to toBase64Std(pqCarrierHash),
        "request_hash" to requestHash,
        "sent_at" to sentAt.toISOString(),
        "session_id" to sessionId,
        "signing_did" to signingDid
    )
    fun toCanonicalBytes(): ByteArray = canonicalBytes(toWire())

    companion object {
        fun fromWire(o: JsonObject): ConnectAccept {
            val displayName = requireString(o, "display_name")
            checkedDisplayName(displayName)
            val signingDid = decodeSigningDid(o)
            val agreement = decodeAgreementKey(o, "agreement_public_key")
            val sentAt = Instant.parse(requireString(o, "sent_at"))
            val sessionId = requireString(o, "session_id")
            checkedText(sessionId, 256, true, "invalid_session_id")
            val requestHash = requireString(o, "request_hash")
            checkedLowercaseSha256Hex(requestHash, "invalid_request_hash")
            val kc = requireKeyConfirmation(o)
            val cap = b64Field(o, "pq_carrier_capability", PQ_CARRIER_CAPABILITY_BYTES, "invalid_pq_carrier_capability")
            val hash = b64Field(o, "pq_carrier_hash", 32, "invalid_pq_carrier_hash")
            return ConnectAccept(displayName, signingDid, agreement, sentAt, sessionId, requestHash, kc, cap, hash)
        }
        fun fromWireGeneric(v: JsonValue): ConnectAccept = fromWire(asObject(v))
        fun fromCanonicalBytes(bytes: ByteArray): ConnectAccept = fromWire(asObject(parseJson(bytes)))
    }
}

/** Leg 3. Its key confirmation is PairSecret-keyed (dayward/kc/v2). No `sent_at` (§8.7). */
class ConnectAck(
    val sessionId: String,
    val signingDid: String,
    val acceptHash: String,
    keyConfirmation: ByteArray,
    pqCarrierCapability: ByteArray,
    pqCarrierHash: ByteArray
) {
    val keyConfirmation = keyConfirmation.copyOf()
    val pqCarrierCapability = pqCarrierCapability.copyOf()
    val pqCarrierHash = pqCarrierHash.copyOf()

    init {
        checkedText(sessionId, 256, true, "invalid_session_id")
        if (!isValidDidKey(signingDid)) throw DaywardError("invalid_sender_did")
        checkedLowercaseSha256Hex(acceptHash, "invalid_accept_hash")
        requireLength(this.keyConfirmation, 32, "invalid_key_confirmation")
        requireLength(this.pqCarrierCapability, PQ_CARRIER_CAPABILITY_BYTES, "invalid_pq_carrier_capability")
        requireLength(this.pqCarrierHash, 32, "invalid_pq_carrier_hash")
    }

    val pqCarrierMailboxAddress: String get() = pqCarrierMailbox(pqCarrierCapability)

    fun toWire(): JsonObject = jsonObjectOf(
        "accept_hash" to acceptHash,
        "key_confirmation" to toBase64Std(keyConfirmation),
        "pq_carrier_capability" to toBase64Std(pqCarrierCapability),
        "pq_carrier_hash" to toBase64Std(pqCarrierHash),
        "session_id" to sessionId,
        "signing_did" to signingDid
    )
    fun toCanonicalBytes(): ByteArray = canonicalBytes(toWire())

    companion object {
        fun fromWire(o: JsonObject): ConnectAck {
            val sessionId = requireString(o, "session_id")
            checkedText(sessionId, 256, true, "invalid_session_id")
            val signingDid = decodeSigningDid(o)
            val acceptHash = requireString(o, "accept_hash")
            checkedLowercaseSha256Hex(acceptHash, "invalid_accept_hash")
            val kc = requireKeyConfirmation(o)
            val cap = b64Field(o, "pq_carrier_capability", PQ_CARRIER_CAPABILITY_BYTES, "invalid_pq_carrier_capability")
            val hash = b64Field(o, "pq_carrier_hash", 32, "invalid_pq_carrier_hash")
            return ConnectAck(sessionId, signingDid, acceptHash, kc, cap, hash)
        }
        fun fromCanonicalBytes(bytes: ByteArray): ConnectAck = fromWire(asObject(parseJson(bytes)))
    }
}

/** The leg-2 PQ carrier: the responder's ML-DSA-65 and X-Wing keys, composite-signed (§8.10.1). */
class ConnectAcceptCarrier(
    val sessionId: String,
    val signingDid: String,
    val requestHash: String,
    pqCarrierCapability: ByteArray,
    pqSigningPublicKey: ByteArray,
    kemPublicKey: ByteArray
) {
    val pqCarrierCapability = pqCarrierCapability.copyOf()
    val pqSigningPublicKey = pqSigningPublicKey.copyOf()
    val kemPublicKey = kemPublicKey.copyOf()

    init {
        checkedText(sessionId, 256, true, "invalid_session_id")
        if (!isValidDidKey(signingDid)) throw DaywardError("invalid_sender_did")
        checkedLowercaseSha256Hex(requestHash, "invalid_request_hash")
        requireLength(this.pqCarrierCapability, PQ_CARRIER_CAPABILITY_BYTES, "invalid_pq_carrier_capability")
        requireLength(this.pqSigningPublicKey, MLDSA65_PUBLIC_KEY_BYTES, "invalid_pq_signing_key")
        checkXWingPublicKey(this.kemPublicKey)
    }

    fun toWire(): JsonObject = jsonObjectOf(
        "kem_public_key" to toBase64Std(kemPublicKey),
        "pq_carrier_capability" to toBase64Std(pqCarrierCapability),
        "pq_signing_public_key" to toBase64Std(pqSigningPublicKey),
        "request_hash" to requestHash,
        "session_id" to sessionId,
        "signing_did" to signingDid
    )
    fun toCanonicalBytes(): ByteArray = canonicalBytes(toWire())

    companion object {
        fun fromWire(o: JsonObject): ConnectAcceptCarrier {
            val sessionId = requireString(o, "session_id")
            checkedText(sessionId, 256, true, "invalid_session_id")
            val signingDid = decodeSigningDid(o)
            val requestHash = requireString(o, "request_hash")
            checkedLowercaseSha256Hex(requestHash, "invalid_request_hash")
            return ConnectAcceptCarrier(
                sessionId, signingDid, requestHash,
                b64Field(o, "pq_carrier_capability", PQ_CARRIER_CAPABILITY_BYTES, "invalid_pq_carrier_capability"),
                b64Field(o, "pq_signing_public_key", MLDSA65_PUBLIC_KEY_BYTES, "invalid_pq_signing_key"),
                b64Field(o, "kem_public_key", XWING_PUBLIC_KEY_BYTES, "invalid_kem_public_key").also { checkXWingPublicKey(it) }
            )
        }
        fun fromCanonicalBytes(bytes: ByteArray): ConnectAcceptCarrier = fromWire(asObject(parseJson(bytes)))
    }
}

/** The leg-3 PQ carrier: the initiator's ML-DSA-65 key and the X-Wing ciphertext (§8.10.1). */
class ConnectAckCarrier(
    val sessionId: String,
    val signingDid: String,
    val acceptHash: String,
    pqCarrierCapability: ByteArray,
    pqSigningPublicKey: ByteArray,
    kemCiphertext: ByteArray
) {
    val pqCarrierCapability = pqCarrierCapability.copyOf()
    val pqSigningPublicKey = pqSigningPublicKey.copyOf()
    val kemCiphertext = kemCiphertext.copyOf()

    init {
        checkedText(sessionId, 256, true, "invalid_session_id")
        if (!isValidDidKey(signingDid)) throw DaywardError("invalid_sender_did")
        checkedLowercaseSha256Hex(acceptHash, "invalid_accept_hash")
        requireLength(this.pqCarrierCapability, PQ_CARRIER_CAPABILITY_BYTES, "invalid_pq_carrier_capability")
        requireLength(this.pqSigningPublicKey, MLDSA65_PUBLIC_KEY_BYTES, "invalid_pq_signing_key")
        requireLength(this.kemCiphertext, XWING_CIPHERTEXT_BYTES, "invalid_kem_ciphertext")
    }

    fun toWire(): JsonObject = jsonObjectOf(
        "accept_hash" to acceptHash,
        "kem_ciphertext" to toBase64Std(kemCiphertext),
        "pq_carrier_capability" to toBase64Std(pqCarrierCapability),
        "pq_signing_public_key" to toBase64Std(pqSigningPublicKey),
        "session_id" to sessionId,
        "signing_did" to signingDid
    )
    fun toCanonicalBytes(): ByteArray = canonicalBytes(toWire())

    companion object {
        fun fromWire(o: JsonObject): ConnectAckCarrier {
            val sessionId = requireString(o, "session_id")
            checkedText(sessionId, 256, true, "invalid_session_id")
            val signingDid = decodeSigningDid(o)
            val acceptHash = requireString(o, "accept_hash")
            checkedLowercaseSha256Hex(acceptHash, "invalid_accept_hash")
            return ConnectAckCarrier(
                sessionId, signingDid, acceptHash,
                b64Field(o, "pq_carrier_capability", PQ_CARRIER_CAPABILITY_BYTES, "invalid_pq_carrier_capability"),
                b64Field(o, "pq_signing_public_key", MLDSA65_PUBLIC_KEY_BYTES, "invalid_pq_signing_key"),
                b64Field(o, "kem_ciphertext", XWING_CIPHERTEXT_BYTES, "invalid_kem_ciphertext")
            )
        }
        fun fromCanonicalBytes(bytes: ByteArray): ConnectAckCarrier = fromWire(asObject(parseJson(bytes)))
    }
}

// Signing. PROTOCOL.md §8.3: a signer refuses a payload whose signing_did is not its own key's DID.

private fun requireOwnDid(signingDid: String, privateKey: ByteArray) {
    if (privateKey.size != 32) throw DaywardError("invalid_key_length", "expected 32 bytes")
    val ownPublicKey = Ed25519PrivateKeyParameters(privateKey, 0).generatePublicKey().encoded
    if (encodeDidKey(ownPublicKey) != signingDid) {
        throw DaywardError("sender_binding_mismatch", "signing_did must be the signing key's own did:key")
    }
}

/** Signs leg 1 (EdDSA). The compact JWS is the link fragment after `j=`. */
fun signConnectRequest(req: ConnectRequest, privateKey: ByteArray): SignedEnvelope {
    requireOwnDid(req.signingDid, privateKey)
    return SignedEnvelope(signCompact(req.toCanonicalBytes(), JwsPurpose.CONNECT_REQUEST, privateKey))
}

/** Signs leg 2 (EdDSA). */
fun signConnectAccept(accept: ConnectAccept, privateKey: ByteArray): SignedEnvelope {
    requireOwnDid(accept.signingDid, privateKey)
    return SignedEnvelope(signCompact(accept.toCanonicalBytes(), JwsPurpose.CONNECT_ACCEPT, privateKey))
}

/** Signs leg 3 (EdDSA). */
fun signConnectAck(ack: ConnectAck, privateKey: ByteArray): SignedEnvelope {
    requireOwnDid(ack.signingDid, privateKey)
    return SignedEnvelope(signCompact(ack.toCanonicalBytes(), JwsPurpose.CONNECT_ACK, privateKey))
}

/** Composite-signs the leg-2 carrier; returns its compact JWS (the carrier bytes are its UTF-8). */
fun signConnectAcceptCarrier(carrier: ConnectAcceptCarrier, key: CompositeSigningKey): String {
    if (carrier.signingDid != key.did) throw DaywardError("sender_binding_mismatch", "signing_did must be the signer's DID")
    if (!carrier.pqSigningPublicKey.contentEquals(key.mldsaPublicKey)) throw DaywardError("sender_binding_mismatch", "pq_signing_public_key must be the signer's key")
    return signCompact(carrier.toCanonicalBytes(), JwsPurpose.CONNECT_ACCEPT_CARRIER, key)
}

/** Composite-signs the leg-3 carrier. */
fun signConnectAckCarrier(carrier: ConnectAckCarrier, key: CompositeSigningKey): String {
    if (carrier.signingDid != key.did) throw DaywardError("sender_binding_mismatch", "signing_did must be the signer's DID")
    if (!carrier.pqSigningPublicKey.contentEquals(key.mldsaPublicKey)) throw DaywardError("sender_binding_mismatch", "pq_signing_public_key must be the signer's key")
    return signCompact(carrier.toCanonicalBytes(), JwsPurpose.CONNECT_ACK_CARRIER, key)
}

// Verification against a key the caller already holds.

fun verifyConnectRequest(compact: String, publicKey: ByteArray): ConnectRequest {
    val payload = verifyCompact(compact, JwsPurpose.CONNECT_REQUEST, publicKey)
    val request = ConnectRequest.fromWire(asObject(parseJson(payload)))
    requireClaimedIdentity(request.signingDid, publicKey)
    return request
}

fun verifyConnectAccept(compact: String, publicKey: ByteArray): ConnectAccept {
    val payload = verifyCompact(compact, JwsPurpose.CONNECT_ACCEPT, publicKey)
    val accept = ConnectAccept.fromWire(asObject(parseJson(payload)))
    requireClaimedIdentity(accept.signingDid, publicKey)
    return accept
}

fun verifyConnectAck(compact: String, publicKey: ByteArray): ConnectAck {
    val payload = verifyCompact(compact, JwsPurpose.CONNECT_ACK, publicKey)
    val ack = ConnectAck.fromWire(asObject(parseJson(payload)))
    requireClaimedIdentity(ack.signingDid, publicKey)
    return ack
}

// A valid signature authenticates only its own key. It must not endorse an unrelated identity
// advertised inside the signed payload.
private fun requireClaimedIdentity(signingDid: String, publicKey: ByteArray) {
    if (!decodeDidKey(signingDid).contentEquals(publicKey)) {
        throw DaywardError("signature_verification_failed", "signing identity does not match verification key")
    }
}

/** Always fails: a verification helper without a key cannot authenticate first-contact data. */
fun verifyConnectRequest(compact: String): ConnectRequest {
    throw DaywardError("verification_key_required", "verifyConnectRequest requires the expected public key")
}

// Proof of possession (PROTOCOL.md §8.3): header first, then an unauthenticated peek at signing_did,
// then the signature against that DID's key; nothing is returned unless it verifies.

// A connect LINK reports every failure of its leg's JWS — shape, purpose header (another leg's
// included), signature, signer binding — as `proof_of_possession_failed` (TRANSPORT.md §14.3 step 11,
// PROTOCOL.md §8.11). A payload that verifies but fails a field check keeps that field's reason, and
// the keyed `verifyConnect*` functions and the carriers keep the JWS layer's own names.
private val JWS_LAYER_REASONS = setOf(
    "wrong_part_count", "unexpected_padding", "malformed_base64", "invalid_header",
    "invalid_signature_length", "signature_verification_failed"
)

private inline fun <T> possession(block: () -> T): T = try { block() } catch (e: DaywardError) {
    if (e.code in JWS_LAYER_REASONS) throw DaywardError("proof_of_possession_failed", e.message)
    throw e
}

fun verifyConnectRequestPossession(compact: String): ConnectRequest = possession {
    val claimed = peekConnectRequest(compact)
    verifyConnectRequest(compact, decodeDidKey(claimed.signingDid))
}

fun verifyConnectAcceptPossession(compact: String): ConnectAccept = possession {
    val claimed = ConnectAccept.fromWire(asObject(parseJson(peekPayload(compact, JwsPurpose.CONNECT_ACCEPT))))
    verifyConnectAccept(compact, decodeDidKey(claimed.signingDid))
}

fun verifyConnectAckPossession(compact: String): ConnectAck = possession {
    val claimed = ConnectAck.fromWire(asObject(parseJson(peekPayload(compact, JwsPurpose.CONNECT_ACK))))
    verifyConnectAck(compact, decodeDidKey(claimed.signingDid))
}

/** Decodes a connect request without authenticating it, for display or routing only. */
fun peekConnectRequest(compact: String): ConnectRequest {
    val payload = peekPayload(compact, JwsPurpose.CONNECT_REQUEST)
    return ConnectRequest.fromWire(asObject(parseJson(payload)))
}

fun decodeConnectRequestJson(s: String): ConnectRequest = ConnectRequest.fromWire(asObject(parseJson(s)))
fun decodeConnectAcceptJson(s: String): ConnectAccept = ConnectAccept.fromWire(asObject(parseJson(s)))
