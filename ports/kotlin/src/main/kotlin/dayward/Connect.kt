package dayward

import dayward.internal.*
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters

data class ConnectRequest(
    val displayName: String,
    val signingDid: String,
    val agreementPublicKey: ByteArray,
    val sentAt: Instant,
    val sessionId: String
) {
    init {
        checkedText(displayName, 256, true, "invalid_display_name")
        if (!isValidDidKey(signingDid)) throw DaywardError("invalid_sender_did")
        if (agreementPublicKey.size != 32 || !isCanonicalX25519(agreementPublicKey)) throw DaywardError("invalid_agreement_key")
        checkedText(sessionId, 256, true, "invalid_session_id")
    }
    fun toWire(): JsonObject {
        val m = mutableMapOf<String, JsonValue>()
        m["agreement_public_key"] = JsonString(toBase64Std(agreementPublicKey))
        m["display_name"] = JsonString(displayName)
        m["sent_at"] = JsonString(sentAt.toISOString())
        m["session_id"] = JsonString(sessionId)
        m["signing_did"] = JsonString(signingDid)
        return JsonObject(m)
    }
    fun toCanonicalBytes(): ByteArray = canonicalBytes(toWire())
    companion object {
        fun fromWire(o: JsonObject): ConnectRequest {
            val displayName = requireString(o, "display_name")
            checkedText(displayName, 256, true, "invalid_display_name")
            val signingDid = requireString(o, "signing_did")
            if (!isValidDidKey(signingDid)) throw DaywardError("malformed_payload", "invalid signing_did")
            val agStr = requireString(o, "agreement_public_key")
            val agBytes = try { fromBase64Std(agStr) } catch (e: DaywardError) { throw DaywardError("malformed_payload", e.message) }
            if (agBytes.size != 32 || !isCanonicalX25519(agBytes)) throw DaywardError("malformed_payload", "invalid agreement key")
            val sentAt = Instant.parse(requireString(o, "sent_at"))
            val sessionId = requireString(o, "session_id")
            checkedText(sessionId, 256, true, "invalid_session_id")
            return ConnectRequest(displayName, signingDid, agBytes, sentAt, sessionId)
        }
        fun fromWireGeneric(v: JsonValue): ConnectRequest = fromWire(asObject(v))
        fun fromCanonicalBytes(bytes: ByteArray): ConnectRequest = fromWire(asObject(parseJson(bytes)))
        fun fromJsonString(s: String): ConnectRequest = fromWire(asObject(parseJson(s)))
    }
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is ConnectRequest) return false
        return displayName == other.displayName && signingDid == other.signingDid && agreementPublicKey.contentEquals(other.agreementPublicKey) && sentAt == other.sentAt && sessionId == other.sessionId
    }
    override fun hashCode(): Int {
        var r = displayName.hashCode()
        r = 31*r + signingDid.hashCode()
        r = 31*r + agreementPublicKey.contentHashCode()
        r = 31*r + sentAt.hashCode()
        r = 31*r + sessionId.hashCode()
        return r
    }
}

data class ConnectAccept(
    val displayName: String,
    val signingDid: String,
    val agreementPublicKey: ByteArray,
    val sentAt: Instant,
    val sessionId: String,
    val requestHash: String,
    val keyConfirmation: ByteArray
) {
    init {
        checkedText(displayName, 256, true, "invalid_display_name")
        if (!isValidDidKey(signingDid)) throw DaywardError("invalid_sender_did")
        if (agreementPublicKey.size != 32 || !isCanonicalX25519(agreementPublicKey)) throw DaywardError("invalid_agreement_key")
        checkedText(sessionId, 256, true, "invalid_session_id")
        checkedLowercaseSha256Hex(requestHash, "invalid_request_hash")
        if (keyConfirmation.size != 32) throw DaywardError("invalid_key_confirmation")
    }
    fun toWire(): JsonObject {
        val m = mutableMapOf<String, JsonValue>()
        m["agreement_public_key"] = JsonString(toBase64Std(agreementPublicKey))
        m["display_name"] = JsonString(displayName)
        m["key_confirmation"] = JsonString(toBase64Std(keyConfirmation))
        m["request_hash"] = JsonString(requestHash)
        m["sent_at"] = JsonString(sentAt.toISOString())
        m["session_id"] = JsonString(sessionId)
        m["signing_did"] = JsonString(signingDid)
        return JsonObject(m)
    }
    fun toCanonicalBytes(): ByteArray = canonicalBytes(toWire())
    companion object {
        fun fromWire(o: JsonObject): ConnectAccept {
            val displayName = requireString(o, "display_name")
            checkedText(displayName, 256, true, "invalid_display_name")
            val signingDid = requireString(o, "signing_did")
            if (!isValidDidKey(signingDid)) throw DaywardError("malformed_payload")
            val agStr = requireString(o, "agreement_public_key")
            val agBytes = try { fromBase64Std(agStr) } catch (e: DaywardError) { throw DaywardError("malformed_payload") }
            if (agBytes.size != 32 || !isCanonicalX25519(agBytes)) throw DaywardError("malformed_payload")
            val sentAt = Instant.parse(requireString(o, "sent_at"))
            val sessionId = requireString(o, "session_id")
            checkedText(sessionId, 256, true, "invalid_session_id")
            val requestHash = requireString(o, "request_hash")
            checkedLowercaseSha256Hex(requestHash, "invalid_request_hash")
            val kcStr = o.map["key_confirmation"] ?: throw DaywardError("malformed_payload", "missing key_confirmation")
            if (kcStr is JsonNull) throw DaywardError("malformed_payload", "key_confirmation required")
            if (kcStr !is JsonString) throw DaywardError("malformed_payload")
            val kcBytes = try { fromBase64Std(kcStr.value) } catch (e: DaywardError) { throw DaywardError("malformed_payload") }
            if (kcBytes.size != 32) throw DaywardError("malformed_payload")
            return ConnectAccept(displayName, signingDid, agBytes, sentAt, sessionId, requestHash, kcBytes)
        }
        fun fromWireGeneric(v: JsonValue): ConnectAccept = fromWire(asObject(v))
        fun fromCanonicalBytes(bytes: ByteArray): ConnectAccept = fromWire(asObject(parseJson(bytes)))
    }
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is ConnectAccept) return false
        return displayName==other.displayName && signingDid==other.signingDid && agreementPublicKey.contentEquals(other.agreementPublicKey) && sentAt==other.sentAt && sessionId==other.sessionId && requestHash==other.requestHash && keyConfirmation.contentEquals(other.keyConfirmation)
    }
    override fun hashCode(): Int {
        var r = displayName.hashCode()
        r = 31*r + signingDid.hashCode()
        r = 31*r + agreementPublicKey.contentHashCode()
        r = 31*r + sentAt.hashCode()
        r = 31*r + sessionId.hashCode()
        r = 31*r + requestHash.hashCode()
        r = 31*r + keyConfirmation.contentHashCode()
        return r
    }
}

data class ConnectAck(
    val sessionId: String,
    val signingDid: String,
    val acceptHash: String,
    val keyConfirmation: ByteArray
) {
    init {
        checkedText(sessionId, 256, true, "invalid_session_id")
        if (!isValidDidKey(signingDid)) throw DaywardError("invalid_sender_did")
        checkedLowercaseSha256Hex(acceptHash, "invalid_request_hash")
        if (keyConfirmation.size != 32) throw DaywardError("invalid_key_confirmation")
    }
    fun toWire(): JsonObject {
        val m = mutableMapOf<String, JsonValue>()
        m["accept_hash"] = JsonString(acceptHash)
        m["key_confirmation"] = JsonString(toBase64Std(keyConfirmation))
        m["session_id"] = JsonString(sessionId)
        m["signing_did"] = JsonString(signingDid)
        return JsonObject(m)
    }
    fun toCanonicalBytes(): ByteArray = canonicalBytes(toWire())
    companion object {
        fun fromWire(o: JsonObject): ConnectAck {
            val sessionId = requireString(o, "session_id")
            checkedText(sessionId, 256, true, "invalid_session_id")
            val signingDid = requireString(o, "signing_did")
            if (!isValidDidKey(signingDid)) throw DaywardError("malformed_payload")
            val acceptHash = requireString(o, "accept_hash")
            checkedLowercaseSha256Hex(acceptHash, "invalid_request_hash")
            val kcStr = o.map["key_confirmation"] ?: throw DaywardError("malformed_payload")
            if (kcStr is JsonNull) throw DaywardError("malformed_payload")
            if (kcStr !is JsonString) throw DaywardError("malformed_payload")
            val kcBytes = try { fromBase64Std(kcStr.value) } catch (e: DaywardError) { throw DaywardError("malformed_payload") }
            if (kcBytes.size != 32) throw DaywardError("malformed_payload")
            return ConnectAck(sessionId, signingDid, acceptHash, kcBytes)
        }
        fun fromCanonicalBytes(bytes: ByteArray): ConnectAck = fromWire(asObject(parseJson(bytes)))
    }
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is ConnectAck) return false
        return sessionId==other.sessionId && signingDid==other.signingDid && acceptHash==other.acceptHash && keyConfirmation.contentEquals(other.keyConfirmation)
    }
    override fun hashCode(): Int {
        var r = sessionId.hashCode()
        r = 31*r + signingDid.hashCode()
        r = 31*r + acceptHash.hashCode()
        r = 31*r + keyConfirmation.contentHashCode()
        return r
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

/** Signs leg 1. The result's canonical bytes, `{"jws":...}`, are the link payload. */
fun signConnectRequest(req: ConnectRequest, privateKey: ByteArray): SignedEnvelope {
    requireOwnDid(req.signingDid, privateKey)
    return SignedEnvelope(signCompact(req.toCanonicalBytes(), JwsPurpose.CONNECT_REQUEST, privateKey))
}

/** Signs leg 2. */
fun signConnectAccept(accept: ConnectAccept, privateKey: ByteArray): SignedEnvelope {
    requireOwnDid(accept.signingDid, privateKey)
    return SignedEnvelope(signCompact(accept.toCanonicalBytes(), JwsPurpose.CONNECT_ACCEPT, privateKey))
}

/** Signs leg 3. */
fun signConnectAck(ack: ConnectAck, privateKey: ByteArray): SignedEnvelope {
    requireOwnDid(ack.signingDid, privateKey)
    return SignedEnvelope(signCompact(ack.toCanonicalBytes(), JwsPurpose.CONNECT_ACK, privateKey))
}

// Verification against a key the caller already holds.

/**
 * Verifies a connect request and decodes it only after the signature checks.
 * A verification key is mandatory: a helper named `verify...` must never
 * return attacker-controlled identity material from an unauthenticated peek.
 */
fun verifyConnectRequest(compact: String, publicKey: ByteArray): ConnectRequest {
    val payload = verifyCompact(compact, JwsPurpose.CONNECT_REQUEST, publicKey)
    val request = ConnectRequest.fromWire(asObject(parseJson(payload)))
    requireClaimedIdentity(request.signingDid, publicKey)
    return request
}

/** [verifyConnectRequest] for leg 2. */
fun verifyConnectAccept(compact: String, publicKey: ByteArray): ConnectAccept {
    val payload = verifyCompact(compact, JwsPurpose.CONNECT_ACCEPT, publicKey)
    val accept = ConnectAccept.fromWire(asObject(parseJson(payload)))
    requireClaimedIdentity(accept.signingDid, publicKey)
    return accept
}

/**
 * [verifyConnectRequest] for leg 3. The key comes from the peer DID recorded for this session at
 * leg 1 (PROTOCOL.md §8.6), never from the ack itself, so there is no proof-of-possession form.
 */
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

// Proof of possession (PROTOCOL.md §8.3), for first contact. The verifying key is the signing_did
// inside the payload, so the payload is read before it is verified; the header is checked first and
// nothing is returned unless the signature verifies. It proves that the sender holds the key of the
// DID it advertises. It does not prove whose DID that is, nor that the sender holds the private
// half of the X25519 key: key confirmation (§8.5) does the latter.

/** Verifies leg 1 against the DID it advertises. */
fun verifyConnectRequestPossession(compact: String): ConnectRequest {
    val claimed = peekConnectRequest(compact)
    return verifyConnectRequest(compact, decodeDidKey(claimed.signingDid))
}

/** Verifies leg 2 against the DID it advertises. */
fun verifyConnectAcceptPossession(compact: String): ConnectAccept {
    val claimed = ConnectAccept.fromWire(asObject(parseJson(peekPayload(compact, JwsPurpose.CONNECT_ACCEPT))))
    return verifyConnectAccept(compact, decodeDidKey(claimed.signingDid))
}

/** Decodes a connect request without authenticating it, for display or routing only. */
fun peekConnectRequest(compact: String): ConnectRequest {
    val payload = peekPayload(compact, JwsPurpose.CONNECT_REQUEST)
    return ConnectRequest.fromWire(asObject(parseJson(payload)))
}

fun decodeConnectRequestJson(s: String): ConnectRequest = ConnectRequest.fromWire(asObject(parseJson(s)))
fun decodeConnectAcceptJson(s: String): ConnectAccept = ConnectAccept.fromWire(asObject(parseJson(s)))
