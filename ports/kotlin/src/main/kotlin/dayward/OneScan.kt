package dayward

import dayward.internal.*
import java.security.MessageDigest
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters

/** Primitives only: the application owns durable claim, receipt, consent and expiry state. */
enum class OneScanKind { INVITE, DEPOSIT, CONFIRM, DECLINE, RECEIPT }

fun oneScanMessage(kind: OneScanKind, input: JsonValue): JsonObject {
    val o = asObject(input)
    val out = mutableMapOf<String, JsonValue>()
    val session = requireString(o, "session_id")
    checkedText(session, 256, true, "invalid_session_id")
    out["session_id"] = JsonString(session)
    val party = when(kind) { OneScanKind.INVITE -> "initiator"; OneScanKind.DEPOSIT -> "responder"; else -> null }
    if (party != null) {
        val name = requireString(o, "${party}_display_name")
        checkedText(name, 256, true, "invalid_display_name")
        out["${party}_display_name"] = JsonString(name)
        val did = requireString(o, "${party}_did")
        if (!isValidDidKey(did)) throw DaywardError("invalid_sender_did")
        out["${party}_did"] = JsonString(did)
        val key = fromBase64Std(requireString(o, "${party}_agreement_public_key"))
        checkOneScanKey(key)
        out["${party}_agreement_public_key"] = JsonString(toBase64Std(key))
    }
    if (kind == OneScanKind.INVITE) {
        val cap = requireString(o, "capability")
        if (!cap.matches(Regex("[0-9a-f]{32}"))) throw DaywardError("invalid_capability_hex_string")
        out["capability"] = JsonString(cap)
        out["expires_at"] = JsonString(Instant.parse(requireString(o, "expires_at")).toISOString())
    } else {
        val field = when(kind) {
            OneScanKind.DEPOSIT -> "qr_payload_hash"
            OneScanKind.CONFIRM -> "deposit_hash"
            OneScanKind.DECLINE -> "declined_deposit_hash"
            OneScanKind.RECEIPT -> "accepted_deposit_hash"
            else -> throw DaywardError("malformed_payload")
        }
        val hash = requireString(o, field)
        checkedLowercaseSha256Hex(hash, if (kind == OneScanKind.DEPOSIT) "invalid_qr_payload_hash" else "invalid_deposit_hash")
        out[field] = JsonString(hash)
        val tag = fromBase64Std(requireString(o, "key_confirmation"))
        if (tag.size != 32) throw DaywardError("invalid_key_confirmation")
        out["key_confirmation"] = JsonString(toBase64Std(tag))
    }
    return JsonObject(out.toMap())
}
private fun checkOneScanKey(key: ByteArray) {
    if (key.size != 32 || !isCanonicalX25519(key)) throw DaywardError("invalid_agreement_key")
}
fun encodeOneScan(kind: OneScanKind, input: JsonValue): ByteArray = canonicalBytes(oneScanMessage(kind, input))
fun decodeOneScan(kind: OneScanKind, bytes: ByteArray): JsonObject = oneScanMessage(kind, parseJson(bytes))
fun oneScanMailbox(capability: ByteArray): String {
    if (capability.size != 16) throw DaywardError("invalid_capability_hex_string")
    return sha256Hex(concat(utf8("rdv-mbox-v1"), capability))
}
private fun sha256Hex(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it.toInt() and 255) }
fun encodeOneScanQR(invite: JsonValue): String {
    val text = "rdv1p:" + toBase64Url(encodeOneScan(OneScanKind.INVITE, invite))
    if (text.length > 8192) throw DaywardError("payload_too_large")
    return text
}
/** Second member contains exact scanned bytes; hash these, never a re-encoding. */
fun decodeOneScanQR(text: String): Pair<JsonObject, ByteArray> {
    if (!text.startsWith("rdv1p:")) throw DaywardError("invalid_scheme")
    if (text.length > 8192) throw DaywardError("payload_too_large")
    val raw = fromBase64Url(text.substring(6))
    return Pair(decodeOneScan(OneScanKind.INVITE, raw), raw)
}
fun checkOneScanFreshness(expiresAt: Instant, now: Instant) {
    if (now.epochSeconds > expiresAt.epochSeconds) throw DaywardError("expired")
}
fun oneScanDeadline(expiresAt: Instant, now: Instant, maxLifetimeSeconds: Long): Instant {
    if (maxLifetimeSeconds <= 0) throw DaywardError("invalid_timestamp")
    val deadline = try { Math.addExact(now.epochSeconds, maxLifetimeSeconds) }
        catch (e: ArithmeticException) { throw DaywardError("invalid_timestamp") }
    return Instant.fromEpochSeconds(minOf(expiresAt.epochSeconds, deadline))
}
fun renderOneScanCheckCode(material: ByteArray): String {
    if (material.size != 32) throw DaywardError("invalid_key_confirmation")
    var n = 0
    for (b in material) n = (n * 256 + (b.toInt() and 255)) % 1000000
    return n.toString().padStart(6, '0')
}
/** Display only after the application verifies and durably records the lock receipt. */
fun oneScanCheckCode(sessionId: String, qrPayloadHash: String, slots: RoleSlots, myPrivate: ByteArray, peerPublic: ByteArray): String =
    renderOneScanCheckCode(confirmationTag(ConfirmationLeg.CHECK_CODE, sessionId, qrPayloadHash, slots, myPrivate, peerPublic))

/** The scanner's first relay body: a signed envelope plus the key needed to open it. */
class OneScanFirstContact(senderAgreementPublicKey: ByteArray, val envelope: SignedEnvelope) {
    private val key = senderAgreementPublicKey.copyOf()
    /**
     * UNAUTHENTICATED: it sits outside the JWS, and whoever carries the body can replace it. It is
     * needed to decrypt; opening does not prove that it is the peer's key. Take the peer's agreement
     * key from `responder_agreement_public_key` in the opened deposit, and refuse the deposit when
     * the two differ (SECURITY.md §15.4c).
     */
    val senderAgreementPublicKey: ByteArray get() = key.copyOf()
    init { checkOneScanKey(key) }
    fun toCanonicalBytes(): ByteArray = canonicalBytes(jsonObjectOf(
        "sender_agreement_public_key" to toBase64Std(key), "envelope" to jsonObjectOf("jws" to envelope.jws)))
    fun depositBindingHash(): String = sha256Hex(utf8(envelope.jws))
    /**
     * Verifies the signature against the DID the envelope names and decrypts; returns the plaintext
     * and that DID. Before the result is used, decode the plaintext with [decodeOneScan], then refuse
     * it unless its `responder_agreement_public_key` equals [senderAgreementPublicKey] and its
     * `responder_did` equals the returned DID.
     */
    fun open(privateKey: ByteArray, pairId: String, expectedRecipientDid: String): Pair<ByteArray, String> {
        if (!isValidDidKey(expectedRecipientDid)) throw DaywardError("invalid_recipient_did")
        val claimed = SealedEnvelope.fromCanonicalBytes(peekPayload(envelope.jws, JwsPurpose.ENVELOPE))
        val (sealed, plaintext) = openSignedEnvelope(envelope, decodeDidKey(claimed.senderDid), privateKey, key, pairId, expectedRecipientDid)
        return Pair(plaintext, sealed.senderDid)
    }
    companion object {
        fun decode(bytes: ByteArray): OneScanFirstContact {
            val o = asObject(parseJson(bytes))
            val envelope = asObject(o.map["envelope"] ?: throw DaywardError("malformed_payload"))
            return OneScanFirstContact(fromBase64Std(requireString(o, "sender_agreement_public_key")), SignedEnvelope(requireString(envelope, "jws")))
        }
        fun seal(plaintext: ByteArray, signingPrivate: ByteArray, agreementPrivate: ByteArray, recipientKey: ByteArray, senderDid: String, recipientDid: String, pairId: String): OneScanFirstContact {
            val key = X25519PrivateKeyParameters(agreementPrivate, 0).generatePublicKey().encoded
            return OneScanFirstContact(key, sealSignedEnvelope(plaintext, signingPrivate, agreementPrivate, recipientKey, senderDid, recipientDid, pairId))
        }
    }
}
