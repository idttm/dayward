package dayward

import dayward.internal.*
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.digests.SHA256Digest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

const val CONFIRMATION_HKDF_SALT = "rendezvous-connect-confirm-v1"
const val HKDF_INFO_LABEL = "rdv-kc-v1"
const val LABEL_ACCEPT = "rdv-kc-accept-v1"
const val LABEL_ACK = "rdv-kc-ack-v1"

enum class ConfirmationLeg(val label: String) {
    ACCEPT(LABEL_ACCEPT),
    ACK(LABEL_ACK),
    ONE_SCAN_DEPOSIT("rdv-kc-osdep-v1"),
    ONE_SCAN_CLAIM("rdv-kc-osclaim-v1"),
    CHECK_CODE("rdv-checkcode-v1"),
    ONE_SCAN_DECLINE("rdv-kc-osdecline-v1"),
    ONE_SCAN_RECEIPT("rdv-kc-oslockreceipt-v1");
    companion object {
        fun fromString(s: String): ConfirmationLeg = when (s) {
            "accept" -> ACCEPT
            "ack" -> ACK
            "one_scan_deposit" -> ONE_SCAN_DEPOSIT
            "one_scan_claim" -> ONE_SCAN_CLAIM
            "check_code" -> CHECK_CODE
            "one_scan_decline" -> ONE_SCAN_DECLINE
            "one_scan_receipt" -> ONE_SCAN_RECEIPT
            else -> throw DaywardError("malformed_payload", "unknown leg $s")
        }
    }
    fun bindingHashReason(): String = if (this == ACCEPT) "invalid_request_hash" else "invalid_accept_hash"
    /** Wire 0.2 (§8.5.2): leg 3 and the one-scan claim are keyed from the PairSecret, every other leg from X25519. */
    val usesPairSecret: Boolean get() = this == ACK || this == ONE_SCAN_CLAIM
}

/** Wire 0.2 PairSecret-keyed confirmation (§8.5.2): info = LP32(["dayward/kc/v2", session_id]). */
const val PAIR_SECRET_KC_INFO_LABEL = "dayward/kc/v2"

/** Where a leg's K_conf comes from; a leg accepts exactly one source (§8.5.2). */
sealed class ConfirmationKeySource {
    class Agreement(myAgreementPrivateKey: ByteArray, peerAgreementPublicKey: ByteArray) : ConfirmationKeySource() {
        val myAgreementPrivateKey = myAgreementPrivateKey.copyOf()
        val peerAgreementPublicKey = peerAgreementPublicKey.copyOf()
    }
    class Secret(val pairSecret: PairSecret) : ConfirmationKeySource()
}

data class RoleSlots(
    val initiatorDid: String,
    val initiatorAgreementPublicKey: ByteArray,
    val responderDid: String,
    val responderAgreementPublicKey: ByteArray
) {
    init {
        validateAgreementKey(initiatorAgreementPublicKey)
        validateAgreementKey(responderAgreementPublicKey)
    }
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is RoleSlots) return false
        return initiatorDid==other.initiatorDid && initiatorAgreementPublicKey.contentEquals(other.initiatorAgreementPublicKey) && responderDid==other.responderDid && responderAgreementPublicKey.contentEquals(other.responderAgreementPublicKey)
    }
    override fun hashCode(): Int {
        var r = initiatorDid.hashCode()
        r = 31*r + initiatorAgreementPublicKey.contentHashCode()
        r = 31*r + responderDid.hashCode()
        r = 31*r + responderAgreementPublicKey.contentHashCode()
        return r
    }
}

private fun validateAgreementKey(key: ByteArray) {
    if (key.size != 32) throw DaywardError("malformed_agreement_key", "expected 32 bytes")
    if (!isCanonicalX25519(key)) throw DaywardError("non_canonical_agreement_key", "value >= p")
}

private fun validateSessionId(sid: String) {
    if (sid.isEmpty() || isEmptyAfterTrim(sid)) throw DaywardError("invalid_session_id", "empty after trim")
    // SECURITY.md §15.4 on an IDENTIFIER: a session_id is never rendered, so the reordering
    // attack does not reach it — the screen is here because a bidi control in an opaque handle
    // has no legitimate reading at all, and because a rule enforced at four of five call sites
    // is the rule that gets forgotten at the fifth.
    if (hasDisallowedControl(sid)) throw DaywardError("invalid_session_id", "control or bidi char")
    if (scalarCount(sid) > 256) throw DaywardError("invalid_session_id", "over 256")
}

private fun validateBindingHash(hash: String, leg: ConfirmationLeg) {
    if (!hash.matches(Regex("^[0-9a-f]{64}$"))) throw DaywardError(leg.bindingHashReason(), "expected 64 lowercase hex")
}

fun confirmationTranscript(leg: ConfirmationLeg, sessionId: String, bindingHash: String, slots: RoleSlots): ByteArray {
    validateSessionId(sessionId)
    validateBindingHash(bindingHash, leg)
    return lp32(listOf(
        utf8(leg.label),
        utf8(sessionId),
        utf8(bindingHash),
        utf8(slots.initiatorDid),
        slots.initiatorAgreementPublicKey,
        utf8(slots.responderDid),
        slots.responderAgreementPublicKey
    ))
}

fun confirmationKey(myAgreementPrivateKey: ByteArray, peerAgreementPublicKey: ByteArray, sessionId: String): ByteArray {
    validateSessionId(sessionId)
    if (myAgreementPrivateKey.size != 32) throw DaywardError("malformed_agreement_key")
    if (peerAgreementPublicKey.size != 32) throw DaywardError("malformed_agreement_key")
    // Validate degenerate / non-canonical handled via exception mapping to degenerate
    try {
        val priv = X25519PrivateKeyParameters(myAgreementPrivateKey, 0)
        val pub = X25519PublicKeyParameters(peerAgreementPublicKey, 0)
        val shared = ByteArray(32)
        priv.generateSecret(pub, shared, 0)
        if (shared.all { it == 0.toByte() }) throw DaywardError("degenerate_agreement_key", "all zero shared secret")
        // HKDF
        val hkdf = HKDFBytesGenerator(SHA256Digest())
        val info = lp32(listOf(utf8(HKDF_INFO_LABEL), utf8(sessionId)))
        val params = HKDFParameters(shared, CONFIRMATION_HKDF_SALT.toByteArray(Charsets.UTF_8), info)
        hkdf.init(params)
        val out = ByteArray(32)
        hkdf.generateBytes(out, 0, 32)
        return out
    } catch (e: DaywardError) { throw e }
    catch (e: Exception) {
        // BouncyCastle may throw IllegalArgumentException for low-order points
        throw DaywardError("degenerate_agreement_key", e.message)
    }
}

/** K_conf = HKDF-SHA256(PairSecret, salt "dayward-v2", info LP32(["dayward/kc/v2", session_id])). */
fun confirmationKey(pairSecret: PairSecret, sessionId: String): ByteArray {
    validateSessionId(sessionId)
    return hkdfSha256(pairSecret.rawRepresentation, utf8(PAIR_SECRET_SALT), pairSecretConfirmationInfo(sessionId))
}

fun pairSecretConfirmationInfo(sessionId: String): ByteArray = lp32(listOf(utf8(PAIR_SECRET_KC_INFO_LABEL), utf8(sessionId)))

/** The tag for [leg], keyed from the one source the leg allows. */
fun confirmationTag(leg: ConfirmationLeg, sessionId: String, bindingHash: String, slots: RoleSlots, source: ConfirmationKeySource): ByteArray {
    val transcript = confirmationTranscript(leg, sessionId, bindingHash, slots)
    val key = when (source) {
        is ConfirmationKeySource.Agreement -> {
            if (leg.usesPairSecret) throw DaywardError("leg_requires_pair_secret", "${leg.name} is keyed from the PairSecret")
            confirmationKey(source.myAgreementPrivateKey, source.peerAgreementPublicKey, sessionId)
        }
        is ConfirmationKeySource.Secret -> {
            if (!leg.usesPairSecret) throw DaywardError("leg_requires_agreement_keys", "${leg.name} is keyed from X25519")
            confirmationKey(source.pairSecret, sessionId)
        }
    }
    val mac = Mac.getInstance("HmacSHA256")
    mac.init(SecretKeySpec(key, "HmacSHA256"))
    return mac.doFinal(transcript)
}

fun confirmationTag(leg: ConfirmationLeg, sessionId: String, bindingHash: String, slots: RoleSlots, myAgreementPrivateKey: ByteArray, peerAgreementPublicKey: ByteArray): ByteArray =
    confirmationTag(leg, sessionId, bindingHash, slots, ConfirmationKeySource.Agreement(myAgreementPrivateKey, peerAgreementPublicKey))

fun confirmationTag(leg: ConfirmationLeg, sessionId: String, bindingHash: String, slots: RoleSlots, pairSecret: PairSecret): ByteArray =
    confirmationTag(leg, sessionId, bindingHash, slots, ConfirmationKeySource.Secret(pairSecret))

/** Constant-time check of a received tag (§8.5.2). */
fun verifyConfirmationTag(tag: ByteArray, leg: ConfirmationLeg, sessionId: String, bindingHash: String, slots: RoleSlots, source: ConfirmationKeySource) {
    val expected = confirmationTag(leg, sessionId, bindingHash, slots, source)
    // one_scan_receipt.json names this refusal `key_confirmation_mismatch`; every other set says `tag_mismatch`.
    if (!constantTimeEqual(tag, expected)) throw DaywardError(if (leg == ConfirmationLeg.ONE_SCAN_RECEIPT) "key_confirmation_mismatch" else "tag_mismatch", "tag mismatch")
}

fun verifyConfirmationTag(tag: ByteArray, leg: ConfirmationLeg, sessionId: String, bindingHash: String, slots: RoleSlots, myAgreementPrivateKey: ByteArray, peerAgreementPublicKey: ByteArray) =
    verifyConfirmationTag(tag, leg, sessionId, bindingHash, slots, ConfirmationKeySource.Agreement(myAgreementPrivateKey, peerAgreementPublicKey))

fun verifyConfirmationTag(tag: ByteArray, leg: ConfirmationLeg, sessionId: String, bindingHash: String, slots: RoleSlots, pairSecret: PairSecret) =
    verifyConfirmationTag(tag, leg, sessionId, bindingHash, slots, ConfirmationKeySource.Secret(pairSecret))

fun roleKeyedInputs(leg: ConfirmationLeg, sessionId: String, bindingHash: String, myRole: String, meDid: String, meAgreementPublicKey: ByteArray, peerDid: String, peerAgreementPublicKey: ByteArray, myAgreementPrivateKey: ByteArray): Triple<ConfirmationLeg, RoleSlots, ByteArray> {
    // helper to build slots keyed by role, mirroring TS roleKeyedInputs
    val initiatorDid: String
    val initiatorKey: ByteArray
    val responderDid: String
    val responderKey: ByteArray
    if (myRole == "initiator") {
        initiatorDid = meDid
        initiatorKey = meAgreementPublicKey
        responderDid = peerDid
        responderKey = peerAgreementPublicKey
    } else {
        initiatorDid = peerDid
        initiatorKey = peerAgreementPublicKey
        responderDid = meDid
        responderKey = meAgreementPublicKey
    }
    val slots = RoleSlots(initiatorDid, initiatorKey, responderDid, responderKey)
    return Triple(leg, slots, myAgreementPrivateKey)
}
