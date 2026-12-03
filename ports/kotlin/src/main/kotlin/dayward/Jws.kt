package dayward

import dayward.internal.*
import java.security.MessageDigest
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer

/**
 * The seven pinned purposes of PROTOCOL.md §5.2. The three connect LINK legs are classical EdDSA
 * under `-v2` headers; every other purpose is the composite `DW-MLDSA65-Ed25519-v1`.
 */
enum class JwsPurpose(val wireName: String, val typ: String, val isComposite: Boolean) {
    ENVELOPE("envelope", "rdv-env+jws", true),
    MANDATE("mandate", "rdv-mnd+jws", true),
    CONNECT_REQUEST("connect_request", "rdv-connect-req-v2+jws", false),
    CONNECT_ACCEPT("connect_accept", "rdv-connect-acc-v2+jws", false),
    CONNECT_ACK("connect_ack", "rdv-connect-ack-v2+jws", false),
    CONNECT_ACCEPT_CARRIER("connect_accept_carrier", "rdv-connect-acc-pq+jws", true),
    CONNECT_ACK_CARRIER("connect_ack_carrier", "rdv-connect-ack-pq+jws", true);

    val alg: String get() = if (isComposite) COMPOSITE_ALGORITHM else "EdDSA"
    /** The exact header bytes, a literal: never the output of a JSON encoder. */
    val headerJson: String = "{\"alg\":\"" + (if (isComposite) COMPOSITE_ALGORITHM else "EdDSA") + "\",\"typ\":\"" + typ + "\"}"
    val headerBytes: ByteArray = headerJson.toByteArray(Charsets.UTF_8)
    val headerSegment: String = toBase64Url(headerBytes)

    companion object {
        fun fromWireName(name: String): JwsPurpose =
            values().find { it.wireName == name } ?: throw DaywardError("invalid_header", "unknown purpose $name")
        fun fromString(s: String): JwsPurpose? = values().find { it.headerJson == s }
    }
}

val PINNED_HEADERS: Map<JwsPurpose, String> = JwsPurpose.values().associateWith { it.headerJson }

/** The five exact Dayward 0.6 header literals, refused as `legacy_protocol` before the purpose check (§5.2). */
val LEGACY_HEADERS: Set<String> = setOf(
    "{\"alg\":\"EdDSA\",\"typ\":\"rdv-env+jws\"}",
    "{\"alg\":\"EdDSA\",\"typ\":\"rdv-mnd+jws\"}",
    "{\"alg\":\"EdDSA\",\"typ\":\"rdv-connect-req+jws\"}",
    "{\"alg\":\"EdDSA\",\"typ\":\"rdv-connect-acc+jws\"}",
    "{\"alg\":\"EdDSA\",\"typ\":\"rdv-connect-ack+jws\"}"
)

private val SEGMENT_CHARSET = Regex("^[A-Za-z0-9_-]+$")

fun splitCompact(compact: String): Triple<String, String, String> {
    val parts = compact.split(".")
    if (parts.size != 3) throw DaywardError("wrong_part_count", "expected 3 segments")
    for (p in parts) {
        if (p.isEmpty()) throw DaywardError("wrong_part_count", "empty segment")
        if (p.contains("=")) throw DaywardError("unexpected_padding", "base64url must be unpadded")
        if (!SEGMENT_CHARSET.matches(p)) throw DaywardError("malformed_base64", "segment not base64url")
        // decodable and canonical, for every segment
        try {
            fromBase64Url(p)
        } catch (e: DaywardError) {
            if (e.code == "unexpected_padding") throw e
            throw DaywardError("malformed_base64", e.message)
        }
    }
    return Triple(parts[0], parts[1], parts[2])
}

/**
 * Shape, then the 0.6 literals, then byte equality with the purpose's header (§5.2, §5.3).
 * Returns the three segments; nothing is verified and the payload is not decoded.
 */
fun checkHeader(compact: String, purpose: JwsPurpose): Triple<String, String, String> {
    val segments = splitCompact(compact)
    val headerBytes = fromBase64Url(segments.first)
    // No current header is a legacy literal, so this never refuses a correct token.
    if (String(headerBytes, Charsets.UTF_8) in LEGACY_HEADERS) {
        throw DaywardError("legacy_protocol", "a Dayward 0.6 header: the other device must update")
    }
    if (!bytesEqual(headerBytes, purpose.headerBytes)) throw DaywardError("invalid_header", "header mismatch for purpose ${purpose.wireName}")
    return segments
}

private fun signingInputOf(headerSeg: String, payloadSeg: String): ByteArray = "$headerSeg.$payloadSeg".toByteArray(Charsets.US_ASCII)

/** Signs a classical purpose (the three connect link legs) with Ed25519. */
fun signCompact(payload: ByteArray, purpose: JwsPurpose, privateKeyBytes: ByteArray): String {
    if (purpose.isComposite) throw DaywardError("algorithm_not_allowed_for_purpose", "${purpose.wireName} needs a composite key")
    if (privateKeyBytes.size != 32) throw DaywardError("invalid_key_length")
    val headerSeg = purpose.headerSegment
    val payloadSeg = toBase64Url(payload)
    val signingInput = signingInputOf(headerSeg, payloadSeg)
    val signer = Ed25519Signer()
    signer.init(true, Ed25519PrivateKeyParameters(privateKeyBytes, 0))
    signer.update(signingInput, 0, signingInput.size)
    return "$headerSeg.$payloadSeg.${toBase64Url(signer.generateSignature())}"
}

/** Signs a composite purpose (envelope, mandate, the two PQ carriers). */
fun signCompact(payload: ByteArray, purpose: JwsPurpose, key: CompositeSigningKey): String {
    if (!purpose.isComposite) throw DaywardError("algorithm_not_allowed_for_purpose", "${purpose.wireName} is classical")
    val headerSeg = purpose.headerSegment
    val payloadSeg = toBase64Url(payload)
    return "$headerSeg.$payloadSeg.${toBase64Url(key.sign(signingInputOf(headerSeg, payloadSeg)))}"
}

/**
 * Verifies [compact] for [purpose] and returns the payload bytes. A classical purpose needs only
 * the Ed25519 key; a composite purpose also needs the PINNED ML-DSA-65 key [pqPublicKey].
 */
fun verifyCompact(compact: String, purpose: JwsPurpose, publicKeyBytes: ByteArray, pqPublicKey: ByteArray? = null): ByteArray {
    val (headerSeg, payloadSeg, sigSeg) = checkHeader(compact, purpose)
    val sig = fromBase64Url(sigSeg)
    val signingInput = signingInputOf(headerSeg, payloadSeg)
    if (purpose.isComposite) {
        if (sig.size != COMPOSITE_SIGNATURE_BYTES) throw DaywardError("invalid_signature_length", "expected $COMPOSITE_SIGNATURE_BYTES bytes")
        if (publicKeyBytes.size != 32) throw DaywardError("invalid_key_length", "expected 32 bytes")
        val pq = pqPublicKey ?: throw DaywardError("invalid_pq_signing_key", "a composite purpose needs the pinned ML-DSA-65 key")
        CompositeVerifyingKey(publicKeyBytes, pq).verify(signingInput, sig)
    } else {
        if (sig.size != 64) throw DaywardError("invalid_signature_length", "expected 64 bytes")
        if (publicKeyBytes.size != 32) throw DaywardError("invalid_key_length", "expected 32 bytes")
        if (!ed25519Verify(publicKeyBytes, signingInput, sig)) throw DaywardError("signature_verification_failed", "Ed25519 verification failed")
    }
    return fromBase64Url(payloadSeg)
}

fun verifyCompact(compact: String, purpose: JwsPurpose, key: CompositeVerifyingKey): ByteArray =
    verifyCompact(compact, purpose, key.ed25519PublicKey, key.mldsaPublicKey)

/** Checks the header and returns the payload WITHOUT verifying the signature. */
fun peekPayload(compact: String, purpose: JwsPurpose): ByteArray {
    val (_, payloadSeg, _) = checkHeader(compact, purpose)
    return fromBase64Url(payloadSeg)
}

fun compactJwsHash(compact: String): String {
    val digest = MessageDigest.getInstance("SHA-256").digest(compact.toByteArray(Charsets.UTF_8))
    return toHexLower(digest)
}
