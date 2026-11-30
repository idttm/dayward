package dayward

import dayward.internal.*
import java.security.MessageDigest
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer

enum class JwsPurpose(val headerJson: String) {
    ENVELOPE("{\"alg\":\"EdDSA\",\"typ\":\"rdv-env+jws\"}"),
    MANDATE("{\"alg\":\"EdDSA\",\"typ\":\"rdv-mnd+jws\"}"),
    CONNECT_REQUEST("{\"alg\":\"EdDSA\",\"typ\":\"rdv-connect-req+jws\"}"),
    CONNECT_ACCEPT("{\"alg\":\"EdDSA\",\"typ\":\"rdv-connect-acc+jws\"}"),
    CONNECT_ACK("{\"alg\":\"EdDSA\",\"typ\":\"rdv-connect-ack+jws\"}");

    val headerBytes: ByteArray = headerJson.toByteArray(Charsets.UTF_8)
    val headerSegment: String = toBase64Url(headerBytes)

    companion object {
        fun fromWireName(name: String): JwsPurpose = when (name) {
            "envelope" -> ENVELOPE
            "mandate" -> MANDATE
            "connect_request" -> CONNECT_REQUEST
            "connect_accept" -> CONNECT_ACCEPT
            "connect_ack" -> CONNECT_ACK
            else -> throw DaywardError("invalid_header", "unknown purpose $name")
        }
        fun fromString(s: String): JwsPurpose? = values().find { it.headerJson == s }
    }
}

val PINNED_HEADERS: Map<JwsPurpose, String> = mapOf(
    JwsPurpose.ENVELOPE to "{\"alg\":\"EdDSA\",\"typ\":\"rdv-env+jws\"}",
    JwsPurpose.MANDATE to "{\"alg\":\"EdDSA\",\"typ\":\"rdv-mnd+jws\"}",
    JwsPurpose.CONNECT_REQUEST to "{\"alg\":\"EdDSA\",\"typ\":\"rdv-connect-req+jws\"}",
    JwsPurpose.CONNECT_ACCEPT to "{\"alg\":\"EdDSA\",\"typ\":\"rdv-connect-acc+jws\"}",
    JwsPurpose.CONNECT_ACK to "{\"alg\":\"EdDSA\",\"typ\":\"rdv-connect-ack+jws\"}"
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

fun signCompact(payload: ByteArray, purpose: JwsPurpose, privateKeyBytes: ByteArray): String {
    if (privateKeyBytes.size != 32) throw DaywardError("invalid_key_length")
    val headerSeg = purpose.headerSegment
    val payloadSeg = toBase64Url(payload)
    val signingInput = "$headerSeg.$payloadSeg".toByteArray(Charsets.US_ASCII)
    val privateParams = Ed25519PrivateKeyParameters(privateKeyBytes, 0)
    val signer = Ed25519Signer()
    signer.init(true, privateParams)
    signer.update(signingInput, 0, signingInput.size)
    val sig = signer.generateSignature()
    return "$headerSeg.$payloadSeg.${toBase64Url(sig)}"
}

fun verifyCompact(compact: String, purpose: JwsPurpose, publicKeyBytes: ByteArray): ByteArray {
    val (headerSeg, payloadSeg, sigSeg) = splitCompact(compact)
    val headerBytes = fromBase64Url(headerSeg)
    if (!bytesEqual(headerBytes, purpose.headerBytes)) throw DaywardError("invalid_header", "header mismatch for purpose ${purpose.name}")
    val sig = fromBase64Url(sigSeg)
    if (sig.size != 64) throw DaywardError("invalid_signature_length", "expected 64 bytes")
    val signingInput = "$headerSeg.$payloadSeg".toByteArray(Charsets.US_ASCII)
    if (publicKeyBytes.size != 32) throw DaywardError("invalid_key_length", "expected 32 bytes")
    val pubParams = try {
        Ed25519PublicKeyParameters(publicKeyBytes, 0)
    } catch (e: IllegalArgumentException) {
        // The bytes encode no curve point. A peer-chosen did:key can reach this.
        throw DaywardError("signature_verification_failed", "public key is not a curve point")
    }
    val verifier = Ed25519Signer()
    verifier.init(false, pubParams)
    verifier.update(signingInput, 0, signingInput.size)
    if (!verifier.verifySignature(sig)) throw DaywardError("signature_verification_failed", "Ed25519 verification failed")
    return fromBase64Url(payloadSeg)
}

/** Checks the header and returns the payload WITHOUT verifying the signature. */
fun peekPayload(compact: String, purpose: JwsPurpose): ByteArray {
    val (headerSeg, payloadSeg, _) = splitCompact(compact)
    val headerBytes = fromBase64Url(headerSeg)
    if (!bytesEqual(headerBytes, purpose.headerBytes)) throw DaywardError("invalid_header")
    return fromBase64Url(payloadSeg)
}

fun compactJwsHash(compact: String): String {
    val digest = MessageDigest.getInstance("SHA-256").digest(compact.toByteArray(Charsets.UTF_8))
    return toHexLower(digest)
}
