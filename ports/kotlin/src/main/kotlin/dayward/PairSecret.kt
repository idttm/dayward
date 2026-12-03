package dayward

import dayward.internal.*
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters

/** The wire-0.2 salt every PairSecret-based derivation uses (§7.2, §8.5.2, §8.9, TRANSPORT §13.11). */
const val PAIR_SECRET_SALT = "dayward-v2"
const val PAIR_SECRET_INFO_LABEL = "dayward/pair-secret/v2"
const val PAIR_SECRET_TRANSCRIPT_LABEL = "dayward/pair-secret-transcript/v2"
const val PAIR_SECRET_CONNECT_TRANSCRIPT_LABEL = "dayward/pair-secret-transcript/connect/v2"

internal fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int = 32): ByteArray {
    val hkdf = HKDFBytesGenerator(SHA256Digest())
    hkdf.init(HKDFParameters(ikm, salt, info))
    val out = ByteArray(length)
    hkdf.generateBytes(out, 0, length)
    return out
}

internal fun isAllZero(bytes: ByteArray): Boolean {
    var acc = 0
    for (b in bytes) acc = acc or (b.toInt() and 0xFF)
    return acc == 0
}

/**
 * Static-static X25519 (§7.2). A refused key and an all-zero output are one failure,
 * `degenerate_agreement_key` (§8.5.2).
 */
fun x25519SharedSecret(myPrivateKey: ByteArray, peerPublicKey: ByteArray): ByteArray {
    if (myPrivateKey.size != 32 || peerPublicKey.size != 32) throw DaywardError("degenerate_agreement_key", "X25519 keys are 32 bytes")
    val shared = ByteArray(32)
    try {
        X25519PrivateKeyParameters(myPrivateKey, 0).generateSecret(X25519PublicKeyParameters(peerPublicKey, 0), shared, 0)
    } catch (e: Exception) {
        // BouncyCastle refuses an all-zero result itself; the check below covers other backends.
        throw DaywardError("degenerate_agreement_key", "X25519 key agreement failed")
    }
    if (isAllZero(shared)) throw DaywardError("degenerate_agreement_key", "all-zero X25519 output")
    return shared
}

/**
 * The 32-byte hybrid secret of an active pair (§8.9). It is never on the wire; [rawRepresentation]
 * is the persistence boundary. 32 zero bytes are refused (`degenerate_pair_secret`).
 */
class PairSecret(rawRepresentation: ByteArray) {
    private val raw = rawRepresentation.copyOf()
    init {
        if (raw.size != 32) throw DaywardError("invalid_pair_secret_length", "a PairSecret is 32 bytes")
        if (isAllZero(raw)) throw DaywardError("degenerate_pair_secret", "an all-zero PairSecret")
    }
    val rawRepresentation: ByteArray get() = raw.copyOf()

    override fun toString(): String = "PairSecret(<redacted>)"

    companion object {
        /** HKDF-SHA256(IKM = Z ‖ ss, salt "dayward-v2", info = LP32([label, pairId, SHA256(transcript)])). */
        fun derive(z: ByteArray, ss: ByteArray, pairId: String, transcript: ByteArray): PairSecret {
            if (z.size != 32) throw DaywardError("degenerate_agreement_key", "Z is 32 bytes")
            if (isAllZero(z)) throw DaywardError("degenerate_agreement_key", "all-zero Z")
            if (ss.size != 32) throw DaywardError("decapsulation_failed", "the X-Wing shared secret is 32 bytes")
            return PairSecret(hkdfSha256(concat(z, ss), utf8(PAIR_SECRET_SALT), info(pairId, transcript)))
        }

        fun info(pairId: String, transcript: ByteArray): ByteArray =
            lp32(listOf(utf8(PAIR_SECRET_INFO_LABEL), utf8(pairId), sha256(transcript)))
    }
}

/** The four carrier values the three-leg connect binds into its transcript (§8.9, §8.10). */
class ConnectCarrierBinding(
    acceptCarrierCapability: ByteArray,
    acceptCarrierHash: ByteArray,
    ackCarrierCapability: ByteArray,
    ackCarrierHash: ByteArray
) {
    val acceptCarrierCapability = acceptCarrierCapability.copyOf()
    val acceptCarrierHash = acceptCarrierHash.copyOf()
    val ackCarrierCapability = ackCarrierCapability.copyOf()
    val ackCarrierHash = ackCarrierHash.copyOf()
    init {
        if (this.acceptCarrierCapability.size != 16 || this.ackCarrierCapability.size != 16) throw DaywardError("invalid_pq_carrier_capability")
        if (this.acceptCarrierHash.size != 32 || this.ackCarrierHash.size != 32) throw DaywardError("invalid_pq_carrier_hash")
    }
}

/**
 * Both parties of a pairing in ROLE order (§8.5.4): the initiator sent leg 1 (or showed the QR),
 * the responder sent leg 2 (or scanned). The responder's X-Wing key is the one encapsulated to.
 */
class PairSecretParties(
    val initiatorDid: String,
    initiatorAgreementPublicKey: ByteArray,
    initiatorPqSigningPublicKey: ByteArray,
    val responderDid: String,
    responderAgreementPublicKey: ByteArray,
    responderPqSigningPublicKey: ByteArray,
    responderKemPublicKey: ByteArray
) {
    val initiatorAgreementPublicKey = initiatorAgreementPublicKey.copyOf()
    val initiatorPqSigningPublicKey = initiatorPqSigningPublicKey.copyOf()
    val responderAgreementPublicKey = responderAgreementPublicKey.copyOf()
    val responderPqSigningPublicKey = responderPqSigningPublicKey.copyOf()
    val responderKemPublicKey = responderKemPublicKey.copyOf()

    init {
        decodeDidKey(initiatorDid)
        decodeDidKey(responderDid)
        for (k in listOf(this.initiatorAgreementPublicKey, this.responderAgreementPublicKey)) {
            if (k.size != 32 || !isCanonicalX25519(k)) throw DaywardError("invalid_agreement_key")
        }
        for (k in listOf(this.initiatorPqSigningPublicKey, this.responderPqSigningPublicKey)) {
            if (k.size != MLDSA65_PUBLIC_KEY_BYTES) throw DaywardError("invalid_pq_signing_key")
        }
        if (this.responderKemPublicKey.size != XWING_PUBLIC_KEY_BYTES) throw DaywardError("invalid_kem_public_key")
    }

    val initiatorPqSigningKeyCommitment: ByteArray get() = sha256(initiatorPqSigningPublicKey)

    val pairId: String get() = derivePairId(initiatorDid, responderDid)

    /** The ten-field one-scan transcript, or the fourteen-field connect one when [connectCarriers] is given. */
    fun transcript(kemCiphertext: ByteArray, connectCarriers: ConnectCarrierBinding? = null): ByteArray {
        if (kemCiphertext.size != XWING_CIPHERTEXT_BYTES) throw DaywardError("invalid_kem_ciphertext")
        val label = if (connectCarriers == null) PAIR_SECRET_TRANSCRIPT_LABEL else PAIR_SECRET_CONNECT_TRANSCRIPT_LABEL
        val fields = mutableListOf(
            utf8(label),
            utf8(initiatorDid), initiatorAgreementPublicKey, initiatorPqSigningPublicKey, initiatorPqSigningKeyCommitment,
            utf8(responderDid), responderAgreementPublicKey, responderPqSigningPublicKey,
            responderKemPublicKey, kemCiphertext
        )
        if (connectCarriers != null) {
            fields += listOf(
                connectCarriers.acceptCarrierCapability, connectCarriers.acceptCarrierHash,
                connectCarriers.ackCarrierCapability, connectCarriers.ackCarrierHash
            )
        }
        return lp32(fields)
    }

    /** The INITIATOR's step: encapsulate to the responder's X-Wing key and derive the secret. */
    fun encapsulate(initiator: PairIdentity, connectCarriers: ConnectCarrierBindingProvider? = null): Pair<ByteArray, PairSecret> {
        if (initiator.did != initiatorDid) throw DaywardError("peer_mismatch", "not the initiator of these parties")
        val enc = XWing.encapsulate(responderKemPublicKey)
        val z = x25519SharedSecret(initiator.agreementPrivateKey, responderAgreementPublicKey)
        val carriers = connectCarriers?.binding(enc.ciphertext)
        return Pair(enc.ciphertext, PairSecret.derive(z, enc.sharedSecret, pairId, transcript(enc.ciphertext, carriers)))
    }

    /** The RESPONDER's step: decapsulate [kemCiphertext] and derive the secret. */
    fun decapsulate(responder: PairIdentity, kemCiphertext: ByteArray, connectCarriers: ConnectCarrierBinding? = null): PairSecret {
        if (responder.did != responderDid) throw DaywardError("peer_mismatch", "not the responder of these parties")
        if (kemCiphertext.size != XWING_CIPHERTEXT_BYTES) throw DaywardError("invalid_kem_ciphertext")
        val ss = responder.decapsulate(kemCiphertext)
        val z = x25519SharedSecret(responder.agreementPrivateKey, initiatorAgreementPublicKey)
        return PairSecret.derive(z, ss, pairId, transcript(kemCiphertext, connectCarriers))
    }
}

/**
 * The connect flow knows the ack carrier's capability and hash only after the ciphertext is in the
 * carrier, so the binding is produced from the ciphertext.
 */
fun interface ConnectCarrierBindingProvider {
    fun binding(kemCiphertext: ByteArray): ConnectCarrierBinding
}
