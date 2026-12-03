package dayward

import java.security.SecureRandom
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters

/**
 * One device's identity for one pair (PROTOCOL.md §3.1, §3.6): an Ed25519 signing key (the DID),
 * an X25519 agreement key, an ML-DSA-65 signing key and an X-Wing KEM key. Every private part is
 * persisted as its 32-byte seed; keep them in the platform's secure storage.
 */
class PairIdentity(
    signingPrivateKey: ByteArray,
    agreementPrivateKey: ByteArray,
    pqSigningSeed: ByteArray,
    kemSeed: ByteArray
) {
    private val signing = signingPrivateKey.copyOf()
    private val agreement = agreementPrivateKey.copyOf()
    private val mldsaSeed = pqSigningSeed.copyOf()
    private val xwingSeed = kemSeed.copyOf()

    val compositeKey = CompositeSigningKey(signing, mldsaSeed)
    val did: String = compositeKey.did
    val agreementPublicKey: ByteArray
    val pqSigningPublicKey: ByteArray get() = compositeKey.mldsaPublicKey
    val kemPublicKey: ByteArray by lazy { XWing.publicKeyFromSeed(xwingSeed) }
    val pqSigningKeyCommitment: ByteArray get() = pqSigningKeyCommitment(compositeKey.mldsaPublicKey)

    init {
        if (agreement.size != 32) throw DaywardError("invalid_key_length", "X25519 private key is 32 bytes")
        if (xwingSeed.size != PQ_SEED_BYTES) throw DaywardError("invalid_pq_seed", "X-Wing seed is 32 bytes")
        agreementPublicKey = X25519PrivateKeyParameters(agreement, 0).generatePublicKey().encoded
    }

    val signingPrivateKey: ByteArray get() = signing.copyOf()
    val agreementPrivateKey: ByteArray get() = agreement.copyOf()
    val pqSigningSeed: ByteArray get() = mldsaSeed.copyOf()
    val kemSeed: ByteArray get() = xwingSeed.copyOf()

    /** What a peer pins for this identity. */
    val publicIdentity: PairPublicIdentity get() = PairPublicIdentity(did, agreementPublicKey, pqSigningPublicKey)

    /** X-Wing decapsulation with this identity's KEM key (the responder's step, §8.9). */
    fun decapsulate(ciphertext: ByteArray): ByteArray = XWing.decapsulate(xwingSeed, ciphertext)

    companion object {
        fun generate(random: SecureRandom = SecureRandom()): PairIdentity {
            fun seed() = ByteArray(32).also { random.nextBytes(it) }
            return PairIdentity(seed(), seed(), seed(), seed())
        }
    }
}

/** A peer as a pair row stores it: its DID, its agreement key and its PINNED ML-DSA-65 key. */
class PairPublicIdentity(val did: String, agreementPublicKey: ByteArray, pqSigningPublicKey: ByteArray) {
    private val agreement = agreementPublicKey.copyOf()
    private val mldsa = pqSigningPublicKey.copyOf()
    val agreementPublicKey: ByteArray get() = agreement.copyOf()
    val pqSigningPublicKey: ByteArray get() = mldsa.copyOf()
    val verifyingKey: CompositeVerifyingKey get() = CompositeVerifyingKey.fromDid(did, mldsa)

    init {
        decodeDidKey(did)
        if (agreement.size != 32 || !isCanonicalX25519(agreement)) throw DaywardError("invalid_agreement_key")
        if (mldsa.size != MLDSA65_PUBLIC_KEY_BYTES) throw DaywardError("invalid_pq_signing_key")
    }
}
