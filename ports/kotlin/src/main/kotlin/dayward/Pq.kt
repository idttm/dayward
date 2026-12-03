package dayward

import dayward.internal.*
import java.security.MessageDigest
import java.security.SecureRandom
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters
import org.bouncycastle.crypto.params.ParametersWithContext
import org.bouncycastle.crypto.params.ParametersWithRandom
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.crypto.signers.MLDSASigner
import org.bouncycastle.pqc.crypto.xwing.XWingKEMExtractor
import org.bouncycastle.pqc.crypto.xwing.XWingKEMGenerator
import org.bouncycastle.pqc.crypto.xwing.XWingKeyGenerationParameters
import org.bouncycastle.pqc.crypto.xwing.XWingKeyPairGenerator
import org.bouncycastle.pqc.crypto.xwing.XWingPrivateKeyParameters
import org.bouncycastle.pqc.crypto.xwing.XWingPublicKeyParameters
import org.bouncycastle.util.test.FixedSecureRandom

/** PROTOCOL.md §3.6: the post-quantum key sizes. */
const val MLDSA65_PUBLIC_KEY_BYTES = 1952
const val MLDSA65_SIGNATURE_BYTES = 3309
const val XWING_PUBLIC_KEY_BYTES = 1216
const val XWING_CIPHERTEXT_BYTES = 1120
const val PQ_SEED_BYTES = 32
const val PQ_SIGNING_KEY_COMMITMENT_BYTES = 32

/** PROTOCOL.md §5.1: the composite's domain label, which is also the ML-DSA-65 context string. */
const val COMPOSITE_LABEL = "dayward-composite-v1"
const val COMPOSITE_ALGORITHM = "DW-MLDSA65-Ed25519-v1"
const val COMPOSITE_SIGNATURE_BYTES = MLDSA65_SIGNATURE_BYTES + 64

internal fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

/** ML-DSA-65 (FIPS 204), pure mode, through BouncyCastle. Signing is hedged. */
object MlDsa65 {
    /** KeyGen_internal from the 32-byte seed ξ; the result's [MLDSAPrivateKeyParameters.getPublicKey] is pk. */
    fun privateKeyFromSeed(seed: ByteArray): MLDSAPrivateKeyParameters {
        if (seed.size != PQ_SEED_BYTES) throw DaywardError("invalid_pq_seed", "ML-DSA-65 seed is 32 bytes")
        return MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_65, seed)
    }

    fun publicKeyFromSeed(seed: ByteArray): ByteArray = privateKeyFromSeed(seed).publicKey

    fun sign(privateKey: MLDSAPrivateKeyParameters, message: ByteArray, context: ByteArray, random: SecureRandom = SecureRandom()): ByteArray {
        val signer = MLDSASigner()
        signer.init(true, ParametersWithContext(ParametersWithRandom(privateKey, random), context))
        signer.update(message, 0, message.size)
        return signer.generateSignature()
    }

    fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray, context: ByteArray): Boolean {
        if (publicKey.size != MLDSA65_PUBLIC_KEY_BYTES || signature.size != MLDSA65_SIGNATURE_BYTES) return false
        return try {
            val signer = MLDSASigner()
            signer.init(false, ParametersWithContext(MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, publicKey), context))
            signer.update(message, 0, message.size)
            signer.verifySignature(signature)
        } catch (e: Exception) {
            false
        }
    }
}

/** The X-Wing shared secret and the ciphertext that carries it to the key holder. */
class XWingEncapsulation(val ciphertext: ByteArray, val sharedSecret: ByteArray)

/**
 * X-Wing (X25519 + ML-KEM-768, draft-connolly-cfrg-xwing-kem-09) through BouncyCastle's own
 * implementation. Key generation feeds the 32-byte seed to BouncyCastle's generator as its only
 * randomness, so the key pair is the draft's deterministic KeyGen(seed).
 */
object XWing {
    private fun keyPair(seed: ByteArray): Pair<XWingPrivateKeyParameters, XWingPublicKeyParameters> {
        if (seed.size != PQ_SEED_BYTES) throw DaywardError("invalid_pq_seed", "X-Wing seed is 32 bytes")
        val generator = XWingKeyPairGenerator()
        val fixed = FixedSecureRandom(seed.copyOf())
        generator.init(XWingKeyGenerationParameters(fixed))
        val pair = generator.generateKeyPair()
        if (!fixed.isExhausted) throw IllegalStateException("X-Wing key generation did not consume exactly the seed")
        return Pair(pair.private as XWingPrivateKeyParameters, pair.public as XWingPublicKeyParameters)
    }

    fun publicKeyFromSeed(seed: ByteArray): ByteArray = keyPair(seed).second.encoded

    /** Encapsulates to [publicKey] (1216 bytes). Randomized. */
    fun encapsulate(publicKey: ByteArray, random: SecureRandom = SecureRandom()): XWingEncapsulation {
        if (publicKey.size != XWING_PUBLIC_KEY_BYTES) throw DaywardError("invalid_kem_public_key", "X-Wing public key is 1216 bytes")
        val result = try {
            XWingKEMGenerator(random).generateEncapsulated(XWingPublicKeyParameters(publicKey))
        } catch (e: Exception) {
            throw DaywardError("encapsulation_failed", e.message)
        }
        return XWingEncapsulation(result.encapsulation, result.secret)
    }

    /**
     * Decapsulates [ciphertext] (1120 bytes) with the key from [seed]. ML-KEM's implicit rejection
     * returns a pseudorandom secret for a garbled ciphertext; BouncyCastle's X25519 refuses a
     * low-order ciphertext point, which is reported as `decapsulation_failed`.
     */
    fun decapsulate(seed: ByteArray, ciphertext: ByteArray): ByteArray {
        if (ciphertext.size != XWING_CIPHERTEXT_BYTES) throw DaywardError("invalid_kem_ciphertext", "X-Wing ciphertext is 1120 bytes")
        val (privateKey, _) = keyPair(seed)
        return try {
            XWingKEMExtractor(privateKey).extractSecret(ciphertext)
        } catch (e: Exception) {
            throw DaywardError("decapsulation_failed", e.message)
        }
    }
}

/** SHA-256 of an ML-DSA-65 public key: the commitment leg 1 and the one-scan QR carry (§3.6). */
fun pqSigningKeyCommitment(mldsaPublicKey: ByteArray): ByteArray {
    if (mldsaPublicKey.size != MLDSA65_PUBLIC_KEY_BYTES) throw DaywardError("invalid_pq_signing_key", "ML-DSA-65 public key is 1952 bytes")
    return sha256(mldsaPublicKey)
}

/** M' of PROTOCOL.md §5.1: LP32([label, Ed25519 pk, ML-DSA-65 pk, signingInput]). */
fun compositeMessage(ed25519PublicKey: ByteArray, mldsaPublicKey: ByteArray, signingInput: ByteArray): ByteArray =
    lp32(listOf(utf8(COMPOSITE_LABEL), ed25519PublicKey, mldsaPublicKey, signingInput))

/** The two public halves a composite signature is verified against: the DID's key and the PINNED ML-DSA-65 key. */
class CompositeVerifyingKey(ed25519PublicKey: ByteArray, mldsaPublicKey: ByteArray) {
    private val ed = ed25519PublicKey.copyOf()
    private val ml = mldsaPublicKey.copyOf()
    val ed25519PublicKey: ByteArray get() = ed.copyOf()
    val mldsaPublicKey: ByteArray get() = ml.copyOf()
    val did: String get() = encodeDidKey(ed)

    init {
        if (ed.size != 32) throw DaywardError("invalid_key_length", "Ed25519 public key is 32 bytes")
        if (ml.size != MLDSA65_PUBLIC_KEY_BYTES) throw DaywardError("invalid_pq_signing_key", "ML-DSA-65 public key is 1952 bytes")
    }

    /** Both halves must verify over the same M' (§5.1). Any length other than 3373 is refused first. */
    fun verify(signingInput: ByteArray, signature: ByteArray) {
        if (signature.size != COMPOSITE_SIGNATURE_BYTES) throw DaywardError("invalid_signature_length", "composite signature is 3373 bytes")
        val message = compositeMessage(ed, ml, signingInput)
        val mlSig = signature.copyOfRange(0, MLDSA65_SIGNATURE_BYTES)
        val edSig = signature.copyOfRange(MLDSA65_SIGNATURE_BYTES, COMPOSITE_SIGNATURE_BYTES)
        // Both halves are always evaluated; the verdict is their conjunction.
        val mlOk = MlDsa65.verify(ml, message, mlSig, utf8(COMPOSITE_LABEL))
        val edOk = ed25519Verify(ed, message, edSig)
        if (!(mlOk and edOk)) throw DaywardError("signature_verification_failed", "composite verification failed")
    }

    companion object {
        fun fromDid(did: String, mldsaPublicKey: ByteArray): CompositeVerifyingKey = CompositeVerifyingKey(decodeDidKey(did), mldsaPublicKey)
    }
}

internal fun ed25519Verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
    if (publicKey.size != 32 || signature.size != 64) return false
    val params = try { Ed25519PublicKeyParameters(publicKey, 0) } catch (e: IllegalArgumentException) { return false }
    val verifier = Ed25519Signer()
    verifier.init(false, params)
    verifier.update(message, 0, message.size)
    return verifier.verifySignature(signature)
}

/** An Ed25519 key and an ML-DSA-65 key that sign together (§5.1). */
class CompositeSigningKey(ed25519PrivateKey: ByteArray, mldsaSeed: ByteArray) {
    private val edPrivate = ed25519PrivateKey.copyOf()
    private val mlPrivate = MlDsa65.privateKeyFromSeed(mldsaSeed)
    val ed25519PrivateKey: ByteArray get() = edPrivate.copyOf()
    val ed25519PublicKey: ByteArray
    val mldsaPublicKey: ByteArray = mlPrivate.publicKey

    init {
        if (edPrivate.size != 32) throw DaywardError("invalid_key_length", "Ed25519 private key is 32 bytes")
        ed25519PublicKey = Ed25519PrivateKeyParameters(edPrivate, 0).generatePublicKey().encoded
    }

    val did: String get() = encodeDidKey(ed25519PublicKey)
    val verifyingKey: CompositeVerifyingKey get() = CompositeVerifyingKey(ed25519PublicKey, mldsaPublicKey)

    /** ML-DSA-65(M', ctx) ‖ Ed25519(M'), 3373 bytes. */
    fun sign(signingInput: ByteArray): ByteArray {
        val message = compositeMessage(ed25519PublicKey, mldsaPublicKey, signingInput)
        val mlSig = MlDsa65.sign(mlPrivate, message, utf8(COMPOSITE_LABEL))
        val signer = Ed25519Signer()
        signer.init(true, Ed25519PrivateKeyParameters(edPrivate, 0))
        signer.update(message, 0, message.size)
        return concat(mlSig, signer.generateSignature())
    }
}
