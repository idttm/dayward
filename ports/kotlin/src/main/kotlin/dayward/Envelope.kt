package dayward

import dayward.internal.*
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.digests.SHA256Digest
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec
import java.security.SecureRandom

const val ENVELOPE_HKDF_SALT = "rendezvous-v1"
const val NONCE_LENGTH = 12
const val TAG_LENGTH = 16

fun envelopeAad(senderDid: String, recipientDid: String): ByteArray {
    return lp32(listOf(utf8(senderDid), utf8(recipientDid)))
}

fun deriveEnvelopeKey(privateKey: ByteArray, peerPublicKey: ByteArray, pairId: String): ByteArray {
    if (privateKey.size != 32 || peerPublicKey.size != 32) throw DaywardError("aead_authentication_failed", "bad key length")
    // Every key-agreement failure, including a degenerate peer key, is reported as one opaque
    // aead_authentication_failed.
    try {
        val priv = X25519PrivateKeyParameters(privateKey, 0)
        val pub = X25519PublicKeyParameters(peerPublicKey, 0)
        val shared = ByteArray(32)
        priv.generateSecret(pub, shared, 0)
        if (shared.all { it == 0.toByte() }) throw DaywardError("aead_authentication_failed", "degenerate shared secret")
        // HKDF-SHA256 with salt = "rendezvous-v1", info = pairId UTF8, L=32
        val hkdf = HKDFBytesGenerator(SHA256Digest())
        val params = HKDFParameters(shared, ENVELOPE_HKDF_SALT.toByteArray(Charsets.UTF_8), pairId.toByteArray(Charsets.UTF_8))
        hkdf.init(params)
        val out = ByteArray(32)
        hkdf.generateBytes(out, 0, 32)
        return out
    } catch (e: DaywardError) { throw e }
    catch (e: Exception) {
        throw DaywardError("aead_authentication_failed", e.message)
    }
}

// ChaCha20-Poly1305 from the JDK provider, with BouncyCastle as the fallback.
fun sealEnvelope(plaintext: ByteArray, senderAgreementPrivateKey: ByteArray, recipientAgreementPublicKey: ByteArray, senderDid: String, recipientDid: String, pairId: String): SealedEnvelope {
    val key = deriveEnvelopeKey(senderAgreementPrivateKey, recipientAgreementPublicKey, pairId)
    val nonce = ByteArray(NONCE_LENGTH)
    SecureRandom().nextBytes(nonce)
    val aad = envelopeAad(senderDid, recipientDid)
    return try {
        val cipher = Cipher.getInstance("ChaCha20-Poly1305")
        val keySpec = SecretKeySpec(key, "ChaCha20")
        val paramSpec = javax.crypto.spec.IvParameterSpec(nonce)
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, paramSpec)
        cipher.updateAAD(aad)
        val ctAndTag = cipher.doFinal(plaintext)
        // the 16-byte tag is appended to the ciphertext
        val sealed = concat(nonce, ctAndTag)
        SealedEnvelope(sealed, senderDid, recipientDid, pairId)
    } catch (e: Exception) {
        // fallback to BouncyCastle lightweight API
        try {
            val aead = org.bouncycastle.crypto.modes.ChaCha20Poly1305()
            val keyParam = org.bouncycastle.crypto.params.KeyParameter(key)
            val params = org.bouncycastle.crypto.params.AEADParameters(keyParam, 128, nonce, aad)
            aead.init(true, params)
            val out = ByteArray(aead.getOutputSize(plaintext.size))
            var len = aead.processBytes(plaintext, 0, plaintext.size, out, 0)
            len += aead.doFinal(out, len)
            // out contains ciphertext + tag
            val sealed = concat(nonce, out.copyOf(len))
            SealedEnvelope(sealed, senderDid, recipientDid, pairId)
        } catch (e2: Exception) {
            throw DaywardError("aead_authentication_failed", e2.message)
        }
    }
}

fun openEnvelope(envelope: SealedEnvelope, recipientAgreementPrivateKey: ByteArray, senderAgreementPublicKey: ByteArray, pairId: String, expectedRecipientDid: String? = null): ByteArray {
    if (envelope.pairId != pairId) throw DaywardError("pair_id_mismatch", "pairId mismatch")
    if (expectedRecipientDid != null && envelope.recipientDid != expectedRecipientDid) throw DaywardError("recipient_mismatch", "recipient mismatch")
    if (envelope.sealed.size < NONCE_LENGTH + TAG_LENGTH) throw DaywardError("aead_authentication_failed", "sealed too short")
    val key = deriveEnvelopeKey(recipientAgreementPrivateKey, senderAgreementPublicKey, pairId)
    val nonce = envelope.sealed.copyOfRange(0, NONCE_LENGTH)
    val ctAndTag = envelope.sealed.copyOfRange(NONCE_LENGTH, envelope.sealed.size)
    val aad = envelopeAad(envelope.senderDid, envelope.recipientDid)
    try {
        val cipher = Cipher.getInstance("ChaCha20-Poly1305")
        val keySpec = SecretKeySpec(key, "ChaCha20")
        cipher.init(Cipher.DECRYPT_MODE, keySpec, javax.crypto.spec.IvParameterSpec(nonce))
        cipher.updateAAD(aad)
        return cipher.doFinal(ctAndTag)
    } catch (e: Exception) {
        // try BouncyCastle
        try {
            val aead = org.bouncycastle.crypto.modes.ChaCha20Poly1305()
            val keyParam = org.bouncycastle.crypto.params.KeyParameter(key)
            val params = org.bouncycastle.crypto.params.AEADParameters(keyParam, 128, nonce, aad)
            aead.init(false, params)
            val out = ByteArray(aead.getOutputSize(ctAndTag.size))
            var len = aead.processBytes(ctAndTag, 0, ctAndTag.size, out, 0)
            len += aead.doFinal(out, len)
            return out.copyOf(len)
        } catch (e2: Exception) {
            throw DaywardError("aead_authentication_failed", e2.message)
        }
    }
}

fun sealSignedEnvelope(plaintext: ByteArray, signingPrivateKey: ByteArray, senderAgreementPrivateKey: ByteArray, recipientAgreementPublicKey: ByteArray, senderDid: String, recipientDid: String, pairId: String): SignedEnvelope {
    val sealed = sealEnvelope(plaintext, senderAgreementPrivateKey, recipientAgreementPublicKey, senderDid, recipientDid, pairId)
    val payload = sealed.toCanonicalBytes()
    val jws = signCompact(payload, JwsPurpose.ENVELOPE, signingPrivateKey)
    return SignedEnvelope(jws)
}

fun openSignedEnvelope(signed: SignedEnvelope, peerSigningPublicKey: ByteArray, recipientAgreementPrivateKey: ByteArray, senderAgreementPublicKey: ByteArray, pairId: String, expectedRecipientDid: String? = null): Pair<SealedEnvelope, ByteArray> {
    val payload = verifyCompact(signed.jws, JwsPurpose.ENVELOPE, peerSigningPublicKey)
    val envelope = SealedEnvelope.fromCanonicalBytes(payload)
    if (encodeDidKey(peerSigningPublicKey) != envelope.senderDid) throw DaywardError("sender_binding_mismatch", "verifying key not sender_did")
    val plaintext = openEnvelope(envelope, recipientAgreementPrivateKey, senderAgreementPublicKey, pairId, expectedRecipientDid)
    return Pair(envelope, plaintext)
}

// Helper for conformance: decode envelope from canonical json string without sealing
fun decodeSealedEnvelopeJson(s: String): SealedEnvelope = SealedEnvelope.fromWire(parseJson(s))
