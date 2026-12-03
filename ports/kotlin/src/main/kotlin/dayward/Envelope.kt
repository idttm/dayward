package dayward

import dayward.internal.*
import java.security.SecureRandom

/** The bootstrap key's salt (§7.2): one-scan first contact only, before a PairSecret exists. */
const val ENVELOPE_HKDF_SALT = "rendezvous-v1"
const val ENVELOPE_V2_INFO_LABEL = "dayward/envelope/v2"
const val NONCE_LENGTH = 12
const val TAG_LENGTH = 16

fun envelopeAad(senderDid: String, recipientDid: String): ByteArray {
    return lp32(listOf(utf8(senderDid), utf8(recipientDid)))
}

/** The message key of an active pair (§7.2, wire 0.2): HKDF(PairSecret, "dayward-v2", LP32(["dayward/envelope/v2", pairId])). */
fun deriveEnvelopeKey(pairSecret: PairSecret, pairId: String): ByteArray =
    hkdfSha256(pairSecret.rawRepresentation, utf8(PAIR_SECRET_SALT), lp32(listOf(utf8(ENVELOPE_V2_INFO_LABEL), utf8(pairId))))

/**
 * The classical bootstrap key (§7.2): X25519 then HKDF(Z, "rendezvous-v1", pairId). Used ONLY for the
 * one-scan first-contact messages. Every key-agreement failure, a degenerate peer key included, is
 * one opaque `aead_authentication_failed`.
 */
fun deriveBootstrapEnvelopeKey(privateKey: ByteArray, peerPublicKey: ByteArray, pairId: String): ByteArray {
    val shared = try { x25519SharedSecret(privateKey, peerPublicKey) } catch (e: DaywardError) {
        throw DaywardError("aead_authentication_failed", e.message)
    }
    return hkdfSha256(shared, utf8(ENVELOPE_HKDF_SALT), utf8(pairId))
}

private fun aead(encrypt: Boolean, key: ByteArray, nonce: ByteArray, aad: ByteArray, input: ByteArray): ByteArray {
    val cipher = org.bouncycastle.crypto.modes.ChaCha20Poly1305()
    cipher.init(encrypt, org.bouncycastle.crypto.params.AEADParameters(org.bouncycastle.crypto.params.KeyParameter(key), 128, nonce, aad))
    val out = ByteArray(cipher.getOutputSize(input.size))
    var len = cipher.processBytes(input, 0, input.size, out, 0)
    len += cipher.doFinal(out, len)
    return out.copyOf(len)
}

/** ChaCha20-Poly1305 under [key]; `sealed` = nonce ‖ ciphertext ‖ tag (§7.4). */
fun sealWithKey(plaintext: ByteArray, key: ByteArray, senderDid: String, recipientDid: String, pairId: String): SealedEnvelope {
    val nonce = ByteArray(NONCE_LENGTH)
    SecureRandom().nextBytes(nonce)
    val ct = try { aead(true, key, nonce, envelopeAad(senderDid, recipientDid), plaintext) } catch (e: Exception) {
        throw DaywardError("aead_authentication_failed", e.message)
    }
    return SealedEnvelope(concat(nonce, ct), senderDid, recipientDid, pairId)
}

/** The pair-id and recipient checks (§7.5, §7.6), run before any key is derived. */
private fun openPrechecks(envelope: SealedEnvelope, pairId: String, expectedRecipientDid: String?) {
    if (envelope.pairId != pairId) throw DaywardError("pair_id_mismatch", "pairId mismatch")
    if (expectedRecipientDid != null && envelope.recipientDid != expectedRecipientDid) throw DaywardError("recipient_mismatch", "recipient mismatch")
}

/** The prechecks, then the AEAD under [key]. */
fun openWithKey(envelope: SealedEnvelope, key: ByteArray, pairId: String, expectedRecipientDid: String? = null): ByteArray {
    openPrechecks(envelope, pairId, expectedRecipientDid)
    if (envelope.sealed.size < NONCE_LENGTH + TAG_LENGTH) throw DaywardError("aead_authentication_failed", "sealed too short")
    val nonce = envelope.sealed.copyOfRange(0, NONCE_LENGTH)
    val ctAndTag = envelope.sealed.copyOfRange(NONCE_LENGTH, envelope.sealed.size)
    return try { aead(false, key, nonce, envelopeAad(envelope.senderDid, envelope.recipientDid), ctAndTag) } catch (e: Exception) {
        throw DaywardError("aead_authentication_failed", e.message)
    }
}

/** Seals for an active pair (PairSecret key). */
fun sealEnvelope(plaintext: ByteArray, pairSecret: PairSecret, senderDid: String, recipientDid: String, pairId: String): SealedEnvelope =
    sealWithKey(plaintext, deriveEnvelopeKey(pairSecret, pairId), senderDid, recipientDid, pairId)

/** Opens for an active pair (PairSecret key). */
fun openEnvelope(envelope: SealedEnvelope, pairSecret: PairSecret, pairId: String, expectedRecipientDid: String? = null): ByteArray {
    openPrechecks(envelope, pairId, expectedRecipientDid)
    return openWithKey(envelope, deriveEnvelopeKey(pairSecret, pairId), pairId, expectedRecipientDid)
}

/** Seals a one-scan first-contact message with the X25519 bootstrap key. */
fun sealBootstrapEnvelope(plaintext: ByteArray, senderAgreementPrivateKey: ByteArray, recipientAgreementPublicKey: ByteArray, senderDid: String, recipientDid: String, pairId: String): SealedEnvelope =
    sealWithKey(plaintext, deriveBootstrapEnvelopeKey(senderAgreementPrivateKey, recipientAgreementPublicKey, pairId), senderDid, recipientDid, pairId)

/** Opens a one-scan first-contact message with the X25519 bootstrap key. */
fun openBootstrapEnvelope(envelope: SealedEnvelope, recipientAgreementPrivateKey: ByteArray, senderAgreementPublicKey: ByteArray, pairId: String, expectedRecipientDid: String? = null): ByteArray {
    openPrechecks(envelope, pairId, expectedRecipientDid)
    return openWithKey(envelope, deriveBootstrapEnvelopeKey(recipientAgreementPrivateKey, senderAgreementPublicKey, pairId), pairId, expectedRecipientDid)
}

/** Seals and composite-signs an envelope for an active pair. */
fun sealSignedEnvelope(plaintext: ByteArray, sender: PairIdentity, pairSecret: PairSecret, recipientDid: String, pairId: String): SignedEnvelope {
    val sealed = sealEnvelope(plaintext, pairSecret, sender.did, recipientDid, pairId)
    return SignedEnvelope(signCompact(sealed.toCanonicalBytes(), JwsPurpose.ENVELOPE, sender.compositeKey))
}

/** Seals with the bootstrap key and composite-signs: the one-scan first-contact form. */
fun sealSignedBootstrapEnvelope(plaintext: ByteArray, sender: PairIdentity, recipientAgreementPublicKey: ByteArray, recipientDid: String, pairId: String): SignedEnvelope {
    val sealed = sealBootstrapEnvelope(plaintext, sender.agreementPrivateKey, recipientAgreementPublicKey, sender.did, recipientDid, pairId)
    return SignedEnvelope(signCompact(sealed.toCanonicalBytes(), JwsPurpose.ENVELOPE, sender.compositeKey))
}

/** Verifies the composite signature against the peer's DID key and PINNED ML-DSA-65 key; checks the sender binding. */
fun verifySignedEnvelope(signed: SignedEnvelope, peer: CompositeVerifyingKey): SealedEnvelope {
    val payload = verifyCompact(signed.jws, JwsPurpose.ENVELOPE, peer)
    val envelope = SealedEnvelope.fromCanonicalBytes(payload)
    if (peer.did != envelope.senderDid) throw DaywardError("sender_binding_mismatch", "verifying key not sender_did")
    return envelope
}

/** Opens an active pair's signed envelope: signature (§7.5 steps 1–4), then the PairSecret AEAD. */
fun openSignedEnvelope(signed: SignedEnvelope, peer: CompositeVerifyingKey, pairSecret: PairSecret, pairId: String, expectedRecipientDid: String? = null): Pair<SealedEnvelope, ByteArray> {
    val envelope = verifySignedEnvelope(signed, peer)
    return Pair(envelope, openEnvelope(envelope, pairSecret, pairId, expectedRecipientDid))
}

/** Opens a signed one-scan first-contact envelope with the bootstrap key. */
fun openSignedBootstrapEnvelope(signed: SignedEnvelope, peer: CompositeVerifyingKey, recipientAgreementPrivateKey: ByteArray, senderAgreementPublicKey: ByteArray, pairId: String, expectedRecipientDid: String? = null): Pair<SealedEnvelope, ByteArray> {
    val envelope = verifySignedEnvelope(signed, peer)
    return Pair(envelope, openBootstrapEnvelope(envelope, recipientAgreementPrivateKey, senderAgreementPublicKey, pairId, expectedRecipientDid))
}

// Helper for conformance: decode envelope from canonical json string without sealing
fun decodeSealedEnvelopeJson(s: String): SealedEnvelope = SealedEnvelope.fromWire(parseJson(s))
