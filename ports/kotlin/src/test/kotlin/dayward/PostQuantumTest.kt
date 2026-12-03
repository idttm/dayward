package dayward

import dayward.internal.*
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

internal fun expectCode(code: String, block: () -> Unit) {
    val e = assertFailsWith<DaywardError> { block() }
    assertEquals(code, e.code, e.message)
}

internal fun identity(n: Int) = PairIdentity(ByteArray(32) { n.toByte() }, ByteArray(32) { (n + 1).toByte() }, ByteArray(32) { (n + 2).toByte() }, ByteArray(32) { (n + 3).toByte() })

class PostQuantumTest {
    private val alice = identity(0x10)
    private val mallory = identity(0x50)

    @Test
    fun compositeSignatureVerifiesUnderBothHalves() {
        val jws = signCompact(utf8("{\"x\":1}"), JwsPurpose.ENVELOPE, alice.compositeKey)
        assertContentEquals(utf8("{\"x\":1}"), verifyCompact(jws, JwsPurpose.ENVELOPE, alice.compositeKey.verifyingKey))
        assertEquals(COMPOSITE_SIGNATURE_BYTES, fromBase64Url(jws.substringAfterLast('.')).size)
    }

    @Test
    fun compositeRequiresBothHalves() {
        val jws = signCompact(utf8("{}"), JwsPurpose.ENVELOPE, alice.compositeKey)
        val (h, p, sigSeg) = splitCompact(jws)
        val sig = fromBase64Url(sigSeg)
        fun with(s: ByteArray) = "$h.$p.${toBase64Url(s)}"
        // Tamper each half alone: either one failing refuses the token.
        val mlTampered = sig.copyOf().also { it[10] = (it[10].toInt() xor 1).toByte() }
        val edTampered = sig.copyOf().also { it[MLDSA65_SIGNATURE_BYTES + 5] = (it[MLDSA65_SIGNATURE_BYTES + 5].toInt() xor 1).toByte() }
        expectCode("signature_verification_failed") { verifyCompact(with(mlTampered), JwsPurpose.ENVELOPE, alice.compositeKey.verifyingKey) }
        expectCode("signature_verification_failed") { verifyCompact(with(edTampered), JwsPurpose.ENVELOPE, alice.compositeKey.verifyingKey) }
        // Stripping either half is a length error, never a fallback.
        expectCode("invalid_signature_length") { verifyCompact(with(sig.copyOfRange(0, MLDSA65_SIGNATURE_BYTES)), JwsPurpose.ENVELOPE, alice.compositeKey.verifyingKey) }
        expectCode("invalid_signature_length") { verifyCompact(with(sig.copyOfRange(MLDSA65_SIGNATURE_BYTES, sig.size)), JwsPurpose.ENVELOPE, alice.compositeKey.verifyingKey) }
        // The right Ed25519 key with another ML-DSA-65 key (and the reverse) is refused.
        expectCode("signature_verification_failed") { verifyCompact(jws, JwsPurpose.ENVELOPE, alice.compositeKey.ed25519PublicKey, mallory.pqSigningPublicKey) }
        expectCode("signature_verification_failed") { verifyCompact(jws, JwsPurpose.ENVELOPE, mallory.compositeKey.ed25519PublicKey, alice.pqSigningPublicKey) }
        // Lifting the ML-DSA half under another Ed25519 key fails: M' binds both public keys.
        val other = CompositeSigningKey(mallory.signingPrivateKey, alice.pqSigningSeed)
        val lifted = toBase64Url(concat(sig.copyOfRange(0, MLDSA65_SIGNATURE_BYTES), fromBase64Url(signCompact(utf8("{}"), JwsPurpose.ENVELOPE, other).substringAfterLast('.')).copyOfRange(MLDSA65_SIGNATURE_BYTES, COMPOSITE_SIGNATURE_BYTES)))
        expectCode("signature_verification_failed") { verifyCompact("$h.$p.$lifted", JwsPurpose.ENVELOPE, other.verifyingKey) }
    }

    @Test
    fun mlDsaHalfUsesTheContext() {
        val input = utf8("signing-input")
        val m = compositeMessage(alice.compositeKey.ed25519PublicKey, alice.pqSigningPublicKey, input)
        val noContext = MlDsa65.sign(MlDsa65.privateKeyFromSeed(alice.pqSigningSeed), m, ByteArray(0))
        assertFalse(MlDsa65.verify(alice.pqSigningPublicKey, m, noContext, utf8(COMPOSITE_LABEL)))
        assertTrue(MlDsa65.verify(alice.pqSigningPublicKey, m, noContext, ByteArray(0)))
    }

    @Test
    fun legacyEdDsaHeadersAreRefused() {
        for (legacy in LEGACY_HEADERS) {
            val token = toBase64Url(utf8(legacy)) + "." + toBase64Url(utf8("{}")) + "." + toBase64Url(ByteArray(64))
            for (purpose in JwsPurpose.values()) expectCode("legacy_protocol") { verifyCompact(token, purpose, alice.compositeKey.ed25519PublicKey, alice.pqSigningPublicKey) }
        }
        // A classical signature under a composite header, and the reverse, are refused.
        val classical = signCompact(utf8("{}"), JwsPurpose.CONNECT_REQUEST, alice.signingPrivateKey)
        val relabelled = JwsPurpose.ENVELOPE.headerSegment + classical.substring(classical.indexOf('.'))
        expectCode("invalid_signature_length") { verifyCompact(relabelled, JwsPurpose.ENVELOPE, alice.compositeKey.verifyingKey) }
        expectCode("algorithm_not_allowed_for_purpose") { signCompact(utf8("{}"), JwsPurpose.MANDATE, alice.signingPrivateKey) }
        expectCode("algorithm_not_allowed_for_purpose") { signCompact(utf8("{}"), JwsPurpose.CONNECT_ACK, alice.compositeKey) }
    }

    @Test
    fun pairSecretKnownAnswer() {
        // PROTOCOL.md §8.9: Z = RFC 7748 §6.1, ss = 0x20..0x3f, transcript = "dayward-test-transcript".
        val z = fromHex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
        val secret = PairSecret.derive(z, ByteArray(32) { (0x20 + it).toByte() }, "0123456789abcdef".repeat(4), utf8("dayward-test-transcript"))
        assertEquals("fd86a87dfdd41ea56e23380d9d6e65520a9902b77e38cb51a49067cb0864cfee", toHexLower(secret.rawRepresentation))
        expectCode("degenerate_agreement_key") { PairSecret.derive(ByteArray(32), ByteArray(32) { 1 }, "p", ByteArray(0)) }
        expectCode("decapsulation_failed") { PairSecret.derive(z, ByteArray(31), "p", ByteArray(0)) }
        expectCode("degenerate_pair_secret") { PairSecret(ByteArray(32)) }
        expectCode("invalid_pair_secret_length") { PairSecret(ByteArray(31) { 1 }) }
    }

    @Test
    fun encapsulateAndDecapsulateAgree() {
        val bob = identity(0x20)
        val parties = PairSecretParties(alice.did, alice.agreementPublicKey, alice.pqSigningPublicKey, bob.did, bob.agreementPublicKey, bob.pqSigningPublicKey, bob.kemPublicKey)
        val (ct, aliceSecret) = parties.encapsulate(alice)
        val bobSecret = parties.decapsulate(bob, ct)
        assertContentEquals(aliceSecret.rawRepresentation, bobSecret.rawRepresentation)
        // A carrier binding gives a different secret for the same ciphertext (connect transcript).
        val binding = ConnectCarrierBinding(ByteArray(16) { 1 }, ByteArray(32) { 2 }, ByteArray(16) { 3 }, ByteArray(32) { 4 })
        assertFalse(parties.decapsulate(bob, ct, binding).rawRepresentation.contentEquals(bobSecret.rawRepresentation))
        // A garbled ciphertext decapsulates (implicit rejection) to a different secret.
        val garbled = ct.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
        assertFalse(parties.decapsulate(bob, garbled).rawRepresentation.contentEquals(bobSecret.rawRepresentation))
        // Only the roles' own identities can run each step.
        expectCode("peer_mismatch") { parties.encapsulate(bob) }
        expectCode("peer_mismatch") { parties.decapsulate(alice, ct) }
        expectCode("invalid_kem_ciphertext") { parties.decapsulate(bob, ct.copyOf(1119)) }
    }

    @Test
    fun lowOrderXWingCiphertextIsDecapsulationFailed() {
        // BouncyCastle's X25519 refuses an all-zero result; X-Wing reports it as decapsulation_failed.
        val ct = ByteArray(XWING_CIPHERTEXT_BYTES) { 0x42 }.also { for (i in 1088 until 1120) it[i] = 0 }
        expectCode("decapsulation_failed") { XWing.decapsulate(ByteArray(32) { 7 }, ct) }
    }

    @Test
    fun everyLowOrderXWingCiphertextPartIsRefusedExplicitly() {
        // PROTOCOL.md §8.9: the seven low-order u-coordinates, each also with the top bit set.
        val bob = identity(0x20)
        val ct = XWing.encapsulate(bob.kemPublicKey).ciphertext
        val points = listOf(
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        )
        for (point in points) for (high in listOf(0, 0x80)) {
            val bad = ct.copyOf()
            fromHex(point).copyInto(bad, XWING_CIPHERTEXT_BYTES - 32)
            bad[XWING_CIPHERTEXT_BYTES - 1] = (bad[XWING_CIPHERTEXT_BYTES - 1].toInt() or high).toByte()
            assertTrue(xwingCiphertextHasLowOrderX25519Part(bad), point)
            expectCode("decapsulation_failed") { bob.decapsulate(bad) }
        }
        assertFalse(xwingCiphertextHasLowOrderX25519Part(ct))
    }

    @Test
    fun xwingPublicKeyModulusCheckIsExplicit() {
        // PROTOCOL.md §3.6: every 12-bit coefficient of the first 1152 bytes is below q = 3329.
        val good = identity(0x20).kemPublicKey
        checkXWingPublicKey(good)
        fun withFirstCoefficients(d0: Int, d1: Int) = good.copyOf().also {
            it[0] = (d0 and 0xff).toByte()
            it[1] = ((d0 shr 8) or ((d1 and 0x0f) shl 4)).toByte()
            it[2] = (d1 shr 4).toByte()
        }
        checkXWingPublicKey(withFirstCoefficients(3328, 0))
        checkXWingPublicKey(withFirstCoefficients(0, 3328))
        for ((d0, d1) in listOf(3329 to 0, 0 to 3329, 4095 to 0, 0 to 4095)) {
            expectCode("invalid_kem_public_key") { checkXWingPublicKey(withFirstCoefficients(d0, d1)) }
            expectCode("invalid_kem_public_key") { XWing.encapsulate(withFirstCoefficients(d0, d1)) }
        }
        // The last coefficient of t is checked; rho and the X25519 key after byte 1152 are not.
        expectCode("invalid_kem_public_key") { checkXWingPublicKey(good.copyOf().also { it[1151] = 0xff.toByte(); it[1150] = (it[1150].toInt() or 0xf0).toByte() }) }
        checkXWingPublicKey(good.copyOf().also { for (i in 1152 until XWING_PUBLIC_KEY_BYTES) it[i] = 0xff.toByte() })
    }

    @Test
    fun keyConfirmationKeySourcesAreNotInterchangeable() {
        val slots = RoleSlots(alice.did, alice.agreementPublicKey, mallory.did, mallory.agreementPublicKey)
        val hash = "ab".repeat(32)
        val secret = PairSecret(ByteArray(32) { 9 })
        expectCode("leg_requires_pair_secret") { confirmationTag(ConfirmationLeg.ACK, "s", hash, slots, alice.agreementPrivateKey, mallory.agreementPublicKey) }
        expectCode("leg_requires_agreement_keys") { confirmationTag(ConfirmationLeg.ACCEPT, "s", hash, slots, secret) }
        // The role-slot rule: the same secret over a peer's DID in the responder slot does not verify.
        val tag = confirmationTag(ConfirmationLeg.ACK, "s", hash, slots, secret)
        val swapped = RoleSlots(alice.did, alice.agreementPublicKey, alice.did, mallory.agreementPublicKey)
        expectCode("tag_mismatch") { verifyConfirmationTag(tag, ConfirmationLeg.ACK, "s", hash, swapped, secret) }
        assertNotEquals(toHexLower(confirmationKey(secret, "s")), toHexLower(deriveEnvelopeKey(secret, "s")))
    }

    @Test
    fun envelopeRoundTripsUnderThePairSecret() {
        val bob = identity(0x20)
        val secret = PairSecret(ByteArray(32) { 5 })
        val pairId = derivePairId(alice.did, bob.did)
        val signed = sealSignedEnvelope(utf8("hi"), alice, secret, bob.did, pairId)
        val (_, pt) = openSignedEnvelope(signed, alice.publicIdentity.verifyingKey, secret, pairId, bob.did)
        assertContentEquals(utf8("hi"), pt)
        expectCode("aead_authentication_failed") { openSignedEnvelope(signed, alice.publicIdentity.verifyingKey, PairSecret(ByteArray(32) { 6 }), pairId, bob.did) }
        // A different pinned ML-DSA-65 key is a different peer.
        expectCode("signature_verification_failed") { openSignedEnvelope(signed, CompositeVerifyingKey(alice.compositeKey.ed25519PublicKey, mallory.pqSigningPublicKey), secret, pairId, bob.did) }
    }
}
