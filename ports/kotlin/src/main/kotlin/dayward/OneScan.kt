package dayward

import dayward.internal.*
import java.security.SecureRandom

/** Primitives only: the application owns durable claim, receipt, consent and expiry state. */
enum class OneScanKind { INVITE, DEPOSIT, CONFIRM, DECLINE, RECEIPT }

const val ONE_SCAN_QR_PREFIX = "rdv1p:"
const val ONE_SCAN_QR_MAX_CHARS = 8192

private fun b64Bytes(o: JsonObject, key: String, size: Int, reason: String, validate: (ByteArray) -> Unit = {}): JsonString {
    val bytes = fromBase64Std(requireString(o, key))
    if (bytes.size != size) throw DaywardError(reason, "$key must be $size bytes")
    validate(bytes)
    return JsonString(toBase64Std(bytes))
}

/** Validates one one-scan message (TRANSPORT.md §13.10.2–§13.10.3) and returns its canonical form. */
fun oneScanMessage(kind: OneScanKind, input: JsonValue): JsonObject {
    val o = asObject(input)
    val out = mutableMapOf<String, JsonValue>()
    val session = requireString(o, "session_id")
    checkedText(session, 256, true, "invalid_session_id")
    out["session_id"] = JsonString(session)
    val party = when(kind) { OneScanKind.INVITE -> "initiator"; OneScanKind.DEPOSIT -> "responder"; else -> null }
    if (party != null) {
        val name = requireString(o, "${party}_display_name")
        checkedDisplayName(name)
        out["${party}_display_name"] = JsonString(name)
        val did = requireString(o, "${party}_did")
        if (!isValidDidKey(did)) throw DaywardError("invalid_sender_did")
        out["${party}_did"] = JsonString(did)
        out["${party}_agreement_public_key"] = b64Bytes(o, "${party}_agreement_public_key", 32, "invalid_agreement_key") { checkOneScanKey(it) }
    }
    if (kind == OneScanKind.INVITE) {
        val cap = requireString(o, "capability")
        if (!cap.matches(Regex("[0-9a-f]{32}"))) throw DaywardError("invalid_capability_hex_string")
        out["capability"] = JsonString(cap)
        out["expires_at"] = JsonString(Instant.parse(requireString(o, "expires_at")).toISOString())
        // Wire 0.2: the only PQ material in the QR (§13.10.2). Absent in a 0.6 invite; see decodeOneScanQR.
        out["initiator_pq_signing_key_commitment"] = b64Bytes(o, "initiator_pq_signing_key_commitment", PQ_SIGNING_KEY_COMMITMENT_BYTES, "invalid_pq_signing_key_commitment")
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
        out["key_confirmation"] = b64Bytes(o, "key_confirmation", 32, "invalid_key_confirmation")
        if (kind == OneScanKind.DEPOSIT) {
            out["responder_kem_public_key"] = b64Bytes(o, "responder_kem_public_key", XWING_PUBLIC_KEY_BYTES, "invalid_kem_public_key") { checkXWingPublicKey(it) }
            out["responder_pq_signing_public_key"] = b64Bytes(o, "responder_pq_signing_public_key", MLDSA65_PUBLIC_KEY_BYTES, "invalid_pq_signing_key")
        }
        if (kind == OneScanKind.CONFIRM) {
            out["kem_ciphertext"] = b64Bytes(o, "kem_ciphertext", XWING_CIPHERTEXT_BYTES, "invalid_kem_ciphertext")
        }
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
    return toHexLower(sha256(concat(utf8("rdv-mbox-v1"), capability)))
}
fun encodeOneScanQR(invite: JsonValue): String {
    val text = ONE_SCAN_QR_PREFIX + toBase64Url(encodeOneScan(OneScanKind.INVITE, invite))
    if (text.length > ONE_SCAN_QR_MAX_CHARS) throw DaywardError("payload_too_large")
    return text
}
/**
 * Decodes a scanned QR (§13.10.2). The second member is the exact scanned bytes: hash these, never a
 * re-encoding. A 0.6 invite (no `initiator_pq_signing_key_commitment`) is `legacy_protocol`.
 */
fun decodeOneScanQR(text: String): Pair<JsonObject, ByteArray> {
    if (!text.startsWith(ONE_SCAN_QR_PREFIX)) throw DaywardError("invalid_scheme")
    if (text.length > ONE_SCAN_QR_MAX_CHARS) throw DaywardError("payload_too_large")
    val raw = fromBase64Url(text.substring(ONE_SCAN_QR_PREFIX.length))
    val parsed = asObject(parseJson(raw))
    if (!parsed.map.containsKey("initiator_pq_signing_key_commitment")) {
        throw DaywardError("legacy_protocol", "a Dayward 0.6 QR: the other device must update")
    }
    return Pair(oneScanMessage(OneScanKind.INVITE, parsed), raw)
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

/**
 * The wrapper of every one-scan relay body (§13.10.3): a composite-signed envelope sealed with the
 * X25519 bootstrap key, plus the sender's agreement and ML-DSA-65 keys in the clear (unsigned).
 */
class OneScanFirstContact(senderAgreementPublicKey: ByteArray, senderPqSigningPublicKey: ByteArray, val envelope: SignedEnvelope) {
    private val key = senderAgreementPublicKey.copyOf()
    private val pqKey = senderPqSigningPublicKey.copyOf()
    /**
     * UNAUTHENTICATED: it sits outside the JWS. Take the peer's agreement key from the signed
     * deposit (shower) or from the QR (scanner), never from here (SECURITY.md §15.4c).
     */
    val senderAgreementPublicKey: ByteArray get() = key.copyOf()
    /** UNAUTHENTICATED until checked against the QR commitment, the deposit, or the pinned key. */
    val senderPqSigningPublicKey: ByteArray get() = pqKey.copyOf()
    init {
        checkOneScanKey(key)
        if (pqKey.size != MLDSA65_PUBLIC_KEY_BYTES) throw DaywardError("invalid_pq_signing_key")
    }
    fun toCanonicalBytes(): ByteArray = canonicalBytes(jsonObjectOf(
        "envelope" to jsonObjectOf("jws" to envelope.jws),
        "sender_agreement_public_key" to toBase64Std(key),
        "sender_pq_signing_public_key" to toBase64Std(pqKey)))
    /** `deposit_binding_hash` = HEX(SHA256(UTF8(envelope.jws))), never over the wrapper (§15.4c). */
    fun depositBindingHash(): String = toHexLower(sha256(utf8(envelope.jws)))

    private fun claimedSenderDid(): String = SealedEnvelope.fromCanonicalBytes(peekPayload(envelope.jws, JwsPurpose.ENVELOPE)).senderDid

    /**
     * The SHOWER opens a deposit (§13.10.3 steps 1–4): verifies under the DID the envelope names and
     * this wrapper's ML-DSA-65 key, decrypts with the wrapper's agreement key, then requires the signed
     * deposit to repeat both keys and the DID. Returns the canonical deposit.
     */
    fun openDeposit(shower: PairIdentity, mailboxId: String): JsonObject {
        val senderDid = claimedSenderDid()
        val (sealed, plaintext) = openSignedBootstrapEnvelope(envelope, CompositeVerifyingKey.fromDid(senderDid, pqKey), shower.agreementPrivateKey, key, mailboxId, shower.did)
        val deposit = decodeOneScan(OneScanKind.DEPOSIT, plaintext)
        // TRANSPORT.md §13.10.3 step 4, in this order: the signed agreement key, the signer, the ML-DSA-65 key.
        if (!fromBase64Std(requireString(deposit, "responder_agreement_public_key")).contentEquals(key)) {
            throw DaywardError("sender_agreement_key_mismatch", "the deposit's agreement key differs from the wrapper's")
        }
        if (requireString(deposit, "responder_did") != sealed.senderDid) throw DaywardError("responder_did_mismatch", "responder_did is not the envelope's sender")
        if (!fromBase64Std(requireString(deposit, "responder_pq_signing_public_key")).contentEquals(pqKey)) {
            throw DaywardError("pinned_pq_signing_key_mismatch", "the deposit's ML-DSA-65 key differs from the wrapper's")
        }
        return deposit
    }

    /**
     * The SCANNER opens the first shower message: the wrapper's ML-DSA-65 key must hash to the QR's
     * commitment BEFORE anything is verified or pinned (`pq_signing_key_commitment_mismatch`); the
     * agreement key is the QR's. Returns the plaintext; pin [senderPqSigningPublicKey] afterwards.
     */
    fun openFromShower(scanner: PairIdentity, mailboxId: String, invite: JsonObject): ByteArray {
        val commitment = fromBase64Std(requireString(invite, "initiator_pq_signing_key_commitment"))
        if (!constantTimeEqual(sha256(pqKey), commitment)) throw DaywardError("pq_signing_key_commitment_mismatch", "the shower's ML-DSA-65 key is not the QR's")
        return openPinned(scanner, mailboxId, requireString(invite, "initiator_did"), fromBase64Std(requireString(invite, "initiator_agreement_public_key")), pqKey)
    }

    /**
     * Any later message from a peer whose ML-DSA-65 key is already pinned (`pinned_pq_signing_key_mismatch`).
     * The wrapper's unsigned agreement key is cross-checked against the QR's or the pinned key BEFORE
     * the signature is verified, never ignored (`sender_agreement_key_mismatch`, TRANSPORT.md §13.10.3);
     * the envelope is then opened with [senderAgreementPublicKey], not the wrapper's copy.
     */
    fun openPinned(recipient: PairIdentity, mailboxId: String, senderDid: String, senderAgreementPublicKey: ByteArray, pinnedPqSigningPublicKey: ByteArray): ByteArray {
        if (!pqKey.contentEquals(pinnedPqSigningPublicKey)) throw DaywardError("pinned_pq_signing_key_mismatch", "a different ML-DSA-65 key is a different peer")
        if (!key.contentEquals(senderAgreementPublicKey)) throw DaywardError("sender_agreement_key_mismatch", "the wrapper's agreement key is not the expected one")
        val (_, plaintext) = openSignedBootstrapEnvelope(envelope, CompositeVerifyingKey.fromDid(senderDid, pinnedPqSigningPublicKey), recipient.agreementPrivateKey, senderAgreementPublicKey, mailboxId, recipient.did)
        return plaintext
    }

    companion object {
        fun decode(bytes: ByteArray): OneScanFirstContact {
            val o = asObject(parseJson(bytes))
            val envelope = asObject(o.map["envelope"] ?: throw DaywardError("malformed_payload", "missing envelope"))
            return OneScanFirstContact(
                fromBase64Std(requireString(o, "sender_agreement_public_key")),
                fromBase64Std(requireString(o, "sender_pq_signing_public_key")),
                SignedEnvelope(requireString(envelope, "jws")))
        }
        fun seal(plaintext: ByteArray, sender: PairIdentity, recipientAgreementPublicKey: ByteArray, recipientDid: String, mailboxId: String): OneScanFirstContact =
            OneScanFirstContact(sender.agreementPublicKey, sender.pqSigningPublicKey,
                sealSignedBootstrapEnvelope(plaintext, sender, recipientAgreementPublicKey, recipientDid, mailboxId))
    }
}

/** What either side holds once the QR is shown or scanned. */
class OneScanSession(val invite: JsonObject, val qrBytes: ByteArray) {
    val qrText: String get() = ONE_SCAN_QR_PREFIX + toBase64Url(qrBytes)
    val qrPayloadHash: String get() = toHexLower(sha256(qrBytes))
    val sessionId: String get() = requireString(invite, "session_id")
    val mailboxId: String get() = oneScanMailbox(fromHex(requireString(invite, "capability")))
    val initiatorDid: String get() = requireString(invite, "initiator_did")
    val initiatorAgreementPublicKey: ByteArray get() = fromBase64Std(requireString(invite, "initiator_agreement_public_key"))
}

/** A deposit the shower opened and verified, ready to be locked and confirmed. */
class OneScanOpenedDeposit(val deposit: JsonObject, val depositHash: String) {
    val responder: PairPublicIdentity get() = PairPublicIdentity(
        requireString(deposit, "responder_did"),
        fromBase64Std(requireString(deposit, "responder_agreement_public_key")),
        fromBase64Std(requireString(deposit, "responder_pq_signing_public_key")))
    val responderKemPublicKey: ByteArray get() = fromBase64Std(requireString(deposit, "responder_kem_public_key"))
}

/**
 * One-scan pairing entry points (TRANSPORT.md §13.10, PROTOCOL.md §8.9). The shower is the
 * initiator, the scanner the responder; the scanner advertises the X-Wing key in the deposit and
 * the shower encapsulates in the confirm. Locking, the lock receipt, the CheckCode, declines, expiry
 * and the human confirmations stay with the application (SECURITY.md §15.4a–d).
 */
object OneScanFlow {
    /** The shower mints the invite; its QR carries the commitment to the shower's ML-DSA-65 key. */
    fun makeInvite(shower: PairIdentity, displayName: String, sessionId: String, expiresAt: Instant, random: SecureRandom = SecureRandom()): OneScanSession {
        val capability = ByteArray(16).also { random.nextBytes(it) }
        val invite = oneScanMessage(OneScanKind.INVITE, jsonObjectOf(
            "capability" to toHexLower(capability),
            "expires_at" to expiresAt.toISOString(),
            "initiator_agreement_public_key" to toBase64Std(shower.agreementPublicKey),
            "initiator_did" to shower.did,
            "initiator_display_name" to truncatedDisplayName(displayName),
            "initiator_pq_signing_key_commitment" to toBase64Std(shower.pqSigningKeyCommitment),
            "session_id" to sessionId))
        return OneScanSession(invite, canonicalBytes(invite))
    }

    fun scan(qrText: String): OneScanSession {
        val (invite, raw) = decodeOneScanQR(qrText)
        return OneScanSession(invite, raw)
    }

    private fun slots(session: OneScanSession, responderDid: String, responderAgreementKey: ByteArray) =
        RoleSlots(session.initiatorDid, session.initiatorAgreementPublicKey, responderDid, responderAgreementKey)

    /** The scanner's deposit (relay body), with its `.oneScanDeposit` tag and its X-Wing key. */
    fun makeDeposit(session: OneScanSession, scanner: PairIdentity, displayName: String): OneScanFirstContact {
        val tag = confirmationTag(ConfirmationLeg.ONE_SCAN_DEPOSIT, session.sessionId, session.qrPayloadHash,
            slots(session, scanner.did, scanner.agreementPublicKey), scanner.agreementPrivateKey, session.initiatorAgreementPublicKey)
        val deposit = encodeOneScan(OneScanKind.DEPOSIT, jsonObjectOf(
            "key_confirmation" to toBase64Std(tag),
            "qr_payload_hash" to session.qrPayloadHash,
            "responder_agreement_public_key" to toBase64Std(scanner.agreementPublicKey),
            "responder_did" to scanner.did,
            "responder_display_name" to truncatedDisplayName(displayName),
            "responder_kem_public_key" to toBase64Std(scanner.kemPublicKey),
            "responder_pq_signing_public_key" to toBase64Std(scanner.pqSigningPublicKey),
            "session_id" to session.sessionId))
        return OneScanFirstContact.seal(deposit, scanner, session.initiatorAgreementPublicKey, session.initiatorDid, session.mailboxId)
    }

    /** The shower opens and checks a deposit: wrapper keys, session, QR hash, `.oneScanDeposit` tag. */
    fun openDeposit(session: OneScanSession, shower: PairIdentity, body: ByteArray): OneScanOpenedDeposit {
        val wrapper = OneScanFirstContact.decode(body)
        val deposit = wrapper.openDeposit(shower, session.mailboxId)
        if (requireString(deposit, "session_id") != session.sessionId) throw DaywardError("session_mismatch", "a deposit for another invite")
        if (requireString(deposit, "qr_payload_hash") != session.qrPayloadHash) throw DaywardError("qr_payload_hash_mismatch", "a deposit for another QR")
        val opened = OneScanOpenedDeposit(deposit, wrapper.depositBindingHash())
        val responder = opened.responder
        verifyConfirmationTag(fromBase64Std(requireString(deposit, "key_confirmation")), ConfirmationLeg.ONE_SCAN_DEPOSIT, session.sessionId, session.qrPayloadHash,
            slots(session, responder.did, responder.agreementPublicKey), shower.agreementPrivateKey, responder.agreementPublicKey)
        return opened
    }

    private fun parties(session: OneScanSession, showerPqKey: ByteArray, responder: PairPublicIdentity, kemPublicKey: ByteArray) = PairSecretParties(
        session.initiatorDid, session.initiatorAgreementPublicKey, showerPqKey,
        responder.did, responder.agreementPublicKey, responder.pqSigningPublicKey, kemPublicKey)

    /** The shower confirms a locked deposit: encapsulates, derives the PairSecret, tags `.oneScanClaim`. */
    fun makeConfirm(session: OneScanSession, shower: PairIdentity, opened: OneScanOpenedDeposit): Pair<OneScanFirstContact, EstablishedPair> {
        val responder = opened.responder
        val p = parties(session, shower.pqSigningPublicKey, responder, opened.responderKemPublicKey)
        val (ciphertext, pairSecret) = p.encapsulate(shower)
        val tag = confirmationTag(ConfirmationLeg.ONE_SCAN_CLAIM, session.sessionId, opened.depositHash,
            slots(session, responder.did, responder.agreementPublicKey), pairSecret)
        val confirm = encodeOneScan(OneScanKind.CONFIRM, jsonObjectOf(
            "deposit_hash" to opened.depositHash,
            "kem_ciphertext" to toBase64Std(ciphertext),
            "key_confirmation" to toBase64Std(tag),
            "session_id" to session.sessionId))
        val body = OneScanFirstContact.seal(confirm, shower, responder.agreementPublicKey, responder.did, session.mailboxId)
        return Pair(body, EstablishedPair(PairRole.INITIATOR, responder, pairSecret, p.pairId))
    }

    /**
     * The scanner opens the confirm for the deposit it sent: QR commitment before anything else,
     * then the signature, the deposit hash, decapsulation and the `.oneScanClaim` tag.
     */
    fun openConfirm(session: OneScanSession, scanner: PairIdentity, sentDepositHash: String, body: ByteArray): EstablishedPair {
        val wrapper = OneScanFirstContact.decode(body)
        val confirm = decodeOneScan(OneScanKind.CONFIRM, wrapper.openFromShower(scanner, session.mailboxId, session.invite))
        if (requireString(confirm, "session_id") != session.sessionId) throw DaywardError("session_mismatch", "a confirm for another invite")
        if (requireString(confirm, "deposit_hash") != sentDepositHash) throw DaywardError("deposit_hash_mismatch", "a confirm for another deposit")
        val showerPq = wrapper.senderPqSigningPublicKey
        val p = parties(session, showerPq, scanner.publicIdentity, scanner.kemPublicKey)
        val pairSecret = p.decapsulate(scanner, fromBase64Std(requireString(confirm, "kem_ciphertext")))
        verifyConfirmationTag(fromBase64Std(requireString(confirm, "key_confirmation")), ConfirmationLeg.ONE_SCAN_CLAIM, session.sessionId, sentDepositHash,
            slots(session, scanner.did, scanner.agreementPublicKey), pairSecret)
        val peer = PairPublicIdentity(session.initiatorDid, session.initiatorAgreementPublicKey, showerPq)
        return EstablishedPair(PairRole.RESPONDER, peer, pairSecret, p.pairId)
    }
}
