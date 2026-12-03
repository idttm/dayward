package dayward.conformance

import dayward.*
import dayward.internal.*

// helpers
private fun b64url(s: String): ByteArray = fromBase64Url(s)
private fun b64urlStr(b: ByteArray): String = toBase64Url(b)

private fun check(condition: Boolean, msg: String) { if (!condition) throw DaywardError("conformance_mismatch", msg) }
private fun equal(actual: Any?, expected: Any?, what: String) {
    if (actual != expected) throw DaywardError("conformance_mismatch", "$what: got $actual, vector says $expected")
}

private fun repeatValue(caseObj: JsonObject, literalKey: String, repeatKey: String): String {
    val lit = caseObj.map[literalKey]
    if (lit is JsonString) return lit.value
    val rep = caseObj.map[repeatKey] as? JsonObject ?: throw DaywardError("malformed_payload", "missing $repeatKey")
    val prefix = (rep.map["prefix"] as? JsonString)?.value ?: ""
    val unit = (rep.map["unit"] as? JsonString)?.value ?: ""
    val count = (rep.map["count"] as? JsonNumber)?.bd?.toInt() ?: 0
    return prefix + unit.repeat(count)
}

// did_key
fun didKeyHandler(caseObj: JsonObject, set: VectorSet): Outcome = score(caseObj) {
    val did = (caseObj.map["did"] as? JsonString)?.value ?: throw DaywardError("malformed_payload", "missing did")
    val expected = (caseObj.map["expected"] as? JsonString)?.value ?: "accept"
    if (expected == "accept") {
        val pubB64 = (caseObj.map["public_key_b64"] as? JsonString)?.value ?: throw DaywardError("malformed_payload")
        val pub = b64url(pubB64)
        equal(encodeDidKey(pub), did, "encodeDidKey")
        equal(b64urlStr(decodeDidKey(did)), pubB64, "decodeDidKey")
    } else {
        decodeDidKey(did)
    }
}

// pair_id
fun pairIdHandler(caseObj: JsonObject, set: VectorSet): Outcome = score(caseObj) {
    val didA = (caseObj.map["did_a"] as? JsonString)?.value ?: throw DaywardError("malformed_payload")
    val didB = (caseObj.map["did_b"] as? JsonString)?.value ?: throw DaywardError("malformed_payload")
    val expected = (caseObj.map["expected"] as? JsonString)?.value ?: "accept"
    if (expected == "accept") {
        val pre = pairIdPreimage(didA, didB).toString(Charsets.UTF_8)
        equal(pre, (caseObj.map["preimage_utf8"] as? JsonString)?.value, "preimage")
        equal(derivePairId(didA, didB), (caseObj.map["pair_id_hex"] as? JsonString)?.value, "pair_id")
    } else {
        derivePairId(didA, didB)
    }
}

// jws
fun jwsHandler(caseObj: JsonObject, set: VectorSet): Outcome = score(caseObj) {
    val purposeStr = (caseObj.map["purpose"] as? JsonString)?.value ?: throw DaywardError("malformed_payload")
    val purpose = JwsPurpose.fromWireName(purposeStr)
    // check pinned header bytes vs vector's protected_header_utf8
    val headerUtf8 = (caseObj.map["protected_header_utf8"] as? JsonString)?.value ?: ""
    equal(purpose.headerJson, headerUtf8, "pinned header")
    val pub = b64url((caseObj.map["public_key_b64"] as? JsonString)?.value ?: "")
    val pq = (caseObj.map["pq_public_key_b64"] as? JsonString)?.value?.let { b64url(it) }
    val compact = (caseObj.map["compact_jws"] as? JsonString)?.value ?: ""
    val expected = (caseObj.map["expected"] as? JsonString)?.value ?: "accept"
    val payload = verifyCompact(compact, purpose, pub, pq)
    if (expected == "accept") {
        equal(purpose.alg, (caseObj.map["alg"] as? JsonString)?.value, "alg")
        val payloadB64 = (caseObj.map["payload_b64"] as? JsonString)?.value
        if (payloadB64 != null) equal(b64urlStr(payload), payloadB64, "payload")
    }
}

// wire_encoding
fun wireEncodingHandler(caseObj: JsonObject, set: VectorSet): Outcome {
    val type = (caseObj.map["type"] as? JsonString)?.value ?: return fail("no type")
    val decoder: (String) -> String = when (type) {
        "message_header" -> { input ->
            val v = parseJson(input)
            val hdr = MessageHeader.fromWire(v)
            canonicalize(hdr.toWire())
        }
        "protocol_message" -> { input ->
            val v = parseJson(input)
            val msg = ProtocolMessage.fromWire(v)
            // validate that re-encoding matches canonical_json_utf8 for accept cases
            canonicalize(msg.toWire())
        }
        "sealed_envelope" -> { input ->
            val v = parseJson(input)
            val env = SealedEnvelope.fromWire(v)
            canonicalize(env.toWire())
        }
        "connect_request" -> { input ->
            val v = parseJson(input)
            val obj = asObject(v)
            val req = ConnectRequest.fromWire(obj)
            canonicalize(req.toWire())
        }
        "connect_accept" -> { input ->
            val v = parseJson(input)
            val obj = asObject(v)
            val acc = ConnectAccept.fromWire(obj)
            canonicalize(acc.toWire())
        }
        else -> return fail("no decoder for wire type $type")
    }
    return score(caseObj) {
        val input = (caseObj.map["input_json_utf8"] as? JsonString)?.value ?: throw DaywardError("malformed_payload", "missing input")
        val actual = decoder(input)
        val expected = (caseObj.map["expected"] as? JsonString)?.value ?: "accept"
        if (expected == "reject") return@score
        val wanted = (caseObj.map["canonical_json_utf8"] as? JsonString)?.value ?: ""
        equal(actual, wanted, "canonical bytes")
    }
}

// envelope
fun envelopeHandler(caseObj: JsonObject, set: VectorSet): Outcome = score(caseObj) {
    val envelopeJson = requireString(caseObj, "sealed_envelope_json_utf8")
    val pairId = (caseObj.map["pair_id"] as? JsonString)?.value ?: ""
    // The vector may carry an explicit null, which the parser keeps as JsonNull.
    val expectedRecipientOrNull: String? = (caseObj.map["expected_recipient_did"] as? JsonString)?.value
    val envelope = SealedEnvelope.fromWire(parseJson(envelopeJson))
    val keySource = requireString(caseObj, "key_source")
    val key: () -> ByteArray
    val plaintext = when (keySource) {
        "pair_secret" -> {
            val secret = PairSecret(b64url(requireString(caseObj, "pair_secret_b64")))
            key = { deriveEnvelopeKey(secret, pairId) }
            openEnvelope(envelope, secret, pairId, expectedRecipientOrNull)
        }
        "bootstrap_x25519" -> {
            val recipientPriv = b64url(requireString(caseObj, "recipient_agreement_private_key_b64"))
            val senderPub = b64url(requireString(caseObj, "sender_agreement_public_key_b64"))
            key = { deriveBootstrapEnvelopeKey(recipientPriv, senderPub, pairId) }
            openBootstrapEnvelope(envelope, recipientPriv, senderPub, pairId, expectedRecipientOrNull)
        }
        else -> throw DaywardError("conformance_mismatch", "unknown key_source $keySource")
    }
    if (requireString(caseObj, "expected") == "accept") {
        equal(b64urlStr(plaintext), requireString(caseObj, "plaintext_b64"), "plaintext")
        equal(b64urlStr(envelopeAad(envelope.senderDid, envelope.recipientDid)), requireString(caseObj, "aad_b64"), "AAD")
        equal(b64urlStr(key()), requireString(caseObj, "derived_key_b64"), "derived key")
    }
}

// key_confirmation
/** The key source a key-confirmation case names: `pair_secret_b64`, or the two X25519 keys. */
fun kcKeySource(c: JsonObject, peerKeyField: String = "peer_agreement_public_key_b64"): ConfirmationKeySource =
    if (c.map.containsKey("pair_secret_b64")) ConfirmationKeySource.Secret(PairSecret(fromBase64Url(requireString(c, "pair_secret_b64"))))
    else ConfirmationKeySource.Agreement(fromBase64Url(requireString(c, "my_agreement_private_key_b64")), fromBase64Url(requireString(c, peerKeyField)))

fun keyConfirmationHandler(caseObj: JsonObject, set: VectorSet): Outcome = score(caseObj) {
    val leg = ConfirmationLeg.fromString(requireString(caseObj, "leg"))
    equal(leg.label, (caseObj.map["label_utf8"] as? JsonString)?.value, "label")
    val sessionId = requireString(caseObj, "session_id")
    val bindingHash = requireString(caseObj, "binding_hash")
    val tag = b64url(requireString(caseObj, "tag_b64"))
    val source = kcKeySource(caseObj)
    // Built lazily: some reject cases put an invalid value in a slot, so the failure happens inside verify.
    fun slots() = RoleSlots(requireString(caseObj, "initiator_did"), b64url(requireString(caseObj, "initiator_agreement_public_key_b64")),
        requireString(caseObj, "responder_did"), b64url(requireString(caseObj, "responder_agreement_public_key_b64")))
    verifyConfirmationTag(tag, leg, sessionId, bindingHash, slots(), source)
    if (requireString(caseObj, "expected") == "accept") {
        equal(b64urlStr(confirmationTranscript(leg, sessionId, bindingHash, slots())), requireString(caseObj, "transcript_b64"), "transcript")
        equal(b64urlStr(confirmationTag(leg, sessionId, bindingHash, slots(), source)), requireString(caseObj, "tag_b64"), "tag")
        if (source is ConfirmationKeySource.Secret) {
            equal(PAIR_SECRET_SALT, requireString(caseObj, "hkdf_salt_utf8"), "HKDF salt")
            equal(b64urlStr(pairSecretConfirmationInfo(sessionId)), requireString(caseObj, "hkdf_info_b64"), "HKDF info")
            equal(b64urlStr(confirmationKey(source.pairSecret, sessionId)), requireString(caseObj, "confirmation_key_b64"), "confirmation key")
        } else if (source is ConfirmationKeySource.Agreement && caseObj.map.containsKey("confirmation_key_b64")) {
            // Leg 2 (`rdv-kc-v1`): the HKDF step on its own, where the case publishes it.
            equal(CONFIRMATION_HKDF_SALT, requireString(caseObj, "hkdf_salt_utf8"), "HKDF salt")
            equal(b64urlStr(lp32(listOf(utf8(HKDF_INFO_LABEL), utf8(sessionId)))), requireString(caseObj, "hkdf_info_b64"), "HKDF info")
            equal(b64urlStr(confirmationKey(source.myAgreementPrivateKey, source.peerAgreementPublicKey, sessionId)), requireString(caseObj, "confirmation_key_b64"), "confirmation key")
        }
    }
}

// links
fun linksHandler(caseObj: JsonObject, set: VectorSet): Outcome {
    val host = (set.raw.map["host"] as? JsonString)?.value ?: LINK_HOST
    val url = repeatValue(caseObj, "url", "url_repeat")
    val outcome = score(caseObj) {
        val parsed = parseLink(url, host)
        val decoded = parsed.decodePayload()
        val expected = (caseObj.map["expected"] as? JsonString)?.value ?: "accept"
        if (expected == "reject") return@score
        // Accept: the payload bytes (base64url in the vector) and the payload type.
        val payloadB64 = (caseObj.map["payload_json_b64"] as? JsonString)?.value ?: ""
        val expectedPayloadType = (caseObj.map["payload_type"] as? JsonString)?.value
        if (expectedPayloadType != null) {
            val actualType = parsed.kind.payloadType
            equal(actualType, expectedPayloadType, "payload_type")
        }
        if (parsed.kind == LinkKind.INVITE) {
            equal(b64urlStr(parsed.payload), payloadB64, "fragment payload bytes")
        } else {
            checkConnectLinkCase(caseObj, parsed, decoded as SignedConnectLeg, url, host)
        }
        val sigRepro = (caseObj.map["signature_reproducibility"] as? JsonString)?.value
        if (sigRepro == "full") {
            // only an invite link carries no signature and can be rebuilt byte for byte
            if (parsed.kind == LinkKind.INVITE) {
                val msg = decoded as ProtocolMessage
                val rebuilt = buildInviteLink(msg.header.contextId, msg.toCanonicalBytes(), host)
                equal(rebuilt, url, "rebuilt invite link")
            }
        }
    }
    // If outcome is pass and vector has rejected_at, check stage
    val rejectedAt = (caseObj.map["rejected_at"] as? JsonString)?.value
    if (outcome.kind != OutcomeKind.PASS || rejectedAt == null) return outcome
    val phaseMap = mapOf(
        "wrong_scheme" to "link_parse",
        "wrong_host" to "link_parse",
        "unsupported_path" to "link_parse",
        "missing_context_id" to "link_parse",
        "invalid_context_id" to "link_parse",
        "missing_fragment" to "link_parse",
        "invalid_fragment_payload" to "link_parse",
        "payload_too_large" to "link_parse",
        "invalid_link" to "link_parse",
        "legacy_protocol" to "link_parse",
        "link_too_long" to "link_parse",
        "proof_of_possession_failed" to "jws_purpose_check",
        "session_mismatch" to "session_id_binding_check"
    )
    var observed = "payload_decode"
    try {
        val parsed = parseLink(url, host)
        parsed.decodePayload()
    } catch (e: DaywardError) {
        observed = phaseMap[e.code] ?: "payload_decode"
    } catch (e: Exception) {
        observed = "payload_decode"
    }
    return if (observed == rejectedAt) outcome else fail("rejected at '$observed', vector says '$rejectedAt'")
}

// relay_http
fun relayHttpHandler(caseObj: JsonObject, set: VectorSet): Outcome {
    val kind = (caseObj.map["kind"] as? JsonString)?.value ?: return fail("no kind")
    return when (kind) {
        "append_request_encode" -> score(caseObj) {
            val msgId = (caseObj.map["message_id"] as? JsonString)?.value ?: ""
            val body = (caseObj.map["body"] as? JsonString)?.value ?: ""
            val req = AppendRequest(msgId, body)
            val json = String(req.toJsonBytes(), Charsets.UTF_8)
            equal(json, (caseObj.map["json_utf8"] as? JsonString)?.value, "append request")
        }
        "append_response_decode" -> score(caseObj) {
            val json = (caseObj.map["json_utf8"] as? JsonString)?.value ?: ""
            val resp = AppendResponse.fromJson(json)
            equal(resp.seq, (caseObj.map["expected_seq"] as? JsonNumber)?.bd?.toLong(), "seq")
            equal(resp.duplicate, (caseObj.map["expected_duplicate"] as? JsonBool)?.value, "duplicate")
        }
        "cursor" -> score(caseObj) {
            val json = (caseObj.map["json_utf8"] as? JsonString)?.value ?: ""
            val page = ListResponse.fromJson(json)
            val current = (caseObj.map["current_cursor"] as? JsonNumber)?.bd?.toLong() ?: 0L
            val expected = caseObj.map["expected_next_cursor"]
            val expectedVal: Long? = when (expected) {
                is JsonNumber -> expected.bd.toLong()
                is JsonNull, null -> null
                else -> null
            }
            equal(nextCursor(page, current), expectedVal, "next cursor")
        }
        "error_mapping" -> score(caseObj) {
            val status = (caseObj.map["status_code"] as? JsonNumber)?.bd?.toInt() ?: 0
            val body = (caseObj.map["body_json_utf8"] as? JsonString)?.value
            val retry = (caseObj.map["retry_after_seconds"] as? JsonNumber)?.bd?.toInt()
                ?: (caseObj.map["retry_after_seconds"] as? JsonString)?.value?.toIntOrNull()
            val err = mapRelayError(status, body, retry)
            equal(err.case.wire, (caseObj.map["expected_case"] as? JsonString)?.value, "relay error case")
            val expRetry = (caseObj.map["expected_retry_after_seconds"] as? JsonNumber)?.bd?.toInt()
            if (expRetry != null) equal(err.retryAfterSeconds, expRetry, "retry-after")
            val expUndecodable = (caseObj.map["expected_undecodable_status"] as? JsonNumber)?.bd?.toInt()
            if (expUndecodable != null) equal(err.statusCode, expUndecodable, "undecodable status")
        }
        "preflight" -> score(caseObj) {
            val value = repeatValue(caseObj, "value", "value_repeat")
            val field = (caseObj.map["field"] as? JsonString)?.value ?: ""
            when (field) {
                "pair_id" -> RelayPreflight.checkPairId(value)
                "message_id" -> RelayPreflight.checkMessageId(value)
                "body" -> RelayPreflight.checkBody(value)
                else -> throw DaywardError("malformed_payload", "unknown preflight field")
            }
        }
        else -> fail("unknown relay case kind $kind")
    }
}

/** `timestamps.json`: the PROTOCOL.md §6.1 rule 7 receive grammar. */
fun timestampsHandler(c: JsonObject, set: VectorSet): Outcome = score(c) {
    val instant = Instant.parse(requireString(c, "input"))
    if (requireString(c, "expected") == "accept") {
        val want = (c.map["epoch_seconds"] as JsonNumber).bd.longValueExact()
        expectEqual(instant.epochSeconds, want, "epoch seconds")
    }
}

/** `mailbox_address.json`: the long-term mailbox address from a given PairSecret (TRANSPORT.md §13.11). */
fun mailboxAddressHandler(c: JsonObject, set: VectorSet): Outcome = score(c) {
    val pairId = requireString(c, "pair_id")
    val address = deriveMailboxAddress(PairSecret(b64url(requireString(c, "pair_secret_b64"))), pairId)
    if (requireString(c, "expected") == "accept") {
        expectEqual(address, requireString(c, "mailbox_address"), "mailbox address")
        expectEqual(MAILBOX_ADDRESS_INFO_PREFIX + pairId, requireString(c, "hkdf_info_utf8"), "HKDF info")
    }
}

val HANDLERS: Map<String, CaseHandler> = mapOf(
    "one_scan" to ::oneScanHandler,
    // Same case kinds as one_scan: the receipt leg, the lock receipt, the first-contact wrapper.
    "one_scan_receipt" to ::oneScanHandler,
    "timestamps" to ::timestampsHandler,
    "mailbox_address" to ::mailboxAddressHandler,
    "did_key" to ::didKeyHandler,
    "pair_id" to ::pairIdHandler,
    "jws" to ::jwsHandler,
    "wire_encoding" to ::wireEncodingHandler,
    "envelope" to ::envelopeHandler,
    "key_confirmation" to ::keyConfirmationHandler,
    "links" to ::linksHandler,
    "relay_http" to ::relayHttpHandler,
    "pair_secret" to ::pairSecretHandler,
    "pq_carrier" to ::pqCarrierHandler,
    "pq_keys" to ::pqKeysHandler
)

/** The `/connect*` accept cases of links.json: the JWS verbatim, the link size, PoP, and the leg's real PQ carrier. */
private fun checkConnectLinkCase(c: JsonObject, parsed: ParsedLink, leg: SignedConnectLeg, url: String, host: String) {
    equal(leg.jws, requireString(c, "payload_jws"), "payload_jws")
    val size = utf8ByteLength(url)
    equal(size, (c.map["url_utf8_bytes"] as JsonNumber).bd.toInt(), "url_utf8_bytes")
    check(size <= MAX_CONNECT_LINK_UTF8_BYTES, "connect link over $MAX_CONNECT_LINK_UTF8_BYTES bytes")
    // Proof of possession over the real signature (verify-only).
    when (parsed.kind) {
        LinkKind.CONNECT_REQUEST -> verifyConnectRequestPossession(leg.jws)
        LinkKind.CONNECT_ACCEPT -> {
            val accept = verifyConnectAcceptPossession(leg.jws)
            val carrier = carrierOf(c, accept.pqCarrierCapability, accept.pqCarrierHash)
            verifyConnectAcceptCarrier(carrier, accept)
        }
        LinkKind.CONNECT_ACK -> {
            val ack = verifyConnectAckPossession(leg.jws)
            val carrier = carrierOf(c, ack.pqCarrierCapability, ack.pqCarrierHash)
            // §8.10.3 step 6 against the commitment leg 1 signed, which the case carries.
            verifyConnectAckCarrier(carrier, ack, fromBase64Url(requireString(c, "leg1_initiator_pq_signing_key_commitment_b64")))
        }
        else -> {}
    }
    // The link is rebuilt byte for byte from the JWS (the JWS itself is verify-only).
    equal(buildConnectLink(parsed.kind, parsed.identifier, leg.jws, host), url, "rebuilt connect link")
}

private fun carrierOf(c: JsonObject, capability: ByteArray, linkHash: ByteArray): String {
    val bytes = fromBase64Url(requireString(c, "carrier_b64u"))
    equal(bytes.size, (c.map["carrier_bytes"] as JsonNumber).bd.toInt(), "carrier_bytes")
    equal(toHexLower(pqCarrierHash(bytes)), requireString(c, "carrier_hash_hex"), "carrier hash")
    equal(toHexLower(linkHash), requireString(c, "carrier_hash_hex"), "the link's pq_carrier_hash")
    equal(toHexLower(pqCarrierHash(bytes)), requireString(c, "carrier_message_id"), "carrier message id")
    equal(pqCarrierMailbox(capability), requireString(c, "carrier_mailbox"), "carrier mailbox")
    val jws = String(bytes, Charsets.UTF_8)
    equal(selectPqCarrier(listOf(jws), linkHash), jws, "selection by hash")
    return jws
}

/** `pair_secret.json`: the hybrid PairSecret from Z, ss and the transcript (PROTOCOL.md §8.9). */
fun pairSecretHandler(c: JsonObject, set: VectorSet): Outcome = score(c) {
    val transcript = fromHex(requireString(c, "transcript_hex"))
    val secret = PairSecret.derive(fromHex(requireString(c, "z_hex")), fromHex(requireString(c, "ss_hex")), requireString(c, "pair_id"), transcript)
    if (requireString(c, "expected") == "accept") {
        val fields = (c.map["transcript_fields"] as JsonArray).list.map { fromHex(requireString(asObject(it), "hex")) }
        equal(toHexLower(lp32(fields)), requireString(c, "transcript_hex"), "transcript from its fields")
        val label = String(fields[0], Charsets.UTF_8)
        val wantLabel = if (fields.size == 14) PAIR_SECRET_CONNECT_TRANSCRIPT_LABEL else PAIR_SECRET_TRANSCRIPT_LABEL
        equal(label, wantLabel, "transcript label")
        // Rebuild the transcript from typed parties, so the field order is the port's, not the vector's.
        val parties = PairSecretParties(String(fields[1], Charsets.UTF_8), fields[2], fields[3], String(fields[5], Charsets.UTF_8), fields[6], fields[7], fields[8])
        equal(toHexLower(parties.initiatorPqSigningKeyCommitment), toHexLower(fields[4]), "commitment field")
        val carriers = if (fields.size == 14) ConnectCarrierBinding(fields[10], fields[11], fields[12], fields[13]) else null
        equal(toHexLower(parties.transcript(fields[9], carriers)), requireString(c, "transcript_hex"), "transcript from parties")
        equal(toHexLower(sha256Bytes(transcript)), requireString(c, "transcript_sha256_hex"), "transcript SHA-256")
        equal(PAIR_SECRET_SALT, requireString(c, "hkdf_salt_utf8"), "HKDF salt")
        equal(toHexLower(PairSecret.info(requireString(c, "pair_id"), transcript)), requireString(c, "hkdf_info_hex"), "HKDF info")
        equal(toHexLower(secret.rawRepresentation), requireString(c, "pair_secret_hex"), "PairSecret")
    }
}

private fun sha256Bytes(b: ByteArray): ByteArray = java.security.MessageDigest.getInstance("SHA-256").digest(b)

/** `pq_carrier.json`: the carrier mailbox and selection by hash (TRANSPORT.md §13.12). */
fun pqCarrierHandler(c: JsonObject, set: VectorSet): Outcome = score(c) {
    if (c.map.containsKey("capability_hex")) {
        val mailbox = pqCarrierMailbox(fromHex(requireString(c, "capability_hex")))
        if (requireString(c, "expected") == "accept") equal(mailbox, requireString(c, "mailbox"), "carrier mailbox")
        return@score
    }
    val candidates = (c.map["candidates"] as JsonArray).list.map { v ->
        val o = asObject(v)
        if (o.map.containsKey("hex")) fromHex(requireString(o, "hex"))
        else utf8(requireString(o, "repeat_unit_utf8").repeat((o.map["repeat_count"] as JsonNumber).bd.toInt()))
    }
    val index = selectPqCarrierIndex(candidates, fromHex(requireString(c, "expected_hash_hex")))
    if (requireString(c, "expected") == "accept") equal(index, (c.map["selected_index"] as JsonNumber).bd.toInt(), "selected index")
}

/** `pq_keys.json`: ML-DSA-65 and X-Wing keygen from seeds, X-Wing decapsulation and the public-key check, one composite signature. */
fun pqKeysHandler(c: JsonObject, set: VectorSet): Outcome = score(c) {
    when (val kind = requireString(c, "kind")) {
        "mldsa65_keygen" -> equal(toHexLower(MlDsa65.publicKeyFromSeed(fromHex(requireString(c, "seed_hex")))), requireString(c, "public_key_hex"), "ML-DSA-65 public key")
        "xwing_keygen" -> equal(toHexLower(XWing.publicKeyFromSeed(fromHex(requireString(c, "seed_hex")))), requireString(c, "public_key_hex"), "X-Wing public key")
        // The FIPS 203 modulus check on the ML-KEM part (PROTOCOL.md §3.6).
        "xwing_public_key_check" -> checkXWingPublicKey(fromHex(requireString(c, "public_key_hex")))
        "xwing_decapsulate" -> equal(toHexLower(XWing.decapsulate(fromHex(requireString(c, "seed_hex")), fromHex(requireString(c, "ciphertext_hex")))), requireString(c, "shared_secret_hex"), "X-Wing shared secret")
        "composite_signature" -> {
            val key = CompositeSigningKey(fromHex(requireString(c, "ed25519_seed_hex")), fromHex(requireString(c, "mldsa65_seed_hex")))
            equal(toHexLower(key.ed25519PublicKey), requireString(c, "ed25519_public_key_hex"), "Ed25519 public key")
            equal(toHexLower(key.mldsaPublicKey), requireString(c, "mldsa65_public_key_hex"), "ML-DSA-65 public key")
            equal(COMPOSITE_LABEL, requireString(c, "label_utf8"), "label")
            equal(toHexLower(utf8(COMPOSITE_LABEL)), requireString(c, "mldsa65_context_hex"), "ML-DSA context")
            val signingInput = utf8(requireString(c, "signing_input_utf8"))
            equal(toHexLower(compositeMessage(key.ed25519PublicKey, key.mldsaPublicKey, signingInput)), requireString(c, "m_prime_hex"), "M'")
            key.verifyingKey.verify(signingInput, fromHex(requireString(c, "signature_hex")))
            // A fresh signature of ours verifies under the same key (hedged: never byte-equal).
            key.verifyingKey.verify(signingInput, key.sign(signingInput))
        }
        else -> throw DaywardError("conformance_mismatch", "unknown pq_keys kind $kind")
    }
}
