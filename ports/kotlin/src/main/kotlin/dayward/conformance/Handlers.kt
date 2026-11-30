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
    val compact = (caseObj.map["compact_jws"] as? JsonString)?.value ?: ""
    val expected = (caseObj.map["expected"] as? JsonString)?.value ?: "accept"
    if (expected == "accept") {
        val payload = verifyCompact(compact, purpose, pub)
        val payloadB64 = (caseObj.map["payload_b64"] as? JsonString)?.value
        if (payloadB64 != null) equal(b64urlStr(payload), payloadB64, "payload")
    } else {
        verifyCompact(compact, purpose, pub)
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
    val envelopeJson = (caseObj.map["sealed_envelope_json_utf8"] as? JsonString)?.value ?: throw DaywardError("malformed_payload")
    val recipientPriv = b64url((caseObj.map["recipient_agreement_private_key_b64"] as? JsonString)?.value ?: "")
    val senderPub = b64url((caseObj.map["sender_agreement_public_key_b64"] as? JsonString)?.value ?: "")
    val pairId = (caseObj.map["pair_id"] as? JsonString)?.value ?: ""
    // The vector may carry an explicit null, which the parser keeps as JsonNull.
    val expectedRecipientOrNull: String? = when (val v = caseObj.map["expected_recipient_did"]) {
        is JsonString -> v.value
        is JsonNull, null -> null
        else -> null
    }
    val envelope = SealedEnvelope.fromWire(parseJson(envelopeJson))
    val plaintext = openEnvelope(envelope, recipientPriv, senderPub, pairId, expectedRecipientOrNull)
    val expected = (caseObj.map["expected"] as? JsonString)?.value ?: "accept"
    if (expected == "accept") {
        val ptB64 = (caseObj.map["plaintext_b64"] as? JsonString)?.value ?: ""
        equal(b64urlStr(plaintext), ptB64, "plaintext")
        // check intermediates
        val aad = envelopeAad(envelope.senderDid, envelope.recipientDid)
        equal(b64urlStr(aad), (caseObj.map["aad_b64"] as? JsonString)?.value, "AAD")
        val derived = deriveEnvelopeKey(recipientPriv, senderPub, pairId)
        equal(b64urlStr(derived), (caseObj.map["derived_key_b64"] as? JsonString)?.value, "derived key")
    }
}

// key_confirmation
fun keyConfirmationHandler(caseObj: JsonObject, set: VectorSet): Outcome = score(caseObj) {
    val legStr = (caseObj.map["leg"] as? JsonString)?.value ?: throw DaywardError("malformed_payload")
    val leg = ConfirmationLeg.fromString(legStr)
    val label = leg.label
    equal(label, (caseObj.map["label_utf8"] as? JsonString)?.value, "label")
    val sessionId = (caseObj.map["session_id"] as? JsonString)?.value ?: ""
    val bindingHash = (caseObj.map["binding_hash"] as? JsonString)?.value ?: ""
    val myPriv = b64url((caseObj.map["my_agreement_private_key_b64"] as? JsonString)?.value ?: "")
    val peerPub = b64url((caseObj.map["peer_agreement_public_key_b64"] as? JsonString)?.value ?: "")
    val initiatorDid = (caseObj.map["initiator_did"] as? JsonString)?.value ?: ""
    val initiatorPub = b64url((caseObj.map["initiator_agreement_public_key_b64"] as? JsonString)?.value ?: "")
    val responderDid = (caseObj.map["responder_did"] as? JsonString)?.value ?: ""
    val responderPub = b64url((caseObj.map["responder_agreement_public_key_b64"] as? JsonString)?.value ?: "")
    val tag = b64url((caseObj.map["tag_b64"] as? JsonString)?.value ?: "")
    // Build slots lazily: some reject cases put invalid value in slot, so failure must happen inside verify
    fun slots() = RoleSlots(initiatorDid, initiatorPub, responderDid, responderPub)
    // verify path
    fun verify() {
        verifyConfirmationTag(tag, leg, sessionId, bindingHash, slots(), myPriv, peerPub)
    }
    val expected = (caseObj.map["expected"] as? JsonString)?.value ?: "accept"
    if (expected == "accept") {
        // check transcript, confirmation_key, tag
        equal(b64urlStr(confirmationTranscript(leg, sessionId, bindingHash, slots())), (caseObj.map["transcript_b64"] as? JsonString)?.value, "transcript")
        equal(b64urlStr(confirmationKey(myPriv, peerPub, sessionId)), (caseObj.map["confirmation_key_b64"] as? JsonString)?.value, "confirmation key")
        equal(b64urlStr(confirmationTag(leg, sessionId, bindingHash, slots(), myPriv, peerPub)), (caseObj.map["tag_b64"] as? JsonString)?.value, "tag")
        verify()
    } else {
        verify()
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
        equal(b64urlStr(parsed.payload), payloadB64, "fragment payload bytes")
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

/** `mailbox_address.json`: the secret long-term mailbox address of an active pair (TRANSPORT.md §13.11). */
fun mailboxAddressHandler(c: JsonObject, set: VectorSet): Outcome = score(c) {
    val pairId = requireString(c, "pair_id")
    val address = when (val kind = requireString(c, "kind")) {
        "key_agreement" -> deriveMailboxAddress(
            b64url(requireString(c, "my_agreement_private_key_b64")),
            b64url(requireString(c, "peer_agreement_public_key_b64")),
            pairId
        )
        "shared_secret" -> mailboxAddressFromSharedSecret(b64url(requireString(c, "shared_secret_b64")), pairId)
        else -> throw DaywardError("conformance_mismatch", "unhandled mailbox_address kind $kind")
    }
    if (requireString(c, "expected") == "accept") {
        expectEqual(address, requireString(c, "mailbox_address"), "mailbox address")
        expectEqual(MAILBOX_ADDRESS_INFO_PREFIX + pairId, requireString(c, "hkdf_info_utf8"), "HKDF info")
        expectEqual(
            mailboxAddressFromSharedSecret(b64url(requireString(c, "shared_secret_b64")), pairId),
            address,
            "address from the stated shared secret"
        )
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
    "relay_http" to ::relayHttpHandler
)
