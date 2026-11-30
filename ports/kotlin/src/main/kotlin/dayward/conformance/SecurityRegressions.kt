package dayward.conformance

import dayward.*
import dayward.internal.*
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters

/** Focused hostile-input checks run by the executable conformance harness. */
fun runSecurityRegressions() {
    val duplicatePayloads = listOf(
        "{\"a\":1,\"a\":2}",
        "{\"a\":1,\"\\u0061\":2}",
        "{\"outer\":{\"x\":1,\"\\u0078\":2}}",
    )
    for (payload in duplicatePayloads) {
        try {
            parseJson(payload)
            error("duplicate JSON member was accepted: $payload")
        } catch (_: DaywardError) {
            // Expected: decoded duplicate names are rejected before maps exist.
        }
    }

    fun expectDuplicateRejected(label: String, action: () -> Unit) {
        try {
            action()
            error("$label accepted a duplicate JSON member")
        } catch (_: DaywardError) {
            // Every typed boundary must inherit the parser's recursive check.
        }
    }

    for (payload in duplicatePayloads) {
        expectDuplicateRejected("connect") { decodeConnectRequestJson(payload) }
        expectDuplicateRejected("envelope") { decodeSealedEnvelopeJson(payload) }
        expectDuplicateRejected("message") { ProtocolMessage.fromJsonString(payload) }
        expectDuplicateRejected("relay") { ListResponse.fromJson(payload) }

        val invite = buildInviteLink("ctx-1", payload.toByteArray(Charsets.UTF_8))
        expectDuplicateRejected("invite link") { parseLink(invite).decodePayload() }
        val wrapped = "{\"jws\":\"x\",\"extra\":$payload}"
        val connect = buildConnectLink(
            LinkKind.CONNECT_REQUEST,
            "123e4567-e89b-12d3-a456-426614174000",
            wrapped.toByteArray(Charsets.UTF_8),
        )
        expectDuplicateRejected("connect link") { parseLink(connect).decodePayload() }
    }

    val shallow = parseJson("{\"outer\":{\"value\":1}}")
    check(shallow is JsonObject) { "a representative shallow JSON object must remain valid" }
    val tooDeep = buildString {
        repeat(JsonParser.MAX_NESTING_DEPTH + 1) { append("{\"next\":") }
        append("0")
        repeat(JsonParser.MAX_NESTING_DEPTH + 1) { append('}') }
    }
    try {
        parseJson(tooDeep)
        error("JSON beyond the nesting budget was accepted")
    } catch (_: DaywardError) {
        // Expected: typed rejection, not StackOverflowError.
    }

    val expectedPrivate = ByteArray(32) { 0x11 }
    val attackerPrivate = ByteArray(32) { 0x22 }
    val expectedPublic = Ed25519PrivateKeyParameters(expectedPrivate, 0).generatePublicKey().encoded
    val request = ConnectRequest(
        displayName = "Alice",
        signingDid = encodeDidKey(expectedPublic),
        agreementPublicKey = ByteArray(32) { 0x03 },
        sentAt = Instant.fromEpochSeconds(1_757_000_000),
        sessionId = "session-1",
    )
    val signed = signConnectRequest(request, expectedPrivate).jws
    val verified = verifyConnectRequest(signed, expectedPublic)
    check(verified.signingDid == request.signingDid) { "a legitimate keyed verification must succeed" }

    val forged = signCompact(request.toCanonicalBytes(), JwsPurpose.CONNECT_REQUEST, attackerPrivate)
    try {
        verifyConnectRequest(forged, expectedPublic)
        error("verifyConnectRequest accepted a forged JWS")
    } catch (e: DaywardError) {
        check(e.code == "signature_verification_failed") { "forged JWS returned ${e.code}" }
    }
    val attackerPublic = Ed25519PrivateKeyParameters(attackerPrivate, 0).generatePublicKey().encoded
    try {
        verifyConnectRequest(forged, attackerPublic)
        error("a valid signature under a different identity authenticated the claimed signingDid")
    } catch (e: DaywardError) {
        check(e.code == "signature_verification_failed") { "identity substitution returned ${e.code}" }
    }
    // Unauthenticated inspection has a separate name and is useful only for
    // routing/display; it must not be the implementation of verifyConnectRequest.
    check(peekConnectRequest(forged).signingDid == request.signingDid) { "explicit peek must still decode the payload" }
    try {
        verifyConnectRequest(forged)
        error("the compatibility overload accepted an unverified JWS")
    } catch (e: DaywardError) {
        check(e.code == "verification_key_required") { "no-key verification returned ${e.code}" }
    }

    fun message(seq: Long) = RelayMessage(seq, seq.toString(), "opaque", 1)
    val goodPage = ListResponse(listOf(message(1), message(7)), 7)
    check(nextCursor(goodPage, 0) == 7L) { "valid cursor page must advance to its maximum sequence" }
    for ((page, current) in listOf(
        ListResponse(listOf(message(4)), 3L) to 0L,
        ListResponse(listOf(message(MAX_CURSOR_ADVANCE + 1)), MAX_CURSOR_ADVANCE + 1) to 0L,
        ListResponse(listOf(message(MAX_SAFE_RELAY_INTEGER + 1)), MAX_SAFE_RELAY_INTEGER + 1) to 0L,
    )) {
        check(nextCursor(page, current) == null) { "inconsistent cursor page advanced" }
    }
    check(nextCursor(ListResponse(listOf(message(1)), 1), 1) == null) {
        "a stale page must not move the cursor backwards"
    }
    val unsafePage = ListResponse.fromJson(
        """{"latest":${MAX_SAFE_RELAY_INTEGER + 1},"messages":[{"body":"opaque","messageId":"m1","receivedAt":1,"seq":${MAX_SAFE_RELAY_INTEGER + 1}}]}"""
    )
    check(unsafePage.messages.single().body == "opaque") { "unsafe numbering must not discard a page body" }
    check(nextCursor(unsafePage, 0) == null) { "unsafe relay numbering advanced the cursor" }

    // The mailbox address: the RFC 7748 section 6.1 known answer from both sides, pinned here
    // independently of mailbox_address.json, and the pairId check running before key agreement.
    val rfcAlice = fromHex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    val rfcBob = fromHex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    fun agreementPublic(raw: ByteArray) = X25519PrivateKeyParameters(raw, 0).generatePublicKey().encoded
    val mailboxPairId = "0123456789abcdef".repeat(4)
    val answer = "f9210a2fb18315868350c6f8ee555e30e8253908b368ed472b36a12a49dda7f7"
    check(deriveMailboxAddress(rfcAlice, agreementPublic(rfcBob), mailboxPairId) == answer) { "mailbox address, Alice's side" }
    check(deriveMailboxAddress(rfcBob, agreementPublic(rfcAlice), mailboxPairId) == answer) { "mailbox address, Bob's side" }
    for (bad in listOf("", mailboxPairId.uppercase(), mailboxPairId.dropLast(1), mailboxPairId + "\n")) {
        try {
            deriveMailboxAddress(rfcAlice, ByteArray(32), bad)
            error("a malformed pairId produced a mailbox address")
        } catch (e: DaywardError) {
            check(e.code == "invalid_pair_id") { "malformed pairId returned ${e.code}" }
        }
    }

    runStrictInputRegressions()
    runHostileKeyRegressions()
    runConnectFlowRegression()
}

private fun expectCode(label: String, code: String, action: () -> Unit) {
    try {
        action()
    } catch (e: DaywardError) {
        check(e.code == code) { "$label returned ${e.code}" }
        return
    }
    error("$label was accepted")
}

/** The next character of the base64url alphabet: same data bits, a non-zero trailing bit. */
private fun respellLast(segment: String): String {
    val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    return segment.dropLast(1) + alphabet[alphabet.indexOf(segment.last()) + 1]
}

/** Encodings and numbers that must not have a second accepted spelling. */
private fun runStrictInputRegressions() {
    // PROTOCOL.md 5.4: non-canonical base64url, in a JWS segment, a link fragment and a QR code.
    val key = ByteArray(32) { 0x11 }
    val publicKey = Ed25519PrivateKeyParameters(key, 0).generatePublicKey().encoded
    val compact = signCompact("{}".toByteArray(Charsets.UTF_8), JwsPurpose.ENVELOPE, key)
    verifyCompact(compact, JwsPurpose.ENVELOPE, publicKey)
    expectCode("a respelled signature segment", "malformed_base64") {
        verifyCompact(respellLast(compact), JwsPurpose.ENVELOPE, publicKey)
    }
    val invite = buildInviteLink("ctx-1", "{}".toByteArray(Charsets.UTF_8))
    check(parseLink(invite).payload.size == 2) { "a canonical fragment must parse" }
    expectCode("a respelled link fragment", "invalid_fragment_payload") { parseLink(respellLast(invite)) }
    expectCode("a respelled QR payload", "malformed_base64") { decodeOneScanQR("rdv1p:e31") }

    // PROTOCOL.md 6.1 rule 8: padded, canonical standard base64.
    check(fromBase64Std("AA==").size == 1) { "canonical standard base64 must decode" }
    for (bad in listOf("AA", "AB==", "AA=", "AAAA\nAAAA", "AA==\n")) {
        expectCode("a non-canonical standard base64 value", "malformed_payload") { fromBase64Std(bad) }
    }

    // UTF-8, surrogates and JSON whitespace.
    for (bytes in listOf(
        byteArrayOf(0x22, 0xFF.toByte(), 0x22),
        byteArrayOf(0x22, 0xC0.toByte(), 0xAF.toByte(), 0x22),
        byteArrayOf(0x22, 0xED.toByte(), 0xA0.toByte(), 0x80.toByte(), 0x22),
    )) {
        expectCode("malformed UTF-8", "malformed_payload") { parseJson(bytes) }
    }
    for (bad in listOf("\"\\ud800\"", "\"\\udc00\"", "\"\\ud800x\"", "\"\\ud800\\ud800\"", "{\"\\udfff\":1}")) {
        expectCode("an unpaired surrogate", "malformed_payload") { parseJson(bad) }
    }
    // A relay response keeps such a body, so one row cannot block the page; decoding the row refuses it.
    val page = ListResponse.fromJson(
        "{\"latest\":2,\"messages\":[{\"body\":\"\\ud800\",\"messageId\":\"m1\",\"receivedAt\":1,\"seq\":1}," +
            "{\"body\":\"b\",\"messageId\":\"m2\",\"receivedAt\":1,\"seq\":2}]}",
    )
    check(page.messages.size == 2 && page.messages[1].body == "b") { "a hostile body must not block the page" }
    check(nextCursor(page, 0) == 2L) { "the cursor must pass a hostile body" }
    val hostile = page.messages[0].body
    expectCode("the hostile row", "malformed_payload") { SignedEnvelope.fromCanonicalBytes(hostile.toByteArray(Charsets.UTF_8)) }
    expectCode("the hostile row as text", "malformed_payload") { parseJson("{\"jws\":\"$hostile\"}") }
    check(AppendResponse.fromJson("{\"duplicate\":false,\"note\":\"\\ud800\",\"seq\":1}").seq == 1L) { "append response" }
    check(mapRelayError(404, "{\"error\":\"not_found\",\"message\":\"\\ud800\"}", null).case == RelayErrorCase.NOT_FOUND) {
        "relay error body"
    }
    val pair = parseJson("\"\\ud83d\\ude00\"")
    check(pair is JsonString && pair.value.codePointAt(0) == 0x1F600) { "a surrogate pair must decode" }
    expectCode("an unpaired surrogate on encode", "malformed_payload") {
        canonicalize(JsonString(0xD800.toChar().toString()))
    }
    for (space in listOf(0x00A0, 0x2028, 0x000B, 0x3000, 0xFEFF)) {
        expectCode("a non-JSON whitespace character", "malformed_payload") { parseJson(space.toChar().toString() + "{}") }
    }
    parseJson(" \t\r\n{ } ")

    // Numbers: bounded before conversion, in every place that converts one.
    for (token in listOf("1e600000000", "-1e600000000", "1e-600000000", "-1e-600000000", "1e2147483647", "1.5", "9223372036854775808")) {
        expectCode("the round $token", "malformed_payload") {
            requireInteger(asObject(parseJson("{\"round\":$token}")), "round")
        }
        expectCode("the latest $token", "malformed_payload") { ListResponse.fromJson("{\"latest\":$token,\"messages\":[]}") }
        expectCode("the seq $token", "malformed_payload") { AppendResponse.fromJson("{\"duplicate\":false,\"seq\":$token}") }
        expectCode("encoding $token", "malformed_payload") { canonicalize(parseJson(token)) }
    }
    for ((token, value) in listOf(
        "1" to 1L, "1.0" to 1L, "1e0" to 1L, "10e-1" to 1L, "0e600000000" to 0L, "-0" to 0L,
        "9223372036854775807" to Long.MAX_VALUE, "-9223372036854775808" to Long.MIN_VALUE,
    )) {
        check(requireInteger(asObject(parseJson("{\"n\":$token}")), "n") == value) { "the integer $token must decode" }
        check(canonicalize(parseJson(token)) == value.toString()) { "the integer $token must re-encode" }
    }

    // Links: the authority is exact and nothing is normalised (TRANSPORT.md 14.2, 14.3).
    for (bad in listOf(
        "https://user@$LINK_HOST/i/ab#p=e30", "https://$LINK_HOST:443/i/ab#p=e30", "https://$LINK_HOST:99999/i/ab#p=e30",
        "https://$LINK_HOST?x/i/ab#p=e30", "https://${LINK_HOST.uppercase()}/i/ab#p=e30",
    )) {
        expectCode("a decorated authority", "wrong_host") { parseLink(bad) }
    }
    for (bad in listOf(
        " https://$LINK_HOST/i/ab#p=e30", "HTTPS://$LINK_HOST/i/ab#p=e30", "http://$LINK_HOST/i/ab#p=e30",
        "https:/$LINK_HOST/i/ab#p=e30", "not a link", "",
    )) {
        expectCode("a scheme other than https://", "wrong_scheme") { parseLink(bad) }
    }
    for (bad in listOf("/i/ab#p=e30\n", "/i/ab#p=e30\u007F", "/i/a b#p=e30", "/i/ab\n#p=e30", "/connect/\t#p=e30")) {
        expectCode("a space or a control character", "invalid_link") { parseLink("https://$LINK_HOST$bad") }
    }
    expectCode("dot segments", "unsupported_path") { parseLink("https://$LINK_HOST/x/../i/ab#p=e30") }
    for (segment in listOf("a%2Db", "ab?x=1")) {
        expectCode("a decorated path segment", "invalid_context_id") { parseLink("https://$LINK_HOST/i/$segment#p=e30") }
    }
    expectCode("an unexpected link kind", "unsupported_path") { parseLink(invite, LINK_HOST, LinkKind.CONNECT_REQUEST) }
}

/** Peer-controlled keys and shapes fail with a typed error, never with a library exception. */
private fun runHostileKeyRegressions() {
    // y = 2 is canonical and not of small order, and no curve point has it.
    val offCurve = ByteArray(32).also { it[0] = 2 }
    val key = ByteArray(32) { 0x11 }
    val compact = signCompact("{}".toByteArray(Charsets.UTF_8), JwsPurpose.ENVELOPE, key)
    expectCode("an off-curve verification key", "signature_verification_failed") {
        verifyCompact(compact, JwsPurpose.ENVELOPE, offCurve)
    }
    expectCode("a short verification key", "invalid_key_length") {
        verifyCompact(compact, JwsPurpose.ENVELOPE, ByteArray(31))
    }
    val recipientDid = encodeDidKey(Ed25519PrivateKeyParameters(key, 0).generatePublicKey().encoded)
    val mailbox = "0123456789abcdef".repeat(4)
    val sealed = SealedEnvelope(ByteArray(28), encodeDidKey(offCurve), recipientDid, mailbox)
    val firstContact = OneScanFirstContact(
        X25519PrivateKeyParameters(key, 0).generatePublicKey().encoded,
        SignedEnvelope(signCompact(sealed.toCanonicalBytes(), JwsPurpose.ENVELOPE, key)),
    )
    expectCode("first contact from an off-curve DID", "signature_verification_failed") {
        firstContact.open(key, mailbox, recipientDid)
    }

    val array = "[]".toByteArray(Charsets.UTF_8)
    expectCode("a connect request array", "malformed_payload") { ConnectRequest.fromCanonicalBytes(array) }
    expectCode("a connect accept array", "malformed_payload") { ConnectAccept.fromCanonicalBytes(array) }
    expectCode("a connect ack array", "malformed_payload") { ConnectAck.fromCanonicalBytes(array) }
    expectCode("a connect request text array", "malformed_payload") { decodeConnectRequestJson("[]") }
    val publicKey = Ed25519PrivateKeyParameters(key, 0).generatePublicKey().encoded
    val signedArray = signCompact(array, JwsPurpose.CONNECT_REQUEST, key)
    expectCode("a peeked array payload", "malformed_payload") { peekConnectRequest(signedArray) }
    expectCode("a signed array payload", "malformed_payload") { verifyConnectRequest(signedArray, publicKey) }
}

/** The three connect legs end to end, as the README shows them. */
private fun runConnectFlowRegression() {
    val aliceSign = ByteArray(32) { 0x31 }
    val bobSign = ByteArray(32) { 0x32 }
    val aliceAgree = ByteArray(32) { 0x33 }
    val bobAgree = ByteArray(32) { 0x34 }
    val bobSignPub = Ed25519PrivateKeyParameters(bobSign, 0).generatePublicKey().encoded
    val aliceDid = encodeDidKey(Ed25519PrivateKeyParameters(aliceSign, 0).generatePublicKey().encoded)
    val bobDid = encodeDidKey(bobSignPub)
    val aliceAgreePub = X25519PrivateKeyParameters(aliceAgree, 0).generatePublicKey().encoded
    val bobAgreePub = X25519PrivateKeyParameters(bobAgree, 0).generatePublicKey().encoded
    val host = "share.example.com"
    val sessionId = "123e4567-e89b-12d3-a456-426614174000"
    val now = Instant.fromEpochSeconds(1_757_000_000)

    // Leg 1, Alice to Bob.
    val request = ConnectRequest("Alice", aliceDid, aliceAgreePub, now, sessionId)
    expectCode("signing another identity's request", "sender_binding_mismatch") { signConnectRequest(request, bobSign) }
    val signedRequest = signConnectRequest(request, aliceSign)
    val link1 = buildConnectLink(LinkKind.CONNECT_REQUEST, sessionId, signedRequest.toCanonicalBytes(), host)
    val leg1 = parseLink(link1, host, LinkKind.CONNECT_REQUEST).decodePayload() as SignedConnectLeg
    val peerRequest = verifyConnectRequestPossession(leg1.jws)
    check(peerRequest == request) { "leg 1 must round-trip" }
    val forgedRequest = signCompact(request.toCanonicalBytes(), JwsPurpose.CONNECT_REQUEST, bobSign)
    val forgedLink = buildConnectLink(LinkKind.CONNECT_REQUEST, sessionId, SignedEnvelope(forgedRequest).toCanonicalBytes(), host)
    val forgedLeg = parseLink(forgedLink, host).decodePayload() as SignedConnectLeg
    expectCode("a forged leg 1", "signature_verification_failed") { verifyConnectRequestPossession(forgedLeg.jws) }

    // Leg 2, Bob to Alice.
    val requestHash = compactJwsHash(leg1.jws)
    val bobSlots = RoleSlots(peerRequest.signingDid, peerRequest.agreementPublicKey, bobDid, bobAgreePub)
    val acceptTag = confirmationTag(ConfirmationLeg.ACCEPT, sessionId, requestHash, bobSlots, bobAgree, peerRequest.agreementPublicKey)
    val accept = ConnectAccept("Bob", bobDid, bobAgreePub, now, sessionId, requestHash, acceptTag)
    expectCode("signing another identity's accept", "sender_binding_mismatch") { signConnectAccept(accept, aliceSign) }
    val signedAccept = signConnectAccept(accept, bobSign)
    val link2 = buildConnectLink(LinkKind.CONNECT_ACCEPT, sessionId, signedAccept.toCanonicalBytes(), host)
    val leg2 = parseLink(link2, host, LinkKind.CONNECT_ACCEPT).decodePayload() as SignedConnectLeg
    val peerAccept = verifyConnectAcceptPossession(leg2.jws)
    check(peerAccept == accept && verifyConnectAccept(leg2.jws, bobSignPub) == accept) { "leg 2 must round-trip" }
    check(peerAccept.requestHash == compactJwsHash(signedRequest.jws)) { "leg 2 must bind leg 1" }
    val aliceSlots = RoleSlots(aliceDid, aliceAgreePub, peerAccept.signingDid, peerAccept.agreementPublicKey)
    verifyConfirmationTag(peerAccept.keyConfirmation, ConfirmationLeg.ACCEPT, sessionId, requestHash, aliceSlots, aliceAgree, peerAccept.agreementPublicKey)

    // Leg 3, Alice to Bob: verified against the DID Bob recorded at leg 1.
    val acceptHash = compactJwsHash(leg2.jws)
    val ackTag = confirmationTag(ConfirmationLeg.ACK, sessionId, acceptHash, aliceSlots, aliceAgree, peerAccept.agreementPublicKey)
    val ack = ConnectAck(sessionId, aliceDid, acceptHash, ackTag)
    expectCode("signing another identity's ack", "sender_binding_mismatch") { signConnectAck(ack, bobSign) }
    val link3 = buildConnectLink(LinkKind.CONNECT_ACK, sessionId, signConnectAck(ack, aliceSign).toCanonicalBytes(), host)
    val leg3 = parseLink(link3, host, LinkKind.CONNECT_ACK).decodePayload() as SignedConnectLeg
    val peerAck = verifyConnectAck(leg3.jws, decodeDidKey(peerRequest.signingDid))
    check(peerAck == ack && peerAck.acceptHash == compactJwsHash(signedAccept.jws)) { "leg 3 must bind leg 2" }
    verifyConfirmationTag(peerAck.keyConfirmation, ConfirmationLeg.ACK, sessionId, acceptHash, bobSlots, bobAgree, peerRequest.agreementPublicKey)
    expectCode("leg 3 under another key", "signature_verification_failed") { verifyConnectAck(leg3.jws, bobSignPub) }

    // Both sides now agree on the pairId and the mailbox address, and messages flow.
    val pairId = derivePairId(aliceDid, bobDid)
    val mailbox = deriveMailboxAddress(aliceAgree, bobAgreePub, pairId)
    check(mailbox != pairId && mailbox == deriveMailboxAddress(bobAgree, aliceAgreePub, pairId)) { "both sides derive one mailbox" }
    val sealed = sealSignedEnvelope("hello".toByteArray(Charsets.UTF_8), bobSign, bobAgree, aliceAgreePub, bobDid, aliceDid, pairId)
    val append = AppendRequest("message-1", sealed.toCanonicalBytes().toString(Charsets.UTF_8))
    val received = SignedEnvelope.fromCanonicalBytes(append.body.toByteArray(Charsets.UTF_8))
    val (_, plaintext) = openSignedEnvelope(received, bobSignPub, aliceAgree, bobAgreePub, pairId, aliceDid)
    check(plaintext.toString(Charsets.UTF_8) == "hello") { "the envelope must open" }
}
