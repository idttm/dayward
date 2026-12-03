package dayward

import dayward.internal.*
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class ConnectFlowTest {
    private val alice = identity(0x31)
    private val bob = identity(0x61)
    private val mallory = identity(0x91)
    private val sessionId = "123e4567-e89b-12d3-a456-426614174000"
    private val now = Instant.fromEpochSeconds(1_757_000_000)

    private fun jwsOf(link: String, kind: LinkKind) = (parseLink(link, LINK_HOST, kind).decodePayload() as SignedConnectLeg).jws

    private class Run(val request: ConnectOutgoingRequest, val accept: ConnectOutgoingAccept, val relay: InMemoryCarrierRelay)

    private fun throughAccept(aliceName: String = "Alice", bobName: String = "Bob"): Run {
        val relay = InMemoryCarrierRelay()
        val request = ConnectFlow.makeRequest(alice, aliceName, now, sessionId)
        val accept = ConnectFlow.makeAccept(jwsOf(request.link(), LinkKind.CONNECT_REQUEST), bob, bobName, now, sessionId, now)
        accept.carrier.post(relay)
        return Run(request, accept, relay)
    }

    @Test
    fun connectHappyPathThroughTheRelay() {
        val run = throughAccept()
        val ack = ConnectFlow.makeAck(run.request, jwsOf(run.accept.link(), LinkKind.CONNECT_ACCEPT), run.relay.list(run.accept.carrier.mailbox), alice, sessionId, now)
        ack.carrier.post(run.relay)
        val bobPair = ConnectFlow.completeAsResponder(run.accept, jwsOf(ack.link(), LinkKind.CONNECT_ACK), run.relay.list(ack.carrier.mailbox), bob, sessionId)
        val alicePair = ack.pair
        assertContentEquals(alicePair.pairSecret.rawRepresentation, bobPair.pairSecret.rawRepresentation)
        assertEquals(alicePair.pairId, bobPair.pairId)
        assertEquals(alicePair.mailboxAddress, bobPair.mailboxAddress)
        assertNotEquals(alicePair.pairId, alicePair.mailboxAddress)
        assertContentEquals(bob.pqSigningPublicKey, alicePair.peer.pqSigningPublicKey)
        assertContentEquals(alice.pqSigningPublicKey, bobPair.peer.pqSigningPublicKey)
        val signed = sealSignedEnvelope(utf8("hello"), bob, bobPair.pairSecret, alice.did, bobPair.pairId)
        assertContentEquals(utf8("hello"), openSignedEnvelope(signed, alicePair.peer.verifyingKey, alicePair.pairSecret, alicePair.pairId, alice.did).second)
    }

    @Test
    fun acceptCarrierFailures() {
        val run = throughAccept()
        val acceptJws = run.accept.jws
        expectCode("carrier_missing") { ConnectFlow.makeAck(run.request, acceptJws, emptyList(), alice) }
        expectCode("carrier_too_large") { ConnectFlow.makeAck(run.request, acceptJws, listOf("x".repeat(MAX_PQ_CARRIER_BYTES + 1)), alice) }
        expectCode("carrier_hash_mismatch") { ConnectFlow.makeAck(run.request, acceptJws, listOf("not-the-carrier"), alice) }
        // Selection is by hash: a decoy before the real body is skipped.
        ConnectFlow.makeAck(run.request, acceptJws, listOf("decoy", run.accept.carrier.body), alice)
        // A carrier signed by someone else, for the same link: the accept's hash will not match it, and
        // verifying it directly against the accept is a signer mismatch.
        val forged = ConnectAcceptCarrier(sessionId, mallory.did, run.accept.accept.requestHash, run.accept.accept.pqCarrierCapability, mallory.pqSigningPublicKey, mallory.kemPublicKey)
        expectCode("carrier_signer_mismatch") { verifyConnectAcceptCarrier(signConnectAcceptCarrier(forged, mallory.compositeKey), run.accept.accept) }
        val otherLink = ConnectAcceptCarrier(sessionId, bob.did, run.accept.accept.requestHash, ByteArray(16) { 9 }, bob.pqSigningPublicKey, bob.kemPublicKey)
        expectCode("carrier_binding_mismatch") { verifyConnectAcceptCarrier(signConnectAcceptCarrier(otherLink, bob.compositeKey), run.accept.accept) }
    }

    @Test
    fun ackCarrierCommitmentIsCheckedBeforeTheSignature() {
        val run = throughAccept()
        val ack = ConnectFlow.makeAck(run.request, run.accept.jws, run.relay.list(run.accept.carrier.mailbox), alice)
        // The right signer and binding, but an ML-DSA-65 key leg 1 never committed to (unsigned bytes).
        val swapped = ConnectAckCarrier(sessionId, alice.did, ack.ack.acceptHash, ack.ack.pqCarrierCapability, mallory.pqSigningPublicKey, ByteArray(XWING_CIPHERTEXT_BYTES))
        val forged = signConnectAckCarrier(swapped, CompositeSigningKey(alice.signingPrivateKey, mallory.pqSigningSeed))
        expectCode("pq_signing_key_commitment_mismatch") { verifyConnectAckCarrier(forged, ack.ack, run.request.request.initiatorPqSigningKeyCommitment) }
        expectCode("carrier_hash_mismatch") { ConnectFlow.completeAsResponder(run.accept, ack.jws, listOf(forged), bob) }
    }

    @Test
    fun handshakeGates() {
        val run = throughAccept()
        // Self-connect: the responder receiving its own request.
        expectCode("peer_mismatch") { ConnectFlow.makeAccept(run.request.jws, alice, "Me", now) }
        // An accept for another request of the same session.
        val other = ConnectFlow.makeRequest(alice, "Alice again", Instant.fromEpochSeconds(1_757_000_001), sessionId)
        expectCode("request_hash_mismatch") { ConnectFlow.makeAck(other, run.accept.jws, run.relay.list(run.accept.carrier.mailbox), alice) }
        expectCode("session_mismatch") { ConnectFlow.makeAck(run.request, run.accept.jws, emptyList(), alice, pathSessionId = "00000000-0000-4000-8000-000000000000") }
        expectCode("not_own_message") { ConnectFlow.makeAck(run.request, run.accept.jws, emptyList(), mallory) }

        val ack = ConnectFlow.makeAck(run.request, run.accept.jws, run.relay.list(run.accept.carrier.mailbox), alice)
        ack.carrier.post(run.relay)
        val carriers = run.relay.list(ack.carrier.mailbox)
        // The ack answering a different accept (Bob re-answered the same request).
        val reAccept = ConnectFlow.makeAccept(run.request.jws, bob, "Bob", Instant.fromEpochSeconds(1_757_000_002))
        expectCode("accept_hash_mismatch") { ConnectFlow.completeAsResponder(reAccept, ack.jws, carriers, bob) }
        // An ack signed by someone other than the leg-1 initiator.
        val malloryAck = ConnectAck(sessionId, mallory.did, ack.ack.acceptHash, ack.ack.keyConfirmation, ack.ack.pqCarrierCapability, ack.ack.pqCarrierHash)
        expectCode("peer_mismatch") { ConnectFlow.completeAsResponder(run.accept, signConnectAck(malloryAck, mallory.signingPrivateKey).jws, carriers, bob) }
        // A wrong key-confirmation tag.
        val badTag = ConnectAck(sessionId, alice.did, ack.ack.acceptHash, ByteArray(32) { 1 }, ack.ack.pqCarrierCapability, ack.ack.pqCarrierHash)
        expectCode("tag_mismatch") { ConnectFlow.completeAsResponder(run.accept, signConnectAck(badTag, alice.signingPrivateKey).jws, carriers, bob) }
        // The genuine ack still completes.
        ConnectFlow.completeAsResponder(run.accept, ack.jws, carriers, bob)
    }

    @Test
    fun linkSizesStayUnderTheCap() {
        fun sizes(aliceName: String, bobName: String): List<Int> {
            val run = throughAccept(aliceName, bobName)
            val ack = ConnectFlow.makeAck(run.request, run.accept.jws, run.relay.list(run.accept.carrier.mailbox), alice)
            return listOf(run.request.link(), run.accept.link(), ack.link()).map { utf8ByteLength(it) }
        }
        // TRANSPORT.md §14.4 measured 674/918/747 and, with 256-character names, 1010/1260. The exact
        // size moves by a few bytes with the keys (canonical JSON writes "/" in base64 as "\/").
        fun near(expected: List<Int>, actual: List<Int>) =
            assertTrue(expected.zip(actual).all { (e, a) -> kotlin.math.abs(e - a) <= 16 }, "sizes $actual, spec $expected")
        val short = sizes("Alice", "Bob")
        near(listOf(674, 918, 747), short)
        val long = sizes("a".repeat(256), "b".repeat(256))
        near(listOf(1010, 1260, 747), long)
        assertTrue((short + long).all { it <= MAX_CONNECT_LINK_UTF8_BYTES })
        // Building refuses a link over the cap; a p= fragment on a connect path is invalid_link.
        val big = JwsPurpose.CONNECT_REQUEST.headerSegment + "." + toBase64Url(ByteArray(1200)) + "." + toBase64Url(ByteArray(64))
        expectCode("link_too_long") { buildConnectLink(LinkKind.CONNECT_REQUEST, sessionId, big) }
        expectCode("invalid_link") { parseLink("https://$LINK_HOST${LinkKind.CONNECT_REQUEST.pathPrefix}$sessionId#p=AAAA", LINK_HOST, LinkKind.CONNECT_REQUEST) }
    }
}

class OneScanFlowTest {
    private val shower = identity(0x41)
    private val scanner = identity(0x71)
    private val mallory = identity(0xA1)
    private val sessionId = "123e4567-e89b-12d3-a456-426614174001"

    private fun invite() = OneScanFlow.makeInvite(shower, "Shower", sessionId, Instant.fromEpochSeconds(1_757_000_600))

    @Test
    fun oneScanHappyPath() {
        val shown = invite()
        val scanned = OneScanFlow.scan(shown.qrText)
        assertEquals(shown.qrPayloadHash, scanned.qrPayloadHash)
        val deposit = OneScanFlow.makeDeposit(scanned, scanner, "Scanner")
        val opened = OneScanFlow.openDeposit(shown, shower, deposit.toCanonicalBytes())
        assertEquals(deposit.depositBindingHash(), opened.depositHash)
        val (confirm, showerPair) = OneScanFlow.makeConfirm(shown, shower, opened)
        val scannerPair = OneScanFlow.openConfirm(scanned, scanner, deposit.depositBindingHash(), confirm.toCanonicalBytes())
        assertContentEquals(showerPair.pairSecret.rawRepresentation, scannerPair.pairSecret.rawRepresentation)
        assertEquals(showerPair.mailboxAddress, scannerPair.mailboxAddress)
        assertContentEquals(shower.pqSigningPublicKey, scannerPair.peer.pqSigningPublicKey)
    }

    @Test
    fun qrCommitmentGuardsTheShowersKey() {
        val shown = invite()
        val scanned = OneScanFlow.scan(shown.qrText)
        val deposit = OneScanFlow.makeDeposit(scanned, scanner, "Scanner")
        val opened = OneScanFlow.openDeposit(shown, shower, deposit.toCanonicalBytes())
        // An impostor who knows the shower's X25519 and Ed25519 keys but not its ML-DSA-65 key.
        val impostor = PairIdentity(shower.signingPrivateKey, shower.agreementPrivateKey, mallory.pqSigningSeed, ByteArray(32) { 0x7E })
        val (confirm, _) = OneScanFlow.makeConfirm(shown, impostor, opened)
        expectCode("pq_signing_key_commitment_mismatch") { OneScanFlow.openConfirm(scanned, scanner, deposit.depositBindingHash(), confirm.toCanonicalBytes()) }
        // A later message under a pinned key: a different ML-DSA-65 key is refused.
        expectCode("pinned_pq_signing_key_mismatch") { confirm.openPinned(scanner, scanned.mailboxId, shower.did, shower.agreementPublicKey, shower.pqSigningPublicKey) }
    }

    @Test
    fun legacyQrIsRefused() {
        val legacy = canonicalBytes(jsonObjectOf(
            "capability" to "00".repeat(16),
            "expires_at" to "2025-09-04T16:00:00Z",
            "initiator_agreement_public_key" to toBase64Std(shower.agreementPublicKey),
            "initiator_did" to shower.did,
            "initiator_display_name" to "Shower",
            "session_id" to sessionId))
        expectCode("legacy_protocol") { OneScanFlow.scan(ONE_SCAN_QR_PREFIX + toBase64Url(legacy)) }
    }

    @Test
    fun depositWrapperKeyMustMatchTheSignedDeposit() {
        val shown = invite()
        val deposit = OneScanFlow.makeDeposit(OneScanFlow.scan(shown.qrText), scanner, "Scanner")
        val swapped = OneScanFirstContact(deposit.senderAgreementPublicKey, mallory.pqSigningPublicKey, deposit.envelope)
        expectCode("signature_verification_failed") { OneScanFlow.openDeposit(shown, shower, swapped.toCanonicalBytes()) }
    }
}

