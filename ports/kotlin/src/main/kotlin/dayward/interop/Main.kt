package dayward.interop
// Test-only adapter; synthetic keys only.
import dayward.*
import dayward.internal.*

fun run(r: JsonObject): ByteArray {
    fun s(k: String) = requireString(r, k)
    fun b(k: String) = fromBase64Std(s(k))
    return when (s("op")) {
        "canonical" -> encodeOneScan(OneScanKind.valueOf(s("kind").uppercase()), decodeOneScan(OneScanKind.valueOf(s("kind").uppercase()), b("payload")))
        // Wire 0.2: a PairSecret-keyed leg (`ack`, `one_scan_claim`) takes `pair_secret`; every other leg
        // `private` + `peer`.
        "tag", "verify" -> {
            val leg = ConfirmationLeg.fromString(s("leg"))
            val slots = RoleSlots(s("a_did"), b("a_key"), s("b_did"), b("b_key"))
            if (s("op") == "tag") {
                if (leg.usesPairSecret) confirmationTag(leg, s("session"), s("hash"), slots, PairSecret(b("pair_secret")))
                else confirmationTag(leg, s("session"), s("hash"), slots, b("private"), b("peer"))
            } else {
                // The port's own constant-time verification; throws DaywardError("tag_mismatch") on any mismatch.
                if (leg.usesPairSecret) verifyConfirmationTag(b("tag"), leg, s("session"), s("hash"), slots, PairSecret(b("pair_secret")))
                else verifyConfirmationTag(b("tag"), leg, s("session"), s("hash"), slots, b("private"), b("peer"))
                ByteArray(0)
            }
        }
        // The raw QR bytes as this port's QR decoder returns them, hashed.
        "qr_hash" -> utf8(toHexLower(java.security.MessageDigest.getInstance("SHA-256").digest(decodeOneScanQR(s("qr")).second)))
        "mailbox" -> {
            val invite = decodeOneScan(OneScanKind.INVITE, b("payload"))
            utf8(oneScanMailbox(fromHex(requireString(invite, "capability"))))
        }
        "deposit_hash" -> utf8(OneScanFirstContact.decode(b("payload")).depositBindingHash())
        // Wire 0.2 (field names shared by every runtime, see tools/interop/matrix.py): signing is
        // composite, so a sealing request also names the ML-DSA-65 seed (`pq_seed`); an active pair's
        // envelope is keyed from `pair_secret`.
        "seal", "first_seal" -> {
            val kemSeed = if (r.map.containsKey("kem_seed")) b("kem_seed") else ByteArray(32)
            val me = PairIdentity(b("signing"), b("private"), b("pq_seed"), kemSeed)
            if (s("op") == "first_seal") OneScanFirstContact.seal(b("payload"), me, b("peer"), s("recipient"), s("mailbox")).toCanonicalBytes()
            else canonicalBytes(jsonObjectOf("jws" to sealSignedEnvelope(b("payload"), me, PairSecret(b("pair_secret")), s("recipient"), s("mailbox")).jws))
        }
        "first_open" -> {
            val wrapper = OneScanFirstContact.decode(b("payload"))
            val senderDid = SealedEnvelope.fromCanonicalBytes(peekPayload(wrapper.envelope.jws, JwsPurpose.ENVELOPE)).senderDid
            val peer = CompositeVerifyingKey.fromDid(senderDid, wrapper.senderPqSigningPublicKey)
            openSignedBootstrapEnvelope(wrapper.envelope, peer, b("private"), wrapper.senderAgreementPublicKey, s("mailbox"), s("recipient")).second
        }
        "open" -> {
            val signed = SignedEnvelope(requireString(asObject(parseJson(b("payload"))), "jws"))
            openSignedEnvelope(signed, CompositeVerifyingKey(b("signing_public"), b("signing_pq_public")), PairSecret(b("pair_secret")), s("mailbox"), s("recipient")).second
        }
        else -> error("unknown operation")
    }
}
fun main() {
    generateSequence(::readLine).forEach { line ->
        val result = try { jsonObjectOf("ok" to true, "data" to toBase64Std(run(asObject(parseJson(line))))) }
            catch (e: DaywardError) { jsonObjectOf("ok" to false, "error" to e.message) }
            catch (e: Exception) { jsonObjectOf("ok" to false, "adapter_error" to e.toString()) }
        println(canonicalize(result))
    }
}
