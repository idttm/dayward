package dayward.interop
// Test-only adapter; synthetic keys only.
import dayward.*
import dayward.internal.*
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters

fun run(r: JsonObject): ByteArray {
    fun s(k: String) = requireString(r, k)
    fun b(k: String) = fromBase64Std(s(k))
    return when (s("op")) {
        "canonical" -> encodeOneScan(OneScanKind.valueOf(s("kind").uppercase()), decodeOneScan(OneScanKind.valueOf(s("kind").uppercase()), b("payload")))
        "tag" -> confirmationTag(ConfirmationLeg.fromString(s("leg")), s("session"), s("hash"), RoleSlots(s("a_did"), b("a_key"), s("b_did"), b("b_key")), b("private"), b("peer"))
        // The port's own constant-time verification; throws DaywardError("tag_mismatch") on any mismatch.
        "verify" -> {
            verifyConfirmationTag(b("tag"), ConfirmationLeg.fromString(s("leg")), s("session"), s("hash"), RoleSlots(s("a_did"), b("a_key"), s("b_did"), b("b_key")), b("private"), b("peer"))
            ByteArray(0)
        }
        // The raw QR bytes as this port's QR decoder returns them, hashed.
        "qr_hash" -> utf8(toHexLower(java.security.MessageDigest.getInstance("SHA-256").digest(decodeOneScanQR(s("qr")).second)))
        "mailbox" -> {
            val invite = decodeOneScan(OneScanKind.INVITE, b("payload"))
            utf8(oneScanMailbox(fromHex(requireString(invite, "capability"))))
        }
        "deposit_hash" -> utf8(OneScanFirstContact.decode(b("payload")).depositBindingHash())
        "seal", "first_seal" -> {
            val did = encodeDidKey(Ed25519PrivateKeyParameters(b("signing"), 0).generatePublicKey().encoded)
            if (s("op") == "first_seal") OneScanFirstContact.seal(b("payload"), b("signing"), b("private"), b("peer"), did, s("recipient"), s("mailbox")).toCanonicalBytes()
            else canonicalBytes(jsonObjectOf("jws" to sealSignedEnvelope(b("payload"), b("signing"), b("private"), b("peer"), did, s("recipient"), s("mailbox")).jws))
        }
        "first_open" -> OneScanFirstContact.decode(b("payload")).open(b("private"), s("mailbox"), s("recipient")).first
        "open" -> {
            val signed = SignedEnvelope(requireString(asObject(parseJson(b("payload"))), "jws"))
            openSignedEnvelope(signed, b("signing_public"), b("private"), b("peer"), s("mailbox"), s("recipient")).second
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
