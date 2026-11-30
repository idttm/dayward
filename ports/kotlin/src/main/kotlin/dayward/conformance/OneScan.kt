package dayward.conformance
import dayward.*
import dayward.internal.*

fun oneScanHandler(c: JsonObject, set: VectorSet): Outcome = score(c) {
    fun str(k: String) = requireString(c, k)
    fun bytes(k: String) = fromBase64Url(str(k))
    fun equal(actual: Any?, expected: Any?) { if(actual != expected) throw DaywardError("conformance_mismatch", "$actual != $expected") }
    val kind = str("kind")
    when {
        kind == "first_contact_canonical_encoding" -> {
            val message = OneScanFirstContact.decode(bytes("input_json_b64"))
            if (str("expected") == "accept") equal(toBase64Url(message.toCanonicalBytes()), str("canonical_bytes_b64"))
        }
        kind.endsWith("_canonical_encoding") -> {
            val type = OneScanKind.valueOf(kind.removeSuffix("_canonical_encoding").uppercase())
            val message = decodeOneScan(type, bytes("input_json_b64"))
            if (str("expected") == "accept") equal(toBase64Url(encodeOneScan(type, message)), str("canonical_bytes_b64"))
        }
        kind == "mailbox_derivation" -> equal(oneScanMailbox(bytes("capability_b64")), str("mailbox_id_hex"))
        kind == "qr_code" -> {
            val (invite, raw) = decodeOneScanQR(str("qr_text"))
            if (str("expected") == "accept") {
                equal(toBase64Url(raw), str("canonical_bytes_b64"));equal(encodeOneScanQR(invite), str("qr_text"))
            }
        }
        kind == "check_code_digits" -> equal(renderOneScanCheckCode(bytes("material_b64")), str("check_code"))
        kind == "deposit_binding_hash" -> {
            for (field in listOf("wrapper_json_b64", "reserialized_wrapper_json_b64"))
                equal(OneScanFirstContact.decode(bytes(field)).depositBindingHash(), str("deposit_hash_hex"))
        }
        kind == "key_confirmation" -> {
            val leg = ConfirmationLeg.fromString(str("leg"))
            val slots = RoleSlots(str("initiator_did"), bytes("initiator_agreement_public_key_b64"), str("responder_did"), bytes("responder_agreement_public_key_b64"))
            val peer = bytes(if (c.map.containsKey("wrong_peer_agreement_public_key_b64")) "wrong_peer_agreement_public_key_b64" else "peer_agreement_public_key_b64")
            verifyConfirmationTag(bytes("tag_b64"), leg, str("session_id"), str("binding_hash"), slots, bytes("my_agreement_private_key_b64"), peer)
            if (str("expected") == "accept") {
                val tag = confirmationTag(leg, str("session_id"), str("binding_hash"), slots, bytes("my_agreement_private_key_b64"), peer)
                equal(toBase64Url(tag), str("tag_b64"))
                if (c.map.containsKey("check_code")) equal(renderOneScanCheckCode(tag), str("check_code"))
            }
        }
        else -> throw DaywardError("conformance_mismatch", "unknown one_scan kind")
    }
}
