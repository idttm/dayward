package dayward

open class DaywardError(val code: String, message: String? = null) : Exception(if (message == null) code else "$code: $message") {
    override fun toString(): String = if (message == null) code else "$code: $message"
}

fun fail(code: String, message: String? = null): Nothing = throw DaywardError(code, message)

fun failDid(code: String, msg: String? = null): Nothing = throw DaywardError(code, msg)
fun failJws(code: String, msg: String? = null): Nothing = throw DaywardError(code, msg)
fun failWire(code: String, msg: String? = null): Nothing = throw DaywardError(code, msg)
fun failEnvelope(code: String, msg: String? = null): Nothing = throw DaywardError(code, msg)
fun failKeyConf(code: String, msg: String? = null): Nothing = throw DaywardError(code, msg)
fun failLink(code: String, msg: String? = null): Nothing = throw DaywardError(code, msg)
fun failRelay(code: String, msg: String? = null): Nothing = throw DaywardError(code, msg)

object ErrorCodes {
    // did:key
    const val MISSING_PREFIX = "missing_prefix"
    const val INVALID_MULTIBASE = "invalid_multibase"
    const val OVERSIZED_BASE58_PAYLOAD = "oversized_base58_payload"
    const val INVALID_BASE58 = "invalid_base58"
    const val INVALID_MULTICODEC = "invalid_multicodec"
    const val INVALID_KEY_LENGTH = "invalid_key_length"
    const val NON_CANONICAL_PUBLIC_KEY = "non_canonical_public_key"
    const val SMALL_ORDER_PUBLIC_KEY = "small_order_public_key"
    // pairId
    const val INVALID_DID = "invalid_did"
    // JWS
    const val WRONG_PART_COUNT = "wrong_part_count"
    const val UNEXPECTED_PADDING = "unexpected_padding"
    const val MALFORMED_BASE64 = "malformed_base64"
    const val INVALID_HEADER = "invalid_header"
    const val INVALID_SIGNATURE_LENGTH = "invalid_signature_length"
    const val SIGNATURE_VERIFICATION_FAILED = "signature_verification_failed"
    // wire
    const val MALFORMED_PAYLOAD = "malformed_payload"
    const val UNKNOWN_BODY_TYPE = "unknown_body_type"
    const val UNKNOWN_INTENT = "unknown_intent"
    const val UNSUPPORTED_PROTOCOL_VERSION = "unsupported_protocol_version"
    const val UNSUPPORTED_VERSION = "unsupported_version"
    const val INVALID_SENDER_DID = "invalid_sender_did"
    const val INVALID_RECIPIENT_DID = "invalid_recipient_did"
    const val INVALID_PAIR_ID = "invalid_pair_id"
    const val INVALID_SESSION_ID = "invalid_session_id"
    const val INVALID_DISPLAY_NAME = "invalid_display_name"
    const val INVALID_AGREEMENT_KEY = "invalid_agreement_key"
    const val INVALID_REQUEST_HASH = "invalid_request_hash"
    const val INVALID_ACCEPT_HASH = "invalid_accept_hash"
    const val INVALID_KEY_CONFIRMATION = "invalid_key_confirmation"
    const val INVALID_TIMESTAMP = "invalid_timestamp"
    const val INVALID_SLOT = "invalid_slot"
    const val INVALID_TITLE = "invalid_title"
    const val INVALID_LOCATION = "invalid_location"
    const val INVALID_NOTE = "invalid_note"
    const val INVALID_PROPOSAL_ID = "invalid_proposal_id"
    const val INVALID_ROUND = "invalid_round"
    const val INVALID_NONCE = "invalid_nonce"
    const val INVALID_OUTCOME = "invalid_outcome"
    const val UNPAIR_KIND_MISMATCH = "unpair_kind_mismatch"
    const val INVALID_REASON = "invalid_reason"
    const val THREAD_TEXT_EMPTY = "thread_text_empty"
    const val THREAD_TEXT_CONTROL_CHARACTER = "thread_text_control_character"
    const val THREAD_TEXT_TOO_LONG = "thread_text_too_long"
    const val THREAD_EXPIRES_AT_OUT_OF_RANGE = "thread_expires_at_out_of_range"
    const val INVALID_TEXT = "invalid_text"
    // envelope
    const val PAIR_ID_MISMATCH = "pair_id_mismatch"
    const val RECIPIENT_MISMATCH = "recipient_mismatch"
    const val SENDER_BINDING_MISMATCH = "sender_binding_mismatch"
    const val AEAD_AUTHENTICATION_FAILED = "aead_authentication_failed"
    const val MALFORMED_SEALED_BYTES = "malformed_sealed_bytes"
    const val INVALID_SENDER_DID_ENV = "invalid_sender_did"
    // key confirmation
    const val MALFORMED_AGREEMENT_KEY = "malformed_agreement_key"
    const val NON_CANONICAL_AGREEMENT_KEY = "non_canonical_agreement_key"
    const val DEGENERATE_AGREEMENT_KEY = "degenerate_agreement_key"
    const val INVALID_ACCEPT_HASH_KC = "invalid_accept_hash"
    const val TAG_MISMATCH = "tag_mismatch"
    // links
    const val WRONG_SCHEME = "wrong_scheme"
    const val WRONG_HOST = "wrong_host"
    const val UNSUPPORTED_PATH = "unsupported_path"
    const val MISSING_CONTEXT_ID = "missing_context_id"
    const val INVALID_CONTEXT_ID = "invalid_context_id"
    const val MISSING_FRAGMENT = "missing_fragment"
    const val INVALID_FRAGMENT_PAYLOAD = "invalid_fragment_payload"
    const val PAYLOAD_TOO_LARGE = "payload_too_large"
    const val PROOF_OF_POSSESSION_FAILED = "proof_of_possession_failed"
    const val CONTEXT_ID_MISMATCH = "context_id_mismatch"
    const val SESSION_MISMATCH = "session_mismatch"
    const val INVALID_LINK = "invalid_link"
    const val LEGACY_PROTOCOL = "legacy_protocol"
    const val LINK_TOO_LONG = "link_too_long"
    /** Freshness (PROTOCOL.md §8.7, §8.11): connect legs 1–2 and a one-scan invite past its deadline. */
    const val EXPIRED = "expired"
    const val SENT_IN_FUTURE = "sent_in_future"
    // relay
    const val BAD_PAIR_ID = "bad_pair_id"
    const val BAD_MESSAGE_ID = "bad_message_id"
    const val BODY_TOO_LARGE = "body_too_large"
    const val INSECURE_RELAY_URL = "insecure_relay_url"
    const val BAD_CURSOR = "bad_cursor"
    const val BAD_REQUEST = "bad_request"
    const val NOT_FOUND = "not_found"
    const val METHOD_NOT_ALLOWED = "method_not_allowed"
    const val MAILBOX_FULL = "mailbox_full"
    const val RATE_LIMITED = "rate_limited"
    const val INTERNAL_ERROR = "internal_error"
    const val UNDECODABLE = "undecodable"
}
