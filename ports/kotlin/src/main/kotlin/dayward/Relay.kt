package dayward

import dayward.internal.*
import java.net.URL

const val MAX_MESSAGE_ID_BYTES = 256
const val MAX_BODY_BYTES = 65536
const val MAX_LIST_LIMIT = 500
const val DEFAULT_LIST_LIMIT = 100
const val DEFAULT_RETRY_AFTER_SECONDS = 60
const val MAX_RETRY_AFTER_SECONDS = 3600
const val MAX_SAFE_RELAY_INTEGER: Long = 9_007_199_254_740_991L
const val MAX_CURSOR_ADVANCE: Long = 1_000_000L

val PAIR_ID_REGEX = Regex("^[a-f0-9]{64}$")

object RelayPreflight {
    /**
     * The value checked here is a MAILBOX id (TRANSPORT.md §13.11). For an active pair's
     * long-term mailbox that is [deriveMailboxAddress], never the bare pairId, which anyone who
     * saw both DIDs can compute; during one-scan pairing it is [oneScanMailbox]. All three share
     * this 64-lowercase-hex shape.
     */
    fun checkPairId(pairId: String): String {
        if (!PAIR_ID_REGEX.matches(pairId)) throw DaywardError("bad_pair_id", "pairId must be 64 lowercase hex")
        return pairId
    }
    fun checkMessageId(messageId: String): String {
        val n = utf8ByteLength(messageId)
        if (n < 1 || n > MAX_MESSAGE_ID_BYTES) throw DaywardError("bad_message_id", "messageId 1..256 bytes")
        return messageId
    }
    fun checkBody(body: String): String {
        if (utf8ByteLength(body) > MAX_BODY_BYTES) throw DaywardError("body_too_large", "body over cap")
        return body
    }
    fun checkBaseUrl(baseUrl: String): String {
        val parts = try { URL(baseUrl) } catch (e: Exception) { throw DaywardError("insecure_relay_url", "bad url") }
        val host = parts.host?.lowercase() ?: ""
        val loopback = host in setOf("localhost", "127.0.0.1", "::1")
        if (parts.protocol == "https" || (parts.protocol == "http" && loopback)) return baseUrl.trimEnd('/')
        throw DaywardError("insecure_relay_url", "insecure")
    }
    fun clampLimit(limit: Int?): Int {
        if (limit == null) return DEFAULT_LIST_LIMIT
        return limit.coerceIn(1, MAX_LIST_LIMIT)
    }
}

data class AppendRequest(val messageId: String, val body: String) {
    fun toWire(): JsonObject {
        val m = mutableMapOf<String, JsonValue>()
        m["body"] = JsonString(body)
        m["messageId"] = JsonString(messageId)
        return JsonObject(m)
    }
    fun toJsonBytes(): ByteArray {
        // The relay DTO keys are camelCase; the canonical encoder gives them a stable sorted order.
        return canonicalBytes(toWire())
    }
    companion object {
        fun fromJson(json: String): AppendRequest {
            val o = asObject(parseJson(json))
            val mid = requireString(o, "messageId")
            val body = requireString(o, "body")
            return AppendRequest(mid, body)
        }
    }
}

data class AppendResponse(val seq: Long, val duplicate: Boolean) {
    companion object {
        fun fromJson(json: String): AppendResponse {
            val o = asObject(parseRelayJson(json))
            val seq = safeRelayInteger(o.map["seq"], "seq")
            val dup = o.map["duplicate"]
            val duplicate = if (dup is JsonBool) dup.value else false
            return AppendResponse(seq, duplicate)
        }
    }
}

/**
 * One mailbox row. [body] is untrusted text and may hold an unpaired surrogate: decode each row
 * separately and skip a row that does not decode.
 */
data class RelayMessage(val seq: Long, val messageId: String, val body: String, val receivedAt: Long) {
    companion object {
        fun fromWire(obj: JsonObject): RelayMessage {
            val seq = relayInteger(obj.map["seq"], "seq")
            val mid = requireString(obj, "messageId")
            val body = requireString(obj, "body")
            val receivedAt = relayInteger(obj.map["receivedAt"], "receivedAt")
            return RelayMessage(seq, mid, body, receivedAt)
        }
    }
}

data class ListResponse(val messages: List<RelayMessage>, val latest: Long) {
    companion object {
        fun fromJson(json: String): ListResponse {
            val o = asObject(parseRelayJson(json))
            val latest = o.map["latest"]?.let { relayInteger(it, "latest") } ?: 0L
            val msgsRaw = o.map["messages"]
            val msgs = if (msgsRaw is JsonArray) msgsRaw.list.map { asObject(it).let { obj -> RelayMessage.fromWire(obj) } } else emptyList()
            return ListResponse(msgs, latest)
        }
    }
}

private fun relayInteger(value: JsonValue?, key: String): Long {
    val number = value as? JsonNumber ?: throw DaywardError("malformed_payload", "member '$key' must be an integer")
    return exactInteger(number, "member '$key'")
}

private fun safeRelayInteger(value: JsonValue?, key: String): Long {
    val result = relayInteger(value, key)
    if (result < -MAX_SAFE_RELAY_INTEGER || result > MAX_SAFE_RELAY_INTEGER) {
        throw DaywardError("malformed_payload", "member '$key' exceeds the safe integer range")
    }
    return result
}

fun nextCursor(page: ListResponse, current: Long): Long? {
    if (page.messages.isEmpty()) return null
    if (current < 0 || current > MAX_SAFE_RELAY_INTEGER || page.latest < 0 || page.latest > MAX_SAFE_RELAY_INTEGER) return null
    for (message in page.messages) {
        if (message.seq < 1 || message.seq > MAX_SAFE_RELAY_INTEGER) return null
        if (message.seq > page.latest || message.seq - current > MAX_CURSOR_ADVANCE) return null
    }
    val highest = page.messages.maxOf { it.seq }
    return if (highest > current) highest else null
}

enum class RelayErrorCase(val wire: String) {
    NOT_FOUND("not_found"),
    METHOD_NOT_ALLOWED("method_not_allowed"),
    BAD_REQUEST("bad_request"),
    BAD_MESSAGE_ID("bad_message_id"),
    BAD_CURSOR("bad_cursor"),
    BODY_TOO_LARGE("body_too_large"),
    MAILBOX_FULL("mailbox_full"),
    RATE_LIMITED("rate_limited"),
    INTERNAL_ERROR("internal_error"),
    UNDECODABLE("undecodable");
    companion object {
        fun fromWire(s: String): RelayErrorCase? = values().find { it.wire == s }
    }
}

class RelayError(val case: RelayErrorCase, val statusCode: Int? = null, val retryAfterSeconds: Int? = null, msg: String? = null) : DaywardError(case.wire, msg) {
    val isRetryable: Boolean = case == RelayErrorCase.RATE_LIMITED || case == RelayErrorCase.INTERNAL_ERROR
}

fun parseRetryAfter(header: Any?): Int {
    if (header == null) return DEFAULT_RETRY_AFTER_SECONDS
    val n: Int? = when (header) {
        is Number -> header.toInt()
        is String -> header.toIntOrNull()
        else -> null
    }
    if (n == null || n <= 0) return DEFAULT_RETRY_AFTER_SECONDS
    return minOf(n, MAX_RETRY_AFTER_SECONDS)
}

fun mapRelayError(statusCode: Int, bodyJson: String?, retryAfterHeader: Any?): RelayError {
    var code: String? = null
    if (bodyJson != null) {
        try {
            val o = asObject(parseRelayJson(bodyJson))
            val err = o.map["error"]
            if (err is JsonString) code = err.value
        } catch (e: Exception) {
            code = null
        }
    }
    val known = setOf("not_found","method_not_allowed","bad_request","bad_message_id","bad_cursor","body_too_large","mailbox_full","rate_limited","internal_error")
    if (code != null && code in known) {
        if (code == "rate_limited") {
            return RelayError(RelayErrorCase.RATE_LIMITED, statusCode, parseRetryAfter(retryAfterHeader))
        }
        val case = RelayErrorCase.fromWire(code) ?: RelayErrorCase.UNDECODABLE
        return RelayError(case, statusCode)
    }
    if (statusCode == 429) {
        return RelayError(RelayErrorCase.RATE_LIMITED, statusCode, parseRetryAfter(retryAfterHeader))
    }
    return RelayError(RelayErrorCase.UNDECODABLE, statusCode)
}

/** Holds a checked base URL. This port has no HTTP client: the application supplies the transport. */
class RelayClient(val baseUrl: String) {
    init {
        RelayPreflight.checkBaseUrl(baseUrl)
    }
}
