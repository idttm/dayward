package dayward.internal

import dayward.DaywardError
import java.math.BigDecimal

sealed class JsonValue
data class JsonObject(val map: Map<String, JsonValue>) : JsonValue() {
    fun get(key: String): JsonValue? = map[key]
}
data class JsonArray(val list: List<JsonValue>) : JsonValue()
data class JsonString(val value: String) : JsonValue()
data class JsonNumber(val raw: String, val bd: BigDecimal) : JsonValue()
data class JsonBool(val value: Boolean) : JsonValue()
object JsonNull : JsonValue()

/**
 * Strict JSON parser. [pairedOnly] false keeps an unpaired surrogate in a string instead of refusing
 * the document; only [parseRelayJson] uses it.
 */
class JsonParser(private val text: String, private val pairedOnly: Boolean = true) {
    private var pos = 0
    private val len = text.length

    companion object {
        // Keep recursive descent comfortably below a typical JVM stack. The
        // protocol's legitimate objects are shallow; this bound is a parser
        // resource limit, not a semantic restriction on any message field.
        const val MAX_NESTING_DEPTH = 128
    }

    fun parse(): JsonValue {
        skipWs()
        if (pos >= len) throw DaywardError("malformed_payload", "empty json")
        val v = parseValue(0)
        skipWs()
        if (pos != len) throw DaywardError("malformed_payload", "trailing data")
        return v
    }
    // JSON whitespace only; Char.isWhitespace() would also accept U+00A0, U+2028 and others.
    private fun skipWs() { while (pos < len && (text[pos] == ' ' || text[pos] == '\t' || text[pos] == '\n' || text[pos] == '\r')) pos++ }
    private fun parseValue(depth: Int): JsonValue {
        if (pos >= len) throw DaywardError("malformed_payload", "unexpected end")
        return when (text[pos]) {
            '"' -> parseString()
            '{' -> {
                if (depth >= MAX_NESTING_DEPTH) throw DaywardError("malformed_payload", "JSON nesting exceeds limit")
                parseObject(depth + 1)
            }
            '[' -> {
                if (depth >= MAX_NESTING_DEPTH) throw DaywardError("malformed_payload", "JSON nesting exceeds limit")
                parseArray(depth + 1)
            }
            't' -> { expect("true"); JsonBool(true) }
            'f' -> { expect("false"); JsonBool(false) }
            'n' -> { expect("null"); JsonNull }
            '-', in '0'..'9' -> parseNumber()
            else -> throw DaywardError("malformed_payload", "unexpected char ${text[pos]}")
        }
    }
    private fun expect(s: String) {
        if (!text.startsWith(s, pos)) throw DaywardError("malformed_payload", "expected $s")
        pos += s.length
    }
    private fun parseString(): JsonString {
        pos++ // opening "
        val sb = StringBuilder()
        while (pos < len) {
            val c = text[pos++]
            when (c) {
                '"' -> {
                    if (pairedOnly && hasUnpairedSurrogate(sb)) throw DaywardError("malformed_payload", "unpaired surrogate in string")
                    return JsonString(sb.toString())
                }
                '\\' -> {
                    if (pos >= len) throw DaywardError("malformed_payload", "unterminated escape")
                    when (val e = text[pos++]) {
                        '"', '\\', '/' -> sb.append(e)
                        'b' -> sb.append('\b')
                        'f' -> sb.append('\u000C')
                        'n' -> sb.append('\n')
                        'r' -> sb.append('\r')
                        't' -> sb.append('\t')
                        'u' -> {
                            if (pos + 4 > len) throw DaywardError("malformed_payload", "bad \\u escape")
                            val hex = text.substring(pos, pos+4)
                            if (!hex.matches(Regex("[0-9a-fA-F]{4}"))) throw DaywardError("malformed_payload", "bad \\u escape")
                            val cp = hex.toInt(16)
                            sb.append(cp.toChar())
                            pos += 4
                            // handle surrogate pairs: if high surrogate, look ahead for \u low surrogate
                            if (sb.isNotEmpty() && sb.last().isHighSurrogate() && pos + 5 < len && text[pos] == '\\' && text[pos+1] == 'u') {
                                val hex2 = text.substring(pos+2, pos+6)
                                if (hex2.matches(Regex("[0-9a-fA-F]{4}"))) {
                                    val low = hex2.toInt(16).toChar()
                                    if (low.isLowSurrogate()) {
                                        val high = sb[sb.length-1]
                                        sb.setLength(sb.length-1)
                                        val combined = Character.toCodePoint(high, low)
                                        sb.appendCodePoint(combined)
                                        pos += 6
                                    }
                                }
                            }
                        }
                        else -> throw DaywardError("malformed_payload", "bad escape \\$e")
                    }
                }
                else -> {
                    if (c.code < 0x20) throw DaywardError("malformed_payload", "unescaped control")
                    sb.append(c)
                }
            }
        }
        throw DaywardError("malformed_payload", "unterminated string")
    }
    private fun parseObject(depth: Int): JsonObject {
        pos++ // {
        skipWs()
        val map = mutableMapOf<String, JsonValue>()
        val keys = mutableSetOf<String>()
        if (pos < len && text[pos] == '}') { pos++; return JsonObject(map) }
        while (true) {
            skipWs()
            if (pos >= len || text[pos] != '"') throw DaywardError("malformed_payload", "expected string key")
            val key = (parseString() as JsonString).value
            if (!keys.add(key)) throw DaywardError("malformed_payload", "duplicate JSON object member")
            skipWs()
            if (pos >= len || text[pos] != ':') throw DaywardError("malformed_payload", "expected :")
            pos++
            skipWs()
            val v = parseValue(depth)
            map[key] = v
            skipWs()
            if (pos >= len) throw DaywardError("malformed_payload", "unterminated object")
            when (text[pos]) {
                ',' -> { pos++; continue }
                '}' -> { pos++; break }
                else -> throw DaywardError("malformed_payload", "expected , or }")
            }
        }
        return JsonObject(map)
    }
    private fun parseArray(depth: Int): JsonArray {
        pos++ // [
        skipWs()
        val list = mutableListOf<JsonValue>()
        if (pos < len && text[pos] == ']') { pos++; return JsonArray(list) }
        while (true) {
            skipWs()
            list.add(parseValue(depth))
            skipWs()
            if (pos >= len) throw DaywardError("malformed_payload", "unterminated array")
            when (text[pos]) {
                ',' -> { pos++; continue }
                ']' -> { pos++; break }
                else -> throw DaywardError("malformed_payload", "expected , or ]")
            }
        }
        return JsonArray(list)
    }
    private fun parseNumber(): JsonNumber {
        val start = pos
        if (text[pos] == '-') pos++
        if (pos >= len) throw DaywardError("malformed_payload", "bad number")
        // integer part
        if (text[pos] == '0') pos++ else if (text[pos] in '1'..'9') { while (pos < len && text[pos] in '0'..'9') pos++ } else throw DaywardError("malformed_payload", "bad number")
        // fraction
        if (pos < len && text[pos] == '.') { pos++; if (pos >= len || text[pos] !in '0'..'9') throw DaywardError("malformed_payload", "bad fraction"); while (pos < len && text[pos] in '0'..'9') pos++ }
        // exponent
        if (pos < len && (text[pos] == 'e' || text[pos] == 'E')) { pos++; if (pos < len && (text[pos] == '+' || text[pos] == '-')) pos++; if (pos >= len || text[pos] !in '0'..'9') throw DaywardError("malformed_payload", "bad exponent"); while (pos < len && text[pos] in '0'..'9') pos++ }
        val raw = text.substring(start, pos)
        val bd = try { BigDecimal(raw) } catch (e: Exception) { throw DaywardError("malformed_payload", "bad number $raw") }
        return JsonNumber(raw, bd)
    }
}

fun parseJson(text: String): JsonValue = JsonParser(text).parse()
fun parseJson(bytes: ByteArray): JsonValue = parseJson(decodeUtf8(bytes))

/**
 * [parseJson] without the surrogate rule, for relay responses only. Anyone who can write to a mailbox
 * can store a body holding an unpaired surrogate escape, and refusing the page would let that one row
 * block every other row. The body is refused when it is itself decoded.
 */
internal fun parseRelayJson(text: String): JsonValue = JsonParser(text, pairedOnly = false).parse()

fun canonicalize(value: JsonValue): String {
    val out = StringBuilder()
    writeValue(value, out)
    return out.toString()
}

fun canonicalBytes(value: JsonValue): ByteArray = canonicalize(value).toByteArray(Charsets.UTF_8)

private fun writeValue(v: JsonValue, out: StringBuilder) {
    when (v) {
        is JsonNull -> throw IllegalArgumentException("canonical JSON never contains null")
        is JsonBool -> out.append(if (v.value) "true" else "false")
        is JsonString -> writeString(v.value, out)
        is JsonNumber -> out.append(exactInteger(v, "a canonical JSON number").toString())
        is JsonArray -> {
            out.append('[')
            for (i in v.list.indices) {
                if (i > 0) out.append(',')
                writeValue(v.list[i], out)
            }
            out.append(']')
        }
        is JsonObject -> writeObject(v, out)
    }
}

private fun writeObject(obj: JsonObject, out: StringBuilder) {
    val keys = obj.map.keys.sortedWith(Comparator { a, b ->
        if (a == b) return@Comparator 0
        val ab = a.toByteArray(Charsets.UTF_8)
        val bb = b.toByteArray(Charsets.UTF_8)
        val n = minOf(ab.size, bb.size)
        for (i in 0 until n) {
            val d = (ab[i].toInt() and 0xFF) - (bb[i].toInt() and 0xFF)
            if (d != 0) return@Comparator d
        }
        ab.size - bb.size
    })
    out.append('{')
    var first = true
    for (k in keys) {
        val mv = obj.map[k] ?: continue
        if (mv is JsonNull) continue // an absent optional member is omitted, never written as null
        if (!first) out.append(',')
        first = false
        writeString(k, out)
        out.append(':')
        writeValue(mv, out)
    }
    out.append('}')
}

private fun writeString(s: String, out: StringBuilder) {
    if (hasUnpairedSurrogate(s)) throw DaywardError("malformed_payload", "unpaired surrogate in string")
    out.append('"')
    var i = 0
    while (i < s.length) {
        val cp = s.codePointAt(i)
        val charCount = Character.charCount(cp)
        when {
            cp == '"'.code -> out.append("\\\"")
            cp == '\\'.code -> out.append("\\\\")
            cp == '/'.code -> out.append("\\/")
            cp == '\b'.code -> out.append("\\b")
            cp == '\u000C'.code -> out.append("\\f")
            cp == '\n'.code -> out.append("\\n")
            cp == '\r'.code -> out.append("\\r")
            cp == '\t'.code -> out.append("\\t")
            cp < 0x20 -> out.append(String.format("\\u%04x", cp))
            else -> out.appendCodePoint(cp)
        }
        i += charCount
    }
    out.append('"')
}

// helpers for wire decoding
fun requireString(obj: JsonObject, key: String, code: String = "malformed_payload"): String {
    val v = obj.map[key] ?: throw DaywardError(code, "missing '$key'")
    if (v is JsonNull) throw DaywardError(code, "member '$key' must be a string")
    if (v !is JsonString) throw DaywardError(code, "member '$key' must be a string")
    return v.value
}

fun optionalString(obj: JsonObject, key: String): String? {
    val v = obj.map[key] ?: return null
    if (v is JsonNull) return null
    if (v !is JsonString) throw DaywardError("malformed_payload", "member '$key' must be a string when present")
    return v.value
}

fun requireArray(obj: JsonObject, key: String, code: String = "malformed_payload"): List<JsonValue> {
    val v = obj.map[key] ?: throw DaywardError(code, "missing '$key'")
    if (v !is JsonArray) throw DaywardError(code, "member '$key' must be an array")
    return v.list
}

fun requireObject(value: JsonValue, code: String = "malformed_payload"): JsonObject {
    if (value !is JsonObject) throw DaywardError(code, "expected a JSON object")
    return value
}

fun asObject(value: JsonValue): JsonObject = requireObject(value)

fun requireInteger(obj: JsonObject, key: String, code: String = "malformed_payload"): Long {
    val v = obj.map[key] ?: throw DaywardError(code, "missing '$key'")
    if (v !is JsonNumber) throw DaywardError(code, "member '$key' must be an integer")
    return exactInteger(v, "member '$key'", code)
}

/**
 * The only number conversion in this port (PROTOCOL.md §6.1 rule 10): any JSON number token whose
 * value is exactly an integer (`1`, `1.0`, `1e0`) within 64-bit signed range. The magnitude is
 * checked BEFORE the integer is built: a short token such as `1e600000000` or `1e-600000000` would
 * otherwise make BigDecimal compute a power of ten with hundreds of millions of digits.
 */
fun exactInteger(number: JsonNumber, what: String, code: String = "malformed_payload"): Long {
    val bd = number.bd
    if (bd.signum() == 0) return 0L
    val integerDigits = bd.precision().toLong() - bd.scale().toLong()
    if (integerDigits > 19) throw DaywardError(code, "$what overflows integer width")
    if (integerDigits < 1) throw DaywardError(code, "$what must be an integer")
    try {
        return bd.longValueExact()
    } catch (e: ArithmeticException) {
        throw DaywardError(code, "$what must be a 64-bit integer")
    }
}

// Builds a JsonObject from Kotlin values for encoding; null values are omitted.

fun jsonObjectOf(vararg pairs: Pair<String, Any?>): JsonObject {
    val map = mutableMapOf<String, JsonValue>()
    for ((k,v) in pairs) {
        if (v == null) continue
        map[k] = anyToJsonValue(v)
    }
    return JsonObject(map)
}

fun anyToJsonValue(v: Any?): JsonValue {
    return when (v) {
        null -> JsonNull
        is String -> JsonString(v)
        is Int -> JsonNumber(v.toString(), BigDecimal(v))
        is Long -> JsonNumber(v.toString(), BigDecimal(v))
        is Boolean -> JsonBool(v)
        is JsonValue -> v
        is ByteArray -> JsonString(java.util.Base64.getEncoder().encodeToString(v))
        is List<*> -> JsonArray(v.map { anyToJsonValue(it) })
        is Map<*,*> -> {
            val m = mutableMapOf<String, JsonValue>()
            for ((kk, vv) in v) m[kk.toString()] = anyToJsonValue(vv)
            JsonObject(m)
        }
        else -> throw IllegalArgumentException("unsupported type $v")
    }
}
