package dayward.internal

import dayward.DaywardError
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.util.Base64

fun utf8(s: String): ByteArray = s.toByteArray(Charsets.UTF_8)

/** Strict UTF-8: malformed input is refused, never replaced with U+FFFD. */
fun decodeUtf8(b: ByteArray, code: String = "malformed_payload"): String {
    try {
        return Charsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(b))
            .toString()
    } catch (e: CharacterCodingException) {
        throw DaywardError(code, "invalid UTF-8")
    }
}

/** Whether [s] contains a UTF-16 surrogate that is not half of a pair. Such text has no UTF-8 form. */
fun hasUnpairedSurrogate(s: CharSequence): Boolean {
    var i = 0
    while (i < s.length) {
        val c = s[i]
        if (c.isHighSurrogate()) {
            if (i + 1 >= s.length || !s[i + 1].isLowSurrogate()) return true
            i += 2
        } else {
            if (c.isLowSurrogate()) return true
            i += 1
        }
    }
    return false
}

fun utf8ByteLength(s: String): Int = s.toByteArray(Charsets.UTF_8).size

fun scalarCount(s: String): Int {
    var n = 0
    var i = 0
    while (i < s.length) {
        val c = s[i]
        if (c.isHighSurrogate() && i + 1 < s.length && s[i+1].isLowSurrogate()) {
            i += 2
        } else {
            i += 1
        }
        n += 1
    }
    return n
}

fun concat(vararg parts: ByteArray): ByteArray {
    var total = 0
    for (p in parts) total += p.size
    val out = ByteArray(total)
    var at = 0
    for (p in parts) {
        p.copyInto(out, at)
        at += p.size
    }
    return out
}

fun u32be(n: Int): ByteArray = byteArrayOf(((n ushr 24) and 0xFF).toByte(), ((n ushr 16) and 0xFF).toByte(), ((n ushr 8) and 0xFF).toByte(), (n and 0xFF).toByte())
fun u32beLong(n: Long): ByteArray = byteArrayOf(((n ushr 24) and 0xFF).toByte(), ((n ushr 16) and 0xFF).toByte(), ((n ushr 8) and 0xFF).toByte(), (n and 0xFF).toByte())

fun lp32(fields: List<ByteArray>): ByteArray {
    val parts = mutableListOf<ByteArray>()
    for (f in fields) {
        parts.add(u32be(f.size))
        parts.add(f)
    }
    return concat(*parts.toTypedArray())
}

fun bytesEqual(a: ByteArray, b: ByteArray): Boolean {
    if (a.size != b.size) return false
    var diff = 0
    for (i in a.indices) diff = diff or (a[i].toInt() xor b[i].toInt())
    return diff == 0
}

fun constantTimeEqual(a: ByteArray, b: ByteArray): Boolean {
    if (a.size != b.size) return false
    var diff = 0
    for (i in a.indices) diff = diff or (a[i].toInt() xor b[i].toInt())
    return diff == 0
}

fun toHexLower(b: ByteArray): String {
    val sb = StringBuilder(b.size * 2)
    for (v in b) sb.append(String.format("%02x", v.toInt() and 0xFF))
    return sb.toString()
}

fun fromHex(s: String, code: String = "malformed_payload"): ByteArray {
    if (s.length % 2 != 0 || !s.matches(Regex("^[0-9a-fA-F]*$"))) throw DaywardError(code, "not hexadecimal")
    val out = ByteArray(s.length / 2)
    for (i in out.indices) out[i] = s.substring(i*2, i*2+2).toInt(16).toByte()
    return out
}

fun toBase64Std(b: ByteArray): String = Base64.getEncoder().encodeToString(b)

/**
 * Standard base64 with padding (PROTOCOL.md §6.1 rule 8). The JDK decoder accepts missing padding
 * and non-zero trailing bits, so the decoded bytes are re-encoded and compared.
 */
fun fromBase64Std(s: String, code: String = "malformed_payload"): ByteArray {
    val out = try {
        Base64.getDecoder().decode(s)
    } catch (e: IllegalArgumentException) {
        throw DaywardError(code, "not standard base64")
    }
    if (toBase64Std(out) != s) throw DaywardError(code, "non-canonical standard base64")
    return out
}

fun toBase64Url(b: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(b)

/**
 * Unpadded base64url (PROTOCOL.md §5.4). The JDK decoder ignores non-zero trailing bits, so the
 * decoded bytes are re-encoded and compared: otherwise one signed JWS has several spellings, all
 * of which verify and each of which has a different binding hash.
 */
fun fromBase64Url(s: String, code: String = "malformed_base64"): ByteArray {
    if (s.contains("=")) throw DaywardError("unexpected_padding", "base64url must be unpadded")
    if (!s.matches(Regex("^[A-Za-z0-9_-]*$"))) throw DaywardError(code, "not base64url")
    val out = try {
        val padded = s + "=".repeat((4 - s.length % 4) % 4)
        Base64.getUrlDecoder().decode(padded)
    } catch (e: IllegalArgumentException) {
        throw DaywardError(code, "malformed base64url")
    }
    if (toBase64Url(out) != s) throw DaywardError(code, "non-canonical base64url")
    return out
}

fun fromBase64UrlAllowEmpty(s: String, code: String = "malformed_base64"): ByteArray {
    if (s.isEmpty()) return ByteArray(0)
    return fromBase64Url(s, code)
}
