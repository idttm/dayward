package dayward.internal

import dayward.DaywardError

private const val ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
private val LOOKUP = IntArray(128) { -1 }.also { arr ->
    for (i in ALPHABET.indices) arr[ALPHABET[i].code] = i
}

fun isBase58(s: String): Boolean {
    for (c in s) {
        if (c.code >= 128 || LOOKUP[c.code] < 0) return false
    }
    return true
}

fun base58Encode(bytes: ByteArray): String {
    if (bytes.isEmpty()) return ""
    var zeros = 0
    while (zeros < bytes.size && bytes[zeros] == 0.toByte()) zeros++
    val digits = mutableListOf<Int>()
    for (i in zeros until bytes.size) {
        var carry = bytes[i].toInt() and 0xFF
        for (j in digits.indices) {
            val v = digits[j] * 256 + carry
            digits[j] = v % 58
            carry = v / 58
        }
        while (carry > 0) {
            digits.add(carry % 58)
            carry /= 58
        }
    }
    val sb = StringBuilder()
    repeat(zeros) { sb.append('1') }
    for (i in digits.size - 1 downTo 0) sb.append(ALPHABET[digits[i]])
    return sb.toString()
}

fun base58Decode(s: String): ByteArray {
    if (s.isEmpty()) return ByteArray(0)
    var zeros = 0
    while (zeros < s.length && s[zeros] == '1') zeros++
    val bytes = mutableListOf<Int>() // little-endian base256
    for (i in zeros until s.length) {
        val c = s[i].code
        val value = if (c < 128) LOOKUP[c] else -1
        if (value < 0) throw DaywardError("invalid_base58", "character '${s[i]}' not in base58btc alphabet")
        var carry = value
        for (j in bytes.indices) {
            val v = bytes[j] * 58 + carry
            bytes[j] = v and 0xFF
            carry = v ushr 8
        }
        while (carry > 0) {
            bytes.add(carry and 0xFF)
            carry = carry ushr 8
        }
    }
    val out = ByteArray(zeros + bytes.size)
    for (i in bytes.indices) out[zeros + i] = bytes[bytes.size - 1 - i].toByte()
    return out
}
