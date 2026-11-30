package dayward

import dayward.internal.*
import java.security.MessageDigest

fun pairIdPreimage(didA: String, didB: String): ByteArray {
    val sorted = listOf(didA, didB).sortedWith(Comparator { a, b ->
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
    return "${sorted[0]}|${sorted[1]}".toByteArray(Charsets.UTF_8)
}

fun derivePairIdUnchecked(didA: String, didB: String): String {
    val pre = pairIdPreimage(didA, didB)
    val digest = MessageDigest.getInstance("SHA-256").digest(pre)
    return toHexLower(digest)
}

fun derivePairId(didA: String, didB: String): String {
    for (did in listOf(didA, didB)) {
        try { decodeDidKey(did) } catch (e: DaywardError) {
            throw DaywardError("invalid_did", "pairId inputs must be well-formed did:key: ${e.code}")
        }
    }
    return derivePairIdUnchecked(didA, didB)
}

fun isPairId(value: String): Boolean = value.matches(Regex("^[a-f0-9]{64}$"))
