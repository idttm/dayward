package dayward

import dayward.internal.*
import java.math.BigInteger

const val DID_PREFIX = "did:key:"
val ED25519_MULTICODEC = byteArrayOf(0xED.toByte(), 0x01)
const val MAX_BASE58_PAYLOAD_BYTES = 47

private val P_LE: ByteArray = ByteArray(32) { 0xFF.toByte() }.also { it[0] = 0xED.toByte(); it[31] = 0x7F.toByte() }

private fun isAtLeastP(a: ByteArray): Boolean {
    for (i in 31 downTo 0) {
        val x = a[i].toInt() and 0xFF
        val y = P_LE[i].toInt() and 0xFF
        if (x > y) return true
        if (x < y) return false
    }
    return true
}

fun isCanonicalEd25519(key: ByteArray): Boolean {
    if (key.size != 32) return false
    val y = key.clone()
    y[31] = (y[31].toInt() and 0x7F).toByte()
    return !isAtLeastP(y)
}

fun isCanonicalX25519(key: ByteArray): Boolean {
    if (key.size != 32) return false
    // little-endian compare to p
    return !isAtLeastP(key)
}

val SMALL_ORDER_KEYS: Set<String> = setOf(
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000080",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
)

fun isSmallOrderEd25519(key: ByteArray): Boolean = toHexLower(key) in SMALL_ORDER_KEYS

fun encodeDidKey(publicKey: ByteArray): String {
    if (publicKey.size != 32) throw DaywardError("invalid_key_length", "expected 32 bytes")
    val framed = ByteArray(34)
    framed[0] = 0xED.toByte()
    framed[1] = 0x01
    System.arraycopy(publicKey, 0, framed, 2, 32)
    return DID_PREFIX + "z" + base58Encode(framed)
}

fun decodeDidKey(did: String): ByteArray {
    if (!did.startsWith(DID_PREFIX)) throw DaywardError("missing_prefix", "not a did:key")
    val methodSpecificId = did.substring(DID_PREFIX.length)
    if (!methodSpecificId.startsWith("z")) throw DaywardError("invalid_multibase", "only base58btc (z) is legal")
    val payload = methodSpecificId.substring(1)
    if (utf8ByteLength(payload) > MAX_BASE58_PAYLOAD_BYTES) throw DaywardError("oversized_base58_payload", "at most $MAX_BASE58_PAYLOAD_BYTES base58 characters")
    if (!isBase58(payload)) throw DaywardError("invalid_base58", "character outside the base58btc alphabet")
    val decoded = base58Decode(payload)
    if (decoded.size < 2 || decoded[0] != ED25519_MULTICODEC[0] || decoded[1] != ED25519_MULTICODEC[1]) throw DaywardError("invalid_multicodec", "expected 0xED 0x01")
    val key = decoded.copyOfRange(2, decoded.size)
    if (key.size != 32) throw DaywardError("invalid_key_length", "expected 32 key bytes, got ${key.size}")
    if (!isCanonicalEd25519(key)) throw DaywardError("non_canonical_public_key", "y >= p")
    if (isSmallOrderEd25519(key)) throw DaywardError("small_order_public_key", "point has small order")
    return key
}

fun isValidDidKey(did: String): Boolean = try { decodeDidKey(did); true } catch (e: DaywardError) { false }

