package dayward

import dayward.internal.*
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters

/** The fixed head of the mailbox address's HKDF info; the pairId follows it with no framing. */
const val MAILBOX_ADDRESS_INFO_PREFIX = "dayward/mailbox-address/v1|"

/**
 * The secret long-term mailbox address of an active pair (TRANSPORT.md §13.11):
 *
 *     Z       = X25519(myAgreementPrivateKey, peerAgreementPublicKey)
 *     address = HEX(HKDF-SHA256(IKM: Z, salt: "rendezvous-v1",
 *                               info: UTF8("dayward/mailbox-address/v1|" ‖ pairId), L: 32))
 *
 * A pairId is a hash of the two PUBLIC DIDs, so anyone who saw both — whoever photographed a
 * one-scan QR code, or saw both connect links — can compute it and fill a mailbox addressed by
 * it until real sends are refused. This address mixes in the X25519 shared secret, which only
 * the two agreement private keys can produce. Both peers get the same 64 lowercase hex
 * characters.
 *
 * It replaces the pairId ONLY as the relay mailbox id of an active pair (and any relay route
 * keyed by that id). The envelope's pair_id, the envelope key's HKDF info, dedupe and consent
 * keep the pairId; the one-scan deposit mailbox keeps [oneScanMailbox]. Both peers MUST use the
 * same rule.
 *
 * [peerPublicKey] must come from your own verified record of the pair. Throws [DaywardError]
 * `invalid_pair_id` (checked before key agreement) unless [pairId] is exactly 64 lowercase hex
 * characters, and `degenerate_agreement_key` when key agreement refuses the peer key or yields
 * an all-zero secret.
 */
fun deriveMailboxAddress(privateKey: ByteArray, peerPublicKey: ByteArray, pairId: String): String {
    checkMailboxPairId(pairId)
    if (privateKey.size != 32 || peerPublicKey.size != 32) {
        throw DaywardError("degenerate_agreement_key", "X25519 keys are 32 bytes")
    }
    val shared = ByteArray(32)
    try {
        X25519PrivateKeyParameters(privateKey, 0).generateSecret(X25519PublicKeyParameters(peerPublicKey, 0), shared, 0)
    } catch (_: Exception) {
        // BouncyCastle refuses an all-zero result here; other backends return zeros and reach
        // the check in mailboxAddressFromSharedSecret.
        throw DaywardError("degenerate_agreement_key", "X25519 key agreement failed")
    }
    return mailboxAddressFromSharedSecret(shared, pairId)
}

/**
 * [deriveMailboxAddress] from an already-computed X25519 output — for the conformance vectors,
 * and for callers whose X25519 lives elsewhere. An empty or all-zero secret is refused.
 */
fun mailboxAddressFromSharedSecret(sharedSecret: ByteArray, pairId: String): String {
    checkMailboxPairId(pairId)
    var accumulator = 0
    for (b in sharedSecret) accumulator = accumulator or (b.toInt() and 0xFF)
    if (accumulator == 0) throw DaywardError("degenerate_agreement_key", "the shared secret is empty or all zero")
    val hkdf = HKDFBytesGenerator(SHA256Digest())
    hkdf.init(HKDFParameters(sharedSecret, utf8(ENVELOPE_HKDF_SALT), utf8(MAILBOX_ADDRESS_INFO_PREFIX + pairId)))
    val out = ByteArray(32)
    hkdf.generateBytes(out, 0, 32)
    return toHexLower(out)
}

// The value is a bearer capability: never echo it into the error.
private fun checkMailboxPairId(pairId: String) {
    if (!isPairId(pairId)) throw DaywardError("invalid_pair_id", "pairId must be 64 lowercase hex characters")
}
