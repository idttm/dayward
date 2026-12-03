package dayward

import dayward.internal.*

/** The fixed head of the mailbox address's HKDF info; the pairId follows it with no framing. */
const val MAILBOX_ADDRESS_INFO_PREFIX = "dayward/mailbox-address/v2|"

/**
 * The secret long-term mailbox address of an active pair (TRANSPORT.md §13.11, wire 0.2):
 *
 *     address = HEX(HKDF-SHA256(IKM: PairSecret, salt: "dayward-v2",
 *                               info: UTF8("dayward/mailbox-address/v2|" ‖ pairId), L: 32))
 *
 * A pairId is a hash of two PUBLIC DIDs, so anyone who saw both can compute it; this address needs
 * the pair's hybrid secret. Both peers hold the same secret and get the same 64 lowercase hex
 * characters. Throws `invalid_pair_id` (checked first) unless [pairId] is exactly 64 lowercase hex
 * characters.
 */
fun deriveMailboxAddress(pairSecret: PairSecret, pairId: String): String {
    checkMailboxPairId(pairId)
    return toHexLower(hkdfSha256(pairSecret.rawRepresentation, utf8(PAIR_SECRET_SALT), utf8(MAILBOX_ADDRESS_INFO_PREFIX + pairId)))
}

// The value is a bearer capability: never echo it into the error.
private fun checkMailboxPairId(pairId: String) {
    if (!isPairId(pairId)) throw DaywardError("invalid_pair_id", "pairId must be 64 lowercase hex characters")
}
