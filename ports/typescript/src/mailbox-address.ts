import { fail } from './errors.ts';
import { isPairId } from './pair-id.ts';
import { PairSecret } from './pair-secret.ts';
import { toHexLower, utf8 } from './internal/bytes.ts';

/**
 * The long-term mailbox address of an active pair (TRANSPORT.md §13.11, wire 0.2):
 *
 * ```
 * address = HEX(HKDF-SHA256(IKM = PairSecret, salt = "dayward-v2",
 *                           info = UTF8("dayward/mailbox-address/v2|" ‖ pairId), L = 32))
 * ```
 *
 * A `pairId` is a hash of two PUBLIC DIDs, so an onlooker who saw both can compute it. This
 * address needs the pair secret, which only the two devices hold. The `pairId` stays the
 * envelope's `pair_id`, the envelope key's info and the dedupe key; only the relay mailbox (and
 * every relay route keyed by it) moves to the address. Both devices of a pair must agree.
 */

/** 27 ASCII bytes, immediately followed by the 64 pairId characters — no length prefix. */
export const MAILBOX_ADDRESS_INFO_PREFIX = 'dayward/mailbox-address/v2|';

/**
 * Derives the address from the pair's secret. The `pairId` shape is checked FIRST
 * (`invalid_pair_id`), before any key material is touched.
 */
export function deriveMailboxAddress(pairSecret: PairSecret, pairId: string): string {
  if (typeof pairId !== 'string' || !isPairId(pairId)) fail('invalid_pair_id', 'pairId must be 64 lowercase hex characters');
  return toHexLower(pairSecret.derive(utf8(MAILBOX_ADDRESS_INFO_PREFIX + pairId)));
}

/** The same, from the raw 32 persisted bytes (`invalid_pair_secret_length` otherwise). */
export function mailboxAddressFromPairSecretBytes(pairSecret: Uint8Array, pairId: string): string {
  if (typeof pairId !== 'string' || !isPairId(pairId)) fail('invalid_pair_id', 'pairId must be 64 lowercase hex characters');
  return deriveMailboxAddress(PairSecret.fromBytes(pairSecret), pairId);
}
