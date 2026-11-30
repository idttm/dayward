import { hkdfSync } from 'node:crypto';

import { ENVELOPE_HKDF_SALT } from './envelope.ts';
import { fail } from './errors.ts';
import { assertNonZeroSharedSecret, type X25519PrivateKey, type X25519PublicKey } from './keys.ts';
import { isPairId } from './pair-id.ts';
import { toHexLower, utf8 } from './internal/bytes.ts';

/**
 * The secret long-term mailbox address of an active pair (TRANSPORT.md §13.11):
 *
 *     Z       = X25519(myAgreementPrivateKey, peerAgreementPublicKey)
 *     address = HEX(HKDF-SHA256(IKM: Z, salt: "rendezvous-v1",
 *                               info: UTF8("dayward/mailbox-address/v1|" ‖ pairId), L: 32))
 *
 * A `pairId` is a hash of the two PUBLIC DIDs, so anyone who saw both — whoever photographed a
 * one-scan QR code, or saw both connect links — can compute it, and could fill a mailbox
 * addressed by it until real sends are refused. This address mixes in the X25519 shared
 * secret, which only the two agreement private keys can produce.
 *
 * It replaces the `pairId` ONLY as the relay mailbox id of an active pair (and any relay route
 * keyed by that id). The envelope's `pair_id`, the envelope key's HKDF info, dedupe and consent
 * keep the `pairId`; the one-scan deposit mailbox keeps `oneScanMailbox`. Both peers MUST
 * use the same rule — a peer still addressing the long-term mailbox by `pairId` and one using
 * this address never see each other.
 */
export const MAILBOX_ADDRESS_INFO_PREFIX = 'dayward/mailbox-address/v1|';

/**
 * The address from your agreement private key and the peer's agreement public key. Both peers
 * get the same 64 lowercase hex characters. `peer` must come from your own verified record of
 * the pair, never from message metadata.
 *
 * Throws `invalid_pair_id` (checked before key agreement) unless `pairId` is exactly 64
 * lowercase hex characters, and `degenerate_agreement_key` when key agreement refuses the peer
 * key or yields an all-zero secret.
 */
export function deriveMailboxAddress(mine: X25519PrivateKey, peer: X25519PublicKey, pairId: string): string {
  checkPairId(pairId);
  return mailboxAddressFromSharedSecret(mine.sharedSecret(peer), pairId);
}

/**
 * The same derivation from an already-computed X25519 output — for the conformance vectors,
 * and for callers whose X25519 lives elsewhere. Refuses an empty or all-zero secret.
 */
export function mailboxAddressFromSharedSecret(sharedSecret: Uint8Array, pairId: string): string {
  checkPairId(pairId);
  if (sharedSecret.length === 0) fail('degenerate_agreement_key', 'empty shared secret');
  assertNonZeroSharedSecret(sharedSecret);
  const info = utf8(MAILBOX_ADDRESS_INFO_PREFIX + pairId);
  return toHexLower(new Uint8Array(hkdfSync('sha256', sharedSecret, utf8(ENVELOPE_HKDF_SALT), info, 32)));
}

function checkPairId(pairId: string): void {
  // The value is a bearer capability: never echo it into the error.
  if (typeof pairId !== 'string' || !isPairId(pairId)) fail('invalid_pair_id', 'pairId must be 64 lowercase hex characters');
}
