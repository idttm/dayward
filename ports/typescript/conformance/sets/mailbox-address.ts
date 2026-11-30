import { X25519PrivateKey, X25519PublicKey } from '../../src/keys.ts';
import {
  MAILBOX_ADDRESS_INFO_PREFIX,
  deriveMailboxAddress,
  mailboxAddressFromSharedSecret,
} from '../../src/mailbox-address.ts';
import { fromBase64Url } from '../../src/internal/bytes.ts';
import { ConformanceMismatch, expectEqual, score, type CaseHandler } from '../harness.ts';

/**
 * `mailbox_address.json` — the secret long-term mailbox address of an active pair
 * (TRANSPORT.md §13.11). `key_agreement` cases run X25519 then HKDF; `shared_secret` cases run
 * the HKDF step alone. Accept cases also pin the HKDF info and the intermediate shared secret.
 */
export const mailboxAddress: CaseHandler = (c) =>
  score(c, () => {
    const pairId = c.pair_id as string;
    let address: string;
    if (c.kind === 'key_agreement') {
      const mine = X25519PrivateKey.fromBytes(fromBase64Url(c.my_agreement_private_key_b64 as string));
      const peer = X25519PublicKey.fromBytes(fromBase64Url(c.peer_agreement_public_key_b64 as string));
      address = deriveMailboxAddress(mine, peer, pairId);
    } else if (c.kind === 'shared_secret') {
      address = mailboxAddressFromSharedSecret(fromBase64Url(c.shared_secret_b64 as string), pairId);
    } else {
      throw new ConformanceMismatch(`unhandled mailbox_address kind: ${String(c.kind)}`);
    }
    if (c.expected === 'reject') return;
    expectEqual(address, c.mailbox_address, 'mailbox address');
    expectEqual(MAILBOX_ADDRESS_INFO_PREFIX + pairId, c.hkdf_info_utf8, 'HKDF info');
    expectEqual(
      mailboxAddressFromSharedSecret(fromBase64Url(c.shared_secret_b64 as string), pairId),
      address,
      'address from the stated shared secret',
    );
  });
