import { MAILBOX_ADDRESS_INFO_PREFIX, mailboxAddressFromPairSecretBytes } from '../../src/mailbox-address.ts';
import { fromBase64Url } from '../../src/internal/bytes.ts';
import { expectEqual, score, type CaseHandler } from '../harness.ts';

/**
 * `mailbox_address.json` — the secret long-term mailbox address of an active pair
 * (TRANSPORT.md §13.11), from a given 32-byte PairSecret and pairId. Accept cases also pin the
 * HKDF info string.
 */
export const mailboxAddress: CaseHandler = (c) =>
  score(c, () => {
    const pairId = c.pair_id as string;
    const address = mailboxAddressFromPairSecretBytes(fromBase64Url(c.pair_secret_b64 as string), pairId);
    if (c.expected === 'reject') return;
    expectEqual(address, c.mailbox_address, 'mailbox address');
    expectEqual(MAILBOX_ADDRESS_INFO_PREFIX + pairId, c.hkdf_info_utf8, 'HKDF info');
  });
