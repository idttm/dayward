import { carrierMailbox, selectCarrier } from '../../src/connect.ts';
import { fromHex, utf8 } from '../../src/internal/bytes.ts';
import { expectEqual, score, type CaseHandler } from '../harness.ts';

type Candidate = { readonly hex: string } | { readonly repeat_unit_utf8: string; readonly repeat_count: number };

/**
 * `pq_carrier.json` — the carrier mailbox derivation and the selection of a carrier by hash
 * (TRANSPORT.md §13.12, PROTOCOL.md §8.10.3). SHA-256 only, fully deterministic.
 */
export const pqCarrier: CaseHandler = (c) =>
  score(c, () => {
    if (c.capability_hex !== undefined) {
      const mailbox = carrierMailbox(fromHex(c.capability_hex as string));
      if (c.expected === 'accept') expectEqual(mailbox, c.mailbox, 'carrier mailbox');
      return;
    }
    const candidates = (c.candidates as readonly Candidate[]).map((x) =>
      'hex' in x ? fromHex(x.hex) : utf8(x.repeat_unit_utf8.repeat(x.repeat_count)),
    );
    const index = selectCarrier(candidates, fromHex(c.expected_hash_hex as string));
    if (c.expected === 'accept') expectEqual(String(index), String(c.selected_index), 'selected index');
  });
