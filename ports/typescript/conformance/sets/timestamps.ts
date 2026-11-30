import { Instant } from '../../src/internal/time.ts';
import { expectEqual, score, type CaseHandler } from '../harness.ts';

/**
 * `timestamps.json` — the one PROTOCOL.md §6.1 rule 7 receive grammar. Accept cases name the
 * whole-second Unix time the input decodes to; reject cases must fail with `invalid_timestamp`.
 */
export const timestamps: CaseHandler = (c) =>
  score(c, () => {
    const instant = Instant.parse(c.input as string);
    if (c.expected === 'reject') return;
    expectEqual(instant.epochSeconds, c.epoch_seconds, 'epoch seconds');
  });
