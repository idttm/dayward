import {
  decodeAppendResponse,
  decodeListResponse,
  encodeAppendRequest,
  mapRelayError,
  nextCursor,
  preflightBody,
  preflightMessageId,
  preflightPairId,
} from '../../src/relay.ts';
import { expectEqual, fail as failCase, score, type CaseHandler, type Outcome, type VectorCase } from '../harness.ts';

/**
 * `relay_http.json` — the mailbox binding.
 *
 * Note this set's `expected_field_semantics`: for the `cursor`, `error_mapping` and
 * `*_decode` kinds, `"accept"` means THE MAPPING RAN AND MATCHED — not that the underlying
 * HTTP call succeeded. Most `error_mapping` rows are errors.
 *
 * `documented_endpoints` sits OUTSIDE `cases` on purpose (VECTOR_FORMAT.md rule 6): it is
 * transcribed reference material this package cannot execute, and scoring it would hand a
 * port a free pass for content it never touched. This handler therefore does not look at it,
 * and the case counts stay honest.
 */
export const relayHttp: CaseHandler = (c): Outcome => {
  switch (c.kind) {
    case 'append_request_encode':
      return score(c, () => {
        expectEqual(
          encodeAppendRequest({ messageId: c.message_id as string, body: c.body as string }),
          c.json_utf8,
          'append request JSON',
        );
      });

    case 'append_response_decode':
      return score(c, () => {
        const decoded = decodeAppendResponse(c.json_utf8 as string);
        expectEqual(decoded.seq, c.expected_seq, 'seq');
        expectEqual(decoded.duplicate, c.expected_duplicate, 'duplicate');
      });

    case 'cursor':
      return score(c, () => {
        const page = decodeListResponse(c.json_utf8 as string);
        expectEqual(nextCursor(page, c.current_cursor as number), c.expected_next_cursor ?? null, 'next cursor');
      });

    case 'error_mapping':
      return score(c, () => {
        const error = mapRelayError(
          c.status_code as number,
          (c.body_json_utf8 as string | null) ?? null,
          (c.retry_after_seconds as number | null) ?? null,
        );
        expectEqual(error.case, c.expected_case, 'relay error case');
        if (c.expected_retry_after_seconds !== undefined) {
          expectEqual(error.retryAfterSeconds, c.expected_retry_after_seconds, 'Retry-After');
        }
        if (c.expected_undecodable_status !== undefined) {
          expectEqual(error.status, c.expected_undecodable_status, 'undecodable status');
        }
      });

    case 'preflight':
      return score(c, () => {
        const value = valueOf(c);
        switch (c.field) {
          case 'pair_id':
            preflightPairId(value);
            return;
          case 'message_id':
            preflightMessageId(value);
            return;
          case 'body':
            preflightBody(value);
            return;
          default:
            throw new Error(`unknown preflight field '${String(c.field)}'`);
        }
      });

    default:
      return failCase(`no handler for kind '${String(c.kind)}'`);
  }
};

function valueOf(c: VectorCase): string {
  if (typeof c.value === 'string') return c.value;
  const r = c.value_repeat as { unit: string; count: number };
  return r.unit.repeat(r.count);
}
