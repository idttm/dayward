import { deepStrictEqual, ok, rejects, strictEqual, throws } from 'node:assert/strict';
import { describe, it } from 'node:test';

import {
  DEFAULT_RETRY_AFTER_SECONDS,
  MAX_CURSOR_ADVANCE,
  MAX_SAFE_RELAY_INTEGER,
  RelayClient,
  RelayError,
  decodeListResponse,
  mapRelayError,
  nextCursor,
  redactPairId,
} from '../src/index.ts';

const PAIR = 'a1'.repeat(32);

function stubFetch(
  handler: (url: URL, init: RequestInit) => { status: number; body: string; headers?: Record<string, string> },
): typeof globalThis.fetch {
  return (async (input: unknown, init: RequestInit = {}) => {
    const url = input instanceof URL ? input : new URL(String(input));
    const r = handler(url, init);
    return new Response(r.body, { status: r.status, headers: r.headers ?? { 'content-type': 'application/json' } });
  }) as typeof globalThis.fetch;
}

describe('RelayClient', () => {
  it('rejects duplicate JSON members recursively, including escaped names', () => {
    for (const payload of [
      '{"a":1,"a":2}',
      '{"a":1,"\\u0061":2}',
      '{"outer":{"x":1,"\\u0078":2}}',
    ]) {
      throws(() => decodeListResponse(payload));
    }
    throws(() => decodeListResponse('{"latest":0,"\\u006catest":1,"messages":[]}'));
  });

  it('holds the cursor for unsafe, inconsistent, or overlarge relay jumps', () => {
    const message = (seq: number) => ({ seq, messageId: String(seq), body: 'opaque', receivedAt: 1 });
    const good = { latest: 7, messages: [message(1), message(7)] };
    strictEqual(nextCursor(good, 0), 7);
    for (const page of [
      { latest: 3, messages: [message(4)] },
      { latest: MAX_CURSOR_ADVANCE + 1, messages: [message(MAX_CURSOR_ADVANCE + 1)] },
      { latest: MAX_SAFE_RELAY_INTEGER + 1, messages: [message(MAX_SAFE_RELAY_INTEGER + 1)] },
    ]) {
      strictEqual(nextCursor(page, 0), null);
    }
    strictEqual(nextCursor({ latest: 1, messages: [message(1)] }, -1), null);
    strictEqual(nextCursor({ latest: 1, messages: [message(1)] }, 1), null);
  });

  it('counts streamed response bytes before decoding multibyte text', async () => {
    const client = new RelayClient({
      baseUrl: 'https://relay.example',
      maxResponseBytes: 2,
      fetch: stubFetch(() => ({ status: 200, body: '€' })),
    });
    await rejects(
      () => client.list(PAIR, 0),
      (e: { code?: string }) => e.code === 'response_too_large',
    );
  });

  it('cancels a chunked response as soon as the byte ceiling is crossed', async () => {
    let canceled = false;
    let reads = 0;
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        reads += 1;
        controller.enqueue(new Uint8Array(4));
      },
      cancel() {
        canceled = true;
      },
    });
    const client = new RelayClient({
      baseUrl: 'https://relay.example',
      maxResponseBytes: 5,
      fetch: (async () => new Response(stream, { status: 200 })) as typeof globalThis.fetch,
    });
    await rejects(() => client.list(PAIR, 0));
    ok(canceled, 'the response stream must be canceled at the byte ceiling');
    ok(reads <= 3, `streamed only a bounded number of chunks, got ${reads}`);
  });

  it('refuses a plaintext base URL, because a mailbox id is a bearer capability', () => {
    throws(
      () => new RelayClient({ baseUrl: 'http://relay.example' }),
      (e: { code?: string }) => e.code === 'insecure_relay_url',
    );
    throws(
      () => new RelayClient({ baseUrl: 'ftp://127.0.0.1' }),
      (e: { code?: string }) => e.code === 'insecure_relay_url',
    );
    // Loopback is the one development exception.
    new RelayClient({ baseUrl: 'http://127.0.0.1:8787' });
  });

  it('appends with camelCase keys and reports a duplicate as a success', async () => {
    let seenBody = '';
    const client = new RelayClient({
      baseUrl: 'https://relay.example',
      fetch: stubFetch((url, init) => {
        strictEqual(url.pathname, `/pair/${PAIR}/messages`);
        seenBody = String(init.body);
        return { status: 200, body: '{"duplicate":true,"seq":7}' };
      }),
    });
    const res = await client.append(PAIR, { messageId: 'm-1', body: 'opaque' });
    strictEqual(seenBody, '{"body":"opaque","messageId":"m-1"}');
    deepStrictEqual(res, { seq: 7, duplicate: true });
  });

  it('clamps a caller-supplied limit into 1…500 rather than round-tripping a bad_request', async () => {
    let limit = '';
    const client = new RelayClient({
      baseUrl: 'https://relay.example',
      fetch: stubFetch((url) => {
        limit = url.searchParams.get('limit') ?? '';
        return { status: 200, body: '{"latest":0,"messages":[]}' };
      }),
    });
    await client.list(PAIR, 0, 9999);
    strictEqual(limit, '500');
  });

  it('pages until an EMPTY page, never jumping the cursor to `latest`', async () => {
    // `latest` is 99 from the first response onward. A client that resumes from it skips
    // everything in between, and because cursor advancement is monotonic that is permanent.
    const pages = [
      '{"latest":99,"messages":[{"body":"a","messageId":"m1","receivedAt":1,"seq":1},{"body":"c","messageId":"m3","receivedAt":3,"seq":3}]}',
      '{"latest":99,"messages":[{"body":"g","messageId":"m7","receivedAt":7,"seq":7}]}',
      '{"latest":99,"messages":[]}',
    ];
    const cursors: string[] = [];
    let n = 0;
    const client = new RelayClient({
      baseUrl: 'https://relay.example',
      fetch: stubFetch((url) => {
        cursors.push(url.searchParams.get('since') ?? '');
        return { status: 200, body: pages[n++] as string };
      }),
    });

    const seen: number[] = [];
    for await (const m of client.drain(PAIR, 0)) seen.push(m.seq);
    deepStrictEqual(seen, [1, 3, 7]);
    deepStrictEqual(cursors, ['0', '3', '7']);
  });

  it('delivers rows while holding the cursor for inconsistent metadata', async () => {
    const client = new RelayClient({
      baseUrl: 'https://relay.example',
      fetch: stubFetch(() => ({
        status: 200,
        body: '{"latest":1,"messages":[{"body":"forged","messageId":"m1","receivedAt":1,"seq":2}]}',
      })),
    });
    const seen: number[] = [];
    for await (const message of client.drain(PAIR, 0)) seen.push(message.seq);
    deepStrictEqual(seen, [2]);
  });

  it('classifies a 429 from an intermediary with an unusable body, and keeps the header', async () => {
    const client = new RelayClient({
      baseUrl: 'https://relay.example',
      fetch: stubFetch(() => ({
        status: 429,
        body: '<html>blocked by your network</html>',
        headers: { 'retry-after': '15', 'content-type': 'text/html' },
      })),
    });
    await rejects(
      () => client.list(PAIR, 0),
      (e: RelayError) => e.case === 'rate_limited' && e.retryAfterSeconds === 15,
    );
  });

  it('never puts a full pairId in an error message', async () => {
    const client = new RelayClient({
      baseUrl: 'https://relay.example',
      fetch: stubFetch(() => ({ status: 404, body: '{"error":"not_found"}' })),
    });
    await rejects(
      () => client.list(PAIR, 0),
      (e: RelayError) => {
        ok(!e.message.includes(PAIR), 'the capability must not reach a log line');
        ok(e.message.includes(redactPairId(PAIR)));
        return e.case === 'not_found';
      },
    );
  });

  it('mailbox_full is terminal — there is no drain endpoint and only the 30-day timer frees a row', () => {
    strictEqual(new RelayError('mailbox_full').isRetryable, false);
    strictEqual(new RelayError('rate_limited').isRetryable, true);
  });

  it('treats `Retry-After: 0` as absent, never as an instant-retry instruction', () => {
    // The defect this pins: `Retry-After: 0` on a 429 is not a usable backoff. Honouring it
    // literally tells the caller to retry instantly against the very limiter that just
    // refused it. The original guard rejected only NEGATIVE values, which let a
    // present-and-parseable "0" straight through — observed for real from an edge proxy's
    // block page in front of the relay.
    const zero = mapRelayError(429, '{"error":"rate_limited"}', '0');
    strictEqual(zero.case, 'rate_limited');
    strictEqual(zero.retryAfterSeconds, DEFAULT_RETRY_AFTER_SECONDS);

    // For contrast: the header-ABSENT case, kept alongside the zero case on purpose. This
    // assertion is true on BOTH sides of the defect above — an absent header and a rejected
    // zero both fall back to the same default — so it could never, by itself, have caught the
    // bug. Only a PRESENT header reading exactly "0" exercises the code path that broke.
    const absent = mapRelayError(429, '{"error":"rate_limited"}', null);
    strictEqual(absent.case, 'rate_limited');
    strictEqual(absent.retryAfterSeconds, DEFAULT_RETRY_AFTER_SECONDS);
  });

  it('lets a recognized error code riding a 429 take precedence over rate_limited', () => {
    // TRANSPORT.md §13.4 rule 1/2: the `error` STRING is the source of truth, even on a 429.
    // The defect this pins: `mapRelayError` branched on `status === 429` FIRST — before ever
    // looking at a decoded body — so `429 {"error":"not_found"}` (a terminal, non-retryable
    // failure) became `rate_limited` (a retryable one), concealing the real failure and
    // inviting pointless retries against a mailbox that will never answer.
    const notFound = mapRelayError(429, '{"error":"not_found"}', '30');
    strictEqual(notFound.case, 'not_found');
    strictEqual(notFound.status, undefined);
    // not_found carries no retry-after component — it is terminal, not a backoff.
    strictEqual(notFound.retryAfterSeconds, undefined);

    // Sanity check alongside the fix: the ordinary, expected shape still works.
    const rateLimited = mapRelayError(429, '{"error":"rate_limited"}', '30');
    strictEqual(rateLimited.case, 'rate_limited');
    strictEqual(rateLimited.retryAfterSeconds, 30);

    // The fallback this fix must NOT regress: an intermediary's block page (undecodable body,
    // or no recognised code) on a 429 must still classify as rate-limited — rule 2 sub-rule 1.
    const blockPage = mapRelayError(429, '<html>blocked</html>', '15');
    strictEqual(blockPage.case, 'rate_limited');
    strictEqual(blockPage.retryAfterSeconds, 15);

    const unrecognized = mapRelayError(429, '{"error":"some_future_code"}', null);
    strictEqual(unrecognized.case, 'rate_limited');
    strictEqual(unrecognized.retryAfterSeconds, DEFAULT_RETRY_AFTER_SECONDS);
  });
});

// ---------------------------------------------------------------------------
// Deadlines (TRANSPORT.md §13): one deadline covers fetch AND the body; a response that finishes
// at or after it is a timeout; a body that could not be read to its end is never returned as
// complete, and a non-2xx keeps its status and Retry-After with no body. The transport is the
// file's fake-fetch pattern, with the body driven by a timed script. Margins are hundreds of ms.
// ---------------------------------------------------------------------------

type Step = { readonly after: number } & (
  | { readonly send: string }
  | { readonly close: true }
  | { readonly fail: Error }
);

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));
const APPEND_OK = '{"duplicate":false,"seq":1}';
const MESSAGE = { messageId: '7a0f8f10-2b3c-4d5e-8f90-a1b2c3d4e5f6', body: 'opaque' };

/** A fetch that answers at once with `status`/`headers` and plays `script` as the body. It
 *  ignores the abort signal, like a transport that cannot be cancelled. */
function scriptedFetch(status: number, headers: Record<string, string>, script: readonly Step[]): typeof globalThis.fetch {
  return (async () => {
    let canceled = false;
    const encoder = new TextEncoder();
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        void (async () => {
          for (const step of script) {
            await sleep(step.after);
            if (canceled) return;
            try {
              if ('send' in step) controller.enqueue(encoder.encode(step.send));
              else if ('close' in step) controller.close();
              else controller.error(step.fail);
            } catch {
              return;
            }
          }
        })();
      },
      cancel() {
        canceled = true;
      },
    });
    return new Response(stream, { status, headers });
  }) as typeof globalThis.fetch;
}

const isTimeout = (e: { code?: string; message?: string }) =>
  e.code === 'response_timeout' && (e.message ?? '').includes('TimeoutError');

describe('RelayClient deadline', () => {
  it('cuts a slow-drip body off at the deadline', { timeout: 10_000 }, async () => {
    // 27 bytes, one every 60 ms: about 1.6 s of body against a 500 ms deadline.
    const script: Step[] = [...APPEND_OK].map((ch) => ({ after: 60, send: ch }));
    script.push({ after: 0, close: true });
    const client = new RelayClient({
      baseUrl: 'https://relay.example',
      timeoutMs: 500,
      fetch: scriptedFetch(201, {}, script),
    });
    const started = performance.now();
    await rejects(() => client.append(PAIR, MESSAGE), isTimeout);
    const elapsed = performance.now() - started;
    ok(elapsed < 1200, `took ${Math.round(elapsed)} ms against a 500 ms deadline`);
  });

  it('treats an end of stream that arrives after the deadline as a timeout', { timeout: 10_000 }, async () => {
    // Every byte of a valid body arrives at once; only the END comes late (900 ms > 500 ms).
    const client = new RelayClient({
      baseUrl: 'https://relay.example',
      timeoutMs: 500,
      fetch: scriptedFetch(201, {}, [
        { after: 0, send: APPEND_OK },
        { after: 900, close: true },
      ]),
    });
    await rejects(() => client.append(PAIR, MESSAGE), isTimeout);
  });

  it('never returns a body cut off by a read error on a 2xx as complete', { timeout: 10_000 }, async () => {
    // What did arrive is a complete, valid append response; the stream then fails.
    const client = new RelayClient({
      baseUrl: 'https://relay.example',
      fetch: scriptedFetch(201, {}, [
        { after: 0, send: APPEND_OK },
        { after: 20, fail: new TypeError('terminated') },
      ]),
    });
    await rejects(
      () => client.append(PAIR, MESSAGE),
      (e: { code?: string; message?: string }) =>
        e.code === 'transport_failed' && (e.message ?? '').includes('incomplete response body'),
    );
  });

  it('keeps a 429 and its Retry-After when the body is cut off by a read error', { timeout: 10_000 }, async () => {
    // Read as complete, the partial body's `not_found` would win over the 429. Cut off, it is
    // dropped, and the status plus the header decide.
    const client = new RelayClient({
      baseUrl: 'https://relay.example',
      fetch: scriptedFetch(429, { 'retry-after': '30' }, [
        { after: 0, send: '{"error":"not_found"}' },
        { after: 20, fail: new TypeError('terminated') },
      ]),
    });
    await rejects(
      () => client.append(PAIR, MESSAGE),
      (e: unknown) => e instanceof RelayError && e.case === 'rate_limited' && e.retryAfterSeconds === 30,
    );
  });

  it('keeps a 429 and its Retry-After when the body ends after the deadline', { timeout: 10_000 }, async () => {
    const client = new RelayClient({
      baseUrl: 'https://relay.example',
      timeoutMs: 500,
      fetch: scriptedFetch(429, { 'retry-after': '30' }, [
        { after: 0, send: '{"error":"not_found"}' },
        { after: 900, close: true },
      ]),
    });
    await rejects(
      () => client.append(PAIR, MESSAGE),
      (e: unknown) => e instanceof RelayError && e.case === 'rate_limited' && e.retryAfterSeconds === 30,
    );
  });

  it('bounds a fetch whose headers never arrive, even when it ignores the signal', { timeout: 10_000 }, async () => {
    let signal: AbortSignal | undefined;
    const client = new RelayClient({
      baseUrl: 'https://relay.example',
      timeoutMs: 400,
      fetch: ((_input: unknown, init: RequestInit = {}) => {
        signal = init.signal ?? undefined;
        return new Promise<Response>(() => {});
      }) as typeof globalThis.fetch,
    });
    const started = performance.now();
    await rejects(() => client.list(PAIR, 0), isTimeout);
    const elapsed = performance.now() - started;
    ok(elapsed < 1200, `took ${Math.round(elapsed)} ms against a 400 ms deadline`);
    ok(signal !== undefined, 'the deadline signal is handed to fetch');
    ok(signal.aborted, 'and it is aborted when the deadline passes');
  });

  it('returns a response that finishes inside the deadline unchanged', { timeout: 10_000 }, async () => {
    const client = new RelayClient({
      baseUrl: 'https://relay.example',
      timeoutMs: 2_000,
      fetch: scriptedFetch(201, {}, [
        { after: 0, send: APPEND_OK.slice(0, 10) },
        { after: 100, send: APPEND_OK.slice(10) },
        { after: 0, close: true },
      ]),
    });
    deepStrictEqual(await client.append(PAIR, MESSAGE), { seq: 1, duplicate: false });
  });

  it('refuses a deadline that is not a positive number of milliseconds', () => {
    for (const timeoutMs of [0, -1, Number.NaN, Number.POSITIVE_INFINITY]) {
      throws(() => new RelayClient({ baseUrl: 'https://relay.example', timeoutMs }), RangeError);
    }
  });
});
