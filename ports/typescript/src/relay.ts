import { fail, DaywardError } from './errors.ts';
import { isWellFormed, utf8ByteLength } from './internal/bytes.ts';
import { asObject, parseRelayJson, requireInteger, requireString } from './internal/json.ts';
import { redactPairId } from './pair-id.ts';

/**
 * The HTTPS mailbox relay client (TRANSPORT.md §13).
 *
 * A dumb, append-only mailbox keyed by a mailbox id. It performs no authentication, holds no
 * keys, and never decrypts anything.
 *
 * ═══ THE MAILBOX ID IS A BEARER CAPABILITY ═══
 *
 * Anyone who holds it can read AND write that mailbox. There is no token, no signature check
 * and no account. Holding the string is the entire authorisation. Everything below follows
 * from that: `https` only, redirects refused, no cookies, no cache, and never a full mailbox id
 * in an error — see `RelayError`, which is deliberately value-free, and `redactPairId`.
 *
 * ═══ THIS IS NOT THE PROTOCOL WIRE FORMAT ═══
 *
 * camelCase keys, integer Unix-second timestamps, no canonical-byte requirement, nothing
 * signed. Do not reuse your protocol encoder here and do not reuse this one for protocol
 * types: they must be able to version independently.
 */

// ---------------------------------------------------------------------------
// Limits — the client's preflight matches the server's own, never looser
// ---------------------------------------------------------------------------

export const MAX_MESSAGE_ID_BYTES = 256;
export const MAX_BODY_BYTES = 65_536;
export const MAX_LIST_LIMIT = 500;
export const DEFAULT_LIST_LIMIT = 100;
/** The server's default and the one to use when `Retry-After` is missing or unparseable. */
export const DEFAULT_RETRY_AFTER_SECONDS = 60;
const MAX_RETRY_AFTER_SECONDS = 3600;
export const MAX_SAFE_RELAY_INTEGER = Number.MAX_SAFE_INTEGER;
export const MAX_CURSOR_ADVANCE = 1_000_000;

/** `^[a-f0-9]{64}$` — LOWERCASE ONLY, matching the server exactly. Being more lenient is a bug. */
export function preflightPairId(value: string): string {
  if (!/^[a-f0-9]{64}$/.test(value)) fail('bad_pair_id', 'a pairId is exactly 64 lowercase hex characters');
  return value;
}

/**
 * 1–256 UTF-8 bytes, and it MUST BE UNPREDICTABLE — use a CSPRNG, a UUID.
 *
 * Dedupe at the relay is first-writer-wins, so anyone who can guess your next `messageId` and
 * holds the mailbox id writes a garbage body under it first, and your real message is then
 * accepted-and-discarded as a duplicate. That is a squatting attack and no length check
 * prevents it.
 */
export function preflightMessageId(value: string): string {
  const n = utf8ByteLength(value);
  if (n < 1 || n > MAX_MESSAGE_ID_BYTES || !isWellFormed(value)) fail('bad_message_id', `messageId is 1–${MAX_MESSAGE_ID_BYTES} UTF-8 bytes`);
  return value;
}

/** ≤ 65 536 UTF-8 BYTES. Counting characters, or UTF-16 units, lets a multibyte body through. */
export function preflightBody(value: string): string {
  if (utf8ByteLength(value) > MAX_BODY_BYTES) fail('body_too_large', `body over ${MAX_BODY_BYTES} UTF-8 bytes`);
  if (!isWellFormed(value)) fail('malformed_payload', 'an unpaired surrogate has no UTF-8 encoding');
  return value;
}

export function clampListLimit(limit: number): number {
  if (!Number.isInteger(limit)) return DEFAULT_LIST_LIMIT;
  return Math.min(Math.max(limit, 1), MAX_LIST_LIMIT);
}

// ---------------------------------------------------------------------------
// DTOs
// ---------------------------------------------------------------------------

export interface AppendRequest {
  readonly messageId: string;
  readonly body: string;
}

export interface AppendResponse {
  readonly seq: number;
  /** A duplicate is a SUCCESS, not an error. A client that retries on it retries forever. */
  readonly duplicate: boolean;
}

export interface RelayMessage {
  readonly seq: number;
  readonly messageId: string;
  readonly body: string;
  /** Stamped by the relay on receipt. NOT the sender's `sent_at`, which is inside the ciphertext. */
  readonly receivedAt: number;
}

export interface ListResponse {
  readonly messages: readonly RelayMessage[];
  /** A HIGH-WATER MARK, not a target. See `nextCursor`. */
  readonly latest: number;
}

export function encodeAppendRequest(r: AppendRequest): string {
  preflightMessageId(r.messageId);
  preflightBody(r.body);
  return JSON.stringify({ body: r.body, messageId: r.messageId });
}

export function decodeAppendResponse(json: string): AppendResponse {
  const o = asObject(parseRelayJson(json));
  const duplicate = o.duplicate;
  if (typeof duplicate !== 'boolean') fail('malformed_payload', 'append response must carry seq and duplicate');
  return { seq: requireInteger(o, 'seq'), duplicate };
}

export function decodeListResponse(json: string): ListResponse {
  const o = asObject(parseRelayJson(json));
  const rawMessages = o.messages;
  if (!Array.isArray(rawMessages)) fail('malformed_payload', 'list response must carry messages and latest');
  const messages = rawMessages.map((value) => {
    const r = asObject(value);
    return {
      seq: requireInteger(r, 'seq'),
      messageId: requireString(r, 'messageId'),
      body: requireString(r, 'body'),
      receivedAt: requireInteger(r, 'receivedAt'),
    };
  });
  return { messages, latest: requireInteger(o, 'latest') };
}

// ---------------------------------------------------------------------------
// Cursor
// ---------------------------------------------------------------------------

/**
 * The next `since` for a page, or `null` when caught up.
 *
 * ═══ NEVER JUMP THE CURSOR TO `latest` ═══
 *
 * `latest` can legitimately exceed the highest returned `seq` in two entirely normal
 * situations: `limit` truncated the page, or rows were deleted by the 30-day retention timer.
 * Setting `since = latest` silently skips everything in between, and because cursor
 * advancement is monotonic that loss is UNRECOVERABLE.
 *
 * The maximum over the page, not the last element: the relay is not trusted, and a page
 * ending on a spuriously high `seq` would advance the cursor past undelivered messages
 * permanently.
 */
export function nextCursor(page: ListResponse, current: number): number | null {
  if (page.messages.length === 0) return null;
  if (!Number.isSafeInteger(current) || current < 0 || current > MAX_SAFE_RELAY_INTEGER) return null;
  if (!Number.isSafeInteger(page.latest) || page.latest < 0 || page.latest > MAX_SAFE_RELAY_INTEGER) return null;
  let max = page.messages[0]!.seq;
  for (const m of page.messages) {
    if (!Number.isSafeInteger(m.seq) || m.seq < 1 || m.seq > MAX_SAFE_RELAY_INTEGER) return null;
    if (m.seq > page.latest || m.seq - current > MAX_CURSOR_ADVANCE) return null;
    if (m.seq > max) max = m.seq;
  }
  // A replayed or stale page cannot move the cursor backwards. Treat it as a
  // held cursor so callers cannot accidentally re-expose rows indefinitely.
  if (max <= current) return null;
  return max;
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

export type RelayErrorCase =
  | 'not_found'
  | 'method_not_allowed'
  | 'bad_request'
  | 'bad_message_id'
  | 'bad_cursor'
  | 'body_too_large'
  | 'mailbox_full'
  | 'rate_limited'
  | 'internal_error'
  | 'undecodable';

/**
 * A typed relay failure. Deliberately VALUE-FREE apart from the retry hint and the status:
 * a plain networking error on some platforms carries the full failing URL — mailbox id and all
 * — in its payload, and this type exists partly to stop that reaching a log.
 */
export class RelayError extends Error {
  readonly case: RelayErrorCase;
  /** Only on `rate_limited`. */
  readonly retryAfterSeconds?: number;
  /** Only on `undecodable`. */
  readonly status?: number;

  constructor(kase: RelayErrorCase, extra: { retryAfterSeconds?: number; status?: number } = {}) {
    super(kase === 'undecodable' ? `undecodable, status ${String(extra.status)}` : kase);
    this.name = 'RelayError';
    this.case = kase;
    if (extra.retryAfterSeconds !== undefined) this.retryAfterSeconds = extra.retryAfterSeconds;
    if (extra.status !== undefined) this.status = extra.status;
  }

  /** `mailbox_full` is NOT retryable: there is no drain endpoint and only the 30-day timer removes a row. */
  get isRetryable(): boolean {
    return this.case === 'rate_limited' || this.case === 'internal_error';
  }
}

const KNOWN_CASES = new Set<string>([
  'not_found',
  'method_not_allowed',
  'bad_request',
  'bad_message_id',
  'bad_cursor',
  'body_too_large',
  'mailbox_full',
  'rate_limited',
  'internal_error',
]);

/**
 * Maps an HTTP failure to a typed error.
 *
 *   1. THE `error` CODE STRING IS THE SOURCE OF TRUTH, not the HTTP status — and that holds
 *      even on a 429. `not_found` riding a 500 is `not_found`, and `not_found` riding a 429
 *      (`429 {"error":"not_found"}`) is STILL `not_found`, not `rate_limited`: a 429 carrying
 *      an unambiguous, recognised code is telling you something specific, not merely
 *      rate-limiting you with an unusual status.
 *   2. A 429 falls back to RATE-LIMITED only when there is no recognised code to read — the
 *      body is absent, undecodable, or names a code this build does not know — because the
 *      backoff signal is a header, independent of the JSON. An edge proxy in front of the
 *      relay emits differently-shaped 429s and this rule is what stops you discarding the
 *      only useful thing in one. It must NOT fire when the body legitimately names one of the
 *      other eight codes, which would discard a specific, actionable answer for a generic one.
 *   3. Anything else with an unrecognised or undecodable code is opaque. Do not guess.
 *
 * The status and `Retry-After` are read BEFORE any response-size ceiling is applied, because
 * an oversized non-JSON error page — an intermediary's block page, say — would otherwise
 * discard them exactly when rule 2 is needed.
 */
export function mapRelayError(
  status: number,
  bodyJson: string | null,
  retryAfterHeader: string | number | null,
): RelayError {
  let code: string | null = null;
  if (bodyJson !== null) {
    try {
      const o = asObject(parseRelayJson(bodyJson));
      if (typeof o.error === 'string') code = o.error;
    } catch {
      code = null;
    }
  }

  if (code !== null && KNOWN_CASES.has(code)) {
    // A recognised code always wins, whatever the HTTP status — including a 429 naming
    // something other than "rate_limited" (rule 1).
    if (code === 'rate_limited') {
      return new RelayError('rate_limited', { retryAfterSeconds: parseRetryAfter(retryAfterHeader) });
    }
    return new RelayError(code as RelayErrorCase);
  }
  if (status === 429) {
    // No usable code — absent body, undecodable body, or an unrecognised `error` string — so
    // the 429 fallback preserves the backoff signal rather than discarding it (rule 2).
    return new RelayError('rate_limited', { retryAfterSeconds: parseRetryAfter(retryAfterHeader) });
  }
  return new RelayError('undecodable', { status });
}

/**
 * A non-positive value — including exactly `0` — is treated the same as an absent or
 * unparseable one. `Retry-After: 0` on a 429 is not a usable backoff: honouring it literally
 * tells the caller to retry instantly against the very limiter that just refused it, which is
 * indistinguishable in effect from having no `Retry-After` at all. (An intermediary in front
 * of the relay — an edge proxy's block page, say — has been observed answering exactly this;
 * the header parses fine as an integer, so a bound of `n < 0` alone lets it straight through.)
 */
function parseRetryAfter(header: string | number | null): number {
  if (header === null) return DEFAULT_RETRY_AFTER_SECONDS;
  const n = typeof header === 'number' ? header : Number.parseInt(header, 10);
  if (!Number.isFinite(n) || Number.isNaN(n) || n <= 0) return DEFAULT_RETRY_AFTER_SECONDS;
  return Math.min(n, MAX_RETRY_AFTER_SECONDS);
}

// ---------------------------------------------------------------------------
// The client
// ---------------------------------------------------------------------------

export interface RelayClientOptions {
  /** e.g. `https://relay.example.com`. `http` is refused except on loopback. */
  readonly baseUrl: string;
  /** Injectable for tests. Defaults to the global `fetch`. */
  readonly fetch?: typeof globalThis.fetch;
  /**
   * Bytes of response body this client will buffer. Defaults to 8 MiB, which holds a default
   * page of maximum bodies. A list page over it is asked for again with half the limit.
   */
  readonly maxResponseBytes?: number;
  /**
   * One deadline, in milliseconds, for one whole HTTP exchange: the request, the response headers
   * and every body read. Defaults to 30 000, like the other ports. A response that finishes at
   * or after it is a timeout, never a success. It does not bound a whole call: `list` makes
   * several exchanges when it has to ask for smaller pages, and `drain` at least one per page.
   */
  readonly timeoutMs?: number;
}

/** The default deadline of one HTTP exchange, matching the Go, Python and Rust clients. */
export const DEFAULT_RELAY_TIMEOUT_MS = 30_000;

const LOOPBACK = new Set(['localhost', '127.0.0.1', '[::1]', '::1']);

/**
 * The `pairId` argument of `append`, `list` and `drain` is the MAILBOX id (TRANSPORT.md §13.11).
 * For an active pair's long-term mailbox pass `deriveMailboxAddress(...)`, never the bare
 * `pairId`, which anyone who saw both DIDs can compute; during one-scan pairing pass
 * `oneScanMailbox(capability)`. All three share the 64-lowercase-hex shape `preflightPairId`
 * enforces.
 */
export class RelayClient {
  readonly #base: URL;
  readonly #fetch: typeof globalThis.fetch;
  readonly #maxResponseBytes: number;
  readonly #timeoutMs: number;

  constructor(options: RelayClientOptions) {
    const base = new URL(options.baseUrl);
    // TLS, or nothing. The one exception is loopback, for development.
    if (base.protocol !== 'https:' && !(base.protocol === 'http:' && LOOPBACK.has(base.hostname))) {
      fail('insecure_relay_url', 'a mailbox id may not cross a plaintext connection');
    }
    this.#base = base;
    this.#fetch = options.fetch ?? globalThis.fetch;
    this.#maxResponseBytes = options.maxResponseBytes ?? 8 * 1024 * 1024;
    const timeoutMs = options.timeoutMs ?? DEFAULT_RELAY_TIMEOUT_MS;
    if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
      throw new RangeError('timeoutMs must be a positive, finite number of milliseconds');
    }
    this.#timeoutMs = timeoutMs;
  }

  async append(pairId: string, request: AppendRequest): Promise<AppendResponse> {
    preflightPairId(pairId);
    const body = encodeAppendRequest(request);
    return decodeAppendResponse(await this.#exchange(this.#messagesUrl(pairId), { method: 'POST', body }, pairId));
  }

  async list(pairId: string, since: number, limit: number = DEFAULT_LIST_LIMIT): Promise<ListResponse> {
    return (await this.#page(pairId, since, clampListLimit(limit))).page;
  }

  /**
   * One page, and the limit that fitted. A page over the byte ceiling is asked for again with
   * half the limit, down to one row: the cursor only advances over rows actually returned, so a
   * smaller page loses nothing. Each request has its own deadline.
   */
  async #page(pairId: string, since: number, limit: number): Promise<{ page: ListResponse; limit: number }> {
    preflightPairId(pairId);
    if (!Number.isSafeInteger(since) || since < 0) throw new RelayError('bad_cursor');
    for (let rows = limit; ; rows = Math.floor(rows / 2)) {
      const url = this.#messagesUrl(pairId);
      url.searchParams.set('since', String(since));
      url.searchParams.set('limit', String(rows));
      let json: string;
      try {
        json = await this.#exchange(url, { method: 'GET' }, pairId);
      } catch (e) {
        if (e instanceof DaywardError && e.code === 'response_too_large' && rows > 1) continue;
        throw e;
      }
      return { page: decodeListResponse(json), limit: rows };
    }
  }

  /**
   * Pages until an empty page. A caller CANNOT infer truncation from a count — at-least-once
   * duplicates appear in no list — so "page until empty" is the only correct stop condition.
   */
  async *drain(pairId: string, since: number, limit: number = DEFAULT_LIST_LIMIT): AsyncGenerator<RelayMessage> {
    let cursor = since;
    let rows = clampListLimit(limit);
    for (;;) {
      const { page, limit: fitted } = await this.#page(pairId, cursor, rows);
      rows = fitted;
      if (page.messages.length === 0) return;
      const next = nextCursor(page, cursor);
      // `seq` is unauthenticated relay bookkeeping. Deliver parseable bodies
      // even when their numbering is contradictory, but do not persist an
      // advancement from that page. The generator returns after this page so
      // the caller can retry from the same cursor without losing a body.
      for (const m of page.messages) yield m;
      if (next === null || next <= cursor) return;
      cursor = next;
    }
  }

  #messagesUrl(pairId: string): URL {
    return new URL(`./pair/${pairId}/messages`, `${this.#base.origin}${normalizePath(this.#base.pathname)}`);
  }

  /**
   * One bounded exchange, returning the decoded 2xx body or throwing.
   *
   * A single deadline covers `fetch` (connect, request, headers) AND the body read. One
   * `AbortController` carries it: its signal goes to `fetch`, and every wait (the `fetch`
   * promise and each body read) is also raced against it, so an injected `fetch` that ignores
   * the signal is bounded too. The timer is cleared when the exchange ends.
   *
   * A response whose reading ends at or after the deadline is a timeout, however the lateness
   * shows up. A body that could not be read to its end is never returned as complete: for a
   * 2xx that is an error; a non-2xx keeps its status and `Retry-After` and is classified with
   * no body, so a 429's backoff survives.
   */
  async #exchange(url: URL, init: { method: string; body?: string }, pairId: string): Promise<string> {
    const controller = new AbortController();
    const deadline = performance.now() + this.#timeoutMs;
    const timer = setTimeout(() => {
      controller.abort(new DOMException('relay exchange deadline passed', 'TimeoutError'));
    }, this.#timeoutMs);
    // Rejects when the deadline passes. Every wait below races against it.
    const expired = new Promise<never>((_, reject) => {
      controller.signal.addEventListener('abort', () => reject(new RelayTimeout()), { once: true });
    });
    expired.catch(() => undefined);
    try {
      const res = await this.#send(url, init, controller.signal, expired);
      // Status and Retry-After are read FIRST, before any size ceiling — see `mapRelayError`.
      const status = res.status;
      const retryAfter = res.headers.get('retry-after');
      const read = await this.#readBytes(res, expired);
      const late = controller.signal.aborted || performance.now() >= deadline;
      const complete = read.complete && !late;
      if (res.ok && !complete) {
        throw new DaywardError(
          late ? 'response_timeout' : 'transport_failed',
          late ? 'relay request failed: TimeoutError' : 'relay request failed: incomplete response body',
        );
      }
      if (res.ok && read.bytes === null) {
        fail('response_too_large', 'response over the client-side buffer ceiling');
      }
      const raw = complete ? read.bytes : null;
      let body: string | null = null;
      if (raw !== null) {
        try {
          body = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(raw);
        } catch {
          body = null;
        }
      }
      if (!res.ok) {
        const error = mapRelayError(status, body, retryAfter);
        error.message = `${error.message} [pair ${redactPairId(pairId)}]`;
        throw error;
      }
      if (body === null) fail('malformed_payload', 'response is not UTF-8');
      return body;
    } finally {
      clearTimeout(timer);
    }
  }

  async #send(
    url: URL,
    init: { method: string; body?: string },
    signal: AbortSignal,
    expired: Promise<never>,
  ): Promise<Response> {
    let res: Response;
    try {
      const pending = this.#fetch(url, {
        method: init.method,
        // A 3xx would re-send the capability-bearing URL wherever `Location` points.
        redirect: 'error',
        cache: 'no-store',
        signal,
        headers: {
          accept: 'application/json',
          'cache-control': 'no-store',
          ...(init.body === undefined ? {} : { 'content-type': 'application/json' }),
        },
        ...(init.body === undefined ? {} : { body: init.body }),
      });
      // A late rejection or a late response from a fetch that lost the race is dropped.
      pending.then(
        (late) => {
          if (signal.aborted) void late.body?.cancel().catch(() => undefined);
        },
        () => undefined,
      );
      res = await Promise.race([pending, expired]);
    } catch (e) {
      // The URL contains the mailbox id. Nothing derived from the platform's error may escape.
      const late = signal.aborted || e instanceof RelayTimeout;
      throw new DaywardError(
        late ? 'response_timeout' : 'transport_failed',
        `relay request failed: ${late ? 'TimeoutError' : classify(e)}`,
      );
    }
    return res;
  }

  /**
   * Reads the body against the deadline. `bytes` is `null` over the size ceiling;
   * `complete` is false when the stream errored or the deadline passed before it ended.
   */
  async #readBytes(
    res: Response,
    expired: Promise<never>,
  ): Promise<{ bytes: Uint8Array | null; complete: boolean }> {
    const contentLength = res.headers.get('content-length');
    if (contentLength !== null && /^\d+$/.test(contentLength.trim())) {
      try {
        if (BigInt(contentLength.trim()) > BigInt(this.#maxResponseBytes)) {
          await res.body?.cancel();
          return { bytes: null, complete: true };
        }
      } catch {
        // An unparseable or out-of-range header is not trusted; stream-count it.
      }
    }
    if (res.body === null) return { bytes: new Uint8Array(), complete: true };

    const reader = res.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      for (;;) {
        const pending = reader.read();
        pending.catch(() => undefined);
        let result: Awaited<typeof pending>;
        try {
          result = await Promise.race([pending, expired]);
        } catch {
          // A reset, a stream error or the deadline: the body is NOT complete.
          void reader.cancel().catch(() => undefined);
          return { bytes: null, complete: false };
        }
        if (result.done) break;
        const chunk = result.value;
        total += chunk.byteLength;
        if (total > this.#maxResponseBytes) {
          await reader.cancel();
          return { bytes: null, complete: true };
        }
        chunks.push(chunk);
      }
    } finally {
      try {
        reader.releaseLock();
      } catch {
        // A read still pending on a canceled stream; the stream is abandoned either way.
      }
    }
    const bytes = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return { bytes, complete: true };
  }
}

/** The internal rejection of the deadline race. Never escapes this module. */
class RelayTimeout extends Error {}

function normalizePath(path: string): string {
  return path.endsWith('/') ? path : `${path}/`;
}

/** Reduces a platform error to a value-free label. Never the message, which carries the URL. */
function classify(e: unknown): string {
  if (typeof e === 'object' && e !== null && 'name' in e) return String((e as { name: unknown }).name);
  return 'unknown';
}
