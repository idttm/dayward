import { fail, isDaywardError, type DaywardErrorCode } from './errors.ts';
import { Instant } from './internal/time.ts';
import { fromBase64Url, toBase64Url, utf8, utf8ByteLength } from './internal/bytes.ts';
import { canonicalBytes } from './internal/json.ts';
import { LEGACY_PROTECTED_HEADERS, PINNED_PROTECTED_HEADERS } from './jws.ts';
import {
  verifyConnectAccept,
  verifyConnectAck,
  verifyConnectRequest,
  type ConnectAccept,
  type ConnectAck,
  type ConnectRequest,
} from './connect.ts';
import { encodeProtocolMessage, decodeProtocolMessage, type ProtocolMessage } from './wire.ts';

/**
 * Link carriage (TRANSPORT.md §14) — the URLs a HUMAN forwards.
 *
 * The payload rides in the FRAGMENT, which browsers and operating systems never send to a
 * server: opening one of these performs no network request and the payload never touches the
 * host named in it. The link is fully self-contained.
 */

export interface LinkConfig {
  /**
   * Configuration, not protocol — but a client MUST pin one host and reject every other. Compared
   * case-sensitively, like the scheme. Whitespace is refused: trim pasted text before parsing.
   */
  readonly host: string;
}

/** The host the conformance vectors use. It is test data, not a service: pass your own config. */
export const DEFAULT_LINK_CONFIG: LinkConfig = { host: 'share.example.com' };

export const INVITE_PATH_PREFIX = '/i/';
export const CONNECT_PATH_PREFIXES = {
  request: '/connect/',
  accept: '/connect-accept/',
  ack: '/connect-ack/',
} as const;

export type ConnectLegName = keyof typeof CONNECT_PATH_PREFIXES;

const SCHEME = 'https://';
const FRAGMENT_PREFIX = 'p=';
/** Connect links (wire 0.2) carry the compact JWS verbatim after `j=` (TRANSPORT.md §14.2). */
const CONNECT_FRAGMENT_PREFIX = 'j=';
const COMPACT_JWS = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;
/** Every connect link MUST stay at or under this many UTF-8 bytes (TRANSPORT.md §14.4). */
export const MAX_CONNECT_LINK_UTF8_BYTES = 1536;

/** Checked BEFORE base64 decoding, and measured in UTF-8 BYTES, not characters. */
export const MAX_FRAGMENT_UTF8_BYTES = 32_768;
/** Checked BEFORE JSON decoding. `32768 × 3/4 = 24576` exactly, so the two caps coincide. */
export const MAX_DECODED_PAYLOAD_BYTES = 24_576;

const CONTEXT_ID = /^[A-Za-z0-9._-]{1,128}$/;
const CONTROL_OR_SPACE = /[\u0000-\u0020\u007f]/;
const UUID = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

// ---------------------------------------------------------------------------
// Building
// ---------------------------------------------------------------------------

function buildUrl(host: string, prefix: string, segment: string, payload: Uint8Array): string {
  return `https://${host}${prefix}${segment}#${FRAGMENT_PREFIX}${toBase64Url(payload)}`;
}

export function buildInviteLink(message: ProtocolMessage, config: LinkConfig = DEFAULT_LINK_CONFIG): string {
  const contextId = message.header.contextId;
  if (!CONTEXT_ID.test(contextId)) fail('invalid_context_id', 'context_id is not a legal path segment');
  return buildUrl(config.host, INVITE_PATH_PREFIX, contextId, canonicalBytes(encodeProtocolMessage(message)));
}

export function buildConnectLink(
  leg: ConnectLegName,
  compactJws: string,
  sessionId: string,
  config: LinkConfig = DEFAULT_LINK_CONFIG,
): string {
  if (!UUID.test(sessionId)) fail('invalid_link', 'a connect link path segment must be a UUID');
  if (!COMPACT_JWS.test(compactJws)) fail('invalid_link', 'a connect fragment is a compact JWS');
  const url = `https://${config.host}${CONNECT_PATH_PREFIXES[leg]}${sessionId}#${CONNECT_FRAGMENT_PREFIX}${compactJws}`;
  // A sender MUST NOT build a longer link: it reports this and shares nothing (§14.4).
  if (utf8ByteLength(url) > MAX_CONNECT_LINK_UTF8_BYTES) {
    fail('link_too_long', `a connect link is at most ${MAX_CONNECT_LINK_UTF8_BYTES} UTF-8 bytes`);
  }
  return url;
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------


/**
 * The URL grammar and the size caps. Everything here runs BEFORE any decode of the payload,
 * and every check is in the order §8.6 fixes: scheme, then host, then path.
 *
 * All of it runs on the RAW string. `URL` strips control characters, resolves dot segments and
 * drops default ports, and each of those can turn an invalid link into a valid one.
 *
 * Both caps exist because a link's payload is self-contained with no server to pre-validate
 * it, and because a JSON decoder materialises the whole value tree in memory before any
 * field-level validation runs. Field caps are real guards that run far too late to bound the
 * expensive step.
 */
function parseShell(
  url: string,
  prefix: string,
  config: LinkConfig,
  onSegment: (segment: string) => void,
  fragmentPrefix: string = FRAGMENT_PREFIX,
): ParsedFragment {
  const connect = fragmentPrefix === CONNECT_FRAGMENT_PREFIX;
  // 1. Scheme FIRST, before host or path are trusted for anything.
  if (!url.startsWith(SCHEME)) fail('wrong_scheme', 'a Dayward link is https, always');
  // 2. The raw text (TRANSPORT.md §14.3 step 2).
  if (CONTROL_OR_SPACE.test(url)) fail('invalid_link', 'a link carries no space or control character');
  const pathAt = url.indexOf('/', SCHEME.length);
  const hashAt = url.indexOf('#');
  const authority = pathAt < 0 ? url.slice(SCHEME.length) : url.slice(SCHEME.length, pathAt);
  // A query, a percent-escape or a second segment stays in `path` and fails `onSegment`.
  const path = pathAt < 0 ? '' : url.slice(pathAt, hashAt < 0 ? url.length : hashAt);
  if (connect) {
    if (authority.includes('@')) fail('invalid_link', 'a connect link carries no user information');
    if (authority.includes(':')) fail('invalid_link', 'a connect link carries no port');
    if (url.includes('%')) fail('invalid_link', 'a connect link carries no percent-escape');
    if (path.includes('?') || authority.includes('?')) fail('invalid_link', 'a connect link carries no query');
    if (path.split('/').some((s) => s === '.' || s === '..')) fail('invalid_link', 'a connect link carries no dot segment');
  }
  // 3. Host. 4. Path prefix.
  if (authority !== config.host) fail('wrong_host', `expected host ${config.host}`);
  if (!path.startsWith(prefix)) fail('unsupported_path', `expected path prefix ${prefix}`);
  // 5. The connect-link cap, before anything is decoded (§14.4: a receiver SHOULD refuse here).
  if (connect && utf8ByteLength(url) > MAX_CONNECT_LINK_UTF8_BYTES) {
    fail('link_too_long', `a connect link is at most ${MAX_CONNECT_LINK_UTF8_BYTES} UTF-8 bytes`);
  }

  // 6. The path segment.
  const segment = path.slice(prefix.length);
  onSegment(segment);

  // 7. A fragment, non-empty.
  if (hashAt < 0) fail('missing_fragment', 'the payload rides in the fragment');
  const fragment = url.slice(hashAt + 1);
  if (fragment.length === 0) fail('missing_fragment', 'empty fragment');
  // 8. The 0.6 connect grammar, `p=` + base64url({"jws":…}): refused as such, never decoded (§14.2).
  if (connect && fragment.startsWith(FRAGMENT_PREFIX)) {
    fail('legacy_protocol', "a Dayward 0.6 connect link ('#p='): the other device must update");
  }
  // 9. The fragment's own prefix, non-empty after it.
  if (!fragment.startsWith(fragmentPrefix)) fail('invalid_fragment_payload', `the fragment must begin with '${fragmentPrefix}'`);
  const text = fragment.slice(fragmentPrefix.length);
  if (text.length === 0) fail('invalid_fragment_payload', 'empty payload');
  if (connect && !COMPACT_JWS.test(text)) fail('invalid_fragment_payload', 'the fragment is not a compact JWS');

  // 10. BYTES, not characters. A fragment of 4-byte emoji passes a character check while
  // occupying four times the cap — and the fragment is untrusted text that has not yet been
  // proven to be base64url at all.
  if (utf8ByteLength(text) > MAX_FRAGMENT_UTF8_BYTES) {
    fail('payload_too_large', `fragment over ${MAX_FRAGMENT_UTF8_BYTES} UTF-8 bytes`);
  }
  return { segment, text };
}

interface ParsedFragment {
  readonly segment: string;
  /** The fragment after its prefix, size-capped but not yet decoded. */
  readonly text: string;
}

/** base64url → bytes, with the decoded-payload cap checked before any JSON decode. */
function decodeFragmentPayload(text: string): Uint8Array {
  const payload = fromBase64Url(text, 'invalid_fragment_payload', 'invalid_fragment_payload');
  if (payload.length > MAX_DECODED_PAYLOAD_BYTES) {
    fail('payload_too_large', `decoded payload over ${MAX_DECODED_PAYLOAD_BYTES} bytes`);
  }
  return payload;
}

export interface ParsedInviteLink {
  readonly contextId: string;
  readonly message: ProtocolMessage;
}

/**
 * Parses an `/i/` link.
 *
 * ═══ WHAT AN `/i/` PAYLOAD IS NOT (§14.6) ═══
 *
 * It is plain base64url-encoded JSON. No signature, no MAC, no encryption. Anyone who can
 * modify the link text can rewrite the message freely, and anyone who sees the link reads the
 * whole proposal. So: it tells you NOTHING about who sent it — do not attribute it, do not
 * display it as from a known contact, and do not let it modify any state associated with a
 * pair. A finalize arriving this way is attacker-choosable in full; a counter can claim any
 * round. Every one of those checks is the receiver's job and none of it is in this function.
 */
export function parseInviteLink(url: string, config: LinkConfig = DEFAULT_LINK_CONFIG): ParsedInviteLink {
  const shell = parseShell(url, INVITE_PATH_PREFIX, config, (segment) => {
    if (segment.length === 0) fail('missing_context_id', 'the path segment carries the context id');
    if (!CONTEXT_ID.test(segment)) fail('invalid_context_id', 'context id is not [A-Za-z0-9._-]{1,128}');
  });

  const message = decodeProtocolMessage(decodeFragmentPayload(shell.text));
  // The path segment is DISPLAY-ONLY and the header is the wire truth — but they MUST NOT be
  // allowed to disagree, or a tampered path silently relabels which thread this belongs to.
  if (message.header.contextId !== shell.segment) {
    fail('context_id_mismatch', 'the path segment and the header name different contexts');
  }
  return { contextId: shell.segment, message };
}

export interface ParsedConnectLink<T> {
  readonly sessionId: string;
  readonly compactJws: string;
  readonly value: T;
}

type LegResult = {
  request: ConnectRequest;
  accept: ConnectAccept;
  ack: ConnectAck;
};

const VERIFIERS = {
  request: verifyConnectRequest,
  accept: verifyConnectAccept,
  ack: verifyConnectAck,
} as const;

/** The JWS layer's own reasons (§5, `jws.json`); a connect LINK collapses them all. */
const JWS_FAILURES: ReadonlySet<DaywardErrorCode> = new Set<DaywardErrorCode>([
  'wrong_part_count', 'unexpected_padding', 'malformed_base64', 'invalid_header',
  'invalid_signature_length', 'signature_verification_failed', 'sender_binding_mismatch',
]);

const PURPOSES = {
  request: 'connect_request',
  accept: 'connect_accept',
  ack: 'connect_ack',
} as const;

/**
 * Parses and verifies one connect leg.
 *
 * A parser MUST be told which leg it expects and reject a different prefix outright — three
 * prefixes rather than one disambiguated by content is deliberate. But note carefully what
 * `reject_connect_accept_on_connect_path` proves: **the path prefix is NOT a security
 * boundary.** Every leg's fragment is the same shape, `j=<compact JWS>`, so a leg-2 payload
 * delivered under the leg-1 path DECODES CLEANLY. Only the
 * pinned JWS purpose header catches it, one layer later. Nothing may be trusted until that
 * header has been compared.
 */
export function parseConnectLink<L extends ConnectLegName>(
  url: string,
  leg: L,
  config: LinkConfig = DEFAULT_LINK_CONFIG,
): ParsedConnectLink<LegResult[L]> {
  const shell = parseShell(url, CONNECT_PATH_PREFIXES[leg], config, (segment) => {
    if (!UUID.test(segment)) fail('invalid_link', 'the connect path segment must be a UUID');
  }, CONNECT_FRAGMENT_PREFIX);

  const compactJws = shell.text;
  // 10. The decoded-payload cap bounds the JWS payload segment once base64url-decoded (§14.4).
  decodeFragmentPayload(compactJws.split('.')[1] as string);

  // 11. Proof of possession. Every failure of the leg's JWS — another leg's header, a bad
  // signature, a signer that is not the advertised DID — is ONE reason at the link layer
  // (§14.3 step 11). A payload that verifies but is not the leg's type, or a field that fails
  // its own check, keeps its own reason (`malformed_payload`, `invalid_display_name`, …).
  // The one exception: a 0.6 header is `legacy_protocol`, passed through, so the person learns
  // the other phone needs an update.
  const expectedHeaderSegment = toBase64Url(utf8(PINNED_PROTECTED_HEADERS[PURPOSES[leg]]));
  if (!compactJws.startsWith(`${expectedHeaderSegment}.`)) {
    const headerSegment = compactJws.split('.')[0] as string;
    if (LEGACY_PROTECTED_HEADERS.some((legacy) => toBase64Url(utf8(legacy)) === headerSegment)) {
      fail('legacy_protocol', 'a Dayward 0.6 JWS in a connect link: the other device must update');
    }
    fail('proof_of_possession_failed', `this is not a ${leg} leg`);
  }
  let value: LegResult[L];
  try {
    value = VERIFIERS[leg](compactJws) as LegResult[L];
  } catch (e) {
    if (isDaywardError(e) && JWS_FAILURES.has(e.code)) fail('proof_of_possession_failed', e.message);
    throw e;
  }

  // 12. The signed session_id against the path.
  if (value.sessionId !== shell.segment) {
    fail('session_mismatch', 'the signed session_id and the path segment differ');
  }

  return { sessionId: shell.segment, compactJws, value };
}

// ---------------------------------------------------------------------------
// Freshness
// ---------------------------------------------------------------------------

export interface FreshnessPolicy {
  readonly maxAgeSeconds: number;
  readonly futureToleranceSeconds: number;
}

/**
 * 72 hours back, 5 minutes forward (§8.7, §14.5).
 *
 * These numbers are APPLICATION POLICY, not protocol constants — a conformant peer must
 * tolerate whatever another implementation picks. What is normative is that the check exists
 * on legs 1 and 2 and uses a CALLER-SUPPLIED "now".
 *
 * The asymmetry is deliberate: a `sent_at` long in the past has a mundane explanation (a human
 * took a while to open a forwarded link), while one in the future has none beyond clock drift
 * — but the tolerance is not zero, because the RECEIVER's clock is not trustworthy either.
 */
export const DEFAULT_FRESHNESS: FreshnessPolicy = { maxAgeSeconds: 72 * 3600, futureToleranceSeconds: 300 };

/**
 * Exactly at either boundary is NOT a failure. The two directions are reported distinguishably
 * on purpose: a device clock more than five minutes fast makes every link report as expired,
 * forever, no matter how many times it is re-minted, and a support session that cannot tell
 * the two apart is guesswork.
 *
 * Leg 3 has NO freshness check and structurally cannot — `ConnectAck` has six fields and none
 * of them is a timestamp.
 */
export function checkFreshness(sentAt: Instant, now: Instant, policy: FreshnessPolicy = DEFAULT_FRESHNESS): void {
  const age = now.epochSeconds - sentAt.epochSeconds;
  if (age > policy.maxAgeSeconds) fail('expired', `older than ${policy.maxAgeSeconds}s`);
  if (-age > policy.futureToleranceSeconds) fail('sent_in_future', 'sent_at is implausibly far ahead');
}

export { Instant };
