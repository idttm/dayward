import { fail } from './errors.ts';
import {
  decodeConnectAccept,
  decodeConnectRequest,
  encodeConnectAccept,
  encodeConnectRequest,
  type ConnectAccept,
  type ConnectRequest,
} from './connect.ts';
import { Instant } from './internal/time.ts';
import { checkedText, checkedThreadText } from './internal/validate.ts';
import {
  asObject,
  canonicalize,
  optionalString,
  parseJson,
  requireArray,
  requireInteger,
  requireString,
  type JsonObject,
  type JsonValue,
} from './internal/json.ts';

export { Instant };

/**
 * The L2/L3 message model (MESSAGES.md §9–§10).
 *
 * Wire names are snake_case; this API is camelCase. The translation lives in exactly one
 * place per type — the `decode*` / `encode*` pair below — because a global key-mangling
 * strategy is what makes a port emit `message_id` into the relay's camelCase API and
 * `messageId` into a signed payload, and one of those is a wire break you find in production.
 */

// ---------------------------------------------------------------------------
// Header
// ---------------------------------------------------------------------------

export interface MessageHeader {
  /** MUST be `"0.2"` (wire 0.2, Dayward 0.7). */
  readonly protocolVersion: string;
  /** Scopes one negotiation thread end to end. */
  readonly contextId: string;
  /** Unique within the sender's namespace. Half of the dedupe identity (§9.5). */
  readonly messageId: string;
  /** The `message_id` this message answers. OMITTED when absent — never `null`. */
  readonly causationId?: string;
  readonly sentAt: Instant;
}

export const PROTOCOL_VERSION = '0.2';

export function encodeMessageHeader(h: MessageHeader): JsonObject {
  const out: JsonObject = {
    context_id: h.contextId,
    message_id: h.messageId,
    protocol_version: h.protocolVersion,
    sent_at: h.sentAt.toISOString(),
  };
  // Rule 9: an absent optional is ABSENT. `"causation_id":null` is different bytes and
  // therefore a different signature.
  if (h.causationId !== undefined) out.causation_id = h.causationId;
  return out;
}

export function decodeMessageHeader(value: JsonValue): MessageHeader {
  const o = asObject(value);
  const header: MessageHeader = {
    protocolVersion: requireString(o, 'protocol_version'),
    contextId: requireString(o, 'context_id'),
    messageId: requireString(o, 'message_id'),
    // Floored at DECODE as well as at construction (§6.1 rule 6): two values that encode
    // identically must compare equal in memory, or a signing layer has nothing to stand on.
    sentAt: Instant.parse(requireString(o, 'sent_at')),
  };
  const causationId = optionalString(o, 'causation_id');
  return causationId === undefined ? header : { ...header, causationId };
}

// ---------------------------------------------------------------------------
// TimeSlot
// ---------------------------------------------------------------------------

export interface TimeSlot {
  readonly start: Instant;
  readonly end: Instant;
}

export function makeTimeSlot(start: Instant, end: Instant): TimeSlot {
  // Strictly after, AFTER FLOORING. A slot with a positive sub-second duration has zero
  // duration on the wire, and is therefore not a slot (MESSAGES.md §10.2).
  if (end.epochSeconds <= start.epochSeconds) fail('malformed_payload', 'slot end must be strictly after start');
  return { start, end };
}

export function encodeTimeSlot(s: TimeSlot): JsonObject {
  return { end: s.end.toISOString(), start: s.start.toISOString() };
}

export function decodeTimeSlot(value: JsonValue): TimeSlot {
  const o = asObject(value);
  return makeTimeSlot(Instant.parse(requireString(o, 'start')), Instant.parse(requireString(o, 'end')));
}

// ---------------------------------------------------------------------------
// Bodies
// ---------------------------------------------------------------------------

export interface Proposal {
  readonly proposalId: string;
  readonly slots: readonly TimeSlot[];
  readonly title: string;
  readonly location?: string;
  readonly note?: string;
}

/** A counter is a proposal plus a round, which MUST be 1 or 2. */
export interface CounterProposal extends Proposal {
  readonly round: number;
}

export interface FinalizeBody {
  readonly proposalId: string;
  readonly slot: TimeSlot;
  /** Exactly 32 hex characters. Decodes case-insensitively; MUST encode lowercase. */
  readonly nonce: string;
}

export type NegotiationOutcome =
  | { readonly outcome: 'finalized'; readonly slot: TimeSlot; readonly nonce: string }
  | { readonly outcome: 'declined' }
  | { readonly outcome: 'expired' }
  | { readonly outcome: 'cancelled' };

/**
 * The fixed, self-declaring discriminator every `UnpairNotice` carries on the wire. Checked AT
 * DECODE (`decodeUnpairNotice`) — not deferred to a later verification step — so a body that
 * declares `body_type: 'unpair_notice'` but a different `kind` is refused before anything else
 * about it is trusted. `decodeBody` only routes on `body_type`, so a `kind` mismatch has to be
 * caught here or nowhere.
 */
export const UNPAIR_NOTICE_KIND = 'rdv-unpair-v1';

/**
 * Why a pair was unpaired, as the ORIGINATING device reports it to its peer. Exactly one value
 * today — start small, widen later. An unrecognised wire string is a decode failure, never
 * mapped onto `'user_unpaired'`.
 */
export type UnpairReason = 'user_unpaired';

/**
 * The signal one device sends its peer when a human unpairs locally: "my copy of this
 * relationship is gone; yours should stop treating it as live."
 *
 * Rides the pair mailbox inside the existing SealedEnvelope, so it inherits the signature, the
 * duplicate-key refusal and the size cap — this type adds none of that itself.
 *
 * `pairId` is structural only: required and must be a string, nothing more. It is NOT
 * re-validated for shape here (no non-empty/no-control-character check the way the envelope's
 * own `pair_id` gets in `validateEnvelopeFields`) — matching `MessageHeader`'s `contextId`/
 * `messageId`, which only have to decode as a JSON string. A caller deciding whether this IS the
 * pair it expected compares `pairId` against its own independently-known context.
 */
export interface UnpairNotice {
  readonly pairId: string;
  readonly sentAt: Instant;
  readonly reason: UnpairReason;
}

/**
 * The `ask` and `tell` bodies (MESSAGES.md §9.8) — the protocol's only FREE-FORM TEXT
 * payloads. Everything defined before them is structured: slots, hashes, keys, closed
 * vocabularies. That is what the validation below exists to contain.
 *
 * Three things about them have no analogue elsewhere in this file:
 *
 *   1. ONE INTENT CARRIES BOTH. `thread.message.v1` is the intent for `ask` AND for `tell`
 *      (§9.4), the way `meet.invite.v1` has always carried four bodies. `intent` and
 *      `body_type` are two independent fields and neither may be inferred from the other, so
 *      nothing here keys a body decoder off an intent — `decodeBody` never sees the intent.
 *   2. THE CAPS ARE ASYMMETRIC ON PURPOSE — 2000 scalars for a question, 4000 for an answer.
 *      A port giving both bodies one shared number passes exactly one of the vector set's two
 *      over-cap cases.
 *   3. NEITHER BODY CARRIES A DISCRIMINATOR OF ITS OWN — no `kind` (the deliberate opposite of
 *      `UnpairNotice` directly above), no `ask_id`, no `thread_id`. The thread is
 *      `header.context_id`, the message is `header.message_id`, and what a `tell` answers is
 *      `header.causation_id`. A body-level copy of any of the three would be a second,
 *      independent claim about the same fact, which is the shape §9.7's two-discriminator rule
 *      exists to warn about. Routing is on `body_type` alone.
 */
export interface Ask {
  /**
   * The question. No ASCII control character anywhere in the untrimmed value, non-empty once
   * the protocol's 26-scalar TRIM SET is stripped from both ends, at most
   * `ASK_TEXT_MAX_SCALARS` Unicode scalars — checked in that order, see `checkedThreadText`.
   *
   * The trim is VALIDATION-ONLY: this field is stored, encoded and signed exactly as
   * received, whitespace and all. Nothing on this path rewrites it.
   */
  readonly text: string;
  /**
   * When the question stops being worth answering, if the sender said so at all. OMITTED
   * entirely when absent, never `null` — the rule `causationId` above already follows. An
   * explicit `null` on the way IN reads as absent (lenient read, strict write).
   */
  readonly expiresAt?: Instant;
}

/**
 * A `tell` is an answer, or an unsolicited offer of information. WHETHER IT ANSWERS ANYTHING
 * IS SAID BY THE HEADER: a reply sets `header.causationId` to the ask's `messageId`, an
 * unsolicited one omits it. The body is byte-identical in the two cases, which is exactly why
 * the fact lives in the header and not here.
 */
export interface Tell {
  /** The answer. Same three checks as `Ask.text`, against `TELL_TEXT_MAX_SCALARS`. */
  readonly text: string;
}

/** §9.8. Deliberately NOT the same number as `TELL_TEXT_MAX_SCALARS`; see `Ask`. */
export const ASK_TEXT_MAX_SCALARS = 2000;
/** §9.8. Twice `ASK_TEXT_MAX_SCALARS`: a question is a question, an answer can carry more. */
export const TELL_TEXT_MAX_SCALARS = 4000;

/**
 * The fixed absolute window `ask.expires_at` is checked against — `2026-01-01T00:00:00Z`
 * through `2100-01-01T00:00:00Z`, INCLUSIVE. The same window §9.7 gives for
 * `unpair_notice.sent_at`, and the floor is the protocol's own epoch rather than the Unix one
 * so that `0` — the value a writer emits for a timestamp field it never set — is refused
 * rather than waved through.
 *
 * A PLAUSIBILITY CHECK, NOT A FRESHNESS CHECK, and the distinction is the whole point: an
 * `expires_at` in the past is VALID and the ask is simply expired, which is a fact about the
 * conversation rather than a defect in the bytes. Nothing on this path may consult a clock,
 * and nothing here does. What an expired ask means — hide it, grey it out, answer it anyway —
 * is the application's judgment.
 *
 * Checked at DECODE, unlike §9.7's, which needs an `expectedPairId` a decoder does not have.
 */
export const THREAD_EXPIRES_AT_RANGE = {
  /** `2026-01-01T00:00:00Z`. */
  minEpochSeconds: 1_767_225_600,
  /** `2100-01-01T00:00:00Z`. */
  maxEpochSeconds: 4_102_444_800,
} as const;

/** Validates an outgoing `ask`. Throws exactly what the decode path throws. */
export function makeAsk(a: Ask): Ask {
  checkedThreadText(a.text, ASK_TEXT_MAX_SCALARS, 'ask.text');
  // Text first, then the expiry, so an ask that is
  // wrong in both ways gets one answer and the same one everywhere.
  if (a.expiresAt !== undefined) checkExpiresAt(a.expiresAt);
  return a;
}

/** Validates an outgoing `tell`. */
export function makeTell(t: Tell): Tell {
  checkedThreadText(t.text, TELL_TEXT_MAX_SCALARS, 'tell.text');
  return t;
}

function checkExpiresAt(expiresAt: Instant): void {
  // `Instant` is already floored to the whole second at construction AND at parse, so the
  // in-memory value always equals the wire value and there is nothing to floor again here.
  const s = expiresAt.epochSeconds;
  if (s < THREAD_EXPIRES_AT_RANGE.minEpochSeconds || s > THREAD_EXPIRES_AT_RANGE.maxEpochSeconds) {
    fail('thread_expires_at_out_of_range', `ask.expires_at ${expiresAt.toISOString()} is not a plausible instant`);
  }
}

export type MessageBody =
  | { readonly bodyType: 'proposal'; readonly proposal: Proposal }
  | { readonly bodyType: 'counter'; readonly counter: CounterProposal }
  | { readonly bodyType: 'finalize'; readonly finalize: FinalizeBody }
  | { readonly bodyType: 'outcome'; readonly outcome: NegotiationOutcome }
  | { readonly bodyType: 'connect_request'; readonly connectRequest: ConnectRequest }
  | { readonly bodyType: 'connect_accept'; readonly connectAccept: ConnectAccept }
  | { readonly bodyType: 'unpair_notice'; readonly unpairNotice: UnpairNotice }
  | { readonly bodyType: 'ask'; readonly ask: Ask }
  | { readonly bodyType: 'tell'; readonly tell: Tell };

/**
 * The closed set of `body_type` discriminators (§9.3).
 *
 * Note the asymmetry, because it constrains anything you might want to add: there is no
 * `connect_ack` body type — the handshake grew a third leg and the body enum reserves only
 * the first two — and no type for a mandate, a consent grant or a revocation.
 */
export const BODY_TYPES = [
  'proposal',
  'counter',
  'finalize',
  'outcome',
  'connect_request',
  'connect_accept',
  // Carries an UnpairNotice: one device telling its peer that a human unpaired locally.
  // Rides the pair mailbox inside the existing SealedEnvelope, so it inherits the signature,
  // the duplicate-key refusal and the size cap — nothing here re-implements any of that.
  'unpair_notice',
  // The two free-form thread bodies (§9.8). BOTH ride the single intent 'thread.message.v1',
  // so `decodeBody` routing on `body_type` alone is not an approximation here — it is the
  // only thing that distinguishes them.
  'ask',
  'tell',
] as const;

/** The entire intent registry (§9.4). `meet.group.v1` and `task.handoff.v1` are reserved NAMES only. */
export const INTENTS = [
  'meet.invite.v1',
  // The intent an UnpairNotice message travels under (MESSAGES.md §9.4, §9.7). Settled:
  // 'pair.unpair.v1' is its own registry entry, not 'meet.invite.v1', because the notice
  // answers nothing, is not a step of any negotiation, and can arrive for a pair that never
  // negotiated anything — routing it under the meeting intent would hand a trust-revocation
  // message to the meeting negotiator.
  'pair.unpair.v1',
  // ONE intent for TWO bodies — `ask` and `tell` both (MESSAGES.md §9.4, §9.8). Not a
  // shortcut: they are two halves of one exchange (a `tell` names the `ask` it answers in
  // `header.causation_id` and shares its `context_id`), so two intents would have routed one
  // conversation to two places at the intent layer while `body_type` still discriminated the
  // payloads. An intent naming several bodies is the established shape here — 'meet.invite.v1'
  // has always carried four.
  'thread.message.v1',
] as const;
export type Intent = (typeof INTENTS)[number];

const MAX_SLOTS = 5;

export function makeProposal(p: Proposal): Proposal {
  if (p.proposalId.length === 0) fail('malformed_payload', 'proposal_id must be non-empty');
  checkText(p.title, 200, true);
  if (p.location !== undefined) checkText(p.location, 500, false);
  if (p.note !== undefined) checkText(p.note, 2000, false);
  if (p.slots.length < 1 || p.slots.length > MAX_SLOTS) {
    fail('malformed_payload', `slots must hold 1–${MAX_SLOTS} entries`);
  }
  const seen = new Set<string>();
  for (const s of p.slots) {
    const key = `${s.start.epochSeconds}/${s.end.epochSeconds}`;
    if (seen.has(key)) fail('malformed_payload', 'duplicate slot after canonicalization');
    seen.add(key);
  }
  return p;
}

const checkText = (value: string, maxScalars: number, requireNonEmpty: boolean): string =>
  checkedText(value, { maxScalars, requireNonEmpty, code: 'malformed_payload' });

function encodeProposalFields(p: Proposal): JsonObject {
  const out: JsonObject = {
    proposal_id: p.proposalId,
    slots: p.slots.map(encodeTimeSlot),
    title: p.title,
  };
  if (p.location !== undefined) out.location = p.location;
  if (p.note !== undefined) out.note = p.note;
  return out;
}

function decodeProposalFields(o: JsonObject): Proposal {
  const base = {
    proposalId: requireString(o, 'proposal_id'),
    slots: requireArray(o, 'slots').map(decodeTimeSlot),
    title: requireString(o, 'title'),
  };
  const location = optionalString(o, 'location');
  const note = optionalString(o, 'note');
  return makeProposal({
    ...base,
    ...(location === undefined ? {} : { location }),
    ...(note === undefined ? {} : { note }),
  });
}

const NONCE = /^[0-9a-fA-F]{32}$/;

export function encodeBody(body: MessageBody): JsonObject {
  switch (body.bodyType) {
    case 'proposal':
      return encodeProposalFields(body.proposal);
    case 'counter':
      return { ...encodeProposalFields(body.counter), round: body.counter.round };
    case 'finalize':
      return {
        nonce: body.finalize.nonce.toLowerCase(),
        proposal_id: body.finalize.proposalId,
        slot: encodeTimeSlot(body.finalize.slot),
      };
    case 'outcome': {
      const o = body.outcome;
      if (o.outcome !== 'finalized') return { outcome: o.outcome };
      return { nonce: o.nonce.toLowerCase(), outcome: 'finalized', slot: encodeTimeSlot(o.slot) };
    }
    case 'connect_request':
      return encodeConnectRequest(body.connectRequest);
    case 'connect_accept':
      return encodeConnectAccept(body.connectAccept);
    case 'unpair_notice':
      return {
        kind: UNPAIR_NOTICE_KIND,
        pair_id: body.unpairNotice.pairId,
        reason: body.unpairNotice.reason,
        sent_at: body.unpairNotice.sentAt.toISOString(),
      };
    case 'ask': {
      const out: JsonObject = { text: body.ask.text };
      // Absent means ABSENT (§6.1 rule 9): `"expires_at":null` is different bytes and
      // therefore a different signature. Lenient read, strict write.
      if (body.ask.expiresAt !== undefined) out.expires_at = body.ask.expiresAt.toISOString();
      return out;
    }
    case 'tell':
      // No `causation_id` echo, no id of any kind: what a tell answers is the header's
      // business, and the body is byte-identical whether it answers anything or not.
      return { text: body.tell.text };
  }
}

function decodeUnpairNotice(o: JsonObject): UnpairNotice {
  // kind first, before anything else about the body is trusted — see UNPAIR_NOTICE_KIND's doc.
  const kind = requireString(o, 'kind');
  if (kind !== UNPAIR_NOTICE_KIND) fail('unpair_kind_mismatch', `unrecognised kind '${kind}'`);
  const pairId = requireString(o, 'pair_id');
  const sentAt = Instant.parse(requireString(o, 'sent_at'));
  const reason = requireString(o, 'reason');
  if (reason !== 'user_unpaired') fail('invalid_reason', `unrecognised reason '${reason}'`);
  return { pairId, sentAt, reason };
}

/**
 * A peer's `ask` gets the identical validation an outgoing one gets — `makeAsk`, not a
 * looser decode-side copy of it. `text` is REQUIRED (a body without it is not an ask at all);
 * `expires_at` is optional, and an explicit `null` reads as absent through `optionalString`,
 * the same lenient-read/strict-write asymmetry `causation_id` already lives under.
 * `Instant.parse` floors the value to the whole second before the range check ever sees it.
 */
function decodeAsk(o: JsonObject): Ask {
  const text = requireString(o, 'text');
  const expiresAt = optionalString(o, 'expires_at');
  return makeAsk(expiresAt === undefined ? { text } : { text, expiresAt: Instant.parse(expiresAt) });
}

/**
 * `bodyType` membership is checked BEFORE `value` is even coerced to an object — not merely
 * before a type-specific decoder runs (MESSAGES.md §9.3: "reject an unrecognised body_type ...
 * before attempting to decode body"). A newer message type is free to reshape `body` entirely,
 * so "I don't recognise body_type" must win over "body doesn't look right" every time.
 */
export function decodeBody(bodyType: string, value: JsonValue): MessageBody {
  if (!(BODY_TYPES as readonly string[]).includes(bodyType)) {
    // Refused BEFORE `body` is looked at, so a hostile body never reaches any decoder.
    return fail('unknown_body_type', `unrecognised body_type '${bodyType}'`);
  }
  const o = asObject(value);
  switch (bodyType) {
    case 'proposal':
      return { bodyType: 'proposal', proposal: decodeProposalFields(o) };
    case 'counter': {
      const round = requireInteger(o, 'round');
      if (round !== 1 && round !== 2) fail('invalid_round', 'round must be 1 or 2');
      return { bodyType: 'counter', counter: { ...decodeProposalFields(o), round } };
    }
    case 'finalize': {
      const nonce = requireString(o, 'nonce');
      if (!NONCE.test(nonce)) fail('malformed_payload', 'nonce must be 32 hex characters');
      return {
        bodyType: 'finalize',
        finalize: {
          proposalId: requireString(o, 'proposal_id'),
          slot: decodeTimeSlot(o.slot as JsonValue),
          // Case-insensitive on the wire, one spelling in memory: a nonce seen-set must not
          // be fooled by a change of case (§6.1 rule 11).
          nonce: nonce.toLowerCase(),
        },
      };
    }
    case 'outcome':
      return { bodyType: 'outcome', outcome: decodeOutcome(o) };
    case 'connect_request':
      return { bodyType: 'connect_request', connectRequest: decodeConnectRequest(o) };
    case 'connect_accept':
      return { bodyType: 'connect_accept', connectAccept: decodeConnectAccept(o) };
    case 'unpair_notice':
      return { bodyType: 'unpair_notice', unpairNotice: decodeUnpairNotice(o) };
    case 'ask':
      return { bodyType: 'ask', ask: decodeAsk(o) };
    case 'tell':
      return { bodyType: 'tell', tell: makeTell({ text: requireString(o, 'text') }) };
    default:
      // Unreachable: bodyType membership is already checked above.
      return fail('unknown_body_type', `unrecognised body_type '${bodyType}'`);
  }
}

function decodeOutcome(o: JsonObject): NegotiationOutcome {
  const outcome = requireString(o, 'outcome');
  switch (outcome) {
    case 'finalized': {
      const nonce = requireString(o, 'nonce');
      if (!NONCE.test(nonce)) fail('malformed_payload', 'nonce must be 32 hex characters');
      return { outcome: 'finalized', slot: decodeTimeSlot(o.slot as JsonValue), nonce: nonce.toLowerCase() };
    }
    // `expired` is a DISTINCT outcome and must never be collapsed into `declined`: an
    // expired negotiation never got a human decision at all (§10.4).
    case 'declined':
    case 'expired':
    case 'cancelled':
      return { outcome };
    default:
      return fail('malformed_payload', `unrecognised outcome '${outcome}'`);
  }
}

// ---------------------------------------------------------------------------
// DaywardProtocolMessage
// ---------------------------------------------------------------------------

export interface ProtocolMessage {
  readonly header: MessageHeader;
  readonly intent: Intent;
  readonly body: MessageBody;
}

/** Canonical key order is `body`, `body_type`, `header`, `intent` — sorted, like everything else. */
export function encodeProtocolMessage(m: ProtocolMessage): JsonObject {
  return {
    body: encodeBody(m.body),
    body_type: m.body.bodyType,
    header: encodeMessageHeader(m.header),
    intent: m.intent,
  };
}

export function protocolMessageBytes(m: ProtocolMessage): string {
  return canonicalize(encodeProtocolMessage(m));
}

/**
 * Decodes a whole protocol message.
 *
 * `body_type` is read BEFORE `body`, and `protocol_version` is enforced here rather than at
 * one ingestion path only: §9.6 requires the check on every path that decodes a message, so the
 * link path and the relay path both inherit it from here.
 */
export function decodeProtocolMessage(input: Uint8Array | string): ProtocolMessage {
  const o = asObject(parseJson(input));
  const header = decodeMessageHeader(o.header as JsonValue);
  if (header.protocolVersion !== PROTOCOL_VERSION) {
    fail('unsupported_protocol_version', `expected '${PROTOCOL_VERSION}', got '${header.protocolVersion}'`);
  }
  const intent = requireString(o, 'intent');
  if (!(INTENTS as readonly string[]).includes(intent)) {
    fail('unknown_intent', `unrecognised intent '${intent}'`);
  }
  const bodyType = requireString(o, 'body_type');
  return { header, intent: intent as Intent, body: decodeBody(bodyType, o.body as JsonValue) };
}

export type { ConnectAccept, ConnectRequest };
