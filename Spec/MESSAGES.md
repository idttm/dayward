# Dayward protocol — §9–§12: messages, negotiation, lifecycle, consent

Part of the [Dayward protocol specification](PROTOCOL.md). Read [§1–§8](PROTOCOL.md) first —
everything here rides inside the envelope defined in §7 or inside a link defined in
[TRANSPORT.md §14](TRANSPORT.md#14-link-carriage).

All encoding rules are [§6](PROTOCOL.md#6-canonical-wire-encoding).

---

## 9. Protocol message framing (L2)

### 9.1 `DaywardProtocolMessage`

This is the plaintext that goes inside a `SealedEnvelope`, and also the entire payload of an `/i/`
link. It is the framing that makes the layers compose; without it, two implementations would each
invent their own and disagree.

| Key | Type | Rule |
|---|---|---|
| `header` | object | §9.2 |
| `intent` | string | a value from the intent registry, §9.4 |
| `body_type` | string | the discriminator, §9.3 |
| `body` | object | shape determined by `body_type` |

`body_type` is a **sibling** of `body`, not a member of it. Canonical key order is
`body`, `body_type`, `header`, `intent`.

Example skeleton (whitespace added here only for readability — the wire form has none):

```json
{"body":{ … },"body_type":"proposal","header":{ … },"intent":"meet.invite.v1"}
```

### 9.2 `DaywardMessageHeader`

| Key | Type | Rule |
|---|---|---|
| `protocol_version` | string | **MUST** be `"0.2"` (Dayward 0.7; `"0.1"` was Dayward 0.6 and earlier). See [SECURITY.md §17](SECURITY.md#17-versioning) |
| `context_id` | string | scopes one negotiation thread end to end; every message in the exchange shares it |
| `message_id` | string | unique within the sender's namespace |
| `causation_id` | string, **optional** | the `message_id` this message answers. **Omitted entirely when absent — never `null`** |
| `sent_at` | timestamp | whole-second, floored at construction and at decode ([§6.1 rule 6](PROTOCOL.md#61-the-rules-exhaustively)) |

`protocol_version` is an unvalidated free-form string in the header *type*; enforcement happens where
a whole message is decoded. See §9.6.

> **`context_id`, `message_id` and `causation_id` carry no length cap or charset restriction** beyond
> decoding as a valid JSON string — no non-emptiness check, no control-character rejection. In
> practice every field is bounded by whatever contains it — the relay's 65 536-byte body cap
> ([TRANSPORT.md §13.5](TRANSPORT.md#135-size-and-shape-limits)) or the link fragment's 24 576-byte
> decoded-payload cap ([TRANSPORT.md §14.4](TRANSPORT.md#144-size-caps--checked-before-decoding)) —
> but neither cap is per-field, so one outsized `context_id` can crowd out the rest of a message. **An
> implementation MAY impose its own per-field cap as a local defence; if it does, the cap MUST be
> generous enough that it never rejects a message a conformant sender would produce** — anything at or
> above a few kilobytes per field is safe — and it **MUST NOT** add a non-emptiness, blankness or
> charset rule. [SECURITY.md §15.4](SECURITY.md#154-text-you-render-is-attacker-controlled)'s character
> rule does not apply to these fields or to `proposal_id`. `proposal_id`
> ([§10.2](#102-proposal-and-counterproposal)) is validated for non-emptiness only (`""` is
> refused; a blank value is not): no length cap, no charset restriction.

### 9.3 `body_type` — the nine values, and one absence

| `body_type` | `body` shape | Section |
|---|---|---|
| `proposal` | `Proposal` | §10.2 |
| `counter` | `CounterProposal` | §10.2 |
| `finalize` | `FinalizeBody` | §10.3 |
| `outcome` | `NegotiationOutcome` | §10.4 |
| `connect_request` | `ConnectRequest` | [§8.2](PROTOCOL.md#82-the-three-message-types) |
| `connect_accept` | `ConnectAccept` | [§8.2](PROTOCOL.md#82-the-three-message-types) |
| `unpair_notice` | `UnpairNotice` | [§9.7](#97-unpairnotice--the-pair-lifecycle-body) |
| `ask` | `Ask` | [§9.8](#98-ask-and-tell--the-free-form-thread-bodies) |
| `tell` | `Tell` | [§9.8](#98-ask-and-tell--the-free-form-thread-bodies) |

**The set is closed.** A receiver **MUST** reject an unrecognised `body_type` with a distinct,
forward-compatibility-flavoured error, *before* attempting to decode `body`. Do not silently ignore
it and do not fall through to a default shape.

> **Note the asymmetry, because it is a real constraint on future work:** there is **no
> `connect_ack` body type.** The handshake grew a third leg but the body enum reserves only the first
> two. Likewise there is **no body type for a mandate, a consent grant, or a revocation** (§12).
> Adding any of them is a protocol-version event, and older receivers reject the message outright.
>
> **`unpair_notice` brought an intent with it** — `pair.unpair.v1`, §9.4 — because a notice belongs to
> no negotiation. A receiver running a vocabulary without it may refuse the message on the **intent**
> or on the **`body_type`**, depending on which it reads first; the reference reads `intent` first.
> Both refusals are correct; only the diagnosis differs.
>
> **`ask` and `tell` share ONE intent**, `thread.message.v1`, §9.4, unlike `unpair_notice`'s
> one-for-one. An intent carrying several bodies is what `meet.invite.v1` does with four, and ask and
> tell are two halves of one exchange rather than two exchanges. See
> [§9.8](#98-ask-and-tell--the-free-form-thread-bodies).
>
> **Neither of them carries a discriminator of its own**, and that absence is normative — see §9.7's
> two-discriminator rule and §9.8.

> **A further note on scope, not shape:** although `connect_request` and `connect_accept` are valid
> `body_type` values a decoder must accept, **no conformant sender produces either of them.** The
> three connect legs travel exclusively as the compact JWS in a link fragment (`#j=`,
> [§8](PROTOCOL.md#8-the-connect-handshake), [TRANSPORT.md §14.2](TRANSPORT.md#142-common-shape)) —
> never wrapped in a `DaywardProtocolMessage` and never sealed into an envelope for relay delivery.
> (Since 0.7 the PQ carriers of legs 2 and 3 DO cross the relay, as raw compact-JWS bodies in a
> carrier mailbox of their own, [TRANSPORT.md §13.12](TRANSPORT.md#1312-the-connect-pq-carrier-mailbox);
> they are not protocol messages, have no `body_type`, and carry no `display_name`.)
> These two `body_type` values are reserved for a **future** relay-transported connect message and
> exist in the closed set for forward compatibility; a receiver **MUST** still be able to decode them
> (the set is closed, not sparse), but **MUST NOT** assume a peer ever sends one over Binding A, and a
> sender conforming to this protocol version **MUST NOT** emit one — connect material stays off any
> transport that isn't the human-carried link, specifically to keep `display_name` off a channel the
> relay can see. If a future revision activates this path, it is a protocol-version event like any
> other change to what may legitimately appear in `body`.

### 9.4 Intent registry

| Wire string | Meaning |
|---|---|
| `meet.invite.v1` | one-to-one meeting-invite negotiation |
| `pair.unpair.v1` | pair lifecycle: the sending device left the pair ([§9.7](#97-unpairnotice--the-pair-lifecycle-body)) |
| `thread.message.v1` | a free-form question and its answer, scoped to a thread — carries **both** the `ask` and `tell` bodies ([§9.8](#98-ask-and-tell--the-free-form-thread-bodies)) |

**An intent does not name one body.** `meet.invite.v1` carries four (`proposal`, `counter`,
`finalize`, `outcome`) and `thread.message.v1` carries two; only `pair.unpair.v1` happens to carry
exactly one. A receiver **MUST** read `intent` and `body_type` as two independent fields and **MUST
NOT** infer either from the other — in particular, a `body_type` valid under one intent is not
thereby valid under another, and an implementation that keys its body decoder off `intent` alone
cannot decode `thread.message.v1` at all.

That is the entire registry. `meet.group.v1` (group scheduling) and `task.handoff.v1`
(task delegation) are **reserved names only** — they are not values any implementation may emit or
accept today.

A receiver **MUST** reject an unrecognised intent string.

> **Why `pair.unpair.v1` is a second intent rather than an `unpair_notice` body under
> `meet.invite.v1`.** Every message carries exactly one intent; there is no "no intent" spelling, so
> adding the body needed one. `meet.invite.v1` names *one negotiation*, and an unpair notice
> belongs to none: it answers nothing (`causation_id` is always absent), it is not a step of
> Proposal → Counter → Finalize, and it can arrive for a pair that never negotiated anything. A
> receiver routing on `intent` — which this section requires it to be able to do — would have been
> handing a trust-revocation message to a meeting negotiator. Intent strings are pinned forever, so a
> wrong label is not one a later revision can take back. The forward-compat cost of a *new* value is
> the behaviour this message wants anyway: an older peer refuses it loudly instead of interpreting it
> under negotiation rules.

> **Why `thread.message.v1` is one intent for two bodies, and not two intents.** The same three
> reasons above rule out folding it into `meet.invite.v1` — a free-form question is not a step of
> Proposal → Counter → Finalize, the strings are pinned forever, and a new value's loud refusal by an
> older peer is the behaviour wanted. What is *different* is the split within the new intent, and the
> answer is that there is no exchange boundary to split on: a `tell` names the `ask` it answers in
> `header.causation_id` and shares its `context_id`, so the two are one conversation. Two intents
> would have routed one conversation to two places at the intent layer while `body_type` still
> discriminated the payloads — a split with no reader. `meet.invite.v1` already carries four
> bodies in the same way.

### 9.5 Deduplication is mandatory

The transport is at-least-once. The same message can, and will, arrive more than once.

> **A receiver MUST treat `(pair_id, header.message_id)` as the dedupe identity and MUST drop, without
> reprocessing, any message whose key it has already handled for that pair — before performing any
> side effect derived from the message.**

`message_id` alone is **not** sufficient: it is only guaranteed unique within its sender's namespace,
and two pairs are two namespaces.

Practical guidance for the application layer:

* The seen-key write, the inbox insert, and the cursor advance **SHOULD** be one atomic transaction.
  A crash between them otherwise either loses a message or replays it.
* The claim and the check **SHOULD** be a single statement (`INSERT … ON CONFLICT DO NOTHING` plus a
  changed-rows count), so there is no time-of-check/time-of-use window.
* If you expire seen-keys and you also keep a separate "already handled" table, **the seen-key
  retention MUST be longer than the other table's**, or an expired seen-row lets a relay redelivery
  re-insert a duplicate. Keep seen-keys for at least the relay's 30-day retention
  ([TRANSPORT.md §13.5](TRANSPORT.md#135-size-and-shape-limits)).
* Namespace the key if the table can hold rows keyed differently (for example, prefix protocol message
  ids with `p:`), or a rejected message recorded under a relay-level id can silently suppress a later
  legitimate one.

### 9.6 Version enforcement

> **A receiver MUST check `protocol_version` on every path that decodes a message — a relay envelope
> and an `/i/` link alike — and MUST check it before the message can consume a dedupe key or be
> durably stored.** A header that does not say exactly `"0.2"` is refused with the distinct reason
> `unsupported_protocol_version`. In particular a Dayward 0.6 message (`"0.1"`) is refused this way:
> wire 0.2 changed the envelope key source and the signature algorithm
> ([SECURITY.md §15.7](SECURITY.md#157-post-quantum-hybrid-wire-02)), so a 0.1 body could not be
> trusted under 0.2 rules even if its envelope happened to open.

The check runs while a `DaywardProtocolMessage` is decoded: after `header` decodes, and **before
`intent` and `body_type` are read**. A message from another version most likely carries an intent or a
body type this version does not know, and `unsupported_protocol_version` is the reason that says so. A
decoder for a bare header does not apply the check. The reference and all five ports enforce it in
their protocol-message decoders. Without it a message stamped with a later version would be
interpreted under v0.2 rules, silently, because
[§6.1 rule 13](PROTOCOL.md#61-the-rules-exhaustively) makes unknown keys invisible.

Two pieces belong to the application layer. Reach this check and
[§14.4](TRANSPORT.md#144-size-caps--checked-before-decoding)'s decoded-payload cap through **one**
shared function on every path, because two copies of one rule drift apart. And run it in a
classification pass before any write transaction opens: a refused message consumes no dedupe key
([§9.5](#95-deduplication-is-mandatory)) and is never durably stored, while the receive cursor still
advances past it with the rest of the page, so one refused message cannot block what is queued behind
it.

### 9.7 `UnpairNotice` — the pair-lifecycle body

The signal one device sends when a human unpairs locally: *my copy of this relationship is gone;
yours should stop treating it as live.* Without it, one side unpairs and the other keeps showing the
connection as live forever.

It sits in §9 rather than §10 because it is **not part of any negotiation**. It answers nothing, it
is not a step of Proposal → Counter → Finalize, and it can arrive for a pair that never negotiated
anything. Its framing:

| Field | Value |
|---|---|
| `body_type` | `unpair_notice` |
| `intent` | `pair.unpair.v1` ([§9.4](#94-intent-registry)) |
| `header.causation_id` | **MUST be absent.** A notice answers no message |

The body:

| Key | Type | Validation |
|---|---|---|
| `kind` | string | **MUST** be exactly `rdv-unpair-v1`. See the two-discriminator rule below |
| `pair_id` | string | the pairId of the pair this notice is about — never a mailbox id. A **sender MUST** emit the 64-lowercase-hex `pair_id` shape ([§7](PROTOCOL.md#7-the-envelope)); a receiver checks it by *comparison*, not by shape — see below |
| `sent_at` | timestamp | ISO-8601 string, whole seconds, exactly like `header.sent_at`. **Never a bare integer** |
| `reason` | string | closed vocabulary; `user_unpaired` is the only value. A receiver **MUST** reject an unrecognised one rather than mapping it to `user_unpaired` |

**The two-discriminator rule — the one thing unique to this body.** It is the only `body_type` whose
payload carries an identity claim *of its own*, so it is the only one where a document can say two
different things about what it is. **A receiver MUST refuse a body whose `kind` is not
`rdv-unpair-v1` at decode, before any consumer sees the value** — not in a later semantic pass. The
reason is structural, not stylistic: dispatch happens on `body_type` alone, and the dispatcher has no
pair context, so it cannot run the verification below even in principle. A port that defers the
`kind` check has already handed a value to every consumer that trusts `body_type`. Pinned as
`reject_unpair_notice_kind_disagrees_with_body_type` in `Spec/vectors/wire_encoding.json`, with the
reason string `unpair_kind_mismatch` — deliberately neither `unknown_body_type` (the `body_type` *is*
known) nor `malformed_payload` (nothing about the payload is malformed).

**What the body proves on its own: nothing.** It carries no signature, no key, no nonce. Everything
that makes it trustworthy comes from the machinery it rides inside and is **not** restated here: the
`SealedEnvelope`'s AAD/pair binding and AEAD tag ([§7](PROTOCOL.md#7-the-envelope)), the
`SignedEnvelope`'s JWS, [§6.1 rule 16](PROTOCOL.md#61-the-rules-exhaustively)'s duplicate-key
refusal, [§14.4](TRANSPORT.md#144-size-caps--checked-before-decoding)'s size cap, and §9.6's
`protocol_version` pin. **A receiver MUST NOT act on a notice that did not arrive through that
path.** An implementation that adds a side channel for unpairing has built an unauthenticated remote
"revoke this relationship" button.

**Verification, once the envelope is open.** Two checks, in this order, both fail-closed:

1. `pair_id` **MUST** equal the `pairId` of the local pair record whose mailbox the message was
   fetched from. It is **not** the mailbox id itself (the mailbox is addressed by
   [TRANSPORT.md §13.11](TRANSPORT.md#1311-the-long-term-mailbox-address--derived-from-the-shared-secret-not-from-the-pairid)'s
   derived address), and never a value re-read from the notice. This is the same
   posture the envelope already takes for `pair_id`, and it is why a receiver does not need to
   validate the field's *shape*: a malformed `pair_id` cannot equal a well-formed one, so it fails
   the comparison anyway. The rejection **MUST NOT** carry the value: errors reach logs
   ([§4.3](PROTOCOL.md#43-a-mailbox-id-is-a-bearer-capability--this-is-a-first-class-property)).
2. `sent_at` **MUST** fall inside a sane absolute range — the reference uses `2026-01-01T00:00:00Z`
   through `2100-01-01T00:00:00Z`, inclusive. **This is a plausibility check, not a freshness check,
   and the distinction is deliberate**: no `now`, no `maxAge`, no clock-skew tolerance. A revocation
   that sat in a mailbox for a month is *late, not invalid*, and what to do about that is the
   application's call. What the range does buy is ordering safety: a consumer that sequences an
   unpair against a re-pair ("honour it only if it is newer") must never be handed `1970-01-01`, the
   value a writer emits for a field it never set.

**Idempotence.** [§9.5](#95-deduplication-is-mandatory) applies unchanged, and matters more here than
elsewhere: unpairing is destructive and the transport is at-least-once. A redelivered notice **MUST
NOT** be acted on twice.

**Older peers.** A receiver running the previous vocabulary refuses the message — correctly — but on
the `intent`, not the `body_type`, because the reference reads `intent` first. The verdict is the
same either way; only the diagnosis differs. The reference reports `unknown_intent`, and
`accept_protocol_message_unpair_notice` in `wire_encoding.json` is where a port discovers this.

All ports implement this body and `pair.unpair.v1`.

### 9.8 `Ask` and `Tell` — the free-form thread bodies

One device puts a question to the other; the other answers it, or volunteers something nobody asked
for. Every body defined before this one is *structured* — slots, hashes, keys, a closed reason
vocabulary. These two are the protocol's only free-form text payloads, and that is what most of the
rules below exist to contain.

They sit in §9 rather than §10 because they are **not part of any negotiation**: an ask is not a step
of Proposal → Counter → Finalize, it does not bind a proposal revision, and it can be sent for a pair
that has never negotiated anything.

Their framing:

| Field | Value |
|---|---|
| `body_type` | `ask` or `tell` |
| `intent` | `thread.message.v1` for **both** ([§9.4](#94-intent-registry)) |
| `header.context_id` | scopes the thread. An `ask` and every `tell` answering it share one |
| `header.causation_id` | on a `tell`, the `message_id` of the `ask` it answers. **Absent** on an `ask`, and absent on an unsolicited `tell` |

#### The two bodies

`ask`:

| Key | Type | Validation |
|---|---|---|
| `text` | string | **REQUIRED.** Non-empty once the [26-scalar trim set](#the-trim-set-enumerated-because-naming-it-was-not-enough) is stripped from both ends — **not** any language's built-in `trim`; no ASCII control character and no `Bidi_Control=Yes` scalar anywhere in the untrimmed value ([SECURITY.md §15.4](SECURITY.md#154-text-you-render-is-attacker-controlled)); at most **2000** Unicode scalars |
| `expires_at` | timestamp, **optional** | when the question stops being worth answering. ISO-8601 string, whole seconds, floored at construction and at decode ([§6.1 rule 6](PROTOCOL.md#61-the-rules-exhaustively)). **Omitted entirely when absent — never `null`** |

`tell`:

| Key | Type | Validation |
|---|---|---|
| `text` | string | **REQUIRED.** Same three rules as `ask.text`, against a cap of **4000** Unicode scalars |

**The caps are deliberately asymmetric, and a port MUST NOT collapse them to one number.** A question
is a question; an answer can legitimately carry the information the question asked for. Both are
counted in **Unicode scalars**, like every other length limit in this protocol.

#### `text` validation, in the order it MUST run

Three checks, and **the order is normative** because each failure has its own reason string and one
input must produce one answer in every implementation:

1. **Control characters first.** A receiver **MUST** reject any ASCII control character (`< 0x20` or
   `0x7F`) **or any scalar with `Bidi_Control=Yes`** (the twelve enumerated in
   [SECURITY.md §15.4](SECURITY.md#154-text-you-render-is-attacker-controlled)) appearing anywhere in
   the **untrimmed** value → `thread_text_control_character`. **One reason string for both**: the
   reason is a class of rejection — "there is an invisible character in this text" — and the bidi
   scalars joined that class rather than getting a new one, which is what keeps this clause's
   one-input-one-answer promise free. **Not C1 controls** (`0x80`–`0x9F`): `U+0085` NEXT LINE is a
   member of the trim set below, and check 2 is its answer — §15.4 records that as a known delta.
2. **Then emptiness.** A value that is empty, or that is empty once every leading and trailing
   scalar drawn from **the trim set enumerated immediately below** has been removed, **MUST** be
   rejected → `thread_text_empty`. The set is enumerated, and not named, on purpose: "whitespace"
   means a different set in each language's built-in `trim`.
3. **Then the cap.** More than 2000 (`ask`) or 4000 (`tell`) Unicode scalars **MUST** be rejected →
   `thread_text_too_long`.

#### The trim set, enumerated because naming it was not enough

Check 2 above strips leading and trailing scalars, and **the scalars it strips are exactly these 26
and no others.** A second implementer must be able to write check 2 from this list alone, without
running the reference:

```
U+0009  CHARACTER TABULATION       U+2004  THREE-PER-EM SPACE
U+000A  LINE FEED                  U+2005  FOUR-PER-EM SPACE
U+000B  LINE TABULATION            U+2006  SIX-PER-EM SPACE
U+000C  FORM FEED                  U+2007  FIGURE SPACE
U+000D  CARRIAGE RETURN            U+2008  PUNCTUATION SPACE
U+0020  SPACE                      U+2009  THIN SPACE
U+0085  NEXT LINE (NEL)            U+200A  HAIR SPACE
U+00A0  NO-BREAK SPACE             U+200B  ZERO WIDTH SPACE
U+1680  OGHAM SPACE MARK           U+2028  LINE SEPARATOR
U+2000  EN QUAD                    U+2029  PARAGRAPH SEPARATOR
U+2001  EM QUAD                    U+202F  NARROW NO-BREAK SPACE
U+2002  EN SPACE                   U+205F  MEDIUM MATHEMATICAL SPACE
U+2003  EM SPACE                   U+3000  IDEOGRAPHIC SPACE
```

**This is NOT Unicode's `White_Space=Yes` property, and the difference is exactly one scalar:**
`U+200B` was **removed** from `White_Space` in Unicode 4.0.1 and is not in it today. The trim set is
`White_Space=Yes` **plus `U+200B`**. Any implementation that reaches for a `White_Space` property
lookup, or for a library that wraps one, silently gets 25 scalars and diverges on the one case a
human is most likely to paste in by accident.

**Scalars that look like they belong and do NOT:** `U+FEFF` ZERO WIDTH NO-BREAK SPACE / BOM,
`U+180E` MONGOLIAN VOWEL SEPARATOR, `U+200C` ZERO WIDTH NON-JOINER, `U+200D` ZERO WIDTH JOINER,
`U+2060` WORD JOINER, `U+2800` BRAILLE PATTERN BLANK and `U+3164` HANGUL FILLER. A text made only of
any of these is **content**, not emptiness, and **MUST** be accepted. `U+001C`–`U+001F` are also
outside the set — Python's `str.strip()` strips them and this check does not — but that particular
difference changes **no verdict anywhere in this protocol**: they are ASCII control characters,
every field carrying an emptiness-after-trim check also refuses those, and so such a value is
refused either way. Here check 1 owns them and the answer is `thread_text_control_character`; for
`display_name`, `session_id` and `title` the two failures share one reason string, so which one
fired is not observable on the wire. They are named only so an implementer knows the trim set does
not contain them. The set is a pinned, finite list whose job is to make two implementations agree —
it is **not** an attempt to enumerate everything that renders as blank, which has no principled
closure and which this protocol deliberately does not chase.

**Do not assume your language's built-in `trim` is this set.** Each of these differs in its own
direction:

| Language | Its built-in | Verdict |
|---|---|---|
| **Swift** | `CharacterSet.whitespacesAndNewlines` | **Correct, and it is where this list comes from** — it denotes exactly these 26 scalars. The reference calls `trimmingCharacters(in: .whitespacesAndNewlines)`. |
| **Go** | `strings.TrimSpace` / `unicode.IsSpace` | **Wrong: 25 scalars, missing `U+200B`.** A port MUST NOT use it unmodified; use `strings.Trim` with a cutset of the 26 above. |
| **Python** | `str.strip()` / `str.isspace()` | **Wrong: missing `U+200B`.** It also trims `U+001C`–`U+001F`, which the 26 do not — harmless in practice (see above), but still not this set. Use `value.strip(chars)` with the 26 above. |
| **JavaScript / TypeScript** | `String.prototype.trim()` | **Wrong three ways: missing `U+200B` and `U+0085`, and it trims `U+FEFF`, which is NOT in the set.** The `U+FEFF` error is the dangerous direction — it makes a port *reject* text the reference *accepts*. Use an explicit regex built from the 26 above, never `.trim()`. |

**Five of the 26 can never reach check 2 in these two bodies, and the list still carries them.**
`U+0009`, `U+000A`, `U+000B`, `U+000C` and `U+000D` are ASCII control characters, so check 1 refuses
them first and a value of `"\t\n"` reports `thread_text_control_character`, never
`thread_text_empty`. That leaves **21** of the 26 able to decide a check-2 verdict here. They stay in
the list because the *same* set is used by the older fields whose emptiness check runs **first**
([PROTOCOL.md §8.2](PROTOCOL.md#82-the-three-message-types)), and an implementation that shares one
trim helper between them must not end up with two sets.

> `wire_encoding.json` pins the `U+200B` case on `display_name`, `session_id` and `title` as well as on
> `ask`/`tell` (`reject_connect_request_session_id_zero_width_space_only` and its siblings), so an
> implementation with two sets fails a vector.

**`U+0085` NEXT LINE is not one of the five:**
it is above `U+007F`, so it is *not* an ASCII control character, it survives check 1, and it **is**
trimmed by check 2 — a text of nothing but `U+0085` is `thread_text_empty`. That is precisely what
`String.prototype.trim()` gets wrong.

**The trim is a validation-only step.** The scalar cap in check 3 is measured on, and the wire
carries, the **original untrimmed** string. An implementation that "fixes" a trim-set disagreement by
normalising the value to its trimmed form produces different signed bytes for the identical logical
input and breaks every downstream signature — the rule
[PROTOCOL.md §8.2](PROTOCOL.md#82-the-three-message-types) already states for `display_name`,
restated here because this is the section a port author implements from and the failure is silent.

> **Why the order is pinned here and nowhere else in this document.** `"\t\n"` fails checks 1 and 2
> both. `proposal.title` has the same ambiguity and resolves it the *other* way
> ([§10.2](#102-proposal-and-counterproposal)) — the reference's `ProposalFieldValidation` reports
> emptiness first — and that has never mattered, because no vector pins a reason string for a
> title. These reason strings **are** pinned, in `wire_encoding.json`, so the ambiguity would show up
> as two conformant-looking ports disagreeing about a one-line input. Control-character-first is the
> more honest report of the two: the value is not blank, it is malformed.

**`expires_at` is checked against a sane absolute range, not against a clock.** A receiver **MUST**
reject a present `expires_at` outside `2026-01-01T00:00:00Z` … `2100-01-01T00:00:00Z`, inclusive —
the same window §9.7 gives for `unpair_notice.sent_at`, and for the same reason: `1970-01-01` is what
a writer emits for a timestamp field it never set, and a consumer ordering an ask against anything
else must never be handed it. Unlike §9.7's, this check runs **at decode**, because it needs nothing
but the value itself (§9.7's needs an `expectedPairId` the decoder does not have).

> **This is a plausibility check, not a freshness check, and the distinction is the whole point.**
> An `expires_at` that has already passed is **valid**. The ask is *expired*, which is a fact about
> the conversation, not a defect in the bytes. What an expired ask means — hide it, grey it out,
> answer it anyway — is the application's judgment, exactly as
> [§9.7](#97-unpairnotice--the-pair-lifecycle-body) leaves a late unpair notice to the application.
> A receiver **MUST NOT** consult its clock while decoding either body.

#### Neither body carries an identity claim of its own

There is **no `kind`, no `ask_id`, no `tell_id` and no `thread_id`** in either body, and a conformant
implementation **MUST NOT** add one.

This follows from §9.7's two-discriminator rule. `unpair_notice` is the one body whose payload also
declares what it is, and §9.7 spells out what that costs to make safe: a decode-time refusal that
must run before any consumer sees the value, because dispatch happens on `body_type` alone and the
dispatcher has no context with which to adjudicate a disagreement. These two bodies get no benefit
from paying that cost: an `ask` is an `ask` because the message says so once.

The identities these bodies might otherwise have carried already exist in the header, where every
receiver already reads them: the **thread** is `header.context_id`, the **message** is
`header.message_id`, and **what a `tell` answers** is `header.causation_id`. A body-level copy of any
of the three would be a second claim about the same fact — the exact shape §9.7 exists to warn about.

#### Answering, and not answering

A `tell` that answers an `ask` **MUST** set `header.causation_id` to that ask's `header.message_id`,
and **MUST** carry the same `header.context_id`.

A `tell` **MAY** be unsolicited: a device volunteering information nobody asked for omits
`causation_id` entirely (§6.1 omits an absent optional rather than writing `null`). **The body is
byte-identical in the two cases** — which is precisely why the fact lives in the header. A receiver
that needs to know whether a `tell` is an answer reads `causation_id`; there is nothing else to read.

More than one `tell` **MAY** answer the same `ask`, and a `tell` **MAY** itself be answered by a
further `ask` naming it in `causation_id`. Nothing in this protocol version limits the depth or
breadth of a thread; [§9.5](#95-deduplication-is-mandatory) applies unchanged throughout.

#### What the bodies prove on their own: nothing

Neither carries a signature, a key, or a nonce. Everything that makes either trustworthy comes from
the machinery it rides inside and is **not** restated here: the `SealedEnvelope`'s AAD/pair binding
and AEAD tag ([§7](PROTOCOL.md#7-the-envelope)), the `SignedEnvelope`'s JWS,
[§6.1 rule 16](PROTOCOL.md#61-the-rules-exhaustively)'s duplicate-key refusal,
[§14.4](TRANSPORT.md#144-size-caps--checked-before-decoding)'s size cap, and §9.6's
`protocol_version` pin. **`text` is unauthenticated peer-authored input until that machinery has
run, and a receiver MUST NOT render it to a human before it has.** The scalar caps above are the
anti-DoS half of the same posture, not a UI limit.

#### Older peers

A receiver running the previous vocabulary refuses both bodies — correctly — on the **intent**, not
the `body_type`, because the reference reads `intent` first. The verdict is the same either way; only
the diagnosis differs. The reference reports `unknown_intent`.

All ports implement these bodies and `thread.message.v1`; `wire_encoding.json` carries the cases.

---

## 10. Negotiation (L3)

### 10.1 The intended flow, and what is actually enforced

The intended flow is:

```
Proposal → (CounterProposal ≤2 rounds) → human confirm on BOTH sides → Finalize
                                       ↘ Decline | Expire | Cancel
```

What the reference package enforces, and what it leaves to a receiver, is in §10.5 and §10.6. Read
it before you decide what to trust about the peer.

### 10.2 `Proposal` and `CounterProposal`

Both carry the same logistics shape; `CounterProposal` adds `round`.

| Key | Type | Present in | Validation |
|---|---|---|---|
| `proposal_id` | string | both | non-empty |
| `slots` | array of `TimeSlot` | both | 1–5 entries, no duplicates after canonicalization |
| `title` | string | both | non-empty after trimming — the **same 26-scalar trim set** §9.8 enumerates, not any language's built-in `trim` ([PROTOCOL.md §8.2](PROTOCOL.md#82-the-three-message-types)); no ASCII control character and no `Bidi_Control=Yes` scalar ([SECURITY.md §15.4](SECURITY.md#154-text-you-render-is-attacker-controlled)); ≤ 200 Unicode scalars |
| `location` | string, **optional** | both | no ASCII control character, no `Bidi_Control=Yes` scalar; ≤ 500 Unicode scalars; **omitted when absent** |
| `note` | string, **optional** | both | no ASCII control character, no `Bidi_Control=Yes` scalar; ≤ 2000 Unicode scalars; **omitted when absent** |
| `round` | integer | counter only | **MUST** be 1 or 2 |

> **Order, for these three fields only.** Emptiness is checked **first** and the character scan
> second, which is the **reverse** of §9.8's order for `ask`/`tell` — so an all-whitespace `title`
> reports `invalid_text` for emptiness even when the whitespace is a tab. That asymmetry is
> deliberate and MUST NOT be "unified": no vector pins a reason string for this mixture on these
> fields, while §9.8's are pinned and must give one input one answer. The shared thing is the SET,
> not the order. Adding the bidi scalars moved no input from one reason to the other, because none
> of the twelve is in the 26-scalar trim set.

`TimeSlot`:

| Key | Type | Validation |
|---|---|---|
| `start` | timestamp | floored to whole second |
| `end` | timestamp | floored to whole second; **MUST** be strictly after `start` *after flooring* |

A sub-second slot (positive duration before flooring, zero after) is therefore rejected. Slot
equality — used for the duplicate check — is equality of the two floored instants.

**`note` is agent-visible metadata, not human prose.** It **MUST NOT** be rendered to the human as
something the counterpart's human wrote; it did not come from them. The protocol carries structured
logistics only; free-form prose authored *as the user* is out of scope by design, and so are
synthesized decline reasons.

**Slot ordering.** A sender **SHOULD** emit `slots` ascending by `start`. A receiver **MUST NOT**
reject on ordering and **SHOULD** re-sort defensively before display — a receiver cannot verify the
sender's ordering claim without re-deriving it anyway.

### 10.3 `FinalizeBody`

| Key | Type | Validation |
|---|---|---|
| `proposal_id` | string | non-empty; names the revision being finalized |
| `slot` | `TimeSlot` | the chosen window |
| `nonce` | string | exactly 32 hex characters (16 bytes). Decodes case-insensitively, **MUST** encode lowercase. Strict ASCII hex only — reject a leading `+`, reject fullwidth digit forms |

The nonce is a single-use replay-protection value. **"Single use" is a property the *handler* must
enforce**; nothing about the byte value can be checked. A finalize handler **MUST** keep a per-context
seen-set and **MUST** re-check calendar availability immediately before honouring a finalize. The
protocol's stated double guard is *nonce + fresh free-busy recheck*, and neither half is enforceable
by a message type.

### 10.4 `NegotiationOutcome`

Tagged by an `outcome` discriminator.

| `outcome` | Extra keys | Meaning |
|---|---|---|
| `finalized` | `slot`, `nonce` | both humans confirmed; settled on `slot` |
| `declined` | — | a human declined |
| `expired` | — | a timeout fired before both humans confirmed |
| `cancelled` | — | either side withdrew before finalizing |

> **`declined` carries no reason, ever.** A reason would necessarily be agent-invented. **`expired`
> is a distinct outcome and MUST NOT be collapsed into `declined`** — an expired negotiation never
> got a human decision at all, and telling the other person they were declined would be a lie.

Decoding is lenient about extra keys (a sender-added `"reason"` is ignored, never stored), but a
conformant sender **MUST NOT** emit one.

### 10.5 The limits, precisely

**Counter rounds.** `round ∈ {1, 2}` is enforced at construction, so an out-of-range counter cannot
exist as a value. That alone does **not** bound a negotiation end-to-end: `round` is chosen by the
sender, and a peer that labels every counter `round: 1` gets an unlimited loop out of a receiver that
only checks the value's range.

> **A receiver MUST keep a per-`context_id` record of the operative revision and MUST reject a
> counter whose `round` is not exactly `recordedRound + 1`, with one exception: a counter whose
> `round` equals `recordedRound` MUST be accepted, and MUST NOT be written, when it is the same
> message the record was written from. On every other contradiction it MUST reject, never clamp.**

The implicit baseline is round 0: a `Proposal` has no `round` field to spoof, so the first legitimate
counter always claims 1. Clamping would silently accept a message that contradicts your own record,
which is the shape of every bug this design has had to fix. Reject and say so.

**The replay exception is not a softening of that rule, and it is here because the strict form loses
data.** Re-presenting a message means re-ingesting it — an `/i/` link tapped again while a
drain is in flight, or a process death with the confirmation sheet still up — and under the strict
form the second arrival is classified a permanent, deterministic contradiction, so a counter no
human has ever seen is retired as though it had been answered. Two properties keep the exception
from degenerating into the clamp the rule forbids:

* **A replay MUST match the record in every field the record holds** — the recorded `message_id`,
  the `proposal_id`, and the slots, compared after the same normalisation under which the record was
  written. A single difference means a genuinely contradicting sibling, and MUST still be rejected.
* **The record MUST carry the `message_id` it was written from, and that field MUST be absent for
  records written by the send side.** A device's own outbound counter, reflected back at it, then has
  nothing to match against and cannot pass as a replay. A record with no recorded `message_id` — a
  send-side write, or a row predating the column — yields the strict rule, which is the safe
  direction in which to fail.

This record is durable state in the application layer; the reference package keeps none. **A receiver
must also *write* the new record on the accept path** — otherwise a two-hop counter exchange fails to
validate on the other device — **and must not write on the replay path.** Writing there would also
make the record's own "last changed" timestamp claim a change that did not happen.

**"Current proposal" and finalize binding.** The revision on the table is the most recent
`proposal_id` — set by the opening proposal, then replaced by every accepted counter.

> **A receiver of a finalize MUST validate that its `(proposal_id, slot)` pair binds to a proposal
> this device actually has on record: `proposal_id` MUST equal the recorded revision, and `slot` MUST
> be one of the recorded slots.**

The two failure modes are **distinguishable and MUST NOT be collapsed**, because a human can act on
the difference:

* `proposal_id` does not match ⇒ *"this answers an older version of this invite."*
* `proposal_id` matches but `slot` is not among the recorded slots ⇒ *"this confirms a time you did
  not propose."*

**When there is no record at all.** A sender **SHOULD** record the opening proposal (round 0, its
`context_id`, `proposal_id` and slots) when it sends it, best-effort, so a storage failure never blocks
an invite the human already approved. A finalize whose `context_id` has no record then means that
write failed or the record was lost (a wiped local database, a fresh install). A receiver **SHOULD**
refuse such a finalize once its own send-side recording is reliable. Accepting on a missing record is
a fail-open default, and a peer may be running it.

**Confirmation is bound to the current revision.** A successful counter **MUST** reset both sides'
human-confirm flags. A confirmation given to a now-superseded offer **MUST NOT** carry forward.

**Timeouts.** The protocol defines a proposal TTL of 48 hours and a whole-negotiation TTL of 72
hours, as pure functions of a caller-supplied "now" (exactly at the boundary is *not* expired).
**Nothing in the reference package drives them**: they are predicates (`NegotiationTimeoutPolicy`)
that the application layer has to evaluate. Link freshness
([TRANSPORT.md §14.5](TRANSPORT.md#145-link-freshness)) is a different and narrower guard.

### 10.6 The state machine — and the honest limit on what it means

The reference package contains a pure negotiation state machine. Its rules, stated normatively as a
*model* an implementation should follow:

* No event is legal once the state is terminal — including decline, expire and cancel, which are
  legal from any *non*-terminal state, not from every state.
* Opening is single-shot and role-bound: only an initiator may send the opening proposal, only a
  responder may receive one, and neither may happen twice. Re-proposing is not a protocol move;
  amending an open offer is what a counter is for.
* A counter **requires** an already-open offer. It amends, it never opens.
* A counter must land on `recordedRounds + 1` and within the 2-round cap.
* A successful counter resets both confirm flags and returns the state to *working*.
* A human confirmation and a finalize both require an open offer — an empty negotiation can never
  complete.
* A finalize requires **both** confirm flags already true, **and then** requires its `proposal_id` to
  equal the current revision. Those two failures are reported distinctly: a finalize can be perfectly
  legal timing-wise and still name the wrong revision.

> **SCOPE — nothing in the reference package drives the state machine.** It is a model an application
> may feed events into. The enforcement that a receiver needs is the check in §10.5.
>
> **Consequence for an implementation: do not assume the peer is running this state machine.** Every
> property you need must be enforced by *your* receiver on *your* side. Specifically, and
> independently of anything the peer does, your implementation **MUST** perform the round check
> (§10.5), the finalize binding check (§10.5), the dedupe (§9.5), the fresh availability recheck
> (§10.3) and the sender authentication
> ([§7.5](PROTOCOL.md#75-sealing-and-opening--the-required-steps)).

Four things the state machine explicitly does **not** do, which are always the application's job:

1. **Authenticate the sender.** That is [§7.5](PROTOCOL.md#75-sealing-and-opening--the-required-steps)
   step 2, and it must already have happened before an event is fed in.
2. **Bind the finalize cryptographically.** Revision binding is a string comparison, not a proof.
3. **Recheck free/busy.** No calendar access, no I/O.
4. **Track nonces.** It never even sees a finalize nonce.

### 10.7 Do not wait for a terminal outcome

`NegotiationOutcome` exists on the wire and `outcome` is a valid `body_type`, but nothing in the
reference package produces one by itself, and a peer may have no decline or cancel affordance and may
never evaluate expiry. An unwanted invite may simply never resolve.

An implementation **SHOULD** implement decline and cancel. **Do not build a flow that blocks waiting
for a terminal outcome.**

---

## 11. Task lifecycle (L2)

> **This state has no wire representation at all.** No `DaywardMessageHeader` field, no
> `body_type`, no `MessageBody` case, and no envelope member carries a task's state — this is a purely
> local, in-process model (`Sources/DaywardKit/TaskLifecycle.swift`). Do not look
> for a field to put it in; there isn't one, and this section does not describe part of "L2 carries traffic" ([§1.1](PROTOCOL.md#11-what-dayward-is-for))
> — only the message header and the dedupe identity half of L2 do that. The table below is normative
> as a **local state-machine model** an implementation may adopt, not as anything a peer can observe.

A coordination task moves through five states. **The wire *strings* below are named to match** the
Model Context Protocol "Tasks" vocabulary — purely so that, if an implementation chooses to surface a
Dayward task through MCP-aware tooling, the two vocabularies need no translation table — but "wire"
there means MCP's wire, not this protocol's. Nothing here rides a `SealedEnvelope`, an `/i/` link, or
the relay.

| Wire value | Terminal | Meaning |
|---|---|---|
| `working` | no | accepted, an agent is working on it |
| `input_required` | no | blocked pending input — most often a human confirmation |
| `completed` | **yes** | finished successfully |
| `failed` | **yes** | unrecoverable error |
| `cancelled` | **yes** | withdrawn or declined before completion |

Legal transitions — the table is exhaustive over all 25 pairs:

| From \ To | `working` | `input_required` | `completed` | `failed` | `cancelled` |
|---|---|---|---|---|---|
| `working` | – | ✔ | ✔ | ✔ | ✔ |
| `input_required` | ✔ | – | ✔ | ✔ | ✔ |
| `completed` | – | – | – | – | – |
| `failed` | – | – | – | – | – |
| `cancelled` | – | – | – | – | – |

A terminal state has **no** outgoing edges, including to itself. Re-delivery of the same update is a
dedupe concern (§9.5), not a transition.

Because there are only three terminal task states, *declined* and *cancelled* collapse onto
`cancelled`. If your UI distinguishes "declined" from "withdrawn", carry the cause separately —
`NegotiationOutcome` (§10.4) is where the distinction lives on the wire.

---

## 12. Consent and delegation (L4) — defined, not deliverable

L4 answers "what may this agent commit to on its human's behalf?" The reference implements it as a
library. It is also **completely undeliverable**, and an implementer needs to know that before
building against it.

### 12.1 The vocabulary

**Read scopes** — what an agent may look at: `free_busy`, `rough_location`, `preferences`.

**Disclose scopes** — what an agent may reveal, each declaring the read scopes it requires:
`slots_only`, `coarse_reason`, `never_reason`.

**Contact tier**: `acquaintance`, `friend`, `close`.

**Autonomy dial**: `suggest_only`, `prepare_drafts`, `auto_negotiate`.

**`ConsentGrant`**: `pair_id`, `read` (set), `disclose` (set), `tier`, `dial`. Sets are encoded as
**sorted arrays** so the encoding is independent of iteration order. The invariant
`disclose.requiredReadScopes ⊆ read` is enforced at construction **and** at decode.

**`Mandate`**: `id`, `issuer_did`, `subject_did`, `grant`, `issued_at`, optional `expires_at`,
`revocation_id`. Signed as a compact JWS under purpose **mandate**
([§5.2](PROTOCOL.md#52-the-seven-pinned-purpose-headers)). `revocation_id` is deliberately distinct
from `id`.

Verification order is: signature and purpose, then issuer agreement, then subject, then `pair_id`,
then revocation and expiry. Since wire 0.2 the signature is the composite ML-DSA-65 + Ed25519 one
([§5.1](PROTOCOL.md#51-the-profile)), so the verifier takes the issuer's DID **and** the issuer's
ML-DSA-65 key pinned for the pair. **An unauthenticated mandate is never inspected.**

### 12.2 Why it is undeliverable, and what that means

* **`MessageBody` has no `mandate`, `consent_grant`, or `revocation` case** (§9.3). There is no way
  to put any L4 artifact on the wire.
* The authorizer takes a mandate as a JWS **the caller must already possess**. Nothing can transmit
  one.
* A "local revocation list the pair checks" requires a revocation that reaches the peer. No message
  carries a revocation id.
* Wiring L4 as-is would produce a consent layer that both sides evaluate against grants they can
  never exchange.

> **A conformant v0.1 implementation MAY omit L4 entirely.** If you implement it, implement it as
> local policy only. Adding a body type for it is a protocol-version event
> ([SECURITY.md §17](SECURITY.md#17-versioning)).

### 12.3 Two defects to avoid if you do implement it

* The reference's `MandateAuthorizationError.subjectMismatch` carries two DIDs as payload. Its
  `pairIdMismatch` carries only a redaction placeholder, never a `pair_id`. **Errors reach logs**
  ([§4.3](PROTOCOL.md#43-a-mailbox-id-is-a-bearer-capability--this-is-a-first-class-property)); do not
  put a `pair_id` in one, and prefer not to put a DID in one.
* The reference's revocation-list validity check has **no not-yet-valid check** — `issued_at` is never
  compared to now, so a mandate stamped months in the future with no `expires_at` is valid the instant
  it is verified. Note the asymmetry: the connect handshake has an explicit future-skew case
  ([§8.7](PROTOCOL.md#87-freshness)) and the consent layer has none — a gap that costs nothing today
  because L4 has no wire carriage ([§12.2](#122-why-it-is-undeliverable-and-what-that-means)),
  but that a future implementer wiring this up for real **MUST add before** doing so.

---

Continue to [TRANSPORT.md](TRANSPORT.md) → §13 The relay binding.
