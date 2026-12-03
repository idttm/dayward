# Dayward protocol — §13–§14: the relay binding and link carriage

Part of the [Dayward protocol specification](PROTOCOL.md).

Dayward is transport-abstract. Two bindings exist:

* **Binding A — the HTTPS mailbox relay** (§13). Machine-to-machine, asynchronous, at-least-once.
  One-scan pairing (§13.10) runs over it.
* **Link carriage** (§14). A URL a human forwards. This is how the three-leg connect handshake
  happens.

---

## 13. The relay binding

### 13.1 What the relay is

A dumb, append-only mailbox keyed by a 64-hex-character mailbox id. It stores opaque strings and
hands them back in arrival order. It performs no authentication, holds no keys, and never decrypts
anything. The mailbox id is the address of
[§13.11](#1311-the-long-term-mailbox-address--derived-from-the-shared-secret-not-from-the-pairid)
for an active pair, and the `mid` of
[§13.10](#1310-the-one-scan-bootstrap-mailbox--a-capability-not-a-pairid) during one-scan pairing.
Before §13.11 an active pair's mailbox was keyed by the `pairId` itself; that form is deprecated.
The API below still calls the path segment `{pairId}`; read it as "mailbox id" everywhere in this
section.

**Access control is possession of the mailbox id and nothing else** —
see [§4.3](PROTOCOL.md#43-a-mailbox-id-is-a-bearer-capability--this-is-a-first-class-property), which
is normative for every mailbox id, and which you must read before implementing a client.

This repository offers no public relay and contains no relay implementation: run your own. The
origin is configuration, not protocol; examples use `https://relay.example.com`. A conformant client
**MUST** accept `https` only, with an optional exception for loopback during development, and **MUST
NOT** speak plaintext HTTP to any other host.

### 13.2 Wire format for this API only

This API is **not** the Dayward protocol wire format. It uses:

* **camelCase** JSON keys.
* **Integer Unix-second** timestamps, never ISO-8601.
* No canonical-byte requirement — nothing here is signed or hashed.

Do not reuse your protocol encoder here, and do not reuse this encoder for protocol types. The two
must be able to version independently.

### 13.3 Endpoints

#### Append

```
POST /pair/{pairId}/messages
Content-Type: application/json

{"messageId":"<1–256 UTF-8 bytes>","body":"<opaque string>"}
```

| Status | Body | Meaning |
|---|---|---|
| `201` | `{"seq":1,"duplicate":false}` | first write of this `messageId` |
| `200` | `{"seq":1,"duplicate":true}` | an at-least-once retry landed on an already-stored `messageId` |

`seq` is a per-mailbox monotonically increasing integer, assigned by the relay. It is an
`AUTOINCREMENT`-style counter, so deleting the highest-`seq` row can never cause a value to be handed
out twice.

**A duplicate is a success, not an error.** Dedupe is **first-writer-wins on `messageId`**: the first
body stored under a given id is the one that survives, and later appends with the same id are
accepted and discarded.

**What `body` is.** The relay treats it as an opaque string. In a pair's mailbox it is the JSON
`SignedEnvelope` object of [PROTOCOL.md §7.1](PROTOCOL.md#71-shape) — `{"jws":"<compact JWS>"}`, in
canonical encoding ([§6](PROTOCOL.md#6-canonical-wire-encoding)) — and **not** the bare compact JWS
string. In a one-scan bootstrap mailbox it is one of the two shapes of
[§13.10.3](#13103-what-is-in-the-mailbox).

#### List

```
GET /pair/{pairId}/messages?since=<int>&limit=<int>
```

```json
{"messages":[{"seq":1,"messageId":"…","body":"…","receivedAt":1785866728}],"latest":1}
```

* **`since` is EXCLUSIVE.** `since=0` reads from the beginning.
* `limit` is optional; the server default is **100** and the maximum is **500**. A client **SHOULD**
  clamp a caller-supplied limit into `1…500` rather than let an over-limit request round-trip into a
  `bad_request`.
* `messages` is returned in **ascending `seq` order**.
* `receivedAt` is stamped by the relay on receipt. It is **not** the sender's `sent_at` — that lives
  inside the encrypted body and is invisible here.
* `latest` is a **high-water mark**, not a target. See §13.6.
* **One row MUST NOT block the page.** A string in a relay response can hold an unpaired surrogate
  escape (`\ud800`), because anyone who holds the mailbox id can store one. A client **MUST** still
  decode the page and advance its cursor. It keeps the surrogate or reads it as `U+FFFD`, and then
  checks each row's `body` on its own, like any other untrusted text. This is the one exception to
  [§6.1 rule 1](PROTOCOL.md#61-the-rules-exhaustively).

`seq`, `receivedAt`, `since` and `limit` are ordinary JSON numbers on this API — this document does
not pin an exact width for them the way [§6.1 rule 10](PROTOCOL.md#61-the-rules-exhaustively) pins
`round` on the protocol wire, because this API is a separate, unsigned, server-defined surface
(§13.2). As a practical interoperability floor, an implementation **SHOULD** keep every value it
sends or expects to receive on this API within the IEEE-754 double safe-integer range
(`|n| ≤ 2^53 − 1`): a relay or client whose JSON layer round-trips numbers through a double silently
corrupts a larger value. Beyond the `bad_cursor` / `bad_request` error codes (§13.4), this
specification does not pin a relay's behaviour for malformed values (a negative or non-integer
`since`, an out-of-domain `limit`).

Only `GET` and `POST` are allowed on this path; anything else returns `405` with `Allow: GET, POST`.

### 13.4 Error responses

Every non-2xx response carries:

```json
{"error":"<code>","message":"<human text>"}
```

`message` is usually present, but the contract does not guarantee it; treat it as optional. **Never
show `message` to a user as authoritative** — it is server-authored text.

The nine codes, pinned:

| `error` | HTTP | Meaning | Retryable |
|---|---|---|---|
| `not_found` | 404 | no such mailbox, **or a `pairId` that fails the server's format check** | no |
| `method_not_allowed` | 405 | wrong verb | no |
| `bad_request` | 400 | generic malformed request | no |
| `bad_message_id` | 400 | `messageId` empty or over the cap | no |
| `bad_cursor` | 400 | `since` not a valid cursor | no |
| `body_too_large` | 413 | over the body cap | no |
| `mailbox_full` | 507 | row cap reached | **no — see §13.7** |
| `rate_limited` | 429 | normally paired with an integer-seconds `Retry-After` header | yes, after the header's delay |
| `internal_error` | 500 | server fault | maybe |

Mapping rules a client **MUST** follow:

1. **The `error` code string is the source of truth for classification, not the HTTP status.**
2. **A `429` classifies as rate-limited whenever the body does not clearly say otherwise — but a body
   that clearly says otherwise wins, per rule 1.** Precisely, in the order a client **MUST** apply
   them:
   1. If the body is absent or fails to decode as `RelayErrorBody`, **or** the body decodes but its
      `error` string is not one of the other eight codes in the table above, a `429` **MUST** classify
      as rate-limited regardless.
   2. If the body decodes **and** names one of the other eight recognised codes — for example
      `{"error":"not_found"}` riding a `429` — **that named code wins**, per rule 1: a `429` carrying
      an unambiguous, recognised code is telling you something specific, not merely rate-limiting you
      with an unusual status.

   Either way, `Retry-After` is a header-level signal independent of the JSON body: read it whenever
   the status is `429`, regardless of which branch above applies. If it is absent, unparseable, **or
   not a positive integer — this includes a value of exactly `0`** — use a default of **60 seconds**.
   Clamp an absurd positive value (for example at 3600 s).
   *An edge proxy in front of the relay can emit a differently-shaped `429` with an unrecognised or
   absent body; sub-rule 1 above is what stops you throwing the backoff signal away in exactly that
   case — it does not override a `429` that legitimately names one of the other eight codes.*

   **A non-positive `Retry-After` MUST be treated exactly like an absent one, never honoured as a
   literal wait.** HTTP does permit `Retry-After: 0` ("retry immediately"), but that instruction is
   self-defeating when it comes from the thing doing the limiting: obeying it turns one refusal into
   the caller retrying instantly against the very limiter that just refused it, which is precisely
   what this header exists to prevent. A zero-second backoff is not a backoff. `0` parses as a perfectly
   good integer, so a rule that only rejects *negative* values lets it straight through. Do not clamp
   it up to a small floor either: a one-second floor still tells the caller to retry almost
   immediately, which is the same failure at a smaller scale.
3. Any other status with an unrecognised or undecodable `error` maps to an opaque
   "undecodable, status N" outcome. Do not guess.
4. **Read the HTTP status and the `Retry-After` header BEFORE applying any response-size ceiling.**
   Otherwise an oversized non-JSON error page (an intermediary's block page, say) discards the status
   and the `Retry-After`, defeating the fail-safe in rule 2 exactly when it is needed.

### 13.5 Size and shape limits

| Thing | Limit | Enforced by |
|---|---|---|
| `pairId` | **exactly 64 characters, `^[a-f0-9]{64}$`** — lowercase only | client preflight **and** server |
| `messageId` | 1–256 UTF-8 bytes; **MUST be unpredictable (use a UUID)** | client preflight and server |
| `body` | ≤ 65 536 UTF-8 bytes | client preflight and server |
| the JSON-escaped append wrapper `{"messageId":…,"body":…}` | ≤ 66 560 bytes | **server only** |
| list page | ≤ 500 messages | server |
| mailbox | 1000 rows | server |
| message retention | 30 days from receipt, deleted by a timer, **never on read** | server |

**Uppercase hex in a `pairId` is rejected**, even though hex is case-insensitive elsewhere in the
protocol. Match the server exactly; do not be more lenient than it.

The `pairId` row is the shape of the mailbox id in the path, whichever id it is: a §13.11 address,
a §13.10 `mid` and a `pairId` all have it, so one preflight serves all three.

**Why `messageId` must be unpredictable:** dedupe is first-writer-wins. Anyone who can guess your
next `messageId` and holds the mailbox id can write a garbage body under it first, and your real
message is then accepted-and-discarded as a duplicate. This is a *squatting* attack and no length
check can prevent it — use a CSPRNG.

The escaped-wrapper cap can bite even when `body` is under its own cap, if `body` is escape-heavy.
The bodies of this protocol — a small JSON object around a compact JWS — escape to little more than
their own size, so the reference does not pre-compute the escaped size client-side.

**A client SHOULD bound the response it will buffer, derived from what it asked for** — e.g.
`limit × maxBytesPerMessage` for a list, a few kilobytes for an append. A contract-wide constant so
large that it is only reached after buffering hundreds of megabytes is not a limit on a phone.
A legal page can be several megabytes (100 rows of 65 536 bytes), so a client that reaches its ceiling
**MUST** report that as its own failure, never parse the prefix, and **SHOULD** retry with a smaller
`limit` (down to 1), or one full page stalls the mailbox.

**A client MUST also bound an exchange in time, and MUST NOT treat a body it could not read to the
end as complete.** One deadline covers the whole exchange — connecting, sending, the response
headers and every body read — and it starts before the request is sent; a per-read timeout alone is
not a bound, because a server dripping one byte at a time never trips it. A response whose reading
ends at or after the deadline is a timeout, whether the lateness shows up as data, as the end of the
stream or as an error. A body cut off by a read error or by the deadline is a failure, never a short
success: for a `2xx` the exchange fails; for any other status the client keeps the status and the
`Retry-After` header and discards the partial body, so the backoff signal of rule 2 in §13.4
survives (a partial body might otherwise name a code that wins over the `429`). The Python,
TypeScript and Go clients default to 30 seconds; the Rust client has no default and requires an
explicit timeout.

**And it SHOULD re-check the `body` cap on the way in, not only on the way out.** The 65 536-byte
bound is the server's, so no body a conforming peer could have deposited can arrive over it; a body
that does came from a relay not honouring its own contract. Verifying a signature and opening an AEAD
over an unbounded string before noticing that is work already spent. Check the same bound with the
same function used on send, before any cryptography.

### 13.6 Cursor semantics

> **A client MUST compute its next cursor as the maximum `seq` value among every message in the page
> it just received — never merely the last array element — and MUST NOT jump the cursor to
> `latest`.**

`latest` can exceed the highest returned `seq` in two entirely normal, non-error situations:

1. `limit` truncated the page — more rows exist between the last one returned and `latest`;
2. rows were deleted by the 30-day timer — `latest` reflects writes the relay accepted even though
   some rows in that range no longer exist.

Setting `since = latest` silently skips everything in between, and because cursor advancement is
monotonic that loss is unrecoverable.

The rule:

* **Non-empty page** → next `since` = **the maximum `seq` over every message in the page** (not
  necessarily the last array element — see the boxed rule above). This may still be far short of
  `latest`; call again until a page comes back empty.
* **Empty page** → caught up. Stop paging. If `latest` sits ahead of your cursor at that point, you
  have lost messages to the retention timer; that is worth surfacing, but it is **not** a reason to
  fast-forward.

**Why "maximum over the page", not "the last element" — the relay is not trusted, so do not depend on
its ordering for correctness.** The contract says `messages` is ascending by `seq`, under which the
maximum and the last array element coincide — but a page that ever arrives out of order must never
regress the cursor, and computing the max is what guarantees that regardless of what the relay
actually sends. The reference (`RelayCursor.next`) and the port helpers take the maximum.

#### 13.6.1 Bounding the cursor — the relay chooses `seq`, and advancement is one-way

> **Before advancing, a client MUST check every `seq` in the page against all three bounds below,
> and MUST NOT advance its cursor at all if any message fails any of them.** A client MUST NOT
> clamp to `latest`, MUST NOT clamp to a bound, and MUST NOT skip the offending message and advance
> over the rest: the only safe response to a page whose numbering cannot be trusted is to leave the
> cursor where it is.

The rule above says where the cursor may go. This one says how far — and it exists because the
combination of two properties already stated on this page is a permanent, unrecoverable failure:
**the relay assigns `seq`**, and **cursor advancement is monotonic with no reset**. A relay that
returns a single message stamped `seq: 9223372036854775807` pins that pair's cursor to
`Int64.max`; every later `list(since:)` answers with an empty page, forever. Note that §13.6's
maximum-over-the-page rule makes this *worse*, not better — the maximum is exactly the value an
attacker controls.

The three bounds:

1. **Range.** `1 ≤ seq ≤ 2^53 − 1`. The lower bound is the relay's own `AUTOINCREMENT`-style
   counter (§13.3). The upper bound is the interoperability floor §13.3 states for this API: a
   larger value cannot survive a round trip through a JSON layer that uses doubles.
2. **Self-consistency.** `seq ≤ latest`, for every message in the page. `latest` is a high-water
   mark, so it may legitimately sit *ahead* of the highest returned `seq` (both reasons are listed
   above) but it can never sit *behind* one. A page where it does is the relay contradicting itself
   inside a single response.
3. **Reachability.** `seq − since ≤ 1 000 000`. **This is the bound that does the real work**, and
   the one a `latest`-only check cannot supply: `latest` comes from the same party as `seq`, so
   "clamp to `latest`" is the same lie one step removed, and a relay answering
   `{"latest": N, "messages":[{"seq": N}]}` for an enormous `N` satisfies bounds 1 and 2 exactly.
   The constant is **derived from this document's own limits, not chosen for feel**: a mailbox holds
   1000 rows (§13.5), a row is removed only by the 30-day retention timer and never on read (§13.7),
   and appends past the cap are refused — so the counter can advance by at most 1000 per retention
   window *whatever the reader does*. One million is on the order of eighty years of a permanently
   saturated mailbox.

**What a client owes the messages in a refused page: deliver them.** `seq` is unauthenticated relay
bookkeeping. Every message body carries its own signature, its own AEAD tag and its own `pairId`
binding, none of which involve `seq` at all, so a client **SHOULD** still open, verify and deliver
every body it can — refusing authenticated mail because unauthenticated metadata was malformed
loses real messages and fixes nothing, and would hand a hostile relay a cheaper denial than the one
it just failed at.

**And this fails safe rather than shut.** Because a row is never deleted on read, a held cursor
loses nothing: the same page is re-read on the next poll, the receiver's `(pairId, messageId)`
dedupe identity (§13.8's at-least-once contract) makes the redelivery a no-op, and the pair resumes
by itself the instant the relay answers consistently. The cost of holding is a stalled pair that
heals; the cost of advancing is a dead mailbox that does not. A client **SHOULD** surface a hold
rather than treat it as an ordinary network failure — the two are indistinguishable to a human
otherwise, and only one of them accuses the relay.

**What this does not claim to do.** A relay may still walk the cursor forward a million at a time,
page after page, and reach any value it likes. No bound available to a client can prevent that — the
client has no independent knowledge of the counter — but each step is visible, none is a single
silent jump to the end of the number line, and every value so reached is one a later honest page can
still exceed within the same mailbox's lifetime.

The reference implements all three bounds in `Sources/DaywardKit/Transport/RelayCursor.swift`:
`RelayCursor.next` returns a three-way `RelayCursorAdvance` rather than an `Int64?`. The port helpers
take the current `since` cursor, validate the same bounds, and hold the cursor on any contradiction.
Persisting and holding the cursor is the application layer's job.

### 13.7 `mailbox_full` has no drain path

**There is no drain operation.** The list endpoint is read-only; this API has no acknowledge endpoint
and no delete endpoint for rows. The **only** thing that removes a row is the 30-day retention timer.

Consequences an implementer must plan for:

* A mailbox that reaches 1000 rows is wedged for up to 30 days.
* Any party holding the mailbox id can wedge it deliberately with sustained appends. A relay
  **SHOULD** limit append rates; the protocol defines no limit of its own.
* A sender's own retry horizon is usually far shorter than 30 days, so a wedged mailbox turns into a
  permanent send failure.

**A relay MAY add a delete/acknowledge endpoint of its own.** Without one, treat `mailbox_full` as
terminal and **surface it to a human**, not as a silent retry.

### 13.8 Delivery semantics

* **At-least-once, both directions.** A send that crashes between a successful append and recording
  the fact is retried, and lands as `duplicate: true` — **provided the same `messageId` is reused
  across retries of the same logical send.** Minting a fresh id per attempt defeats the guarantee and
  double-delivers.
* **A caller cannot infer truncation from a receive call's return value** if that call reports only
  newly-accepted messages: at-least-once duplicates appear in neither the accepted list nor the
  rejected list, so counting is not a truncation test. **Page until an empty page**, or return an
  explicit "more available" signal.
* **Nothing is ordered across pairs**, and nothing is ordered within a pair beyond `seq`.

### 13.9 What a blind mailbox can still see

The relay never holds a decryption key and cannot read a message body. It is **not** a privacy
shield, and the following is visible to it — and to anyone who compromises it:

* **The mailbox id and the `pairId`**, and therefore the fact that two specific (unnamed) parties are
  corresponding, plus the full timing and volume of that correspondence. The mailbox address of
  [§13.11](#1311-the-long-term-mailbox-address--derived-from-the-shared-secret-not-from-the-pairid)
  tells the relay nothing the `pairId` inside every envelope does not.
* **Both parties' `did:key` identities and the `pair_id`, in the clear.** The relay body is a
  `SignedEnvelope`: a JWS whose payload is only **base64url-encoded, not encrypted**. Anyone who
  decodes the payload segment reads the `SealedEnvelope`'s `sender_did`, `recipient_did` and
  `pair_id` verbatim. **Only the `sealed` field is ciphertext.** Since the DIDs are per-pair, this
  does not link a person across relationships — but within a pair it is complete metadata.
* **Message sizes** (to the byte), arrival times, and `messageId`s.
* **IP addresses and TLS fingerprints** of both endpoints.
* Whether a reader is polling, and how often.

It cannot see: message contents, the negotiation's subject, proposed times, participants' names, or
anything else inside `sealed`. It cannot forge a message (it holds no signing key) and it cannot
alter one undetectably.

### 13.10 The one-scan bootstrap mailbox — a capability, not a `pairId`

One-scan pairing is the second way a pair comes into existence, beside the three-leg handshake of
[PROTOCOL.md §8](PROTOCOL.md#8-the-connect-handshake). One device shows a QR code, the other scans
it, and everything after that scan travels over a relay mailbox. This section is the normative
definition of the flow's wire formats;
[SECURITY.md §15.4a–§15.4d](SECURITY.md#154a-the-one-scan-checkcode--specter--msc4388) states the
attacks it faces and the checks that answer them. Both are needed to implement it. The vectors are
`one_scan.json` and `one_scan_receipt.json`.

**Roles.** The **shower** ("A") shows the QR and is the **initiator** in every transcript. The
**scanner** ("B") scans it and is the **responder**. Both keep those role slots for every leg
([PROTOCOL.md §8.5.4](PROTOCOL.md#854-the-role-slot-rule--read-this-twice)).

```
 A (shower, initiator)                            B (scanner, responder)
 ─────────────────────                            ──────────────────────
 mint cap, session_id, pair identity
 show QR (OneScanInvite) ───────── camera ──────► decode, check expiry, human confirms
                                                  mint pair identity
                       ◄──────── relay, mid ───── OneScanDeposit (in OneScanFirstContactMessage)
 verify everything, LOCK this one deposit
 OneScanLockReceipt ────────────── relay, mid ──► verify; only now show the CheckCode
 show the CheckCode
      both humans compare six digits; each answers on their own device; either may decline
 human confirmed:
 OneScanConfirm ────────────────── relay, mid ──► verify
 no decline found: ACTIVE                         own human confirmed, no decline found: ACTIVE
```

**Why the mailbox cannot be addressed by a `pairId`.** A `pairId` needs both parties' DIDs
([PROTOCOL.md §4.1](PROTOCOL.md#41-derivation)), and the shower does not know the scanner's DID until
after the scan. The long-term address of
[§13.11](#1311-the-long-term-mailbox-address--derived-from-the-shared-secret-not-from-the-pairid) has
the same problem. So the bootstrap mailbox has its own derivation.

#### 13.10.1 The capability and the mailbox id

```
cap = 128 random bits (16 bytes) from a CSPRNG, minted by the shower
mid = HEX( SHA256( UTF8("rdv-mbox-v1") ‖ cap ) )     # 64 lowercase hex characters
```

* This is plain concatenation of an 11-byte literal and exactly 16 bytes, with no length prefix and no
  separator. Both operands have a fixed length, so there is no ambiguity to close.
* `cap` travels **only** inside the QR payload. `mid` is never a wire field; each side derives it.
* `mid` matches §13.5's mailbox-id pattern, so a relay serves it as an ordinary opaque id and cannot
  tell it from any other.

**`cap` is a bearer secret with a weaker trust model than a pair's derived address.** Both grant read
and write access to a mailbox to whoever holds the string, and every rule of
[PROTOCOL.md §4.3](PROTOCOL.md#43-a-mailbox-id-is-a-bearer-capability--this-is-a-first-class-property)
applies to both. A pair's derived address can be computed only with one of the two agreement private
keys. `cap` is designed to be captured by a camera, so "whoever holds `cap`" means "whoever saw the
screen". A client **MUST NOT** treat a valid deposit as proof of the scanner's identity in any
stronger sense than "someone who saw the QR". The CheckCode
([SECURITY.md §15.4a](SECURITY.md#154a-the-one-scan-checkcode--specter--msc4388)) closes that gap.

#### 13.10.2 The QR payload: `OneScanInvite`

The invite is **unsigned**. All encoding rules are those of
[PROTOCOL.md §6](PROTOCOL.md#6-canonical-wire-encoding). Every key is required. Keys are listed here,
and in the other tables of this section, in canonical order.

| Key | Type | Validation |
|---|---|---|
| `capability` | string | `cap` as exactly 32 **lowercase** hex characters. Uppercase **MUST** be refused: two spellings of one capability would give two `qr_payload_hash` values |
| `expires_at` | timestamp | the absolute instant the invite stops being honoured (§13.10.5); whole-second, floored at construction and decode |
| `initiator_agreement_public_key` | `B64(32 bytes)` | MUST be 32 bytes and canonical ([§3.5](PROTOCOL.md#35-the-x25519-agreement-key--and-why-its-rule-is-inverted)) |
| `initiator_did` | string | MUST decode as a `did:key` ([§3.3](PROTOCOL.md#33-decoding-a-didkey--the-required-order-of-checks)) |
| `initiator_display_name` | string | as `display_name` in [§8.2](PROTOCOL.md#82-the-three-message-types) |
| `initiator_pq_signing_key_commitment` | `B64(32 bytes)` | SHA-256 of the shower's ML-DSA-65 public key ([PROTOCOL.md §3.6](PROTOCOL.md#36-the-post-quantum-keys-wire-02)); MUST be 32 bytes. Since 0.7 the only PQ material in the QR, which grows by 85 canonical bytes (about 113 characters) |
| `session_id` | string | as `session_id` in [§8.2](PROTOCOL.md#82-the-three-message-types) |

The text inside the QR code is:

```
qr_text = "rdv1p:" ‖ B64URL( canonical JSON of OneScanInvite )
```

A scanner **MUST**, in this order: require the exact prefix `rdv1p:`; require the whole `qr_text`,
prefix included, to be at most **8192** characters, before any base64 or JSON work; decode strict,
unpadded, canonical base64url ([§5.4](PROTOCOL.md#54-base64url-decoding-and-a-known-malleability));
apply [§6.1 rules 1 and 16](PROTOCOL.md#61-the-rules-exhaustively) to the decoded bytes; and decode
and validate the invite. An invite with every 0.6 field but no `initiator_pq_signing_key_commitment`
is a Dayward 0.6 QR and **MUST** be refused as `legacy_protocol` (not `malformed_payload`). The
refusal reasons, in that order: `invalid_scheme`, `payload_too_large`, `malformed_base64`,
`legacy_protocol`, `malformed_payload`, then the field's own reason (`invalid_display_name`,
`invalid_agreement_key`, `invalid_capability_hex_string`, `invalid_pq_signing_key_commitment`, …;
`one_scan.json`). The `legacy_protocol` rule belongs to the QR TEXT: the canonical invite MESSAGE on
its own (`one_scan.json`, `reject_invite_without_pq_signing_key_commitment`) is a missing required
field, `malformed_payload`.

```
qr_payload_hash = HEX( SHA256( the raw bytes decoded from the base64url part of qr_text ) )
```

The scanner **MUST** hash the bytes it decoded, **never** a re-encoding of the parsed invite
([§6.3](PROTOCOL.md#63-the-rule-that-catches-ports-out)). The shower hashes the bytes it put into the
QR code.

#### 13.10.3 What is in the mailbox

Every message below is the **plaintext of an envelope** ([PROTOCOL.md §7](PROTOCOL.md#7-the-envelope)),
encoded as canonical JSON directly — it is not wrapped in a `DaywardProtocolMessage` and has no header.
In every one-scan envelope **`pair_id` is `mid`**, so the HKDF `info` of
[§7.2](PROTOCOL.md#72-key-derivation) is the 64 characters of `mid`, and the opener **MUST** require
`recipient_did` to equal its own DID ([§7.6](PROTOCOL.md#76-the-recipient-check)). The signing and
agreement keys are the two devices' pair identities, the same keys that become permanent on
activation.

| Message | From | Relay `body` |
|---|---|---|
| `OneScanDeposit` | scanner | canonical JSON of `OneScanFirstContactMessage` |
| `OneScanLockReceipt` | shower | canonical JSON of `OneScanFirstContactMessage` |
| `OneScanConfirm` | shower | canonical JSON of `OneScanFirstContactMessage` |
| `OneScanDecline` | either | canonical JSON of `OneScanFirstContactMessage` |

*Wire 0.2:* every one-scan body is a `OneScanFirstContactMessage`, because each carries its sender's
ML-DSA-65 public key in the clear (the QR carries none, so the scanner learns the shower's key from the
first shower message it opens). The envelopes inside are sealed with the X25519 **bootstrap** key of
[PROTOCOL.md §7.2](PROTOCOL.md#72-key-derivation); the pair's `PairSecret` exists only after the
confirm ([PROTOCOL.md §8.9](PROTOCOL.md#89-the-pair-secret-x25519--x-wing-wire-02)).

**`OneScanDeposit`**

| Key | Type | Validation |
|---|---|---|
| `key_confirmation` | `B64(32 bytes)` | the `.oneScanDeposit` tag (§13.10.4); MUST be exactly 32 bytes |
| `qr_payload_hash` | string | exactly 64 lowercase hex characters (`invalid_qr_payload_hash`); MUST equal the hash of the QR the shower displayed (`qr_payload_hash_mismatch`) |
| `responder_agreement_public_key` | `B64(32 bytes)` | MUST be 32 bytes and canonical |
| `responder_did` | string | MUST decode as a `did:key`; MUST equal the envelope's `sender_did` (`responder_did_mismatch`) |
| `responder_display_name` | string | as `display_name` in [§8.2](PROTOCOL.md#82-the-three-message-types) |
| `responder_kem_public_key` | `B64(1216 bytes)` | the scanner's X-Wing public key; the shower encapsulates to it at confirm time |
| `responder_pq_signing_public_key` | `B64(1952 bytes)` | the scanner's ML-DSA-65 key; MUST equal the wrapper's `sender_pq_signing_public_key` (`pinned_pq_signing_key_mismatch`); pinned by the shower |
| `session_id` | string | MUST equal the invite's `session_id` (`session_mismatch`) |

**`OneScanLockReceipt`**

| Key | Type | Validation |
|---|---|---|
| `accepted_deposit_hash` | string | exactly 64 lowercase hex characters (`invalid_deposit_hash`); MUST equal the `deposit_binding_hash` of the deposit the scanner sent (`deposit_hash_mismatch`) |
| `key_confirmation` | `B64(32 bytes)` | the `.oneScanReceipt` tag; MUST be exactly 32 bytes |
| `session_id` | string | MUST equal the invite's `session_id` |

**`OneScanConfirm`**

| Key | Type | Validation |
|---|---|---|
| `deposit_hash` | string | exactly 64 lowercase hex characters (`invalid_deposit_hash`); MUST equal the `deposit_binding_hash` of the deposit the scanner sent (`deposit_hash_mismatch`) |
| `kem_ciphertext` | `B64(1120 bytes)` | the X-Wing ciphertext the shower encapsulated to `responder_kem_public_key`; the scanner decapsulates it and derives the `PairSecret` |
| `key_confirmation` | `B64(32 bytes)` | the `.oneScanClaim` tag, keyed from the `PairSecret` (§13.10.4); MUST be exactly 32 bytes |
| `session_id` | string | MUST equal the invite's `session_id` |

**`OneScanDecline`**

| Key | Type | Validation |
|---|---|---|
| `declined_deposit_hash` | string | exactly 64 lowercase hex characters (`invalid_deposit_hash`); MUST equal the `deposit_binding_hash` of the deposit the receiver holds (`deposit_hash_mismatch`) |
| `key_confirmation` | `B64(32 bytes)` | the `.oneScanDecline` tag; MUST be exactly 32 bytes |
| `session_id` | string | MUST equal the invite's `session_id` |

`key_confirmation` is **required** in all four and **MUST NOT** be treated as optional; its absence is a
decode failure, as in [§8.2](PROTOCOL.md#82-the-three-message-types).

The scanner verifies and opens the receipt, the confirm and a decline with `initiator_did` and
`initiator_agreement_public_key` from the QR and the shower's pinned ML-DSA-65 key (§13.10.3). The shower verifies and opens a decline with the DID and
agreement key of the deposit it locked.

**The wrapper's `sender_agreement_public_key` is cross-checked, never trusted, and never ignored
silently** (the reference's `OneScanFirstContactMessage.openFirstContact`/`openPinned`/`openDeposit`):
the scanner **MUST** require it to equal the QR's `initiator_agreement_public_key`, and a pinned sender's
to equal the pinned key, BEFORE verifying the signature; the shower requires it to equal the signed
deposit's `responder_agreement_public_key` (step 4 below). A difference is `sender_agreement_key_mismatch`.
The receiver then opens the envelope with the QR's, the pinned or the deposit's key — never with the
wrapper's copy.

**Opening a receipt, confirm or decline — the order of checks and their reasons.** (1) The wrapper's ML-DSA-65
key: against the QR commitment on the first shower message the scanner opens
(`pq_signing_key_commitment_mismatch`), against the pinned key afterwards
(`pinned_pq_signing_key_mismatch`); (2) the wrapper's agreement key (`sender_agreement_key_mismatch`);
(3) the composite signature (JWS reasons, `jws.json`) and the envelope's own checks (§7.5:
`pair_id_mismatch`, `recipient_mismatch`, `aead_authentication_failed`); (4) decode as the expected type
(`malformed_payload`, or the field's reason); (5) `session_id` against the invite's (`session_mismatch`);
(6) the deposit-hash field against the `deposit_binding_hash` this device holds (`deposit_hash_mismatch`);
(7) the key-confirmation tag under the type's own leg — `tag_mismatch` for the confirm (claim leg) and a
decline, `key_confirmation_mismatch` for the receipt. The shower opening a deposit runs (1) as step 4's
`pinned_pq_signing_key_mismatch`, then the same (3)–(5), `qr_payload_hash_mismatch`, and the `.oneScanDeposit`
tag (`tag_mismatch`). Hash and session gates run before the tag, as in
[PROTOCOL.md §8.6](PROTOCOL.md#86-the-required-order-of-checks-per-leg): a wrong deposit reports as a hash
mismatch, not as a key-confirmation failure. Every reason is in
[PROTOCOL.md §8.11](PROTOCOL.md#811-refusal-reasons-of-the-pairing-flows-normative).

There is no type field. The receipt, the confirm and a decline are told apart by decoding the opened
plaintext: each has a required hash field under a different name, so the canonical encoding of one
never decodes as another. Unknown keys are ignored
([PROTOCOL.md §6.1 rule 13](PROTOCOL.md#61-the-rules-exhaustively)), so a peer can still write one
object that carries several hash fields and decodes as several types. A receiver **MUST** verify
`key_confirmation` under a type's own leg before it treats a body as that type; the leg labels differ,
so a body verifies as at most one. A body that decodes or verifies as none of the shapes above is
skipped.

**`OneScanFirstContactMessage`** is the wrapper of every one-scan body. The shower cannot open the
deposit without the scanner's agreement key, and neither side can verify the other's first composite
signature without its ML-DSA-65 key, so the wrapper carries both in the clear:

| Key | Type | Validation |
|---|---|---|
| `envelope` | object | a `SignedEnvelope`, `{"jws":"…"}` ([§7.1](PROTOCOL.md#71-shape)) |
| `sender_agreement_public_key` | `B64(32 bytes)` | MUST be 32 bytes and canonical; unsigned |
| `sender_pq_signing_public_key` | `B64(1952 bytes)` | the sender's ML-DSA-65 key; unsigned, but the composite signature of `envelope` only verifies under the right one. The shower MUST require it to equal the deposit's `responder_pq_signing_public_key` (`pinned_pq_signing_key_mismatch`). The scanner MUST require its SHA-256 to equal the QR's `initiator_pq_signing_key_commitment` before verifying or pinning anything (`pq_signing_key_commitment_mismatch`), then pin it and refuse any later message carrying a different one (`pinned_pq_signing_key_mismatch`). This is what gives the QR channel post-quantum authentication of the shower |

```
deposit_binding_hash = HEX( SHA256( UTF8( envelope.jws ) ) )
```

This is the value every `*_deposit_hash` field carries. It **MUST** be computed over the received
`jws` string, never over the wrapper's JSON
([SECURITY.md §15.4c](SECURITY.md#154c-the-deposit-binding-hash-covers-the-signed-jws-never-the-wrapper)).

To open a first-contact message, the shower:

1. reads `sender_did` from the JWS payload, unauthenticated, only to choose a verification key (there
   is no record of this peer yet, so this is the one exception to step 1 of
   [§7.5](PROTOCOL.md#75-sealing-and-opening--the-required-steps));
2. decodes it as a `did:key`, builds the composite verifying key from that DID and
   `sender_pq_signing_public_key`, and runs steps 1–4 of
   [§7.5](PROTOCOL.md#75-sealing-and-opening--the-required-steps), with `pair_id` = `mid` and the
   recipient check required;
3. decrypts with `sender_agreement_public_key` and decodes the `OneScanDeposit`;
4. **MUST use `responder_agreement_public_key` from the decrypted, signed deposit as the scanner's
   key from here on, and MUST reject the deposit when it differs from
   `sender_agreement_public_key`** (`sender_agreement_key_mismatch`); then require the deposit's
   `responder_did` to equal the envelope's signer (`responder_did_mismatch`) and its
   `responder_pq_signing_public_key` to equal the wrapper's (`pinned_pq_signing_key_mismatch`). Successful decryption is not that comparison: it proves the two
   keys give the same X25519 shared secret, and different 32-byte keys can do that
   ([SECURITY.md §15.4c](SECURITY.md#154c-the-deposit-binding-hash-covers-the-signed-jws-never-the-wrapper)).

The shower then checks every rule of the `OneScanDeposit` table and the key-confirmation tag before it
locks the deposit.

#### 13.10.4 Key confirmation and the CheckCode

`K_conf`, the transcript and the tag are exactly those of
[PROTOCOL.md §8.5.2–§8.5.3](PROTOCOL.md#852-the-confirmation-key): `session_id` in both is the
**invite's** `session_id`. **`.oneScanClaim` is keyed from the `PairSecret`** (wire 0.2), so the
confirm's tag also proves both devices hold the same hybrid secret: the shower derives it by
encapsulating to `responder_kem_public_key`, the scanner by decapsulating `kem_ciphertext`
([PROTOCOL.md §8.9](PROTOCOL.md#89-the-pair-secret-x25519--x-wing-wire-02)); a swapped or garbled
ciphertext fails this tag. The other four legs run before that secret exists and stay X25519-keyed
(`rdv-kc-v1`): `Z` is X25519 of this device's agreement private key and the peer's agreement public
key — for the scanner the key from the QR, for the shower the key from the decrypted deposit. The five leg labels and what each binds are the table in
[SECURITY.md §15.4a](SECURITY.md#154a-the-one-scan-checkcode--specter--msc4388):
`.oneScanDeposit` and `.checkCode` bind `qr_payload_hash`; `.oneScanClaim`, `.oneScanDecline` and
`.oneScanReceipt` bind `deposit_binding_hash`.

The CheckCode is the `.checkCode` tag, which is never transmitted, rendered as six digits: read its 32
bytes as one **big-endian unsigned integer**, take it modulo 1 000 000, and write it in decimal with
ASCII digits, zero-padded on the left to six.

#### 13.10.5 Mailbox contents and lifetime

**An honest session writes a few messages**: the deposit, the lock receipt, the confirm, and any
declines. **Anyone who saw the QR can append more**, so a client **MUST** page until an empty page and
skip bodies that do not decode or do not verify. The generic caps (1000 rows, 30 days; §13.5, §13.7)
are the only relay-side bound.

**The lifetime is an application-layer rule.** The relay has no concept of it, and an implementation
**MUST NOT** rely on the relay to enforce, shorten, or be aware of it. The shower picks an absolute
`expires_at` when it mints the invite; **5 minutes** from minting is the recommended value. Each role
checks it against its **own** clock; exactly at `expires_at` is not expired. `expires_at` arrives
inside an unsigned QR, so a scanner **MUST** honour
`min(expires_at, its own scan time + its own maximum lifetime)`
(`OneScanInviteFreshness.effectiveDeadline`) rather than whatever the other side wrote. Past it, the
refusal is `expired`. Every
irreversible step **MUST** re-read the clock immediately before it commits, not only on entry.

#### 13.10.6 Activation

A client **MUST** check for a valid decline from the peer it is bound to immediately before it
activates, and **MUST NOT** read the absence of one as consent
([SECURITY.md §15.4b](SECURITY.md#154b-the-one-scan-decline--what-a-no-does-and-does-not-guarantee)).
The rules for the lock, the receipt and the two human confirmations are in
[SECURITY.md §15.4d](SECURITY.md#154d-the-one-scan-lock-receipt--why-a-checkcode-needs-prior-commitment).

On activation each side derives `pairId` ([PROTOCOL.md §4.1](PROTOCOL.md#41-derivation)) from
`initiator_did` and `responder_did`, records the peer's keys (agreement key, pinned ML-DSA-65 key) and
the `PairSecret`, and moves to the long-term mailbox
of [§13.11](#1311-the-long-term-mailbox-address--derived-from-the-shared-secret-not-from-the-pairid).
From then on the pair is indistinguishable from one formed by the three-leg handshake.

| | a pair's mailbox (§13.11) | one-scan bootstrap (`mid`) |
|---|---|---|
| Requires | both confirmed agreement keys | nothing — minted before either identity is exchanged |
| Lifetime | the life of the pair | minutes |
| Who can compute the id | a holder of one of the two agreement private keys | anyone who saw the QR |
| What retires it | the pair is removed | activation, decline, or expiry |
| Relay-side special-casing | none | none |

### 13.11 The long-term mailbox address — derived from the shared secret, not from the `pairId`

*(New in v0.6.0. It adds no wire type and changes no envelope field, but it is a breaking change to the
relay binding: a client without it cannot exchange relay messages with a client that has it.)*

**The problem.** §13.1 makes access control possession of the mailbox id. When an active pair's
mailbox id is its `pairId`, possession is easy to come by. A `pairId` is a hash of two **public**
DIDs ([PROTOCOL.md §4.1](PROTOCOL.md#41-derivation)), and both DIDs are routinely seen by people who
are not party to the pair:

* **A one-scan QR** ([§13.10](#1310-the-one-scan-bootstrap-mailbox--a-capability-not-a-pairid))
  carries the shower's DID. Whoever saw the QR also holds `cap`, can list the bootstrap mailbox, and
  reads the scanner's DID in the clear from the deposit's JWS payload
  ([§13.9](#139-what-a-blind-mailbox-can-still-see)).
* **The three-leg flow's connect links** ([§14.3](#143-connect-links)) each carry the sender's signing
  DID. Whoever saw both links — a forwarded message, a shared screen — holds both.

That onlooker can compute the `pairId` and, if the long-term mailbox is keyed by it, append until the
mailbox holds 1000 rows so the pair's real sends are refused for up to 30 days
([§13.7](#137-mailbox_full-has-no-drain-path)), watch its sizes and timing, and rebind any other relay
route a deployment keys by the same id (a push-wake registration, for example). No message content
is exposed — every body is sealed and signed — but the pair's availability is.

**Derivation (wire 0.2).**

```
address = HEX( HKDF-SHA256( IKM  = PairSecret,
                            salt = UTF8("dayward-v2"),
                            info = UTF8("dayward/mailbox-address/v2|" ‖ pairId),
                            L    = 32 ) )       # 64 lowercase hex characters
```

* `PairSecret` is the pair's hybrid X25519 + X-Wing secret
  ([PROTOCOL.md §8.9](PROTOCOL.md#89-the-pair-secret-x25519--x-wing-wire-02)), read from the device's
  own record of the pair. Both peers hold the same value, so both derive the identical address with no
  negotiation. (Dayward 0.6 used the raw X25519 secret with salt `rendezvous-v1` and the `…/v1|`
  label; that form is retired with wire 0.1.)
* `salt` is the 10 ASCII bytes `dayward-v2`.
* `info` is the 27 ASCII bytes `dayward/mailbox-address/v2|` immediately followed by the 64 `pairId`
  characters — 91 bytes, with no length prefix and no terminator.
* An implementation **MUST** refuse to derive an address unless `pairId` is exactly 64 lowercase
  ASCII hex characters (§13.5's pattern, anchored at both ends — a trailing line feed is not
  allowed), and **MUST** make that check before key agreement. The reason string is
  `invalid_pair_id`.
* The all-zero and low-order checks below now apply where the `PairSecret` is derived
  ([PROTOCOL.md §8.9](PROTOCOL.md#89-the-pair-secret-x25519--x-wing-wire-02)) rather than here; the
  0.6 text is kept for reference. An implementation **MUST** refuse to derive a pair secret when key
  agreement fails or `Z` is all zero — a low-order peer agreement key
  ([PROTOCOL.md §3.5](PROTOCOL.md#35-the-x25519-agreement-key--and-why-its-rule-is-inverted)). It
  **MUST NOT** turn a zero secret into an address: HKDF over a known IKM gives an address anyone who
  knows the `pairId` can compute, which is the exposure this section removes. The reason string is
  `degenerate_agreement_key`, whether the X25519 implementation refused the key or returned zeros.
* The address matches §13.5's pattern, so a relay serves it unchanged and cannot tell it from a
  `pairId` or a `mid`.

**Separation from the envelope key.** The address, the envelope key and `K_conf` share the
`PairSecret` and the salt, and differ only in `info`: the envelope key's begins with the length prefix
of `dayward/envelope/v2` and `K_conf`'s with that of `dayward/kc/v2`
([PROTOCOL.md §7.2](PROTOCOL.md#72-key-derivation), [§8.5.2](PROTOCOL.md#852-the-confirmation-key)),
while this derivation's begins with the bytes `dayward/` themselves. The two HKDF-Expand inputs therefore never coincide, and
learning an address reveals nothing about any envelope key.

**Where it applies, and where it does not.** A device treats a pair as *active* once its own record is
active — after the three-leg handshake
([PROTOCOL.md §8.6](PROTOCOL.md#86-the-required-order-of-checks-per-leg)) or after one-scan activation
(§13.10) — and from then on uses the address, whether or not the peer is active yet. The peer reads
the same address once it activates.

| Use | Identifier |
|---|---|
| An active pair's relay mailbox: append and list (§13.3) | **the address** |
| Any other relay route a deployment keys by that mailbox (a push-wake registration, for example) | **the address** |
| The one-scan bootstrap mailbox, before activation (§13.10) | `mid`, unchanged |
| Any mailbox used before both agreement keys are known | its present address, unchanged — this derivation cannot be computed yet |
| The envelope's `pair_id` field and the envelope key's HKDF `info` ([PROTOCOL.md §7](PROTOCOL.md#7-the-envelope)) | the `pairId`, unchanged |
| Deduplication ([MESSAGES.md §9.5](MESSAGES.md#95-deduplication-is-mandatory)) and the consent vocabulary ([MESSAGES.md §12](MESSAGES.md#12-consent-and-delegation-l4--defined-not-deliverable)) | the `pairId`, unchanged |

The address is a bearer capability: every rule of
[PROTOCOL.md §4.3](PROTOCOL.md#43-a-mailbox-id-is-a-bearer-capability--this-is-a-first-class-property) —
TLS only, never logged in full, no redirects, no caching — applies to it.

**Compatibility.**

* A client **MUST** address an active pair's long-term mailbox, and every relay route keyed by it, by
  the address. Addressing it by the bare `pairId` is **deprecated**: an onlooker can compute that
  value, as above.
* **Both peers MUST follow the same rule.** A client that addresses the long-term mailbox by `pairId`
  and a peer that uses the address read and write two different mailboxes, and neither ever sees the
  other's messages. Nothing on the wire signals the mismatch — the protocol has no version
  negotiation ([SECURITY.md §17](SECURITY.md#17-versioning)) — so a deployment moves both of a pair's
  devices together.
* A client moving an existing pair from the `pairId` form **MAY** keep reading the old
  `pairId`-addressed mailbox until it has drained what was sent there before the move. It **MUST NOT**
  append to it.

What this does and does not fix is stated in
[SECURITY.md §15.4e](SECURITY.md#154e-the-long-term-mailbox-address--what-an-onlooker-can-still-reach).
The conformance vectors are `Spec/vectors/mailbox_address.json`.

### 13.12 The connect PQ carrier mailbox

Connect legs 2 and 3 each have a **PQ carrier** ([PROTOCOL.md §8.10](PROTOCOL.md#810-the-pq-carriers-connect-legs-2-and-3-wire-02)):
a composite-signed message of about 10.6 KB that holds the post-quantum keys (or the X-Wing
ciphertext) the small link cannot. It travels through the relay, in a mailbox of its own. **No relay
change is needed:** it is an ordinary append and an ordinary list (§13.3).

```
capability = 16 bytes from a CSPRNG, fresh per link    (the link's pq_carrier_capability)
mid        = lowercase-hex( SHA-256( UTF8("rdv-pq-carrier-v1") ‖ capability ) )
messageId  = lowercase-hex( SHA-256( carrier bytes ) )  (= hex of the link's pq_carrier_hash)
body       = the carrier's compact JWS string           (≈ 10.6 KB, under the 65 536-byte cap)
```

* The label `rdv-pq-carrier-v1` is distinct from one-scan's `rdv-mbox-v1` (§13.10.1), so a carrier
  mailbox can never be a one-scan mailbox for the same 16 bytes. Like `mid` there, the capability is a
  bearer secret: only a holder of the link can find the carrier. It is never logged in full.
* **Order: POST the carrier, then share the link.** A sender whose POST failed **MUST NOT** share the
  link; it retries with the same bytes. Because `messageId` is the carrier's hash, a retry is
  idempotent (`duplicate: true`, §13.3).
* **`messageId` is predictable here, and that is safe.** §13.5 asks for unpredictable ids because
  dedupe is first-writer-wins. Squatting a carrier's `messageId` needs the mailbox id, which exists only
  in the link, which is shared only after the POST succeeded. Even a squatted body would not be
  accepted: the receiver selects by hash, so the worst case is `carrier_hash_mismatch`, never a forged
  carrier.
* **Receiving.** GET the mailbox (one page is enough for an honest exchange; a client MAY page further).
  Select the body whose SHA-256 equals `pq_carrier_hash`, skipping unhashed every body over 16 384
  bytes; anyone holding the link can append, so the first message is never assumed to be the carrier.
  An empty mailbox is **`carrier_missing`**, all bodies oversize is **`carrier_too_large`**, no match is
  **`carrier_hash_mismatch`** — three distinct errors, so an app can tell "not posted yet / expired"
  from "tampered". Then verify the carrier ([PROTOCOL.md §8.10.3](PROTOCOL.md#8103-receiving--the-order-of-checks)).
* **Lifetime.** The relay keeps a message for 30 days. Legs 1 and 2 expire after 72 hours, so a fresh
  accept link always finds its carrier; an ack link (no timestamp) older than 30 days finds none and
  reports `carrier_missing` ([PROTOCOL.md §8.7](PROTOCOL.md#87-freshness)). Nothing needs deleting:
  the carrier holds only public values.
* **What the relay learns.** The carrier is posted **in the clear**: both DIDs, the session id, the
  ML-DSA-65 and X-Wing public keys, the X-Wing ciphertext and the signatures. It holds no secret and
  nothing a later envelope reveals; the reasoning is in
  [SECURITY.md §15.7](SECURITY.md#157-post-quantum-hybrid-wire-02).

The vectors are `Spec/vectors/pq_carrier.json` (mailbox derivation, selection by hash) and the real,
signed carriers of `links.json`.

---

## 14. Link carriage

The connect handshake travels as URLs that a **human** forwards, and a negotiation message may. The
payload is in the fragment, which browsers and operating systems never send to a server.

### 14.1 The two families

| Path | Fragment carries | Signed? | Encrypted? |
|---|---|---|---|
| `/i/<context_id>` | a whole `DaywardProtocolMessage` ([MESSAGES.md §9.1](MESSAGES.md#91-daywardprotocolmessage)) | **NO** | **NO** |
| `/connect/<session_id>` | the compact JWS of a `SignedConnectRequest` | yes (Ed25519) | no |
| `/connect-accept/<session_id>` | the compact JWS of a `SignedConnectAccept`; names its PQ carrier (§13.12) | yes (Ed25519) | no |
| `/connect-ack/<session_id>` | the compact JWS of a `SignedConnectAck`; names its PQ carrier (§13.12) | yes (Ed25519) | no |

### 14.2 Common shape

```
https://<host>/i/<context_id>#p=<base64url-no-padding( canonical JSON )>
https://<host>/<connect prefix>/<session_id>#j=<compact JWS>
```

**Connect links carry the compact JWS itself** (since 0.7, wire 0.2): the fragment is the literal `j=`
followed by the leg's compact JWS, verbatim — three base64url segments and two dots, already URL-safe.
There is no `{"jws":…}` wrapper and no second base64 layer; those cost about a third of the link and
pushed the accept link past 1.5 KB. A connect link with a `p=` fragment (the 0.6 grammar) **MUST** be
refused as **`legacy_protocol`**, before any decode: every Dayward 0.6 connect link has that shape, and
the person must learn that the other phone needs an update, not that the link is broken. An `/i/` link
keeps `p=`. Everything below about `p=` applies to `/i/`;
for connect links read `j=` and "the compact JWS".

* **The scheme MUST be exactly `https`.** A client **MUST** reject any other scheme — including
  plain `http` and any custom scheme — **before** evaluating host or path. The host is
  configuration. The vectors and the default host constants in the packages here use
  `share.example.com`, a reserved name that serves nothing, so each client sets its own. A client **MUST** pin
  a fixed host allowlist, fixed at build/config time and never learned from the link itself, and reject
  links from any host outside it. **The allowlist MAY have more than one member** (a staging host alongside a production one,
  for example) — the requirement is that some fixed set exists and every host outside it is
  rejected, not that the set have exactly one entry.
* The fragment **MUST** begin with the literal `p=`. Everything after it is **base64url without
  padding** ([§2.2](PROTOCOL.md#22-notation-used-in-formulas)) of the canonical JSON
  ([§6](PROTOCOL.md#6-canonical-wire-encoding)) of the carried value.
* An empty fragment, a missing `p=` prefix, or an empty payload **MUST** be rejected.
* **The scheme and the host are compared case-sensitively**, as raw text: `HTTPS://` and an uppercase
  host are refused. A parser does not trim its input. An application that accepts pasted text **SHOULD**
  trim surrounding whitespace before it calls the parser.
* The shape above is exact. A parser **SHOULD** check it against the raw link text before any URL
  library normalises it, and refuse user information, an explicit port, a query, percent-encoding, a
  dot segment, whitespace or a control character.
* **The `/i/<context_id>` path segment has its own allowed shape: 1 to 128 Unicode scalars, every one
  of them ASCII and drawn from exactly `[A-Za-z0-9._-]`** — nothing else, including no `/` (which would
  turn the remainder of the path into a second segment) and no percent-encoding. An empty segment, one
  over 128 scalars, or one containing any character outside that set **MUST** be rejected before the
  fragment is even looked at, on the build side as well as the parse side. This shape binds **only**
  the URL path segment, never the `context_id` value itself: at the *protocol* layer
  ([MESSAGES.md §9.2](MESSAGES.md#92-daywardmessageheader)) a `context_id` carries no length cap and no
  charset restriction, so a `context_id` of `""` or one containing arbitrary Unicode is protocol-valid
  and simply cannot be carried by an `/i/` link. The path segment is never the source of truth
  ([§14.6](#146-i-payloads-are-unsigned-and-unencrypted--the-consequences)); the message header inside
  the fragment is.

The fragment is where the payload rides for a specific reason: fragments are never transmitted to the
origin server. The link is fully self-contained and touches no server when opened.

### 14.3 Connect links

* The path segment **MUST** be a UUID string, and a client **MUST** reject a malformed one: the
  canonical 36-character textual form —
  `^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`, anchored at both
  ends — hex digits case-insensitive on input, hyphens required in exactly those four positions, no
  surrounding braces and no `urn:uuid:` prefix. The version and variant nibbles are **not** checked:
  any value matching that shape decodes, including the nil UUID
  (`00000000-0000-0000-0000-000000000000`). This is a **link-layer convention**: the `session_id`
  field itself only needs the shape in [§8.2](PROTOCOL.md#82-the-three-message-types).
* **The path segment MUST equal the `session_id` inside the signed payload**
  ([§8.4](PROTOCOL.md#84-transcript-binding)). Reject any mismatch.
* Each leg has its **own** path prefix, and a parser **MUST** be told which leg it expects and
  reject a different prefix outright, before decoding anything. Three prefixes rather than one
  disambiguated by payload content is deliberate: a link built for one leg can never be fed to the
  function that expects another.

**Parsing a connect link — the order and the reasons** (normative; the same table is
[PROTOCOL.md §8.11](PROTOCOL.md#811-refusal-reasons-of-the-pairing-flows-normative)):

1. Scheme exactly `https`: else `wrong_scheme`.
2. No space, control character, user information, port, query, percent-escape or dot segment in the raw
   text: else `invalid_link`.
3. Host on the allowlist: else `wrong_host`.
4. The expected leg's path prefix: else `unsupported_path`.
5. Link longer than 1536 UTF-8 bytes: `link_too_long` (a receiver SHOULD refuse here, §14.4).
6. The path segment is a UUID (above): else `invalid_link`.
7. A fragment is present and non-empty: else `missing_fragment`.
8. A fragment beginning `p=` is the 0.6 grammar: `legacy_protocol` (§14.2).
9. The fragment begins `j=`, is non-empty after it, and is a compact JWS — three non-empty base64url
   segments joined by two dots: else `invalid_fragment_payload`.
10. Size caps on the fragment and the decoded payload segment (§14.4): `payload_too_large`.
11. Proof of possession ([PROTOCOL.md §8.3](PROTOCOL.md#83-proof-of-possession-and-its-unavoidable-decode-before-verify)):
    the leg's pinned purpose header, the signature and the signer binding. **A link parser reports every
    one of these failures as `proof_of_possession_failed`** — including another leg's valid JWS under
    this leg's prefix (`links.json`, `reject_connect_accept_on_connect_path`). The JWS layer below keeps
    its own names (`invalid_header`, `signature_verification_failed`, `jws.json`); the link parser
    collapses them because a caller's only correct response to any of them is to refuse the link.
    **One exception:** a JWS whose protected header is one of the five 0.6 literals (`JWSError`
    `legacy_protocol`, [PROTOCOL.md §5.2](PROTOCOL.md#52-the-seven-pinned-purpose-headers))
    is reported as **`legacy_protocol`**, not collapsed — the person must learn that the other phone
    needs an update (`links.json`, `reject_connect_link_with_v06_jws`; §8.11 lists it under "link parse;
    JWS"). A payload that verifies but is not the leg's type, or a field that fails its own check,
    reports `malformed_payload` or that field's reason (`invalid_display_name`, …).
12. The signed `session_id` equals the path segment: else `session_mismatch`.

PQ **carriers** are not links: their JWS errors pass through unchanged
([PROTOCOL.md §8.10.3](PROTOCOL.md#8103-receiving--the-order-of-checks)).

### 14.4 Size caps — checked before decoding

| Cap | Value | When checked |
|---|---|---|
| fragment base64 text | **32 768 UTF-8 bytes** | **before** base64 decoding |
| decoded payload | **24 576 bytes** | **before** JSON decoding |

Both caps apply to `/i/` and to all three `/connect*` forms; for a connect link the decoded-payload cap
bounds the JWS payload segment once base64url-decoded.

**The decoded-payload cap also applies on the relay receive path**
([MESSAGES.md §9.6](MESSAGES.md#96-version-enforcement)). The fragment cap has no meaning there,
because a relay body is not a URL fragment; the bound on the bytes as they arrive is the `body` cap in
[§13.5](#135-size-and-shape-limits).

> **Both checks MUST run before their respective decode step, and the fragment cap MUST be measured
> in UTF-8 bytes, not characters.**

Measuring in characters is a real bug, not a nitpick: a valid base64url fragment is single-scalar
ASCII so the two counts coincide, but the fragment is *untrusted text* that has not yet been proven
to be base64url at all. A fragment of 4-byte emoji passes a 32 768-*character* check while occupying
four times that in memory.

The two numbers are chosen so they never disagree about where "too large" starts: `32768 × 3/4 =
24576` exactly, so a fragment exactly at its cap decodes to bytes exactly at the other cap. A typical
invite is well under 2 KB. The largest `title`, `location` and `note` together are 2700 Unicode scalars,
at most 10 800 bytes of UTF-8, so even an invite with every capped field at its maximum leaves about
half of both caps unused. The identifiers have no cap of their own
([MESSAGES.md §9.2](MESSAGES.md#92-daywardmessageheader)); these two bounds are what limits them.

**Connect links: at most 1 536 UTF-8 bytes** (a link is pasted into chats and rendered as a QR). A
**sender MUST NOT build** a longer connect link; it reports `link_too_long` instead and shares nothing.
A **receiver SHOULD refuse** a longer one with the same reason, before decoding anything (§14.3 step 5;
`links.json`, `reject_connect_link_over_1536_bytes`, reason advisory because a receiver that skips this
SHOULD refuses the oversized name instead). Since wire 0.2 round 2 all three legs are Ed25519-signed
and the post-quantum material rides the PQ carriers (§13.12). The sizes on `share.example.com` are
**about** `/connect/` 675 bytes, `/connect-accept/` 920, `/connect-ack/` 750 (names "Alice"/"Bob";
the `links.json` cases carry the exact `url_utf8_bytes` of their own links). They vary by a few bytes
from key to key: canonical JSON writes a `/` in standard base64 as `\/`, so the number of slashes in
the keys and the commitment changes the length. With a `display_name` at its 256-UTF-8-byte cap
([PROTOCOL.md §8.2](PROTOCOL.md#82-the-three-message-types)) the request link is about 1 010 bytes and
the accept link about 1 260 (`links.json`, `accept_connect_accept_link_max_display_name`); the ack
carries no name. **The bound:** a 256-byte name of characters canonical JSON writes as themselves (any
UTF-8 other than `"`, `\` and `/`) keeps every connect link under about 1 270 bytes. Each `"`, `\` or
`/` in the name costs two JSON bytes instead of one, about 1.33 more link bytes, so only a name with
more than about 200 of them can reach 1 536 bytes on the accept link; its sender refuses to build that
link (`link_too_long`) and asks for a shorter name.

The caps exist because a link's payload is self-contained with no server to pre-validate it, and
because a JSON decoder materialises the entire value tree in memory *before* any field-level
validation runs. Field caps are real guards but they run too late to bound the expensive step.

### 14.5 Link freshness

| Link | Max age | Future tolerance |
|---|---|---|
| `/connect/`, `/connect-accept/` | 72 hours | 5 minutes |
| `/connect-ack/` | **none possible** — no timestamp field exists ([§8.7](PROTOCOL.md#87-freshness)); in practice bounded by the 30-day retention of its carrier (§13.12) | — |
| `/i/` (proposal, counter, finalize) | 72 hours | 5 minutes |

> **These figures are the same application-policy *default*, not a protocol constant, that
> [§8.7](PROTOCOL.md#87-freshness) already establishes for the connect legs — they are not repeated
> here as a second, independent pinning.** A conformant peer running a different window (24 hours,
> say, instead of 72) is not a protocol violation; what is normative is that an age/skew check exists,
> using a caller-supplied "now", on every link type that carries a timestamp.
> [SECURITY.md §16.2 item 9](SECURITY.md#162-required-behaviour)'s requirement to "enforce…
> freshness rules" means implementing this *mechanism*, not matching these exact numbers.

The `/i/` check is applied to `header.sent_at`. It uses the same mechanism and the same numbers as the
connect check, for the same reason: these are the same self-contained fragment shape, carried by the
same humans, through the same channels.

**Additionally, a receiver SHOULD filter slots whose `start` is already in the past** before offering
them to a human. Freshness of the *link* and pastness of the *slot* are different facts: a link can
be fresh and still offer a slot that has already begun.

### 14.6 `/i/` payloads are UNSIGNED and UNENCRYPTED — the consequences

> **A `/i/` link's fragment is a plain base64url-encoded JSON message. It carries no signature, no
> MAC, and no encryption. Anyone who can modify the link text can rewrite the message freely, and
> anyone who sees the link reads the whole proposal.**

This is by design — there is no relationship to sign under until a pair exists, and the invite path
is explicitly a human-carried artifact. But the consequences are load-bearing and an implementation
**MUST** treat them as such:

* **A `/i/` message tells you nothing about who sent it.** Do not attribute it, do not display it as
  from a known contact, and do not let it modify any state associated with a pair.
* **A finalize arriving over `/i/` is attacker-choosable in full.** Its `proposal_id`, `slot` and
  `nonce` are whatever the link says. This is exactly why the recorded-proposal binding check
  ([MESSAGES.md §10.5](MESSAGES.md#105-the-limits-precisely)) is a **MUST** and why
  accepting a finalize with no record is a real gap.
* **A counter arriving over `/i/` can claim any `round`.** Hence the per-context round record, also a
  **MUST**.
* **A human MUST confirm before any calendar write or any other irreversible effect.** Nothing in
  the link can substitute for it.
* **Anything you interpolate from the payload into your own UI text is attacker-controlled.**
  See [SECURITY.md §15.4](SECURITY.md#154-text-you-render-is-attacker-controlled).
* **The link is a capability.** Whoever holds it can accept the invitation. Forwarding it forwards
  the ability to act on it.
* **The path segment is display-only.** For `/i/`, the path carries `context_id` for legibility; the
  header inside the payload is the wire truth. **They MUST NOT be allowed to disagree** — reject a
  mismatch rather than trusting whichever one you happened to read first, or a tampered path segment
  silently relabels which negotiation thread the invite belongs to.

### 14.7 Link hygiene for the surrounding application

Not protocol requirements, but each of these presents as a protocol failure and is not one:

* **Universal-link association files must actually declare every path prefix you use** (`/i/*`,
  `/connect/*`, `/connect-accept/*`, `/connect-ack/*`).
* **A link that arrives while a modal is open must not be silently dropped.** Queue it.
* **A feature flag that gates link handling must not fail silently.** A dropped link with no message
  is indistinguishable from a broken link-association setup.
* **Log the reason for a handshake failure.** "Handshake failed" with the error discarded makes an
  expired-clock failure indistinguishable from a genuine key-confirmation failure, and a support
  session becomes guesswork.

---

Continue to [SECURITY.md](SECURITY.md) → §15 Security considerations.
