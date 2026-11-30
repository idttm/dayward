# 0001 — A version field on the connect legs

**Status: draft. Nothing in this document is implemented.** No wire format, schema, port or vector
changed to produce it. Where it says "MUST" or "the receiver does X", read "this design requires X of a
future implementation", never a description of what the code does today.

---

## 1. The problem

The three connect legs — `ConnectRequest`, `ConnectAccept`, `ConnectAck` — carry no version field
([SECURITY.md §17](../../Spec/SECURITY.md#17-versioning)). The only version on the wire is
`header.protocol_version`, pinned to `"0.1"`, inside `DaywardProtocolMessage`
([MESSAGES.md §9.2](../../Spec/MESSAGES.md#92-daywardmessageheader)). The connect legs are exchanged
before a pair exists, so they cannot ride inside that header. A receiver that gets a leg from an
incompatible build can only fail to decode it and guess why.

[SECURITY.md §17.2](../../Spec/SECURITY.md#172-what-this-means-for-a-second-implementer) sets two
constraints: add the field once, together with a `sent_at` on `ConnectAck`; and design it so that an
older receiver ignores it.

The second constraint needs one clarification. "Ignorable by an old receiver" and "checkable by a new
receiver" are two different properties. The first follows from
[§6.1 rule 13](../../Spec/PROTOCOL.md#61-the-rules-exhaustively) (unknown keys are ignored). This design
delivers the second.

## 2. Scope

This document designs:

* a version field on the three connect legs and its wire representation;
* the receiver behaviour it triggers, inside the per-leg check order of
  [PROTOCOL.md §8.6](../../Spec/PROTOCOL.md#86-the-required-order-of-checks-per-leg);
* what changes in the conformance surface.

One-scan pairing
([TRANSPORT.md §13.10](../../Spec/TRANSPORT.md#1310-the-one-scan-bootstrap-mailbox--a-capability-not-a-pairid))
is out of scope: its QR prefix already carries a version tag (`rdv1p:`).

## 3. The field

### 3.1 One version axis

The design reuses the field name and type of the message header's `protocol_version` rather than adding
a connect-specific counter. Two counters can drift apart; one pinned string, checked the same way
everywhere, is simpler to implement and to test. The cost is that a change to only the connect legs
still moves every implementation's `protocol_version` constant.

### 3.2 Per leg

`protocol_version` (string, **required**) **MUST** equal the receiver's one pinned value, byte for
byte — no range and no list. Tables are in canonical key order
([§6.1 rule 3](../../Spec/PROTOCOL.md#61-the-rules-exhaustively)), because the order is part of the
signed bytes.

**`ConnectRequest`**

| Key | Type | Validation |
|---|---|---|
| `agreement_public_key` | `B64(32 bytes)` | as today |
| `display_name` | string | as today |
| **`protocol_version`** | **string** | **new** |
| `sent_at` | timestamp | as today |
| `session_id` | string | as today |
| `signing_did` | string | as today |

**`ConnectAccept`**

| Key | Type | Validation |
|---|---|---|
| `agreement_public_key` | `B64(32 bytes)` | as today |
| `display_name` | string | as today |
| `key_confirmation` | `B64(32 bytes)` | as today |
| **`protocol_version`** | **string** | **new** |
| `request_hash` | string | as today |
| `sent_at` | timestamp | as today |
| `session_id` | string | as today |
| `signing_did` | string | as today |

**`ConnectAck`**

| Key | Type | Validation |
|---|---|---|
| `accept_hash` | string | as today |
| `key_confirmation` | `B64(32 bytes)` | as today |
| **`protocol_version`** | **string** | **new** |
| **`sent_at`** | **timestamp** | **new** — whole-second, floored, as on legs 1 and 2 |
| `session_id` | string | as today |
| `signing_did` | string | as today |

`ConnectAck.sent_at` rides along because it is also a breaking change to the same messages
([PROTOCOL.md §8.7](../../Spec/PROTOCOL.md#87-freshness)), and two separate breaking releases would
cost two coordinated upgrades. **This design adds the field, not a freshness policy for leg 3.** An ack
link is static and may be forwarded much later, so its limits deserve their own decision.

### 3.3 The new pinned value

The pinned string moves from `"0.1"` to the next protocol version, `"0.2"`, at the message header and at
all three legs. Protocol versions are not release numbers
([docs/VERSIONING.md](../VERSIONING.md)).

## 4. Receiver behaviour

A receiver that understands the field:

1. Decodes the leg structurally. A **missing** `protocol_version` is a decode failure: the field is
   required, and an optional one would be a downgrade path.
2. **Before any cryptographic verification** — before proof of possession, freshness, or showing
   `display_name` to a human — compares the value with its one pinned value, byte for byte.
3. Refuses a mismatch with the distinct reason `unsupported_protocol_version`, never as a generic decode
   failure. Nothing is persisted and no session state is consumed.
4. Continues with the rest of [§8.6](../../Spec/PROTOCOL.md#86-the-required-order-of-checks-per-leg)
   unchanged.

At this point the value is unauthenticated, which is acceptable for refusing a message and nothing else.
The comparison is a new step before proof of possession (after the size caps) on all three legs; every
other step keeps its order. The purpose-header check of
[§5.3](../../Spec/PROTOCOL.md#53-the-ordering-rule-and-why-it-is-load-bearing) still comes before the
payload is decoded, so it also comes before this one.

## 5. This is a breaking change

1. A required field is added to three signed message types.
2. The canonical bytes of those messages change, so old and new signers and verifiers do not agree.
3. The pinned header value changes, so an old receiver refuses new messages and the reverse.

It therefore belongs in the next breaking release. Connect legs and messages from a build on either side
of it are unreadable on the other. There is no dual-accept period: a version field cannot protect a peer
that predates it.

## 6. What an implementation has to change

### 6.1 Vectors

No existing case changes ([docs/VERSIONING.md](../VERSIONING.md)). Cases that depend on the version go
into new sets for protocol version `0.2`, beside the `0.1` sets:

| Set | Effect |
|---|---|
| `wire_encoding.json` | a new `0.2` set holds its version-dependent cases: `connect_request` and `connect_accept` with the field and its canonical bytes, `connect_ack` cases, the cases that carry a message header with `"0.2"`, and reject cases with a mismatched version in an otherwise valid message |
| `links.json` | a new `0.2` set holds the accept cases that carry a connect leg or a message |
| `key_confirmation.json` | shared by both versions: the `rdv-kc-v1` transcript does not include the version |
| `jws.json`, `did_key.json`, `pair_id.json`, `envelope.json`, `relay_http.json`, `timestamps.json`, `one_scan.json`, `one_scan_receipt.json`, `mailbox_address.json` | shared by both versions; a case that embeds a connect leg or a message header as its payload gets a `0.2` counterpart in a new set |

A `0.2` implementation runs the `0.2` sets and the shared sets, and reports the `0.1` sets it replaces
as skipped.

### 6.2 Schemas

A new required property is a breaking change, so the `0.1` schema files stay as they are and the `0.2`
shapes get new files with new `$id`s
([schema versioning policy](../../Sources/DaywardKit/Schemas/README.md#versioning-policy)). The new
`connect_request` and `connect_accept` schemas carry `protocol_version` in `properties` and `required`;
the new `connect_ack` schema carries `protocol_version` and `sent_at`. The new `message_header` schema
pins `"0.2"`, and the schemas that embed it follow. The `signed_connect_*` schemas wrap the JWS and are
shared.

### 6.3 The six implementations (Swift and the five ports)

1. Add the required field to the three types (and `sent_at` to the ack).
2. Move the pinned constant.
3. Implement the check of §4 in that position with exactly that reason string.
4. Re-pin the vectors and run every conformance gate ([docs/CONFORMANCE.md](../CONFORMANCE.md)).

## 7. What this does not do

* **No negotiation.** No capability list, no selection of a common version, and no downgrade protection
  beyond exact-match refusal.
* **No protection for a peer that predates the field.**
* **No coexistence.** Two peers on different protocol versions still cannot complete a handshake. The
  check makes that a named, immediate refusal instead of a confusing failure several steps later.
* **No freshness policy for leg 3.**
* **No change** to the `rdv-kc-v1` transcript, any HKDF salt, any JWS purpose, or the `pairId`, DID or
  mailbox-address derivations.

## 8. Open questions

* Should the connect legs and the message header really share one version axis (§3.1)?
* What freshness limit, if any, should leg 3 have (§3.2)?
