# Dayward protocol — §15–§18: security, conformance, versioning, divergences

Part of the [Dayward protocol specification](PROTOCOL.md). To report a vulnerability, see the
repository's [security policy](../SECURITY.md). The protocol and its implementations have not had an
independent security audit.

---

## 15. Security considerations

### 15.1 What v0.1 guarantees

Each of these is a claim you can hold the implementation to — **scoped exactly as its footnote says**.
Do not quote a row without its footnote.

| Guarantee | Mechanism | Where |
|---|---|---|
| A message body is readable only by the two parties, **for as long as neither long-term agreement key is ever compromised**¹ | X25519 → HKDF-SHA256 → ChaCha20-Poly1305, per-pair key | [§7](PROTOCOL.md#7-the-envelope) |
| A verified message was produced by the holder of a private key this implementation accepts as valid for the DID it names² | Ed25519 JWS **plus** the sender-binding check `DIDKey(signingKey) == sender_did` | [§7.5](PROTOCOL.md#75-sealing-and-opening--the-required-steps) |
| A signature made for one message role cannot be presented as another | seven pinned protected headers, compared byte-for-byte before anything else | [§5.2](PROTOCOL.md#52-the-seven-pinned-purpose-headers), [§5.3](PROTOCOL.md#53-the-ordering-rule-and-why-it-is-load-bearing) |
| A handshake leg cannot be replayed into another session | `session_id` inside the signed payload, checked against the unsigned path | [§8.4](PROTOCOL.md#84-transcript-binding) |
| A leg is bound to the exact previous leg³ | `request_hash` / `accept_hash` over the transmitted compact JWS bytes | [§8.4](PROTOCOL.md#84-transcript-binding) |
| Each side proves it holds the X25519 private half it advertised — closing the unknown-key-share, **given the exact role-keyed transcript construction of §8.5.4**⁴ | `rdv-kc-v1` transcript MAC on legs 2 and 3 | [§8.5](PROTOCOL.md#85-key-confirmation--rdv-kc-v1) |
| A `did:key` naming a point nobody owns is refused | small-order blacklist + canonicality gate | [§3.4](PROTOCOL.md#34-the-two-point-validation-rules-and-why-they-are-not-optional) |
| Nothing becomes usable before the proof covering it verifies | A stays pending until leg 2 verifies; B refuses all traffic until leg 3 verifies | [§8.1](PROTOCOL.md#81-what-it-is-and-what-it-establishes), [§8.6](PROTOCOL.md#86-the-required-order-of-checks-per-leg) |
| `sender_did` and `recipient_did`, specifically, are caught if tampered with on an envelope⁵ | AEAD-authenticated data | [§7.3](PROTOCOL.md#73-the-additional-authenticated-data--exact-byte-layout) |
| Replay of a handshake leg into the *same* session is dead, **contingent on the receiver's durable local state surviving**⁶ | each activation is conditioned on the row's prior state and rewrites it | [§8.6](PROTOCOL.md#86-the-required-order-of-checks-per-leg) |

---

¹ **No forward secrecy** (§15.2). Compromise of either side's long-term agreement private key
decrypts that pair's entire message history, past and future, in both directions. This guarantee
holds only against an adversary who never obtains that key.

² Attribution holds for any Ed25519 public key this specification's checks accept — which excludes
the 14 small-order encodings (§3.4.2) but does **not** exclude a *mixed-order* key (a point with a
nonzero prime-order component plus torsion); that case is believed harmless but is unproven and open
(§15.6). It also says nothing about whether the DID belongs to the human the recipient thinks it does
— that question is out of scope by design (§1.3).

³ `request_hash`/`accept_hash` are digests of the previous leg's compact JWS string. Non-canonical
base64url **MUST** be rejected (§5.4), so a verified compact string has exactly one accepted spelling
and the hash names it uniquely. An implementation that skips that check loses this guarantee: one
message then has up to 16 spellings and 16 hashes.

⁴ This guarantee is delivered by the specific transcript construction in §8.5.4 — role-keyed,
locally-sourced slots — not by "implementing handshake-shaped messages" in general. Get the
role-vs-sender distinction wrong and an honest two-party test suite still passes while the
unknown-key-share reopens in one direction (§15.3 item 2).

⁵ Only these two fields are AEAD-authenticated data. `pair_id`, also plaintext metadata on
`SealedEnvelope`, is **not** in the AAD — it is bound only via the JWS signature over the whole
envelope and via the separate `pair_id` equality check at open (§7.5 step 3), not via the cipher's own
integrity tag (§7.3's "deliberately NOT in the AAD" note explains why that is fine for `pair_id`
specifically). Separately, comparing `recipient_did` with the opener's own DID (§7.5 step 4) is an
explicit check the opener has to ask for: a **SHOULD** for a pair's messages and a **MUST** for
one-scan envelopes (§7.6). A caller that passes no expected DID has an untampered `recipient_did`, not
a verified one.

⁶ "Dead" describes the state-conditioned transition (§8.6), not a cryptographic anti-replay mechanism
— there is no nonce or timestamp on leg 3 (§8.7) that would make this true independent of application
state. It depends on the durable row surviving: a restored backup, a deleted row, a second device
sharing storage, or any other loss of that state re-opens the window. A leg-3 ack minted months ago
and only just delivered still activates the responder (§8.7) — that is expected and is not itself a
replay, but it means "dead" is a property of *this device's bookkeeping*, not of the bytes on the
wire.

### 15.2 What v0.1 does not guarantee

Stated once, plainly, so nobody has to infer it.

* **No forward secrecy.** Static-static X25519 with long-term per-pair agreement keys. Compromise of
  one agreement private key decrypts that pair's entire message history, in both directions, forever.
  There is no ratchet, no ephemeral key, and no rekey message.
* **No post-compromise recovery.** Same reason. There is no way to rotate a key within a pair; the
  only remedy is to abandon the pair and form a new one out of band.
* **No defence against first-contact MITM.** An attacker who intercepts leg 1 and substitutes an
  identity it genuinely owns produces a handshake in which *every* signature and *every* key
  confirmation verifies. Key confirmation closes unknown-key-share, which is a different attack. The
  only answer is an out-of-band human anchor, and **the three-leg handshake does not specify one**.
  One-scan pairing does — the CheckCode of
  [§15.4a](#154a-the-one-scan-checkcode--specter--msc4388) — and it holds only if both humans compare
  the digits.
* **No message-level freshness.** `header.sent_at` is a signed claim nothing verifies. Only *links*
  are freshness-checked ([TRANSPORT.md §14.5](TRANSPORT.md#145-link-freshness)).
* **No ordering.** Nothing establishes that message A preceded message B.
* **No metadata privacy from the relay** — including both parties' DIDs and the `pair_id` in the
  clear ([TRANSPORT.md §13.9](TRANSPORT.md#139-what-a-blind-mailbox-can-still-see)).
* **No availability guarantee.** Anyone with a mailbox id can wedge that mailbox
  ([TRANSPORT.md §13.7](TRANSPORT.md#137-mailbox_full-has-no-drain-path)). Before v0.6.0 an
  active pair's mailbox id was its `pairId`, which anyone who has seen both DIDs — a pairing QR
  code, both connect links — can compute. The derived address of
  [TRANSPORT.md §13.11](TRANSPORT.md#1311-the-long-term-mailbox-address--derived-from-the-shared-secret-not-from-the-pairid)
  closes that for the long-term mailbox; the pairing-time mailbox stays exposed to whoever saw the
  QR ([§15.4e](#154e-the-long-term-mailbox-address--what-an-onlooker-can-still-reach)).
* **No revocation, no mute.** There is no body type for either
  ([MESSAGES.md §9.3](MESSAGES.md#93-body_type--the-nine-values-and-one-absence)). There is an
  `unpair_notice` ([MESSAGES.md §9.7](MESSAGES.md#97-unpairnotice--the-pair-lifecycle-body)). Note
  what it is and is not — it is a *courtesy notice* that the sender left, authenticated by the envelope
  it rides in, so the receiver stops showing a dead relationship as live. It is **not** key
  revocation: it proves nothing about material the peer may still hold, and a peer that ignores it
  keeps whatever it had.
* **No version negotiation** (§17).
* **No group support.** Everything is two-party.
* **No consent enforcement, and no wire carriage for consent at all.** The `Mandate` and
  `ConsentGrant` vocabulary (L4) is implemented and tested as a library, but it is a vocabulary that
  no message can carry and no implementation enforces: `MessageBody` has no `mandate`,
  `consent_grant`, or `revocation` case, so there is no way to put an L4 artifact on the wire, and
  nothing in this package or any port evaluates a peer's consent before acting
  ([MESSAGES.md §12](MESSAGES.md#12-consent-and-delegation-l4--defined-not-deliverable)). Do not
  describe this protocol as "consent-scoped" on the strength of these types existing — scoping
  requires enforcement, and there is none.
* **No signal for whether a human is even involved.** There is no `presence` field —
  `human-present` / `human-not-present` or anything like it — on any message. §1.1's human-act
  requirement is real but unverifiable in the other direction too: a receiver cannot tell, from
  anything on the wire, what its peer is even claiming about who or what produced a message, let
  alone whether that claim is true.

### 15.3 The five things a port is most likely to get wrong

Ranked by how badly they fail and how quietly.

**1. The Ed25519 / X25519 masking inversion.**
Ed25519 canonicality requires masking bit 255 before comparing to `p`; X25519 canonicality requires
*not* masking. Get the Ed25519 side wrong and you reject roughly **half of all legitimate signing
keys**, intermittently, with no pattern a user can describe. Get the X25519 side wrong and key
confirmation silently proves possession of an equivalence class instead of a specific key. The two
checks look identical and are not. → [§3.4.1](PROTOCOL.md#341-non-canonical-encodings--reject-y--p),
[§3.5](PROTOCOL.md#35-the-x25519-agreement-key--and-why-its-rule-is-inverted).

**2. Filling the key-confirmation transcript by sender instead of by role.**
This reopens the unknown-key-share in one direction — the direction that turns on exactly one field,
slot 6 — **and your own tests will still pass**, because in an honest two-party test "sender" and
"role" coincide for every message. There is no symptom until someone attacks you. →
[§8.5.4](PROTOCOL.md#854-the-role-slot-rule--read-this-twice).

**3. Canonical encoding drift.**
Sorted keys, whole-second dates, omitted-not-null optionals, **standard padded** base64 for binary
fields (not base64url), and — above all — never re-serializing a value in order to verify a signature
or compute a hash over it. A port that gets any of this wrong sees *every* signature fail and has no
diagnostic pointing at the cause. → [§6](PROTOCOL.md#6-canonical-wire-encoding),
[§6.3](PROTOCOL.md#63-the-rule-that-catches-ports-out).

**4. Verifying the JWS purpose header too late.**
If the header check runs after the payload decode, a cross-purpose substitution surfaces as
"malformed payload" — the same signal an older peer produces — and your implementation reassures the
user about version skew while an attack is in progress. →
[§5.3](PROTOCOL.md#53-the-ordering-rule-and-why-it-is-load-bearing).

**5. Assuming the peer enforces the negotiation rules.**
The counter-round cap, the finalize-to-proposal binding, dedupe, and the fresh availability recheck
are **all receiver-side obligations**. The reference package contains a negotiation state machine, but
nothing in the package drives it and a peer need not run one. Every property you need, you must
enforce yourself. →
[MESSAGES.md §10.5](MESSAGES.md#105-the-limits-precisely),
[§10.6](MESSAGES.md#106-the-state-machine--and-the-honest-limit-on-what-it-means).

### 15.4 Text you render is attacker-controlled

`display_name`, `title`, `location`, `note`, `ask.text` and `tell.text` all arrive from an
unauthenticated or not-yet-fully-trusted peer, before any human has approved anything — and so do
the identifiers that travel with them (`pair_id`, `session_id`, a mandate's `id` and
`revocation_id`).

The concrete failure this rule exists for: `display_name` is interpolated into the application's own
sentence — *"`<name>` wants to connect with you."* — as a single text run. An RLO character reorders
**the application's own trusted sentence**, on the one screen whose entire job is to state what is
being authorised. The value is then persisted and shown unframed forever.

> **An implementation MUST reject any scalar with the Unicode property `Bidi_Control=Yes` — and only
> those twelve —** anywhere in one of the fields listed below, in addition to ASCII control
> characters. The twelve are:
>
> `U+061C` ARABIC LETTER MARK; `U+200E` LEFT-TO-RIGHT MARK; `U+200F` RIGHT-TO-LEFT MARK;
> `U+202A` LRE; `U+202B` RLE; `U+202C` PDF; `U+202D` LRO; `U+202E` RLO;
> `U+2066` LRI; `U+2067` RLI; `U+2068` FSI; `U+2069` PDI.
>
> **It MUST NOT render any peer-supplied value as part of its own trusted sentence without visual
> framing** (quotation, a distinct style, a bounded container). The rejection above does not
> retire the framing obligation; it removes one class of attack from a string that is still a
> stranger's.

**A named Unicode property, not a list of characters.** `Bidi_Control` is a property a port can look
up and re-derive in any language; "some format characters" is a list a port copies wrong. The
twelve are enumerated above so the set is checkable without a Unicode database, not so it can be
edited by hand.

**Which fields.** Exactly these, whether or not a human reads the field: `display_name` and the
one-scan `initiator_display_name` and `responder_display_name`, `title`, `location`, `note`,
`ask.text`, `tell.text`, `pair_id`, `session_id`, a mandate's `id` and `revocation_id`, and — outside
the wire — the `CN=` and address of a generated calendar attendee. A bidi control in one of these
identifiers cannot reorder a sentence, because nothing renders an identifier; it also has no legitimate
reading there.

**Four fields are exempt: `context_id`, `message_id`, `causation_id` and `proposal_id`.** A reader
**MUST NOT** apply a character rule to them
([MESSAGES.md §9.2](MESSAGES.md#92-daywardmessageheader),
[§10.2](MESSAGES.md#102-proposal-and-counterproposal)), so they can hold any of these scalars. Compare
them byte for byte, and do not render them or write them to a log unescaped.

**The reason string is the same.** A bidi rejection reports whatever the ASCII-control rejection for
that field reports: `invalid_display_name`, `invalid_text`, `thread_text_control_character`,
`invalid_session_id`, `invalid_pair_id`. The reason is a port-observable *class* of rejection —
"there is an invisible character in this text, remove it". Both answers give a caller the same
single action, and reusing the string keeps
[MESSAGES.md §9.8](MESSAGES.md#98-ask-and-tell--the-free-form-thread-bodies)'s one-input-one-answer
guarantee trivially intact.

**Where in the order.** The bidi scan joins the existing control-character check at each call site;
it does not become a fourth check with an ordering question of its own. That is what keeps §9.8's
guarantee free: for `ask`/`tell` the control scan runs FIRST and an isolate-only text is
`thread_text_control_character`; for `title` and `session_id` the emptiness check runs first and
stays first. **Those two orders are deliberately different and MUST NOT be unified** — see
[MESSAGES.md §9.8](MESSAGES.md#98-ask-and-tell--the-free-form-thread-bodies). None of the twelve is
a member of §9.8's 26-scalar trim set, so the two checks never compete for one scalar.

#### What is deliberately NOT rejected

**`Zl`/`Zp` — `U+2028` LINE SEPARATOR and `U+2029` PARAGRAPH SEPARATOR — are ACCEPTED, and this is
normative.** `Spec/vectors/wire_encoding.json`'s `accept_title_line_separator_not_escaped` pins a
mid-string `U+2028` in a proposal `title` as accepted, and every implementation here conforms. Neither
scalar reorders rendered text the way a directional override does. **An implementation that rejects
them is not stricter, it is non-conformant** — it fails a vector.

**The rest of general category `Cf` is ACCEPTED.** `Cf` contains `U+200D` ZERO WIDTH JOINER, which
carries every multi-person and skin-tone-modified emoji sequence, and `U+200C` ZERO WIDTH NON-JOINER,
which carries ordinary Persian, Arabic and several Indic scripts. Rejecting `Cf` wholesale refuses a
legitimate `👩‍👩‍👧` or `بی‌نظیر` for no security value, and does it in the scripts most exposed to
the bidi attack in the first place. `accept_display_name_zero_width_joiner_emoji_sequence` and
`accept_display_name_zero_width_non_joiner_persian` pin both. Note also that neither the rule nor
the vectors touch right-to-left *text*: what is rejected is the explicit reordering **primitive**,
never a script.

**C1 controls (`0x80`–`0x9F`) are a KNOWN DELTA, not part of this rule.** `U+0085` NEXT LINE is a C1
control **and** a member of §9.8's 26-scalar trim set, and `wire_encoding.json`'s
`reject_ask_next_line_only_text` pins an ask of one `U+0085` as `thread_text_empty` — the *emptiness*
reason, reached only because the control-character check does not fire on it. Widening the
control-character check to "any C0 or C1 control" flips that vector's reason string in every port
that follows it. Closing this delta is a protocol change, and is deliberately not taken here.

### 15.4a The one-scan CheckCode — Specter / MSC4388

Specific to one-scan pairing
([TRANSPORT.md §13.10](TRANSPORT.md#1310-the-one-scan-bootstrap-mailbox--a-capability-not-a-pairid)),
not the three-leg flow. Read it together with
[§15.4d](#154d-the-one-scan-lock-receipt--why-a-checkcode-needs-prior-commitment): the CheckCode
protects nothing if it is shown before the shower has committed to one deposit.

**The attack.** `cap` — the bootstrap mailbox's capability — is captured by whoever's camera sees the
QR, not necessarily by the person the shower meant to pair with (§13.10's "bearer secret, narrower
trust model" note). An attacker who merely photographs the QR — no access to either phone, no
malware, nothing beyond line of sight — can redeem `cap`, mint a fresh identity, and deposit a
perfectly valid, correctly key-confirmed claim under ANY display name of the attacker's choosing. The
shower's confirmation prompt then reads *"Connect with «attacker-chosen name»?"* — a sentence that is
cryptographically honest (the deposit really does prove possession of the keys it advertises) and
substantively meaningless (nothing ties that name, or those keys, to the person who was actually
standing there). Matrix documented the same gap for its QR login (MSC4108) in MSC4388.

**Why key confirmation (§8.5) does not close this.** `rdv-kc-v1` proves the depositor holds the
X25519 private half of the key it advertised — a statement about a computation the ATTACKER, in this
scenario, genuinely CAN perform, because the attacker is depositing their own honestly-generated
keypair under their own chosen name. Key confirmation defeats key SUBSTITUTION
([§8.5.1](PROTOCOL.md#851-the-attack-this-closes)); it says nothing about who physically held the
phone.

**The fix — a CheckCode both humans compare, not just a name either can read.** Derived from material
that already exists, reusing `rdv-kc-v1`'s own confirmation key unchanged:

```
K_conf         = the rdv-kc-v1 confirmation key of §8.5.2, with the invite's session_id
CheckMaterial  = HMAC-SHA256(key: K_conf, msg: LP32([
    "rdv-checkcode-v1",                      # its own leg label — never a leg used for state-gating
    session_id, qr_payload_hash,             # the SAME binding_hash .oneScanDeposit binds
    initiator_did, initiator_agreement_public_key,
    responder_did, responder_agreement_public_key
]))
CheckCode      = U256BE(CheckMaterial) mod 1_000_000, zero-padded to 6 ASCII digits
                 # U256BE: all 32 bytes read as one big-endian unsigned integer
```

**The five one-scan leg labels, pinned exactly the way [§8.5.3](PROTOCOL.md#853-the-transcript) pins
legs 2 and 3** — same `rdv-kc-v1` transcript construction, reused unchanged, same table format, byte
lengths included:

| Leg | `label` | `binding_hash` | Tag carried in | Vector `leg` value |
|---|---|---|---|---|
| `.oneScanDeposit` | `rdv-kc-osdep-v1` (15 bytes) | the QR's `qr_payload_hash` | `OneScanDeposit.key_confirmation` | `one_scan_deposit` |
| `.oneScanClaim` | `rdv-kc-osclaim-v1` (17 bytes) | the deposit JWS's `deposit_hash` ([§15.4c](#154c-the-deposit-binding-hash-covers-the-signed-jws-never-the-wrapper)) | `OneScanConfirm.key_confirmation` | `one_scan_claim` |
| `.checkCode` | `rdv-checkcode-v1` (16 bytes) | the QR's `qr_payload_hash` — the SAME value `.oneScanDeposit` binds | rendered as the six-digit CheckCode above; never transmitted as a wire tag | `check_code` |
| `.oneScanDecline` | `rdv-kc-osdecline-v1` (19 bytes) | the declined deposit's `depositBindingHash()` — the SAME value `.oneScanClaim` binds ([§15.4b](#154b-the-one-scan-decline--what-a-no-does-and-does-not-guarantee)) | `OneScanDecline.key_confirmation` | `one_scan_decline` |
| `.oneScanReceipt` | `rdv-kc-oslockreceipt-v1` (23 bytes) | the locked deposit's `depositBindingHash()` — the SAME value `.oneScanClaim`/`.oneScanDecline` bind ([§15.4d](#154d-the-one-scan-lock-receipt--why-a-checkcode-needs-prior-commitment)) | `OneScanLockReceipt.key_confirmation` | `one_scan_receipt` |

PINNED FOREVER, exactly like the three-leg labels: changing any of these five byte strings changes
every tag `ConnectKeyConfirmation` produces for that leg and silently breaks pairing between builds.
Content is pairwise distinct across all seven labels (these five plus `.accept`/`.ack`);
length is pairwise distinct except `.checkCode`, which shares 16 bytes with `.accept` and relies on
content alone — safe because `.checkCode` gates no state transition (see its own row above), so a
theoretical reflection there could only mis-render a human-compared digit string, never unlock
anything.

**The "Vector `leg` value" column is the field a port reads to select which construction a
`key_confirmation`-kind case exercises, not a wire value.** `Spec/vectors/one_scan.json`'s
`key_confirmation`-kind cases, `one_scan_receipt.json`'s, and `key_confirmation.json`'s `accept`/`ack`
cases all carry it. This table is the mapping from a `leg` string to the label it selects.

In the reference this is `OneScanCheckCode` (`Sources/DaywardKit/Identity/OneScanPairing.swift`) over
`ConnectConfirmationLeg.checkCode`. Role slots follow the identical rule as every other leg —
`initiator` = the device that SHOWED the QR, `responder` = the device that SCANNED it, filled from each
side's OWN local state, never echoed from the wire
([§8.5.4](PROTOCOL.md#854-the-role-slot-rule--read-this-twice)) — which is what makes both sides derive
the IDENTICAL six digits from ECDH's commutativity, without either side transmitting the code itself.

**Six digits, not Matrix's two.** MSC4388 uses a 2-digit CheckCode, which leans on Matrix's asymmetric
roles (only one side re-types a code the other displays). This flow has TWO SYMMETRIC human
confirmations — both humans glance at a name and tap "yes" — so "glance-past," not mistyping, is the
operative risk, and ~20 bits (`10^6`) is cheap insurance against it.

**What a client MUST do with this.** Both the shower's and the scanner's confirmation screens MUST
display the CheckCode, and the human-facing instruction MUST ask for exactly one comparison: **the six
digits are the same on both phones**. An implementation that computes the CheckCode but only shows it
on one side, or that lets a human confirm before the code is visible, has not closed this attack. The
shower computes it only once a deposit has fully validated and is LOCKED (never earlier — before that
point the shower has no `responder` half to compute over).

**The scanner MUST NOT display it until the shower has committed.** The scanner CAN compute the
digits that early — the transcript does not depend on anything the shower sends after the QR — but
displaying them that early is what makes them grindable. A conforming scanner displays only after it
has verified an `OneScanLockReceipt` naming its own deposit; see
[§15.4d](#154d-the-one-scan-lock-receipt--why-a-checkcode-needs-prior-commitment).

**The instruction MUST NOT ask the human to compare display names.** Each screen shows the *peer's*
name, so the two strings differ by design — "Alice's iPhone" on one phone and "Bob's iPad" on the
other. A required acknowledgement worded "name and code match the other phone" therefore asks honest
users to affirm something false, which either strands them or, far worse, teaches them that the
sentence above a checkbox need not be true. A human trained past one false statement does not read
the digits either, and the digits are the only protection this leg has. Show the name as context,
labelled as what it is (a name the other device chose for itself); gate the confirmation on the
digits alone.

### 15.4b The one-scan decline — what a "no" does and does not guarantee

If "not a match" were a purely local state change, the declining device would delete its own session
and tell the peer nothing. An attacker who photographed the QR and won the deposit race could then have
their deposit LOCKED by the shower while the honest scanner correctly refused; if the shower's human
tapped Connect anyway, the shower would activate a pair bound to the attacker. Even in the benign case,
the shower could build a pair to an identity the scanner had deleted.

A decline is therefore a message: `OneScanDecline`
([TRANSPORT.md §13.10.3](TRANSPORT.md#13103-what-is-in-the-mailbox)), sealed and signed exactly like
a confirm and appended to the same `mid`. A device MUST check for one immediately before it
activates, and MUST refuse to activate if a valid decline for the deposit it is holding is present.

Three limits are normative and MUST be reproduced wherever this is described:

1. **A decline counts only from the peer that was LOCKED.** The signature MUST verify under the DID
   this device locked, the sealed body MUST open under this device's own agreement key, and
   `declined_deposit_hash` MUST equal the deposit actually held. Honoring a decline from anyone else
   would hand every QR photographer a one-tap denial of service.
2. **Absence of a decline is NOT consent.** No positive approval is transmitted in this flow, and a
   device that crashed or lost the network sends nothing. The property this protocol enforces is *each
   human authorises their own device, and a peer who says no can stop the other from activating* — it
   is NOT "both humans agreed before anything was bound." No implementation may claim otherwise in a
   comment, a document, or a sentence shown to a person.
3. **A decline written after the peer's pre-activation check arrives too late.** The veto is effective
   when the decline is durably in the mailbox before the other side looks, which is the ordinary case
   but not a guarantee.

The `.oneScanDecline` tag is symmetric — either role may decline and both derive the same 32 bytes —
so it proves possession and transcript binding, never *who* declined. The enclosing `SignedEnvelope`
signature is what identifies the sender.

### 15.4c The deposit binding hash covers the signed JWS, never the wrapper

`OneScanConfirm.deposit_hash` (and `OneScanDecline.declined_deposit_hash`,
`OneScanLockReceipt.accepted_deposit_hash`) is `SHA-256(UTF8(SignedEnvelope.jws))` of the deposit being
answered — the value both sides MUST compute with
`OneScanFirstContactMessage.depositBindingHash()`. It is **never** a hash of the transmitted
`OneScanFirstContactMessage` JSON.

That wrapper carries no signature of its own (`sender_agreement_public_key` sits deliberately outside
the JWS, because the recipient needs that key before it can decrypt anything). Any hop
that parses and re-emits that JSON — a relay, a proxy, a future server change — leaves every signature
and every AEAD tag intact while changing the bytes, so a shower that hashed what it received and a
scanner that hashed what it sent would compute different values. The shower then sends a confirm bound
to its own hash, activates, and the scanner rejects that confirm forever: a durable one-sided pair in
which every cryptographic check passed. Binding to the JWS removes that ambiguity rather than papering
over it: it is three base64url segments joined by dots, containing nothing a JSON encoder may
re-escape.

**Binding to the JWS is only sufficient if the JWS has exactly one accepted spelling.** The
signature segment is not part of the signing input, so a decoder that ignores non-canonical trailing
bits accepts **16** spellings of one 64-byte signature, with 16 different digests. A relay rewriting
one character then reproduces this section's failure mode through the JWS rather than through the
wrapper: the shower locks and activates on `H'`, the scanner can never recognise a receipt or
confirm naming anything but `H`, and nothing fails a cryptographic check anywhere. The fix is at the
decoder: **an implementation MUST reject non-canonical base64url**
([§5.4](PROTOCOL.md#54-base64url-decoding-and-a-known-malleability)).

Pinned by `Spec/vectors/one_scan.json`'s `deposit_hash_survives_wrapper_reserialization`, which carries
the same message canonically encoded and reserialized and requires one digest from both. That vector
varies only the wrapper, so it does not test the malleability half; each implementation's own tests do.

**The wrapper's agreement key is not authenticated, and decryption does not authenticate it.** For an
X25519 public key `u`, `u⁻¹ mod p` is a different 32-byte key that passes every check of
[§3.5](PROTOCOL.md#35-the-x25519-agreement-key--and-why-its-rule-is-inverted) and gives the same shared
secret, because clamping clears the small-order difference. A relay can put it in
`sender_agreement_public_key` and the envelope still opens: the AEAD tag proves equal shared secrets,
not equal key bytes. The JWS and `deposit_binding_hash` do not cover that field. **A receiver MUST take
the scanner's agreement key from the decrypted, signed deposit (`responder_agreement_public_key`) and
MUST reject the deposit when the wrapper carries a different key**
([TRANSPORT.md §13.10.3](TRANSPORT.md#13103-what-is-in-the-mailbox)). A receiver that stored the
wrapper's key would disagree with the scanner about the transcript, and the pairing would fail; no
message content is exposed.

### 15.4d The one-scan lock receipt — why a CheckCode needs prior commitment

This section and [§15.4a](#154a-the-one-scan-checkcode--specter--msc4388) MUST be read together.

**The principle.** An SAS code is normally assumed to be *observable* — shoulder-
surfable, photographable, audible if read aloud. Its security comes from **prior commitment**: by the
time the digits are legible, both parties are already pinned to each other and neither can move. It
does **not** come from the digits being secret. Six digits are entirely adequate for the non-adaptive
race (one locked attempt, `10^-6`, no oracle). They are **not** adequate if the scanner shows them
before the shower has committed to a deposit.

**The attack on that ordering, precisely.**

1. An attacker obtains the QR (photograph, screenshot, line of sight) **and** controls or has
   compromised the relay. Neither is exotic: the QR is deliberately unsigned public bootstrap
   material, and the relay is untrusted throughout this document.
2. Honest B scans, deposits, and — in the wrong ordering — **immediately displays `C(A,B)`**.
3. The relay **withholds B's deposit from A**. A is still waiting and has committed to nothing.
4. Having read the six digits, the attacker generates responder identities until `C(A,E) == C(A,B)`.
   `responder_did` and `responder_agreement_public_key` are transcript fields, so they are free
   grinding variables, and the attacker can evaluate the code for each candidate itself (it holds A's
   public agreement key from the QR and its own candidate private key). Expected work: about `10^6`
   trials — **seconds**.
5. The relay hands A only E's deposit. A locks it. Both screens now show the same six digits, both
   humans confirm truthfully, and **A is paired with the attacker**. B's later failure to activate is
   after the fact.

**This is an ordering defect, not an entropy defect.** Widening the code to 8 or 10 digits multiplies
the attacker's work by 100 or 10 000 and changes nothing structural — the oracle remains.

**The fix — the shower commits first, says so, and cannot take it back.** The commitment is the lock:
an atomic, durable state transition after which no other deposit for that session can ever be accepted.
`OneScanLockReceipt` is the scanner's evidence that it happened, and for whom:

```
OneScanLockReceipt = { session_id, accepted_deposit_hash, key_confirmation }
key_confirmation   = rdv-kc-v1 tag over leg .oneScanReceipt, label "rdv-kc-oslockreceipt-v1",
                     bindingHash = accepted_deposit_hash (the SAME depositBindingHash()
                     .oneScanClaim and .oneScanDecline bind), role slots per §8.5.4
```

Sealed and signed exactly like a confirm and appended to the same `mid`. The shower emits it **the
instant it locks**, machine-to-machine, with no human in the loop.

Normative:

1. **The shower MUST lock at most one deposit per session, atomically and durably, and MUST emit a lock
   receipt on locking, before any CheckCode is shown to its own human.**
2. **The scanner MUST NOT render its CheckCode until it has verified a lock receipt** whose signature
   verifies under the DID from the QR, whose sealed body opens under the scanner's own agreement key
   for this `mid`, whose `accepted_deposit_hash` equals the hash of the deposit **this device sent**,
   and whose `.oneScanReceipt` tag verifies over the role-keyed transcript. All four, or no digits.
3. **The shower MUST display the CheckCode derived from exactly the deposit it committed to**, read
   back from the committed record rather than from an in-flight candidate.
4. **A receipt is not consent.** Like a decline
   ([§15.4b](#154b-the-one-scan-decline--what-a-no-does-and-does-not-guarantee)), it is emitted by a
   device, not a person. Its absence is not refusal and its presence is not approval.
5. **A device's own human approval MUST be durable, and MUST be recorded as a state distinct from "a
   receipt has been verified."** Verifying a lock receipt (item 2) gates whether a CheckCode may be
   RENDERED; it is not that human's affirmation of it, and an implementation MUST NOT treat the
   receipt's presence as a substitute for that affirmation. The confirmation MUST be persisted — not
   held only in transient view or process state — and the phase that gates activation MUST be selected
   from that persisted confirmation, never inferred from the receipt having been recorded, so that a
   crash between the digits appearing and the human's tap cannot resume straight into an activated
   pairing with nobody having affirmed anything.

**Why not commitment/reveal.** The classic answer to an adaptive SAS is commit-then-reveal. It cannot
help here, for a specific reason rather than an aesthetic one. Commit/reveal constrains the two
*participants*; the attacker in this flow is a **third responder**, free to be a brand-new identity
and free to commit to anything, because the shower has not yet chosen whom it is talking to.
Committing the attacker's own values earlier does not stop the attacker being chosen. And the one
contribution fixed early — the shower's — is already fully public in the photographed QR, so there is
no secret contribution to withhold and later reveal. The freedom being exploited is the shower's
freedom to pick a responder, so the commitment must be *the shower's commitment to a responder*.

**Still one scan.** This adds a relay round trip, never a second QR. The scanner already polls the
same mailbox on the same schedule; the receipt arrives there ahead of the confirm.

#### Residual risk, stated plainly

1. **The race is not decided by this, and never was.** If the attacker's deposit simply arrives
   first, the shower locks and receipts the attacker legitimately. What changes is the outcome for
   honest B: instead of digits an attacker can grind to match, B gets **no digits at all**. The
   attack degrades from "both humans see matching numbers" to "one phone has numbers and the other
   says it lost the code" — which is exactly the case §15.4b's decline and the "somebody else answered
   first" signal below exist to make legible.
2. **A human who does not look is still unprotected.** The shower's screen shows digits as soon as it
   locks. A human who taps Connect without checking that the other phone shows the same digits is
   authorising whoever the shower locked. No protocol message reaches that person. This is the
   irreducible residue of every SAS scheme.
3. **The scanner cannot always distinguish "lost the race" from "the relay is slow."** It can say so
   positively only when the shower has written a message it signed, into this `mid`, addressed to a
   third DID — see the "somebody else answered first" signal below. A receipt that is simply
   withheld is indistinguishable from a stalled relay, and ends in an ordinary expiry.
4. **A relay that drops the receipt is a denial of service.** It always was, in both directions; the
   receipt adds one more message an adversarial relay can suppress. It cannot produce a wrong pairing,
   only no pairing.
5. **The "somebody else answered first" signal is a liveness signal, not an authorisation one.** The
   scanner reads `sender_did`/`recipient_did`/`pair_id` out of the peer-signed `SealedEnvelope` — all
   three authenticated by the JWS, none of them requiring decryption — and concludes only that the
   shower bound itself elsewhere. Nothing is bound or unbound on the strength of it. A relay-
   controlling attacker could in principle replay a peer-signed envelope from another session
   carrying the same `mid`, which `mid` being derived from fresh 128-bit randomness makes
   unreachable in practice, and whose effect would in any case be a denial of service the attacker
   already has.

#### Not residual — out of scope, and no protocol can close it

**A compromised shower can equivocate**, and that is a statement about the threat model rather than an
item to chase. A modified shower holds its own signing key and, from the mailbox, every scanner's
public agreement key, so it can lock Mallory while sending B a perfectly valid receipt naming B's
deposit — B then shows `C(A,B)` while the shower's own screen shows `C(A,Mallory)`.

**No message can fix this, in this or any SAS protocol.** The attacker holds the key every such
message would be authenticated with, so nothing a device transmits can witness that device's own
honesty. The defence has always been that **two humans compare two screens**, and an endpoint that
lies to its own screen has already lost that battle before the protocol begins. The damage is confined
to the equivocating device's own pairing.

Read this as a boundary, not a to-do. An implementer who treats it as an open item will either add
machinery that cannot help or conclude the design is broken; both are wrong. The threat this section
closes is **a third party holding the QR and controlling the relay** — that party can forge neither the
signature nor the tag, and it is exactly the party the six digits were always meant to stop.

#### Wire compatibility

**The receipt is a REQUIRED leg.** A conforming scanner refuses to display digits without one, so a
conforming scanner cannot pair with a shower that never sends it (the session expires), and a scanner
that ignores receipts completes the handshake but stays open to the attack above. Both devices must
run compatible builds. A session that fails this way fails safely: no pair is written, and the humans
scan again. Already-paired devices are unaffected.

All five ports implement the one-scan primitives and pass `one_scan.json` and `one_scan_receipt.json`.
The primitives are not a complete client: locking, durable approval and the CheckCode screen belong to
the application layer. **A scanner MUST NOT render a CheckCode without verifying a lock receipt**,
regardless of anything else it gets right.

### 15.4e The long-term mailbox address — what an onlooker can still reach

*(New in v0.6.0.)*

**The problem, stated plainly.** A `pairId` is SHA-256 over the pair's two signing DIDs
([PROTOCOL.md §4.1](PROTOCOL.md#41-derivation)). Neither DID is secret, and pairing shows them to
whoever is nearby: a one-scan QR code carries the shower's DID, the deposit that follows carries the
scanner's DID in the clear inside its JWS payload, and the three-leg flow's connect links carry one
DID each. An onlooker who photographed the QR, or saw both links, can therefore compute the `pairId`.
When the long-term mailbox was addressed by the `pairId`, that onlooker could fill it so every real
send was refused for up to 30 days
([TRANSPORT.md §13.7](TRANSPORT.md#137-mailbox_full-has-no-drain-path)), watch its message sizes and
timing for the life of the pair, and rebind any relay route keyed by the same id (a push-wake
registration, for example). They could never read or forge a message: envelopes are sealed and
signed. What was exposed was availability and metadata.

**What the derived address fixes.**
[TRANSPORT.md §13.11](TRANSPORT.md#1311-the-long-term-mailbox-address--derived-from-the-shared-secret-not-from-the-pairid)
addresses an active pair's long-term mailbox by an HKDF of the pair's X25519 shared secret. Computing
it needs one of the two agreement **private** keys; both DIDs, both agreement public keys and the
`pairId` together are not enough. An onlooker from pairing can no longer find, fill or watch the
long-term mailbox, or rebind routes keyed by it.

**What it does not fix.**

* **The pairing-time mailbox.** The one-scan bootstrap mailbox is addressed by `mid`, which anyone
  holding the QR's `cap` can compute
  ([TRANSPORT.md §13.10](TRANSPORT.md#1310-the-one-scan-bootstrap-mailbox--a-capability-not-a-pairid)).
  During its few minutes of life, someone who saw the QR can still read its metadata and disturb it —
  fill it, or race a deposit, which [§15.4a](#154a-the-one-scan-checkcode--specter--msc4388) and
  [§15.4d](#154d-the-one-scan-lock-receipt--why-a-checkcode-needs-prior-commitment) handle. That
  disturbance can stop a pairing; it cannot reach the pair afterwards.
* **The relay.** The relay operator, and anyone who compromises it, sees the address and every
  envelope's `pair_id` and DIDs exactly as before
  ([TRANSPORT.md §13.9](TRANSPORT.md#139-what-a-blind-mailbox-can-still-see)). The address hides the
  mailbox from outsiders, not from the relay.
* **A leaked agreement private key.** Whoever holds either side's agreement private key can compute
  the address — and can also decrypt every message ([§15.2](#152-what-v01-does-not-guarantee)), which
  is the larger problem.
* **A leaked address.** The address is a bearer capability like any mailbox id
  ([PROTOCOL.md §4.3](PROTOCOL.md#43-a-mailbox-id-is-a-bearer-capability--this-is-a-first-class-property));
  logging it, caching it or following a redirect with it gives it away. There is no way to rotate it
  short of forming a new pair.
* **A peer on the old rule.** A client that still addresses the long-term mailbox by the `pairId`
  keeps that mailbox exposed, and cannot exchange messages with a peer that follows §13.11.

### 15.5 Operational cautions

* **A background approval must not authorise a network send.** If a user taps "approve" on a
  notification that names no recipient, no times and no title, and your code then seals and posts a
  proposal to a named peer, the consent record is one generic sentence. **Require an in-app
  confirmation on a screen that names the recipient and shows the proposed times before anything
  leaves the device.**
* **Do not replay approved work without an age bound.** A queued send replayed at app launch can
  propose times that are now in the past, to a peer who has forgotten the conversation, with no human
  present. Bound it, and when something ages out mark it terminal and *observable* rather than
  deleting it silently.
* **Surface terminal send failures.** A send that exhausts its retries must reach a human. A queue
  that goes terminal into a table nobody reads is a system lying about what it owes.
* **Distinguish the failure reasons in your diagnostics** even where your UI collapses them. "Link
  expired" caused by a five-minute clock skew, "wrong link pasted" caused by a hash mismatch, and a
  genuine key-confirmation failure are three completely different problems with one user-facing
  string.
* **Both endpoints must run compatible builds.** There is no version field on the connect legs
  (§17), and breaking changes have been made without one.

### 15.6 Known open questions

Recorded so a reviewer does not mistake silence for confidence.

* **Mixed-order Ed25519 public keys are accepted.** Only the 14 small-order encodings are rejected;
  a point with a nonzero prime-order component plus torsion decodes fine. The reasoning that this is
  harmless — forging still needs the discrete log of the prime-order part — has not been proven and
  deserves an independent opinion.
* **Small-order X25519 points are not rejected at the wire boundary.** They are caught at ECDH time,
  and on one platform that behaviour is undocumented library behaviour rather than a specified check
  ([§8.5.2](PROTOCOL.md#852-the-confirmation-key)).
* **The hybrid relies on ML-DSA-65 and ML-KEM-768 implementations that are young.** CryptoKit (iOS 26 /
  macOS 26) and swift-crypto 4.3 provide them; neither has the deployment history of X25519/Ed25519.
  That is the reason for the hybrid rather than a replacement (§15.7).
* **A finalize has no identity component of its own.** A client that records a handled finalize under
  (`context_id`, `proposal_id`, `nonce`) records "this finalize message" rather than "this meeting",
  and over an `/i/` link all three values come from an unsigned peer-authored payload. Two negotiations
  that reuse a `context_id`/`proposal_id` cannot be distinguished by them. Nonce randomness makes this
  negligible in practice; namespace the key by pair anyway.

### 15.7 Post-quantum hybrid (wire 0.2)

**Why.** The 2026-12-02 ONCD/NSA/CISA statement asks for expeditious post-quantum upgrades. Dayward's
only public-key cryptography was X25519 (pair key, envelope key, mailbox address, key confirmation) and
Ed25519 (identity, every signature). Shor's algorithm breaks both. The symmetric parts — ChaCha20-Poly1305
with 256-bit keys, HKDF/HMAC-SHA-256, SHA-256 identifiers — keep a comfortable margin against Grover and
are unchanged.

**Harvest now, decrypt later is the urgent threat.** A relay operator or network observer can store
ciphertext today and decrypt it once a large quantum computer exists. Signatures are only at risk
from that day forward, but the bodies of today's messages are at risk from today. Wire 0.2 therefore
keys every active pair from a `PairSecret` that mixes the X25519 secret with an X-Wing (X25519 +
ML-KEM-768) secret ([PROTOCOL.md §8.9](PROTOCOL.md#89-the-pair-secret-x25519--x-wing-wire-02)), and
signs everything but the three connect LINK legs with the composite `DW-MLDSA65-Ed25519-v1` signature
([PROTOCOL.md §5.1](PROTOCOL.md#51-the-profile)) — Dayward's own construction, not the IETF draft's.
The link legs are Ed25519-signed and small; their post-quantum half rides two composite-signed PQ
carriers ([PROTOCOL.md §8.10](PROTOCOL.md#810-the-pq-carriers-connect-legs-2-and-3-wire-02)).

**Why hybrid, not a replacement.** Each half guards against the other failing. ML-KEM and ML-DSA are
standardized (FIPS 203/204) but young, and their implementations even younger; X25519 and Ed25519 are
mature but not quantum-safe. The `PairSecret` HKDF over `Z_x25519 ‖ ss_xwing` is pseudorandom if
EITHER input is; a composite signature verifies only if BOTH halves do, so a forger must break both.
X-Wing itself is already a hybrid; the extra static X25519 term keeps the pair secret bound to the
long-term agreement keys the handshake key-confirms.

**Sizes, and what they cost.**

| Item | Bytes |
|---|---|
| X-Wing public key / ciphertext | 1216 / 1120 |
| ML-DSA-65 public key / signature | 1952 / 3309 |
| composite signature (`mldsa ‖ ed25519`) | 3373 |
| a signed envelope with a 4 KB body | about 12 KB (relay cap 64 KiB) |
| `/connect/` link (leg 1) | about 675 bytes for "Alice" (`links.json`), about 1 010 with a 256-byte name — the DID, the X25519 key, the session id, a 32-byte commitment, an Ed25519 signature |
| `/connect-accept/` link (leg 2) | about 920 bytes for "Bob", about 1 260 with a 256-byte name — adds `request_hash`, the key-confirmation tag, the carrier capability and hash |
| `/connect-ack/` link (leg 3) | about 750 bytes (no name) |
| PQ carrier, leg 2 / leg 3 (relay, not the link) | about 10.7 / 10.5 KB: an ML-DSA-65 key, an X-Wing key or ciphertext, a composite signature |
| one-scan QR (`rdv1p:`) | the 0.6 payload plus the 32-byte commitment (85 canonical bytes, about 113 QR characters more) |

Envelopes grow only by the signature; there is no per-message KEM. Every connect link stays under
1.5 KB (tests assert it for all three legs, short and 256-character names; everyday names stay under
1 KB): a 14 KB URL is truncated by some chat apps and cannot be a QR. The post-quantum material of
legs 2 and 3 is posted to the relay as a carrier before the link is shared; the link names it by a
16-byte capability and pins it by SHA-256.

**What the small links cost, stated plainly: what is classical and what is post-quantum.**

| Element | Protection |
|---|---|
| link signatures, legs 1–3 | **classical** (Ed25519) |
| link key confirmation, leg 2 | **classical** (X25519-keyed, rdv-kc-v1) |
| link key confirmation, leg 3 | **hybrid** (PairSecret-keyed, over a transcript that binds both carriers) |
| carrier signatures, legs 2–3 | **hybrid** (composite ML-DSA-65 + Ed25519) |
| link → carrier binding | SHA-256 (`pq_carrier_hash`), post-quantum-sound |
| the `PairSecret` and all later traffic | **hybrid** (X25519 + X-Wing) |

* **The link signatures are classical.** A future quantum forger can produce any link leg in anyone's
  name. It gains nothing it can finish. A link pins its carrier by SHA-256, so a forged link must name
  a carrier, and a carrier verifies only under a composite signature by the DID's Ed25519 key AND an
  ML-DSA-65 key: the responder's is pinned from the leg-2 carrier, the initiator's must match leg 1's
  commitment. Forging a victim's leg 3 means forging the victim's composite carrier — breaking
  ML-DSA-65. A forged leg 2 with a forger's own ML-DSA key yields a pair with the forger, i.e. a
  first-contact MITM, which is out of scope with or without post-quantum keys (§15.2) and needs a
  classical break of the link signature besides.
* **The carrier cannot sign its own link's hash** (the link carries the carrier's hash — a cycle).
  Instead the carrier signs the link's fresh capability, the session id, its DID and the previous
  leg's hash, the link pins the carrier, and both carriers' capabilities and hashes enter the
  `PairSecret` transcript. A carrier cannot be replayed under another link, session or signer.
* **The initiator gets no PairSecret confirmation back.** Leg 2's key confirmation is X25519-keyed
  (rdv-kc-v1), because the responder has no PairSecret until the initiator encapsulates on leg 3. Only
  the responder receives a PairSecret-keyed tag (leg 3). The initiator goes active trusting its own
  encapsulation to the X-Wing key in the composite-signed leg-2 carrier; if the responder's decapsulation fails
  or is tampered with, the responder refuses leg 3 and the initiator learns of it only when no traffic
  arrives. Nothing is ever decrypted under a mismatched secret: every envelope's AEAD fails.

**Residuals, stated plainly.**

* **Confidentiality of all one-scan legs is classical (bootstrap envelope); the key schedule is
  hybrid.** The deposit, the first-contact confirm, the check code, the decline and the lock receipt
  are all sealed with the X25519 bootstrap key
  ([PROTOCOL.md §7.2](PROTOCOL.md#72-key-derivation)) because no `PairSecret` exists while they travel.
  The `PairSecret` those legs establish is hybrid, and so is everything sealed after it. The link
  flow's legs are not encrypted at all (they ride a URL fragment), and neither are its two PQ
  carriers (they ride the relay in the clear, TRANSPORT.md §13.12). A harvest-now-decrypt-later
  attacker who records the pairing and later breaks X25519 **learns**: both display names, both DIDs,
  every public key (X25519, ML-DSA-65, X-Wing), the session id, the deposit hash, the X-Wing
  ciphertext and a claim tag. It **never learns** the `PairSecret` (that needs the X-Wing shared
  secret, i.e. breaking ML-KEM-768 as well) and therefore never any active-pair traffic.
* **The QR authenticates the shower post-quantum.** The one-scan QR carries
  `initiator_pq_signing_key_commitment`; the scanner checks the ML-DSA-65 key in the first-contact
  message against it before pinning anything
  (`OneScanFirstContactMessage.openFirstContact(…senderPQSigningKeyCommitment:)`). The out-of-band
  scan, not trust on first use, binds that key.
* **The link flow's PQ keys are trusted on first use, like the DID.** They are bound to the DID by the
  carriers' composite signatures (and, for the initiator, the leg-1 commitment) and pinned;
  first-contact MITM remains out of scope (§15.2).
* **The PQ carriers are posted in the clear, on purpose.** A carrier holds only public values: both
  DIDs, the session id, the ML-DSA-65 and X-Wing public keys, the X-Wing ciphertext and signatures —
  nothing the links themselves do not already expose in the clear, except the PQ public keys and the
  ciphertext. Encrypting it would not help against harvest-now-decrypt-later: the only key the two
  sides share before the `PairSecret` is X25519, which is exactly what that attacker breaks, and the
  ciphertext is useless without the responder's X-Wing private key. What it costs: **the relay
  operator sees both DIDs and the public keys of a pairing once**, linked to the carrier mailbox (it
  does not see the long-term mailbox address, which derives from the `PairSecret`). A deployment that
  wants to hide that metadata from its relay should use one-scan pairing, whose bootstrap legs are
  sealed. The carrier mailbox is a bearer capability known only to link holders, and anyone who can
  append to it can only add bodies the receiver discards by hash.
* **Carrier retention bounds the ack link.** The relay deletes a carrier after 30 days; an ack link
  older than that reports `carrier_missing` (PROTOCOL.md §8.7). Accept links expire after 72 hours,
  long before their carrier does.
* **No forward secrecy, as before.** A stolen `PairSecret` (or both the X25519 and the X-Wing private
  keys) decrypts the pair's history. Store the `PairSecret` and the seeds like the other private keys.
* **Randomness.** X-Wing encapsulation and hedged ML-DSA-65 signing draw from the platform RNG, like
  Ed25519 signing and the AEAD nonce. A broken RNG at encapsulation weakens only the KEM half.

**Downgrade.** There is none to attempt: every purpose accepts exactly one algorithm (composite, or
EdDSA for the three connect link legs only, under `-v2` headers no 0.6 build emits), `protocol_version` `"0.1"` is refused, and
the connect legs and the QR require the new fields. A 0.6 peer cannot pair with a 0.7 peer at all —
both devices upgrade together (§17). The exact 0.6 header literals and a 0.6 QR are refused as
`legacy_protocol`, a distinct refusal so an app can say "the other phone must update".

---

## 16. Conformance

### 16.1 What conformance means

An implementation claims **Dayward v0.1 conformance** by satisfying §16.2 and reporting a per-case
result for every case in every applicable vector set (§16.3).

Conformance is defined against the **vectors**, not against this prose. Prose can be misread; a
vector cannot. See [`VECTOR_FORMAT.md`](VECTOR_FORMAT.md) for the file format and the rules that make
a vector usable from another language.

### 16.2 Required behaviour

An implementation **MUST**:

1. Encode every protocol wire value exactly as [§6](PROTOCOL.md#6-canonical-wire-encoding) specifies,
   verify signatures over received bytes rather than re-serializations, and refuse input that is not
   BOM-less UTF-8 and strict RFC 8259 JSON ([§6.1 rule 1](PROTOCOL.md#61-the-rules-exhaustively)).
2. Implement `did:key` encode and decode with all nine checks of
   [§3.3](PROTOCOL.md#33-decoding-a-didkey--the-required-order-of-checks) in that order, including
   both point-validation rules.
3. Derive `pairId` exactly as [§4.1](PROTOCOL.md#41-derivation), and validate both DIDs first.
4. Implement JWS with the seven pinned purpose headers and the header-before-everything ordering
   ([§5](PROTOCOL.md#5-jws)), **rejecting padded and non-canonical base64url on input**
   ([§5.4](PROTOCOL.md#54-base64url-decoding-and-a-known-malleability)),
   because `deposit_binding_hash` binds a JWS *string* that crosses the relay
   ([§15.4c](#154c-the-deposit-binding-hash-covers-the-signed-jws-never-the-wrapper)).
5. Implement the envelope with the exact HKDF salt, the exact `info`, and the exact AAD layout
   ([§7](PROTOCOL.md#7-the-envelope)), and perform the sender-binding check.
6. Implement all three connect legs, the transcript binding, and `rdv-kc-v1` key confirmation with
   role-keyed, locally-sourced transcript slots
   ([§8](PROTOCOL.md#8-the-connect-handshake)).
7. Deduplicate on `(pair_id, message_id)` before any side effect
   ([MESSAGES.md §9.5](MESSAGES.md#95-deduplication-is-mandatory)).
8. Enforce the counter-round rule and the finalize-binding rule receiver-side
   ([MESSAGES.md §10.5](MESSAGES.md#105-the-limits-precisely)).
9. Enforce the link scheme, host, path, and size caps exactly, and implement a freshness check
   (age + future-skew, using a caller-supplied "now") on every link type that carries one
   ([TRANSPORT.md §14](TRANSPORT.md#14-link-carriage)) — the 72h/5min figures shown there are the
   reference's policy *defaults*, not protocol constants; see [§8.7](PROTOCOL.md#87-freshness).
10. Require an affirmative human action, **on your own side**, before any irreversible effect — this
    cannot be required of the peer, and nothing on the wire proves the peer did it too; see
    [§1.1](PROTOCOL.md#11-what-dayward-is-for).
11. Address an active pair's long-term relay mailbox by the derived address of
    [TRANSPORT.md §13.11](TRANSPORT.md#1311-the-long-term-mailbox-address--derived-from-the-shared-secret-not-from-the-pairid),
    never by the bare `pairId`, if it speaks the relay binding.
12. **If it implements the one-scan bootstrap flow**
    ([TRANSPORT.md §13.10](TRANSPORT.md#1310-the-one-scan-bootstrap-mailbox--a-capability-not-a-pairid)),
    implement the CheckCode ([§15.4a](#154a-the-one-scan-checkcode--specter--msc4388)), the decline
    ([§15.4b](#154b-the-one-scan-decline--what-a-no-does-and-does-not-guarantee)) and the lock receipt
    ([§15.4d](#154d-the-one-scan-lock-receipt--why-a-checkcode-needs-prior-commitment)) together — a
    scanner that renders a CheckCode without verifying a receipt reopens the attack of §15.4d — and use
    the scanner's inner, signed agreement key
    ([§15.4c](#154c-the-deposit-binding-hash-covers-the-signed-jws-never-the-wrapper)).
13. Check `protocol_version` on every path that decodes a message
    ([MESSAGES.md §9.6](MESSAGES.md#96-version-enforcement)).

An implementation **MUST NOT**:

* accept a `key_confirmation`-less `ConnectAccept` or `ConnectAck`;
* accept a bare `{"alg":"EdDSA"}` protected header on any purpose-based path;
* accept any of the 14 small-order Ed25519 encodings, or a non-canonical Ed25519 or X25519 key;
* emit `null` for an absent optional field;
* emit base64url for a protocol-wire binary field, or standard base64 for a JWS segment, a link
  fragment or the one-scan QR payload;
* accept non-canonical standard base64 ([§6.1 rule 8](PROTOCOL.md#61-the-rules-exhaustively));
* resolve a duplicate JSON key to one of its values instead of rejecting the document — first-wins
  and last-wins are equally non-conformant ([§6.1 rule 16](PROTOCOL.md#61-the-rules-exhaustively));
* jump a relay cursor to `latest`, or advance it to a `seq` failing any of
  [TRANSPORT.md §13.6.1](TRANSPORT.md#1361-bounding-the-cursor--the-relay-chooses-seq-and-advancement-is-one-way)'s
  three bounds.

An implementation **MAY** omit L4 entirely
([MESSAGES.md §12](MESSAGES.md#12-consent-and-delegation-l4--defined-not-deliverable)), **MAY**
omit the relay binding if it only carries links, and **MAY** omit the one-scan bootstrap flow
entirely, reporting `one_scan.json` and `one_scan_receipt.json` as skipped sets exactly as
[§16.3](#163-the-vector-sets) requires for any skipped set.

### 16.3 The vector sets

| Set | Proves | Required for |
|---|---|---|
| `did_key.json` | encode/decode, multicodec framing, base58btc, **and the rejection** of small-order and non-canonical points | every implementation |
| `pair_id.json` | byte-identical derivation including the sorted-DID rule | every implementation |
| `jws.json` | compact shape, the seven pinned headers, verification, wrong-purpose rejection | every implementation |
| `wire_encoding.json` | key ordering, whole-second dates, nil-omission, base64 flavour | every implementation |
| `envelope.json` | ECDH → HKDF → ChaCha20-Poly1305 including the AAD binding (open-only) | every implementation |
| `key_confirmation.json` | the `rdv-kc-v1` transcript encoding and the tag | every implementation that performs a handshake |
| `one_scan.json` | `mid` derivation, the QR/deposit/confirm/decline canonical encoding, the one-scan `rdv-kc-v1` legs, and the CheckCode digit-rendering step — additive to `key_confirmation.json` | every implementation that implements the one-scan bootstrap flow ([TRANSPORT.md §13.10](TRANSPORT.md#1310-the-one-scan-bootstrap-mailbox--a-capability-not-a-pairid)); **MUST be reported skipped, not silently omitted, otherwise** |
| `one_scan_receipt.json` | the `.oneScanReceipt` leg, the lock-receipt and first-contact-wrapper canonical encoding — additive to `one_scan.json` | every implementation that implements the one-scan bootstrap flow; **MUST be reported skipped otherwise**, like `one_scan.json` |
| `timestamps.json` | the one exact rule-7 timestamp receive grammar, accept and reject ([PROTOCOL.md §6.1](PROTOCOL.md#61-the-rules-exhaustively)) | every implementation |
| `links.json` | `/i/` and `/connect*` shapes: scheme, host, path, fragment (`p=` / `j=`), caps, the 1.5 KB connect-link bound, and the legs' signed PQ carriers | every implementation that carries links |
| `pq_carrier.json` | the connect PQ carrier mailbox derivation and selection by hash ([TRANSPORT.md §13.12](TRANSPORT.md#1312-the-connect-pq-carrier-mailbox)) | every implementation that performs the connect handshake |
| `relay_http.json` | paths, status codes, error codes, cursor semantics | every implementation that speaks Binding A |
| `mailbox_address.json` | the active pair's long-term mailbox address ([TRANSPORT.md §13.11](TRANSPORT.md#1311-the-long-term-mailbox-address--derived-from-the-shared-secret-not-from-the-pairid)) from both sides, and the refusal of an all-zero secret, a low-order peer key and a malformed `pairId` | every implementation that speaks Binding A |

Rules that follow from [`VECTOR_FORMAT.md`](VECTOR_FORMAT.md) and that a conformance report **MUST**
respect:

* **Run every case in every applicable set** and report pass/fail **by case name**.
* **A skipped set MUST be reported as skipped.** Silence about a set is not a pass.
* **Rejection cases carry the same weight as acceptance cases.** An implementation that accepts what
  it must reject is broken in the direction that matters. Every set carries
  `expected: "accept" | "reject"`.
* **Signature and seal vectors are verify-only / open-only.** Ed25519 signing in the reference is
  *hedged* (randomised), and sealing draws a random nonce, so neither is byte-reproducible. Do not
  write a test that expects to reproduce a signature or a ciphertext.

### 16.4 Self-check before you claim interoperability

Cheap tests that catch the §15.3 failures:

* Generate 2000 Ed25519 keypairs; assert **0** are rejected by your decoder and that every
  method-specific id is exactly 48 characters. *(Catches the masking inversion instantly.)*
* Assert all 14 blacklist strings are rejected, and that the four `y ≥ p` entries report
  *non-canonical* while `ec…ff` reports *small-order* — that partition pins the check order.
* Generate 2000 X25519 keys, set bit 255 on each, assert all 2000 mutants are rejected and all 2000
  originals accepted.
* Compute a tag over a *peer's* DID placed in your own role's slot; assert verification **fails**.
  This is the SIGMA regression test and it is not optional.
* Take a valid `ConnectAccept` JWS, relabel its header as a `ConnectRequest`, and assert your code
  reports a **purpose/forgery** failure, not a decode failure.
* Round-trip a message with a fractional-second `sent_at`; assert re-encoding produces whole seconds.
* Feed a 100 000-character base58 DID; assert rejection in microseconds, not seconds.

---

## 17. Versioning

### 17.1 The truth, stated plainly

* **`protocol_version` is pinned to the string `"0.2"`** (Dayward 0.7; `"0.1"` was Dayward 0.6 and
  earlier, and is refused). It appears in exactly one place: the L2
  message header. A receiver rejects anything else outright, on the human-carried path and on the
  relay path alike ([MESSAGES.md §9.6](MESSAGES.md#96-version-enforcement)). It is not the release
  number of the packages; [docs/VERSIONING.md](../docs/VERSIONING.md) relates the two.
* **The three connect legs carry no version field at all.** `ConnectRequest`, `ConnectAccept` and
  `ConnectAck` have no such member and never have. The handshake is unversioned.
* **There is no negotiation of any kind.** No capability exchange, no supported-versions list, no
  minimum-version pinning, no downgrade protection. There is nothing to negotiate *with*.
* **The only mitigation is inference**: catch a decode failure and *guess* that the peer
  may be on a different build. That guess is correct today and will be wrong the moment two versions
  genuinely coexist, because a decode failure is also what a forged message produces.

### 17.2 What this means for a second implementer

1. **Both endpoints must run compatible builds.** Breaking changes have been made while
   `protocol_version` stayed `"0.1"`, and **none is detectable as a version difference**:
   * `key_confirmation` became required on legs 2 and 3, and the AEAD's authenticated input gained the
     sender/recipient AAD (each presents as "this message could not be read");
   * the one-scan lock receipt became a required leg
     ([§15.4d](#154d-the-one-scan-lock-receipt--why-a-checkcode-needs-prior-commitment));
   * v0.7.0 changes the JWS algorithm to the composite `DW-MLDSA65-Ed25519-v1` (leg 1 of the link
     flow stays EdDSA under a new header), adds required PQ fields to the connect legs, the QR and the
     one-scan messages, and keys envelopes, key confirmation and the mailbox
     address from the hybrid `PairSecret` (§15.7). This one IS detectable as a version difference on
     the L2 path (`protocol_version` `"0.2"`), and every 0.6 signature fails at its header;
   * v0.6.0 addresses a pair's mailbox by the derived address
     ([TRANSPORT.md §13.11](TRANSPORT.md#1311-the-long-term-mailbox-address--derived-from-the-shared-secret-not-from-the-pairid)),
     so a peer on an earlier release reads and writes a different mailbox.
2. **A pre-AAD ciphertext can never be opened by post-AAD code.** There is no compatibility shim and
   none should be added: accepting an unauthenticated `sender_did`/`recipient_did` as a fallback
   defeats the point for exactly the messages an attacker would target. Because the relay retains
   messages for 30 days, an upgrade window has a real, bounded data-loss risk for messages already in
   flight.
3. **Do not add a field, a body type, an intent, or a purpose and call it a minor change.** The body
   type set is closed and receivers reject unknown values
   ([MESSAGES.md §9.3](MESSAGES.md#93-body_type--the-nine-values-and-one-absence)); the intent
   registry is closed; the five JWS headers are pinned forever. Any addition is a protocol-version
   event with no negotiation path to soften it.
4. **Everything marked "PINNED FOREVER" in this specification is exactly that** — key names, casing,
   date format, `body_type` strings, intent strings, JWS header bytes, HKDF salts, transcript labels,
   the `pairId` derivation, and the `|` separator inside it. Changing any of them silently breaks
   every existing pair, mailbox and fixture.
5. **If you add a version field to the connect legs — which you should — do it once and carry
   everything with it.** The obvious companion change is a `sent_at` on `ConnectAck`, which today has
   no timestamp and therefore no freshness at all ([§8.7](PROTOCOL.md#87-freshness)). Both are wire
   changes and must ride the same deployment window.
6. **Design your version field to be ignorable.** A receiver that ignores an added field behaves
   exactly as today, which is the only property that makes such a change deployable at all in a
   protocol with no negotiation.

A draft proposal for a version field on the connect legs is
[docs/proposals/0001-connect-version.md](../docs/proposals/0001-connect-version.md). It is not
implemented.

---

## 18. Known divergences between this specification and the reference

These are the places where the reference package stops short of a rule or a model described here. A
port should follow the specification column.

| Subject | What the reference package does | What the specification asks |
|---|---|---|
| Counter-round sequence | `NegotiationStateMachine` (`Sources/DaywardKit/Negotiation/Negotiation.swift`) models it, but nothing in the package drives the model. The type itself enforces only `round ∈ {1, 2}` | a per-`context_id` record checked by the receiver — [MESSAGES.md §10.5](MESSAGES.md#105-the-limits-precisely) |
| Terminal outcomes | `NegotiationOutcome` encodes and decodes; nothing in the package produces one by itself | do not wait for one — [MESSAGES.md §10.7](MESSAGES.md#107-do-not-wait-for-a-terminal-outcome) |
| Negotiation timeouts (48 h / 72 h) | pure predicates in `NegotiationTimeoutPolicy`; nothing in the package drives them | link freshness is the guard every client applies — [TRANSPORT.md §14.5](TRANSPORT.md#145-link-freshness) |
| Mandates, grants, revocation | no `MessageBody` case carries one, so none can be sent. Removing a pair is local, with the optional `unpair_notice` | no wire carriage — [MESSAGES.md §12.2](MESSAGES.md#122-why-it-is-undeliverable-and-what-that-means) |
| Mute, rate limits | the protocol defines neither. A relay may throttle (`rate_limited`) | — |
| Recipient check | `expectedRecipientDID` is optional on `Envelope.open` and `openMessage`, required on `OneScanFirstContactMessage.open` | pass it — [§7.6](PROTOCOL.md#76-the-recipient-check) |
| First-contact deposit | `OneScanFirstContactMessage.openDeposit` compares the wrapper's key with the inner one, and `responder_did` with the envelope's `sender_did`. The lower-level `open` compares no DID, and compares the keys only if the caller passes the inner one | both are a MUST — [§15.4c](#154c-the-deposit-binding-hash-covers-the-signed-jws-never-the-wrapper), [TRANSPORT.md §13.10.3](TRANSPORT.md#13103-what-is-in-the-mailbox) |
| Mandate errors | `subjectMismatch` carries two DIDs (`pairIdMismatch` carries only a redaction placeholder); the revocation list has no not-yet-valid check | [MESSAGES.md §12.3](MESSAGES.md#123-two-defects-to-avoid-if-you-do-implement-it) |
| Task lifecycle | the transition table permits `working → completed`, but no event produces it: every route to `completed` departs from `input_required` (`Sources/DaywardKit/TaskLifecycle.swift`) | the table is legality, not reachability — [MESSAGES.md §11](MESSAGES.md#11-task-lifecycle-l2) |
| JSON Schemas | deliberately looser than the Swift validators, and stricter on an explicit `null`; the differences are listed in [the schema README](../Sources/DaywardKit/Schemas/README.md#known-schema-vs-code-strictness-deltas) | the validation rules in this specification |
| C1 controls (`0x80`–`0x9F`) | accepted in text fields | a recorded delta — [§15.4](#154-text-you-render-is-attacker-controlled) |

### 18.1 What the reference package does not contain

* **The application layer.** `Sources/DaywardKit` holds the message shapes, the cryptography and the
  pure decision functions. It has no link parsing and no HTTP client: the ports have link parsing, and
  four of them (Go, Python, TypeScript, Rust) have a relay HTTP client. Storage, deduplication, the
  per-context negotiation record and every human gate are the application's job. This specification
  covers both, and says which is which where it matters.
* **Callers.** The negotiation state machine, the consent layer and the mandate revocation list are
  implemented and tested as libraries. They are specified here because they define the wire or a local
  model, not because any peer can be assumed to run them.
