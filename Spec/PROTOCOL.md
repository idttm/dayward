# Dayward protocol specification — v0.2

**Status:** normative for protocol version `0.2` (Dayward 0.7: hybrid post-quantum keys, §3.6, §5.1,
§8.9). Version `0.1` (Dayward 0.6 and earlier) is not compatible and is refused
([MESSAGES.md §9.6](MESSAGES.md#96-version-enforcement)). **The ports under `ports/` implement the
0.6 wire (`0.1`); their 0.7 port is pending** and they are checked against the frozen 0.6 vectors in
`Spec/v0.6/` until then. Written so that an engineer with no Swift and no
access to the reference package can build an interoperable implementation in TypeScript, Python, Go,
or anything else. Source citations that appear in this specification (a file or a symbol under
`Sources/DaywardKit/`) are **provenance for maintainers re-checking this document against the code**
— you do not need to open them to build from this document; every normative rule is stated in full,
in prose, at its point of use.

Two terms are used throughout. **The reference** is the Swift package in this repository
(`Sources/DaywardKit`): message shapes, cryptography and pure decision functions. **The application
layer** is the code around such a package in a client: storage, the HTTP client, link handling, user
interface and every human gate. This repository contains no client application.

**Authority, precisely.** Three sources can each be called "the truth" here, and they do not always
agree, so this is the order:

1. **The vectors** (`vectors/*.json`, format in [`VECTOR_FORMAT.md`](VECTOR_FORMAT.md)) settle any
   question about exact bytes. They are machine-checkable; this prose is not. If your implementation
   reproduces every vector, a disagreement with this prose is a prose bug.
2. **This document's explicit MUST / SHOULD / MUST NOT rules** settle everything the vectors don't
   cover.
3. **The reference** settles everything else: anywhere this document is silent, underspecified, or
   factually wrong about what the code does, **the reference wins and this document has a bug** —
   report it.

The known places where the reference stops short of a rule in (2), or leaves it to the application
layer, are listed in
[SECURITY.md §18](SECURITY.md#18-known-divergences-between-this-specification-and-the-reference).

---

## Document map

| File | Sections | What it covers |
|---|---|---|
| **PROTOCOL.md** (this file) | §1–§8 | Scope, notation, identity, `pairId`, JWS, canonical encoding, the envelope, the connect handshake |
| [MESSAGES.md](MESSAGES.md) | §9–§12 | Message framing, negotiation semantics and their real limits, task lifecycle, the consent layer |
| [TRANSPORT.md](TRANSPORT.md) | §13–§14 | The HTTPS mailbox relay binding, one-scan pairing (§13.10), the mailbox address (§13.11); link carriage (`/i/`, `/connect*`) |
| [SECURITY.md](SECURITY.md) | §15–§18 | Security considerations, conformance, versioning, known divergences |
| [VECTOR_FORMAT.md](VECTOR_FORMAT.md) | — | The conformance-vector file format and the sets |

The corpus has fifteen vector sets and 343 cases, pinned by
[`vector_manifest.json`](vector_manifest.json). What each of the six implementations is checked
against, and what that evidence does not cover, is in [docs/CONFORMANCE.md](../docs/CONFORMANCE.md).

---

## 1. Scope and non-goals

### 1.1 What Dayward is for

Two people each run an agent. The agents exchange structured scheduling proposals on their humans'
behalf — candidate meeting times, a title, a location — so that the humans can look at a finished
proposal and say yes or no. The agents never commit anything. **Every commitment is gated on a human
action on both sides** — as an application obligation each side owes its own human, **not as a
protocol-verifiable property**: nothing on the wire proves to you that your peer's human ever looked
at anything ([§10.6](MESSAGES.md#106-the-state-machine--and-the-honest-limit-on-what-it-means),
[TRANSPORT.md §14.6](TRANSPORT.md#146-i-payloads-are-unsigned-and-unencrypted--the-consequences)),
and there is no correlated, cryptographically-bound "both sides confirmed" signal on the wire — see
[SECURITY.md §16.2 item 10](SECURITY.md#162-required-behaviour). A malicious or buggy peer agent can
commit whenever it wants; this protocol only lets you control and prove what happened on **your own**
side.

The protocol is organised in four layers:

| Layer | Name | Contents |
|---|---|---|
| **L1** | Identity + envelope | Per-pair Ed25519 signing keys published as `did:key`; per-pair X25519 agreement keys; a three-leg connect handshake; an end-to-end-encrypted, signed envelope; an abstract transport |
| **L2** | Task lifecycle + framing | The message header, the at-least-once dedupe identity, the task state machine |
| **L3** | Negotiation | Proposal / counter-proposal / finalize / outcome, and the rules that bound them |
| **L4** | Consent + delegation | Scoped, revocable, signed mandates describing what an agent may commit to |

L1–L3 are implemented and carry traffic. **L4 is implemented as a library but has no wire carriage
at all** — see [MESSAGES.md §12](MESSAGES.md#12-consent-and-delegation-l4--defined-not-deliverable).
**One part of L2 is the same way: the task lifecycle's five states have no wire representation
whatsoever** — no header field, no body type, no envelope member carries one. It is a purely local,
in-process model; only the message header and the dedupe identity half of "L2" actually cross the
wire. See [MESSAGES.md §11](MESSAGES.md#11-task-lifecycle-l2).

### 1.2 The threat model, stated plainly

An implementer must not have to infer this.

**Assumed adversary.** A network attacker who can read, drop, delay, reorder and replay anything on
the transport; who can operate or subvert the relay; and who can obtain any link that a human
forwards, because links travel through SMS, email, chat apps and screenshots.

**What v0.2 defends** (v0.1 defended the same list with classical keys only).

* **Confidentiality of message bodies** against the relay and the network, once a pair exists —
  including against an adversary who records traffic now and decrypts it later with a quantum
  computer ("harvest now, decrypt later"): the pair key is a hybrid X25519 + X-Wing secret (§8.9).
  The one-scan first-contact messages before that secret exists are the exception
  ([SECURITY.md §15.7](SECURITY.md#157-post-quantum-hybrid-wire-02)).
* **Authenticity and attribution of messages** — a message that verifies was produced by the holder
  of the private key for the DID it names AND of the ML-DSA-65 key pinned for it (§3.6, §5.1); a
  forger must break both Ed25519 and ML-DSA-65.
* **Integrity of the connect handshake against key substitution.** After leg 2 and leg 3 each side
  has cryptographic proof that the other side actually holds the private half of the X25519 key it
  advertised (§8.5). This closes an unknown-key-share.
* **Replay across purposes, sessions and legs** — a message signed for one role cannot be presented
  as another (§5.3), and each leg is bound to the exact previous leg's bytes (§8.4).

**What v0.2 does NOT defend, deliberately.**

* **Forward secrecy.** Agreement keys are long-term and per-pair; the message key is derived once
  from a static-static X25519 shared secret. Compromise of either side's agreement private key
  decrypts that pair's entire history, past and future. There is no ratchet and no rekey.
* **First-contact MITM / bootstrap trust.** If an attacker intercepts the very first leg and
  substitutes an identity it genuinely owns, every signature and every key confirmation verifies —
  because the attacker really does possess everything it advertises. Nothing in this protocol
  detects that. The intended answer is an out-of-band human check (compare fingerprints, meet in
  person, use a channel the attacker does not control). **The three-leg handshake (§8) does not
  specify one**; one-scan pairing does — the six-digit CheckCode of
  [SECURITY.md §15.4a](SECURITY.md#154a-the-one-scan-checkcode--specter--msc4388).
* **Metadata privacy from the relay.** The relay sees the mailbox id, `pairId`, both DIDs, message
  sizes, arrival times and IP addresses. See
  [TRANSPORT.md §13.9](TRANSPORT.md#139-what-a-blind-mailbox-can-still-see).
* **Traffic analysis, padding, cover traffic.** None.
* **Denial of service.** A party holding a mailbox id can flood the mailbox until it is full
  ([TRANSPORT.md §13.7](TRANSPORT.md#137-mailbox_full-has-no-drain-path)). An active pair's mailbox id
  is derived from its shared secret so that an onlooker who saw both DIDs cannot obtain it
  ([TRANSPORT.md §13.11](TRANSPORT.md#1311-the-long-term-mailbox-address--derived-from-the-shared-secret-not-from-the-pairid)).

**Explicit non-goals.**

* **No PKI, no certificate authority, no directory.** There is no way to look someone up. Identity
  is per-relationship and is exchanged out of band.
* **No global identity.** A person's DID in one relationship is unrelated to their DID in another,
  by construction. Do not attempt to correlate them; do not build a feature that requires it.
* **No key rotation and no revocation on the wire.** A pair, once formed, has exactly one signing
  key and one agreement key on each side for its whole life. There is no message type that can
  revoke either.
* **No group messaging.** Every construct here is two-party.
* **No version negotiation.** See [SECURITY.md §17](SECURITY.md#17-versioning).
* **No transport-level authentication.** A mailbox id
  ([TRANSPORT.md §13.10](TRANSPORT.md#1310-the-one-scan-bootstrap-mailbox--a-capability-not-a-pairid),
  [§13.11](TRANSPORT.md#1311-the-long-term-mailbox-address--derived-from-the-shared-secret-not-from-the-pairid))
  is a bearer capability and is the *only* access control on a mailbox (§4.3).

### 1.3 Trust bootstrapping is out of band

The connect handshake (§8) establishes that two parties who exchanged three links each hold the keys
they claim. It does **not** establish that either party is the human the other one meant. The links
travel through whatever channel the humans choose. A conformant implementation:

* **MUST** show the peer's self-asserted `display_name` to the human before the relationship is
  activated, and **MUST NOT** present it as verified.
* **SHOULD** offer an out-of-band verification affordance (a fingerprint of the peer's DID, a QR
  exchange). The reference package has none for the three-leg handshake; do not assume one exists on
  the peer.

---

## 2. Conventions and notation

### 2.1 Normative language

**MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHOULD**, **SHOULD NOT**, **MAY** are used as in
RFC 2119 / RFC 8174, and only where a real interoperability or security consequence is meant. Text
that merely explains is not normative and is marked as such where it could be mistaken.

### 2.2 Notation used in formulas

| Notation | Meaning |
|---|---|
| `UTF8(s)` | the UTF-8 bytes of string `s`, no BOM, no terminator |
| `A ‖ B` | byte concatenation |
| `U32BE(n)` | `n` as a 4-byte big-endian unsigned integer |
| `LP32([f1, f2, …])` | `U32BE(len(f1)) ‖ f1 ‖ U32BE(len(f2)) ‖ f2 ‖ …` — **length-prefixed, no separator byte anywhere** |
| `HEX(b)` | lowercase hexadecimal, two characters per byte, no prefix, no separators |
| `B64(b)` | **standard** base64, RFC 4648 §4, alphabet `A–Z a–z 0–9 + /`, **with** `=` padding |
| `B64URL(b)` | **base64url**, RFC 4648 §5, alphabet `A–Z a–z 0–9 - _`, **without** padding |
| `SHA256(b)` | SHA-256 digest, 32 bytes |
| `HMAC(k, m)` | HMAC-SHA256 with key `k` over message `m`, 32 bytes |

`LP32` appears three times in this protocol (the envelope AAD §7.3, the key-confirmation HKDF info
§8.5.2, the key-confirmation transcript §8.5.3). **All three are the same encoding and none of them
contains a separator character.** This is not stylistic: `pairId` derivation (§4) uses a `|`
separator and is frozen with a known, harmless-in-practice ambiguity precisely because it predates
this discipline. Do not introduce a separator-joined construction anywhere new.

### 2.3 Two distinct wire formats

Do not mix these up.

1. **The Dayward protocol wire format** — everything signed, hashed, or encrypted.
   snake_case keys, sorted keys, whole-second ISO-8601 dates, standard padded base64 for binary.
   Defined in §6. Applies to every type in this document except those in §2.3.2.
2. **The relay HTTP wire format** — the mailbox API. camelCase keys, integer Unix-second timestamps,
   no signing, no canonical-byte requirement. Defined in
   [TRANSPORT.md §13](TRANSPORT.md#13-the-relay-binding). It is a separate service's API that
   happens to carry opaque Dayward payloads as strings.

---

## 3. Identity

### 3.1 What an identity is

A **pair identity** is two independently generated keypairs, created together, used for exactly one
relationship and never reused across relationships:

| Half | Algorithm | Wire form | Used for |
|---|---|---|---|
| **signing** | Ed25519 | `did:key:z…` string (§3.2) | every signature in the protocol |
| **agreement** | X25519 | raw 32 bytes, base64 (§3.5) | ECDH for the envelope key and the key-confirmation key |

Both halves **MUST** be generated from a cryptographically secure RNG. Both halves **MUST** be
freshly generated per relationship — reusing either across relationships makes a person's contacts
linkable, which is the one privacy property the pairwise design exists to provide.

Ed25519 cannot do key agreement, which is why there are two keys and not one. **The agreement key
has no `did:key` form and MUST NOT be given one** — nothing in this protocol ever encodes an X25519
key as a DID.

### 3.2 `did:key` encoding for Ed25519

```
did = "did:key:" ‖ "z" ‖ base58btc( 0xED 0x01 ‖ <32 raw Ed25519 public key bytes> )
```

* `0xED 0x01` is the two-byte unsigned-varint multicodec for `ed25519-pub` (`0xED`).
* `z` is the multibase prefix for base58btc.
* base58btc alphabet, in order:
  `123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz`
  (no `0`, no `O`, no `I`, no `l`). Leading zero *bytes* map to leading `1` *characters*, one each.

**Every valid Ed25519 `did:key` produced by this rule has a method-specific id (the part after
`did:key:`, i.e. `z` plus the base58 payload) of exactly 48 characters — one `z` plus exactly 47
base58 characters — and therefore a total DID string length of exactly 56 characters.** This is not
approximately true: the fixed leading `0xED` byte keeps the represented integer inside a range too
narrow to cross a base58 digit-count boundary. Verified over thousands of freshly generated keys.

Known-answer vector: the public key
`3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29`
encodes to `did:key:z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp` and decodes back to the same
bytes.

### 3.3 Decoding a `did:key` — the required order of checks

An implementation **MUST** perform these checks, **in this order**, and reject on the first failure:

1. The string starts with the exact prefix `did:key:`.
2. The first character after the prefix is `z`.
3. **The remaining base58 text is at most 47 UTF-8 bytes.** This check **MUST** happen *before* any
   base58 decoding. *Why:* base58 decoding is O(n²) in the input length, and a DID string arrives
   from an unauthenticated link fragment and is decoded *before* any signature is verified (§8.3).
   An attacker who supplies a 100 000-character valid-alphabet payload otherwise burns CPU
   proportional to a length they chose. With the cap, such input is rejected in microseconds.
4. Every remaining character is in the base58btc alphabet.
5. The decoded bytes begin with `0xED 0x01`.
6. Exactly 32 bytes remain after that prefix.
7. **Canonicality** (§3.4.1).
8. **Small-order rejection** (§3.4.2).
9. The 32 bytes are accepted as an Ed25519 public key.

Steps 7 and 8 **MUST** be in that order. Canonicality is a statement about the *encoding* ("is this
32-byte string even a legal spelling of a field element?"); the blacklist is a statement about the
*point* ("does this legal spelling name a point of small order?"). Asking the second question about
a string that failed the first is meaningless, and the order decides which of the two errors four of
the blacklist entries report.

### 3.4 The two point-validation rules, and why they are not optional

These rules are the least obvious normative content in this specification, and getting either wrong
is catastrophic in a different direction.

#### 3.4.1 Non-canonical encodings — reject `y ≥ p`

Let `p = 2²⁵⁵ − 19`. Its 32-byte little-endian encoding is `ED FF … FF 7F` (byte 0 = `0xED`, bytes
1–30 = `0xFF`, byte 31 = `0x7F`).

> **An implementation MUST clear bit 255 (the high bit of byte 31) before comparing, and MUST reject
> the key when the masked little-endian value is greater than or equal to `p`.**

```
y      = key[0..31]
y[31] &= 0x7F                 # <- LOAD-BEARING. Do not skip.
reject if littleEndianValue(y) >= p
```

**The masking step is the trap.** In RFC 8032 Ed25519 point encoding, bit 255 is *not part of `y`*.
It carries the low bit of `x`, so the verifier can pick which of the two square roots to recover.
**It is set for very close to half of all honest keys** — measured 2040 of 4000 freshly generated
keys. Comparing the raw 32 bytes against `p` without masking rejects roughly 51% of all legitimate
identities. That is a total outage, not a subtle bug, and it will look like "the other person's link
is broken sometimes".

**Why reject at all.** A 32-byte string whose `y ≥ p` is a second, illegitimate spelling of a point
that already has a canonical spelling. Accepting both means one key presents as two different
`did:key` strings, hence two different identities, hence two different `pairId`s.

#### 3.4.2 Small-order points — reject all 14 encodings

> **An implementation MUST reject a decoded Ed25519 public key that is byte-equal to any of the
> following 14 strings.**

| 32-byte key (hex) | Point |
|---|---|
| `0000000000000000000000000000000000000000000000000000000000000000` | order 4, `y = 0` |
| `0000000000000000000000000000000000000000000000000000000000000080` | ↑ sign-bit twin |
| `0100000000000000000000000000000000000000000000000000000000000000` | **order 1 — the identity point.** The dangerous one |
| `0100000000000000000000000000000000000000000000000000000000000080` | ↑ sign-bit twin |
| `26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05` | order 8 |
| `26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85` | ↑ sign-bit twin |
| `c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a` | order 8 |
| `c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa` | ↑ sign-bit twin |
| `ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f` | order 2, `y = p−1` |
| `ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff` | ↑ sign-bit twin |
| `edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f` | order 4, `y = p` — also non-canonical |
| `edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff` | ↑ sign-bit twin |
| `eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f` | order 1, `y = p+1` — also non-canonical |
| `eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff` | ↑ sign-bit twin |

The list is exhaustive: edwards25519 has cofactor 8 and a cyclic torsion subgroup of order 8, so
there are 8 canonical small-order encodings; three of them have a `y` small enough that `y + p`
still fits in 255 bits, giving 3 more; each of those 11 has a sign-bit twin, but 8 of the twins
coincide with entries already listed, leaving 14 distinct byte strings. This set is byte-for-byte
libsodium's `has_small_order` blacklist.

**Why this MUST be enforced by *your* code and not left to your crypto library.** Ed25519
verification checks `[S]B == R + [h]A` where `h = SHA-512(R ‖ A ‖ M) mod L`. With `S = 0` the left
side is the identity, so the equation becomes `R + [h]A == O`; with `R = A` it becomes `[h+1]A == O`,
which holds exactly when `ord(A)` divides `h+1`. For the identity point (`ord = 1`) that is true for
*every* message. So the 64-byte "signature" formed by concatenating the public key's own encoding
with 32 zero bytes verifies under a small-order key, **with no private key involved anywhere.**

Measured on Apple CryptoKit, 64 messages per case:

| Key | Degenerate signature verified |
|---|---|
| order 1 (`y = 1`) | **64 / 64** |
| order 2 (`y = p−1`) | 33 / 64 |
| order 4 (`y = 0`) | 17 / 64 |
| order 8 | 9 / 64 |
| an honest key | 0 / 64 |

The `1/1, ~1/2, ~1/4, ~1/8` ladder the algebra predicts. CryptoKit *constructs* all 14 as valid
public keys without complaint. Other libraries may or may not; **do not test whether yours does and
then skip the check** — the check costs one set lookup and its absence lets anyone mint a DID nobody
owns and forge a signature under it. That destroys attribution, which everything else here rests on.

**Residual:** the reference rejects *small-order* points but accepts
*mixed-order* points (a point with a nonzero prime-order component plus torsion). This is believed
harmless — forging still requires the discrete log of the prime-order part — but it has not been
proven and is recorded as an open question in [SECURITY.md §15.6](SECURITY.md#156-known-open-questions).

#### 3.4.3 No honest key is ever rejected by either rule

An Ed25519 public key is `[s]B` with `s` clamped, which lies in the prime-order subgroup ⟨B⟩. Since
`L` is prime and `gcd(L, 8) = 1`, the only element ⟨B⟩ shares with the torsion subgroup is the
identity, so `[s]B` has small order iff `s ≡ 0 mod L`. Clamping forces `2²⁵⁴ ≤ s < 2²⁵⁵` and
`s ≡ 0 mod 8`; in that range the multiples of `L` are exactly `4L…7L`, and `L` is odd, so
`mL ≡ 0 mod 8` needs `m ≡ 0 mod 8`, which none of 4, 5, 6, 7 is. And RFC 8032 encoding always
produces a reduced `y`. Therefore **a correctly generated key can never trip either gate**, and
there is no need for a grandfathering path, a tolerance flag, or a migration.

### 3.5 The X25519 agreement key — and why its rule is inverted

The agreement public key appears on the wire as **raw 32 bytes**, standard-base64-encoded in the
`agreement_public_key` field. It is never a DID.

> **An implementation MUST reject an `agreement_public_key` that is not exactly 32 bytes, and MUST
> reject one whose 32-byte little-endian value is `≥ p = 2²⁵⁵ − 19`. It MUST NOT mask any bit before
> that comparison.**

This looks like §3.4.1 and is **exactly inverted**. An X25519 public key is a bare Montgomery
`u`-coordinate; there is no sign bit to carry, and 0 of 2000 honestly generated keys had bit 255
set. The rejection rule `value ≥ p` therefore covers both the high-bit twin (any value with bit 255
set is `≥ 2²⁵⁵ > p`) and the unreduced representatives `p`, `p+1`, `p+2`.

**Why it matters.** X25519 masks bit 255 internally before scalar multiplication. Measured: taking a
genuine public key and setting bit 255 of byte 31 yields a *different* 32-byte string whose shared
secret is **byte-identical**. Without this rule, a key-confirmation tag (§8.5) would prove possession
of the private half of an *equivalence class of byte strings* rather than of the exact bytes the peer
advertised — which is precisely the property the tag exists to establish.

> **The two rules together, as a checklist:**
> **Ed25519 → mask bit 255, then compare. X25519 → do not mask, just compare.**
> Getting these backwards rejects half of all legitimate signing keys, or silently weakens key
> confirmation. Do not factor them into one shared helper.

Small-order X25519 points are **not** blacklisted at the wire boundary. They are caught later, at
ECDH time: the reference relies on its crypto library throwing for low-order inputs
and additionally checks that the derived shared secret is not all-zero (§8.5.2). If your library
returns a zero shared secret instead of failing, **the all-zero check is what saves you** — implement
it.

**On private-key clamping:** this document does not specify the RFC 7748 clamping steps (clearing the
low 3 bits and the high bit, setting bit 254) because they are not a wire concern — clamping is
internal to the X25519 primitive itself, never observable in any field this protocol defines, and
every general-purpose X25519 implementation worth using (libsodium, CryptoKit, `swift-crypto`,
Go's `x/crypto/curve25519`, Python's `cryptography`, Node's `crypto`) performs it for you as part of
what "X25519" means. Do not hand-roll scalar multiplication; call your library's X25519
key-generation and key-agreement functions as provided.

### 3.6 The post-quantum keys (wire 0.2)

Since Dayward 0.7 an identity holds two more private keys, and every secret and every signature is a
**hybrid**: it stays sound while EITHER the classical OR the post-quantum half holds.

| Key | Algorithm | Public size | Private (persisted) form | Used for |
|---|---|---|---|---|
| ML-DSA-65 | FIPS 204 | 1952 bytes | the 32-byte seed ξ | the second half of every signature (§5.1) |
| X-Wing | X25519 + ML-KEM-768 (`draft-connolly-cfrg-xwing-kem`) | 1216 bytes | the 32-byte seed | the KEM step of pairing (§8.9); ciphertext 1120 bytes |

* **The DID does not change.** It stays the Ed25519 `did:key` of §3.2: the DID is the name. The
  ML-DSA-65 public key is **advertised in a composite-signed handshake message** (`pq_signing_public_key`
  in the PQ carriers of connect legs 2 and 3, `ConnectAcceptCarrier`/`ConnectAckCarrier`, §8.10, or the
  one-scan deposit and first-contact messages), bound to the DID by the composite signature, and
  **pinned per pair**:
  every later signature from that DID is verified against the DID's Ed25519 key AND the pinned
  ML-DSA-65 key. A client stores the pinned key with the pair row; a different key on a later message
  is a different peer.
* **The initiator's key is committed to before it is shown.** Leg 1 (`ConnectRequest`) and the
  one-scan QR carry only `initiator_pq_signing_key_commitment` = SHA-256 of the initiator's ML-DSA-65
  public key (32 bytes). The key itself arrives later (the leg-3 carrier, or the one-scan first-contact message)
  and the receiver **MUST** refuse it unless its SHA-256 equals the commitment
  (`pq_signing_key_commitment_mismatch`). In the one-scan flow this gives the QR's out-of-band channel
  real post-quantum authentication of the shower; in the link flow it keeps leg 1 near 1 KB.
* **The X-Wing key is used once per pairing**, never per message, and it is always the
  **responder's** key that is encapsulated to. The responder advertises it (the leg-2 carrier's
  `ConnectAcceptCarrier.kem_public_key`, or `OneScanDeposit.responder_kem_public_key`); the initiator
  encapsulates and returns the ciphertext (the leg-3 carrier's `ConnectAckCarrier.kem_ciphertext`, or
  `OneScanConfirm.kem_ciphertext`). **No full post-quantum key, ciphertext or composite signature is
  ever in the one-scan QR or in any `/connect*` link**: the QR grows over 0.6 by the 32-byte commitment
  only (TRANSPORT.md §13.10), and connect legs 2 and 3 name their carrier by a 16-byte capability and a
  32-byte hash (§8.10), so a connect link stays within its 1536-byte cap (TRANSPORT.md §14.4).
* **Every new field has its own refusal, at decode, before any cryptographic work** (the reference's
  `ConnectError` cases; the reason strings are normative, §8.11):

  | Field | Refused when | Reason |
  |---|---|---|
  | `pq_signing_public_key`, `responder_pq_signing_public_key`, `sender_pq_signing_public_key` | not exactly 1952 bytes, or not an ML-DSA-65 public key | `invalid_pq_signing_key` |
  | `kem_public_key`, `responder_kem_public_key` | not exactly 1216 bytes; **or its ML-KEM-768 part fails the FIPS 203 §7.2 modulus check** (some 12-bit coefficient of the encoded `t`, the first 1152 bytes, is ≥ 3329); or it does not parse | `invalid_kem_public_key` |
  | `kem_ciphertext` | not exactly 1120 bytes | `invalid_kem_ciphertext` |
  | `initiator_pq_signing_key_commitment` | not exactly 32 bytes | `invalid_pq_signing_key_commitment` |
  | `pq_carrier_capability` | not exactly 16 bytes | `invalid_pq_carrier_capability` |
  | `pq_carrier_hash` | not exactly 32 bytes | `invalid_pq_carrier_hash` |

  The modulus check is explicit, not left to the library: a receiver **MUST** refuse such a key even if
  its ML-KEM implementation would accept it (`pq_keys.json`, `reject_xwing_public_key_coefficient_q`).
* **Randomness.** X-Wing encapsulation and ML-DSA-65 signing (hedged, FIPS 204 §3.4) draw fresh
  entropy, like the Ed25519 signing and AEAD nonces before them, so ciphertexts and signatures are not
  reproducible; vectors that contain them are verify-only ([VECTOR_FORMAT.md](VECTOR_FORMAT.md)).

---

## 4. `pairId`

### 4.1 Derivation

```
sorted  = sort([didA, didB])            # lexicographic by Unicode scalar / UTF-8 byte
joined  = UTF8( sorted[0] ‖ "|" ‖ sorted[1] )
pairId  = HEX( SHA256(joined) )         # 64 lowercase hex characters
```

Both peers derive it independently and get the identical string; there is no negotiation step and no
dependence on who initiated. Sorting is what makes it symmetric.

**Golden vector** (checkable with `printf '%s' "did:key:zA|did:key:zB" | shasum -a 256`):

```
derive("did:key:zA", "did:key:zB") ==
derive("did:key:zB", "did:key:zA") ==
  9dc296816a029157e3483a8c54f4a99788b22f69815808fca514b1b978a43949
```

(The two inputs above are deliberately *not* well-formed DIDs — the vector pins the hash function,
not the validator.)

### 4.2 Validation, and why the derivation is frozen

> **An implementation MUST validate that both inputs decode as well-formed `did:key` strings (§3.3)
> before deriving, and MUST NOT derive a `pairId` from arbitrary strings.**

The `"|"` join is ambiguous over arbitrary byte strings: `derive("a|b", "c")` and
`derive("a", "b|c")` produce the same digest. It is *not* ambiguous over real `did:key` strings,
because the base58btc alphabet contains no `|` at all — so validating the inputs closes the
ambiguity completely.

**The hash computation itself is frozen and MUST NOT be changed**, including for inputs no honest
caller can produce. `pairId` is an HKDF input (§7.2,
[TRANSPORT.md §13.11](TRANSPORT.md#1311-the-long-term-mailbox-address--derived-from-the-shared-secret-not-from-the-pairid)),
a dedupe key ([MESSAGES.md §9.5](MESSAGES.md#95-deduplication-is-mandatory)) and a persisted key,
and it is pinned by conformance fixtures. Any change to the derivation silently breaks every
existing pair. The reference keeps the unvalidated `derive` unchanged beside a validating sibling.

### 4.3 A mailbox id is a bearer capability — this is a first-class property

> **Anyone who holds a mailbox id can read *and* write that mailbox. There is no token, no signature
> check, and no account at the relay. Holding the string is the entire authorisation.**

There are two kinds of mailbox id: the long-term address of an active pair
([TRANSPORT.md §13.11](TRANSPORT.md#1311-the-long-term-mailbox-address--derived-from-the-shared-secret-not-from-the-pairid))
and the one-scan bootstrap mailbox `mid`
([TRANSPORT.md §13.10](TRANSPORT.md#1310-the-one-scan-bootstrap-mailbox--a-capability-not-a-pairid)).
**A `pairId` is not one of them.** It is a hash of two public DIDs, and anyone who has seen both — on
a pairing QR code, or in both connect links — can compute it, so an active pair's long-term mailbox
is addressed by a value derived from the pair's X25519 shared secret instead. Addressing it by the
bare `pairId` is deprecated. The `pairId` keeps its other uses: the envelope's `pair_id`, the
envelope key's `info`, deduplication and consent. Because a deprecated mailbox may still be keyed by
it, the logging and error rules below apply to a `pairId` as well.

Consequences an implementation **MUST** honour:

* **MUST NOT** transmit a mailbox id over anything but TLS. A client refuses any relay base URL whose
  scheme is not `https`, with a single exception for loopback.
* **MUST NOT** place a mailbox id in a log line, crash report, analytics event, error message, or
  exception payload in full. The reference truncates to the first 8 characters followed by `…`.
  Note that this applies to values your *runtime* constructs too — on Apple platforms a plain
  networking error carries the full failing URL, mailbox id and all, in its user info. Classify such
  errors into a value-free type before they reach a log.
* **MUST** refuse HTTP redirects on relay requests. A `3xx` would re-send the capability-bearing URL
  wherever `Location` points.
* **SHOULD** disable on-disk HTTP caching and cookies for relay requests, and set per-request
  no-cache. A mailbox id in a GET path lands in any cache that sees it.
* The relay **SHOULD** emit `Cache-Control: no-store` on every response. **A client MUST NOT rely on
  the server for cache avoidance.**

Confidentiality of message *contents* does not depend on mailbox-id secrecy — bodies are end-to-end
encrypted, and a third party who learns a mailbox id cannot decrypt anything or forge a signature.
What they can do is enumerate message sizes and timing, and append garbage until the mailbox is
full.

The two kinds do not have the same trust model. The one-scan `mid` is computable by anyone who saw
the QR code, so holding it means much less than holding a pair's address; see
[TRANSPORT.md §13.10](TRANSPORT.md#1310-the-one-scan-bootstrap-mailbox--a-capability-not-a-pairid).

---

## 5. JWS

### 5.1 The profile

Dayward uses RFC 7515 JWS **compact serialization** with the composite algorithm
**`DW-MLDSA65-Ed25519-v1`** (wire 0.2) for every purpose except one. **`DW-MLDSA65-Ed25519-v1` is
Dayward's own construction. It is NOT the IETF `draft-ietf-jose-pq-composite-sigs` algorithm**: the
message representative, the domain label and the context differ, and a token from one does not verify
under the other. The `DW-` prefix and `-v1` suffix say so in the header.

**The classical purposes: the three connect LINKS.** The three link legs of the connect handshake
(`ConnectRequest`, `ConnectAccept`, `ConnectAck`, §8.2) are signed with plain RFC 8037 **`EdDSA`**
(Ed25519 over the signing input, 64-byte signature), each under its own `-v2` header (§5.2). This
keeps every connect link under 1.5 KB. The post-quantum half of the handshake rides the two
**PQ carriers** (§8.10), composite-signed and pinned to their links by SHA-256: the leg-2 carrier
proves the responder's ML-DSA-65 key and carries its X-Wing key; the leg-3 carrier proves the
initiator's ML-DSA-65 key (committed to on leg 1) and carries the X-Wing ciphertext. The cost is stated
in [SECURITY.md §15.7](SECURITY.md#157-post-quantum-hybrid-wire-02). No purpose accepts the other
algorithm: a composite signature under a link header, or an EdDSA signature under a composite header,
is refused. There is
no downgrade path. There is no JWK, no `kid`, no unprotected header, no JSON serialization, no
critical-header extension.

```
compact = B64URL(protectedHeader) ‖ "." ‖ B64URL(payload) ‖ "." ‖ B64URL(signature)
signingInput = ASCII( B64URL(protectedHeader) ‖ "." ‖ B64URL(payload) )
```

A conformant compact string:

* **MUST** split into exactly 3 parts on `.`;
* **MUST** have all three parts non-empty;
* **MUST** contain only `A–Z a–z 0–9 - _` in each part — no `=`, no `+`, no `/`.

The regular expression the reference and the schemas both pin is
`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`.

**The composite signature** is always exactly **3373 bytes** after decoding:

```
M'        = LP32([ UTF8("dayward-composite-v1"), ed25519PublicKey(32), mldsa65PublicKey(1952), signingInput ])
signature = ML-DSA-65.Sign(mldsaKey, M') (3309 bytes) ‖ Ed25519.Sign(edKey, M') (64 bytes)
```

* Both halves sign the SAME `M'`, which binds both public keys and the signing input. A verifier
  **MUST** check both halves against the DID's Ed25519 key and the PINNED ML-DSA-65 key (§3.6) and
  accept only if both verify. A signature of any other length — including an Ed25519-only (64) or
  ML-DSA-only (3309) one — **MUST** be refused (`invalid_signature_length`).
* `LP32` is the length-prefixed encoding of §8.5.3. Binding both public keys into `M'` defeats
  key-substitution and stripping: neither half can be lifted into a token for another key pair.
* `M'` is a Dayward construction, deliberately not byte-identical to the IETF draft's message
  representative. ML-DSA-65 is used in its pure form with the **context string
  `"dayward-composite-v1"`** (the same domain label as in `M'`, FIPS 204 `ctx`). A verifier **MUST**
  pass it: an ML-DSA half made with an empty context does not verify.

### 5.2 The seven pinned purpose headers

Every signature in Dayward is made under exactly one **purpose**, and each purpose has a protected
header that is a **hard-coded byte string, pinned forever**. These are literals, never the output of
a JSON encoder.

| Purpose | Protected header bytes (exact) | Signs |
|---|---|---|
| envelope | `{"alg":"DW-MLDSA65-Ed25519-v1","typ":"rdv-env+jws"}` | a `SealedEnvelope` (§7.5) |
| mandate | `{"alg":"DW-MLDSA65-Ed25519-v1","typ":"rdv-mnd+jws"}` | a `Mandate` ([MESSAGES.md §12](MESSAGES.md#12-consent-and-delegation-l4--defined-not-deliverable)) |
| connect request | `{"alg":"EdDSA","typ":"rdv-connect-req-v2+jws"}` (classical, see §5.1) | a `ConnectRequest` (§8.2) |
| connect accept | `{"alg":"EdDSA","typ":"rdv-connect-acc-v2+jws"}` (classical) | a `ConnectAccept` (§8.2) |
| connect ack | `{"alg":"EdDSA","typ":"rdv-connect-ack-v2+jws"}` (classical) | a `ConnectAck` (§8.2) |
| connect accept carrier | `{"alg":"DW-MLDSA65-Ed25519-v1","typ":"rdv-connect-acc-pq+jws"}` | a `ConnectAcceptCarrier` (§8.10) |
| connect ack carrier | `{"alg":"DW-MLDSA65-Ed25519-v1","typ":"rdv-connect-ack-pq+jws"}` | a `ConnectAckCarrier` (§8.10) |

No spaces, no reordering, no extra members. `alg` precedes `typ`. A verifier **MUST** compare the
decoded header to the expected purpose's bytes **for byte equality** — not by parsing the JSON and
comparing fields. There is no legitimate reason to accept any other spelling.

The bare header `{"alg":"EdDSA"}` (used by RFC 8037's own Appendix A.4 test vector, and by an
earlier revision of this protocol) and every other header **MUST be rejected** by every purpose-based
verification path (`invalid_header`). **Legacy headers are reported apart.** The five exact Dayward 0.6
header literals `{"alg":"EdDSA","typ":"rdv-env+jws"}`, `…"rdv-mnd+jws"}`, `…"rdv-connect-req+jws"}`,
`…"rdv-connect-acc+jws"}` and `…"rdv-connect-ack+jws"}` are recognised **before** the purpose check
and refused as `legacy_protocol` (still a refusal, never a fallback), so an app can tell its user that
the other phone must update. A one-scan QR without `initiator_pq_signing_key_commitment` is refused
the same way.

### 5.3 The ordering rule, and why it is load-bearing

> **A verifier MUST compare the protected header for byte equality with the expected purpose BEFORE
> verifying the signature and BEFORE decoding the payload into any typed structure.**

Two independent reasons, and the second is subtle:

**(a) Domain separation.** The message types are shape-compatible. `ConnectRequest` and
`ConnectAccept` share five of their fields, and JSON decoders customarily ignore unrecognised extra
keys — so a single payload can be constructed that decodes successfully as two different types. If
one shared header were used everywhere, a signature made for one purpose would be accepted for
another with no re-signing. Distinct pinned headers make that impossible at the cheapest possible
check.

**(b) It decides whether an attack is reported as an attack.** Proof of possession is inherently
decode-before-verify: the verifying key is the `signing_did` field *inside* the payload, so the
payload must be read before a key can be chosen (§8.3). That ordering cannot be removed. What *can*
be ordered is the header check — and it must come first, because `ConnectAccept` and `ConnectAck`
have a **required** `key_confirmation` field. Without the header check first, a genuine
`ConnectRequest` relabelled as a `ConnectAccept` fails at *decode*, on the missing field, and
surfaces as "malformed payload" — the exact same signal a peer running an older build produces, and
an implementation will reasonably answer that with a friendly "you may be on different versions"
message. **A cross-purpose substitution is not a version mismatch, and must not be reported as one.**
With the header check first, a wrong-purpose JWS is rejected as a forgery before its payload is ever
handed to a decoder, and a right-purpose JWS that fails to decode is genuinely a shape problem.

### 5.4 base64url decoding, and a known malleability

Decoding a compact segment:

* **MUST** reject any `=` padding character.
* **MUST** reject the standard-alphabet characters `+` and `/`.
* **MUST NOT** re-encode the decoded bytes and verify over the re-encoding. The signing input is
  rebuilt from the compact string's **own** header and payload segments, exactly as transmitted.

> **An implementation MUST NOT emit non-canonical base64url (trailing bits not zero). It MUST
> reject non-canonical base64url on input, by re-encoding the decoded bytes and comparing to the
> input segment.**

The reference enforces this in `Base64URL.decode` (`Sources/DaywardKit/Identity/JWS.swift`), and all
five ports enforce it too.

Why it matters: the signature segment is not part of the signing input, and an Ed25519 signature's
last base64url character carries unused bits. Without the check, 16 spellings of that character all
verify and all produce a byte-identical decoded message, but 16 **different** SHA-256 digests of the
compact string. `request_hash` and `accept_hash` (§8.4) are digests *of the compact string*, so they
would not identify a message uniquely. In one-scan pairing the consequence is worse:
`deposit_binding_hash`
([SECURITY.md §15.4c](SECURITY.md#154c-the-deposit-binding-hash-covers-the-signed-jws-never-the-wrapper))
is a digest of a JWS string that crosses the **relay**, an untrusted party. A relay flipping one
character would fork that hash between the two devices while every signature, AEAD tag and
key-confirmation tag still verifies, leaving one side with a live pair and the other with nothing.

**The general rule, stated once:** the moment anything in your system indexes, dedupes, caches, or
*binds* on the bytes or digest of a JWS string, non-canonical base64url lets one message occupy
several identities — and "nothing does that yet" is a claim with a short shelf life.

---

## 6. Canonical wire encoding

This section is the one most likely to make a port fail with no diagnostic. If two implementations
disagree about the bytes, every signature fails, every hash differs, and every error message says
"invalid signature" while both sides are behaving correctly.

> **Every value that is signed, hashed, or encrypted MUST be serialized exactly as specified here,
> and a verifier MUST verify over the bytes it received, never over a re-serialization.**

### 6.1 The rules, exhaustively

1. **JSON, UTF-8, no BOM.** A writer emits no byte order mark and no trailing newline. **A reader MUST
   refuse a document that is not well-formed UTF-8, and MUST refuse one that begins with a byte order
   mark** (`EF BB BF`, `FE FF` or `FF FE`), before it parses anything. It **MUST NOT** auto-detect
   UTF-16 or UTF-32, strip a BOM, or replace invalid sequences with `U+FFFD`. Several stock JSON
   decoders do one of these by default. A reader that does gives one signed byte string a verdict, or
   a value, that another reader does not, and it can be made to skip rule 16: a duplicate-key scan
   over the bytes as UTF-8 does not see the keys of a UTF-16 document.
   **A reader MUST also refuse a document that breaks the RFC 8259 grammar anywhere, unknown members
   included**: a trailing comma, a comment, a malformed number such as `01` or `-`, or anything but
   whitespace after the value. It **MUST** refuse an unpaired surrogate escape in any string; the one
   exception is a relay response ([TRANSPORT.md §13.3](TRANSPORT.md#133-endpoints)).
2. **No insignificant whitespace.** No space after `:` or `,`, no indentation, no newlines inside the
   document.
3. **Object keys sorted ascending.** Every key defined by this protocol matches `[a-z_]+` (ASCII
   lowercase and underscore only), so sorting by UTF-8 byte value ascending is well-defined and is
   what the reference does. Note `_` is `0x5F`, which sorts **before** every lowercase letter
   (`a` = `0x61`). Do not introduce a key outside `[a-z_]`; if you ever must, the sort becomes
   implementation-defined and interoperability is lost.
4. **Arrays keep their order.** Array element order is meaningful and is never sorted. (The `slots`
   array is *semantically* expected ascending by `start`, but a receiver re-sorts for display and
   **MUST NOT** reject on order — see
   [MESSAGES.md §10.2](MESSAGES.md#102-proposal-and-counterproposal).)
5. **Timestamps.** Encoded as ISO-8601 `YYYY-MM-DDTHH:MM:SSZ` — UTC, `Z` suffix, **whole seconds
   only, never fractional, never a numeric offset**. Example: `"2026-08-02T12:34:56Z"`.
6. **Timestamps are floored to the whole second at construction *and* at decode.** A received
   `"2026-08-02T12:34:56.789Z"` becomes the in-memory instant `12:34:56`, so re-encoding it yields
   `"2026-08-02T12:34:56Z"`. This is required: without it, two values that encode identically would
   compare unequal in memory, which a signing layer cannot tolerate.
7. **Decoding timestamps is deliberately a superset of what you may write — and it is ONE exact
   grammar, the same in every implementation.** A conformant reader **MUST** accept exactly the
   strings matching

   ```
   YYYY-MM-DDTHH:MM:SS(.f{1,9})?(Z|[+-]HH:MM)
   ```

   and **MUST** reject every other string. A conformant writer **MUST NOT** produce either of the
   two accepted-but-non-canonical forms (fractional seconds, a numeric offset) — see rule 5. Every
   edge is decided:

   | Input form | Verdict |
   |---|---|
   | `2026-08-02T12:34:56Z` (what a writer emits) | accept |
   | fraction of 1–9 ASCII digits after a `.` (`…:56.7Z`, `…:56.123456789Z`) | accept; dropped, never rounded (rule 6) |
   | offset `+HH:MM` / `-HH:MM` with HH 00–23 and MM 00–59 (`-00:00` included) | accept; applied to get the UTC instant |
   | no zone designator | reject |
   | lowercase `z` or lowercase `t`, a space separator | reject |
   | offset `+HH` (no minutes) or `+HHMM` (no colon) | reject |
   | offset hour 24 or more, offset minute 60 or more (`+24:00`, `+99:00`, `+02:60`), a Unicode minus | reject |
   | hour 24 or 25, minute 60 or 61 | reject (never rolled forward) |
   | second 60 (a leap second) or 61 | reject — this specification names no leap second |
   | month 00 or 13, day 00, a day that does not exist in its month (below) | reject |
   | year 0000, a year that is not exactly four digits, a signed year | reject |
   | any field not zero-padded to its width; missing seconds | reject |
   | an empty fraction (`…:56.Z`), 10 or more fraction digits, a `,` decimal mark | reject |
   | any non-ASCII digit (Arabic-Indic, fullwidth) anywhere | reject |
   | anything before or after the grammar, including a single trailing newline | reject |
   | an instant, after applying the offset, before `0001-01-01T00:00:00Z` or after `9999-12-31T23:59:59Z` | reject |

   Days are counted in the proleptic Gregorian calendar. An implementation SHOULD compute the instant
   with integer calendar arithmetic from the validated fields rather than hand the string to a
   platform date parser: the platform parsers differ (Foundation's `.iso8601` strategy was measured
   to accept `+02`, `+0200`, a lowercase `z`, hour 24, minute 61, second 61 and a trailing newline;
   Go's `time.Parse(time.RFC3339)` accepts a lowercase `t` and `z`). Pinned by
   `Spec/vectors/timestamps.json`, which every implementation runs.

   **The strict grammar refuses nothing an honest peer sends.** Rule 5 means a conformant writer only
   ever emits `YYYY-MM-DDTHH:MM:SSZ`. Every refused form reaches the wire only from a broken or
   hostile sender, and an inexact rule would give such a sender's signed message opposite verdicts on
   different clients.

   **`DD` means a day that exists in that month of that year, and a reader MUST reject one that does
   not.** `2026-02-31`, `2027-02-29` and `2026-04-31` are all two digits in the `DD` position and none
   of them is a date; a reader **MUST NOT** roll them forward to March 3, March 1 and May 1. Rolling
   is not a parse: it silently substitutes a different instant — an expiry two days after the one the
   sender wrote — which is a worse failure than refusing a value no conformant writer can produce.
   Pinned by `wire_encoding.json`'s `reject_header_sent_at_calendar_invalid_date`.

8. **Binary fields use standard base64 WITH padding** — RFC 4648 §4, alphabet `A–Z a–z 0–9 + /`,
   `=` padding present. **Not base64url.** This applies to every binary field in the protocol wire
   format: `sealed`, `agreement_public_key`, `key_confirmation`, and the one-scan
   `initiator_agreement_public_key`, `responder_agreement_public_key` and
   `sender_agreement_public_key`. A 32-byte value therefore encodes to 44 characters ending in `=`.
   **A reader MUST refuse a non-canonical value**: missing or extra padding, a character outside the
   alphabet (whitespace and line breaks included), or non-zero trailing bits (`AB==` is refused,
   `AA==` is not), so that each value has one spelling.
   *(Base64url without padding is used in exactly three other places: JWS compact segments (§5.1),
   link fragments ([TRANSPORT.md §14](TRANSPORT.md#14-link-carriage)) and the one-scan QR payload
   ([TRANSPORT.md §13.10.2](TRANSPORT.md#13102-the-qr-payload-onescaninvite)). Do not confuse them.)*
9. **Absent optional fields are OMITTED, never encoded as `null`.** A conformant sender **MUST NOT**
   emit `null` for `causation_id`, `location`, `note`, an ask's `expires_at`, or the relay error body's
   `message` — omit the key entirely instead. **On decode, a reader MUST treat an explicit `null` on one of these fields
   identically to the key being absent** (collapse it to "no value," not a decode error). This is
   wire tolerance for a peer that got the write rule wrong, not a licence to emit `null` yourself —
   strict write, lenient read, exactly like timestamps in rule 7. It is also what the reference's own
   decoder does: Swift's `decodeIfPresent` returns `nil` for either an absent key or an explicit JSON
   `null`, with no way to tell the two apart afterward, so the reference could not reject one while
   accepting the other even if it tried.
10. **Integers are bare JSON numbers, never strings**, for `round` (this document's canonical protocol
    wire format) and for `seq` / `received_at` / `receivedAt` / `since` / `limit` (the relay's separate
    camelCase wire format, [TRANSPORT.md §13.2](TRANSPORT.md#132-wire-format-for-this-api-only)). **A
    conformant writer MUST emit the minimal canonical integer literal**: an optional leading `-`, then
    either a single `0` or a non-zero digit followed by more digits — no leading `+`, no leading zero
    on a multi-digit value, no decimal point, no exponent. **A conformant reader MUST accept any
    standard JSON number token whose value is exactly that integer**, including a token that carries a
    decimal point or an exponent, provided the fractional part is exactly zero (`1.0`, `1e0` and `1E0`
    all denote the integer `1` and MUST be accepted) — and **MUST reject** a token with a nonzero
    fractional part, one that overflows the field's integer width, or one using JSON number syntax
    RFC 8259 itself already forbids (a leading `+`, a leading zero on a multi-digit value,
    `Infinity`/`NaN`, hex). **The check is made on the token, never on a rounded value**:
    `1.00000000000000000001` has a nonzero fractional part and is refused, although a parser that goes
    through a double reads it as `1`.
11. **Hex fields are lowercase.** A writer **MUST** emit exactly 64 characters for a SHA-256 digest
    (`pair_id`, `request_hash`, `accept_hash`, and the one-scan `qr_payload_hash`, `deposit_hash`,
    `accepted_deposit_hash` and `declined_deposit_hash`) and exactly 32 for a finalize `nonce` and a
    one-scan `capability`. A reader **MUST** reject any other length or character, uppercase included,
    with two exceptions. `pair_id` in a message has no shape rule on decode: a receiver compares it with
    the value it derived itself, and no other spelling is equal (§7.1, §7.5,
    [MESSAGES.md §9.7](MESSAGES.md#97-unpairnotice--the-pair-lifecycle-body)). The finalize `nonce`
    **decodes** case-insensitively.
12. **The solidus `/` is escaped as `\/`.** JSON permits `/` either bare or escaped, and almost
    every stock writer — Go's `encoding/json`, Python's `json`, JavaScript's `JSON.stringify`,
    serde_json — emits it **bare**. The reference encoder escapes it, and **the signature is over
    these bytes**, so a writer that leaves it bare produces a different document and every signature
    and hash over it fails.
    *This is the single most likely way for an otherwise-correct port to be silently incompatible.*
    It bites hardest exactly where it is least visible: every binary field is standard base64
    (rule 8), whose alphabet includes `/`, so roughly one character in 64 of any key or ciphertext
    is a solidus. A port can pass a hand-picked fixture whose base64 happens to contain none, and
    then fail against real traffic. Pinned by `wire_encoding.json`'s
    `accept_sealed_envelope_data_is_standard_base64`.

13. **Unknown keys are ignored on decode.** This is required for forward compatibility, and is
    exactly why §5.3's header-first ordering exists — leniency about extra keys is what makes two
    types shape-compatible.
14. **String escaping, exhaustively.** A conformant writer emits exactly these escapes and no
    others: `\"` for `"` (0x22), `\\` for `\` (0x5C), `\/` for `/` (0x2F, rule 12), the six standard
    short escapes `\b` `\f` `\n` `\r` `\t` for backspace/form-feed/line-feed/carriage-return/tab
    (0x08/0x0C/0x0A/0x0D/0x09), and `\u00XX` (lowercase hex, four digits) for every other ASCII
    control character (0x00–0x1F not covered by a short escape). `0x7F` (DEL) is **not** escaped —
    JSON does not require it, and the reference does not emit an escape for it. **Every other
    Unicode scalar — including all non-ASCII text and everything outside the Basic Multilingual
    Plane (emoji among them) — is written as raw UTF-8 bytes, never as a `\uXXXX` escape and never
    as a UTF-16 surrogate pair.** This matters because a JSON library's *default* varies, and one of
    those defaults is a live trap for this protocol specifically: **Python's `json.dumps` escapes
    every non-ASCII character to `\uXXXX` unless the caller explicitly passes
    `ensure_ascii=False`.** A Python port built the obvious way —
    `json.dumps(value, sort_keys=True, separators=(',', ':'))`, which gets rules 2 and 3 exactly
    right — silently gets this rule wrong, because `ensure_ascii=True` is the default, not something
    that has to be opted into. Doing so here produces different signed bytes than this protocol's
    canonical form the instant a field — `display_name`, `title`, `location`, `note` — contains
    anything outside Basic Latin, and every signature and hash over it then fails, exactly the same
    failure class as rule 12's unescaped solidus. A non-Latin `display_name` or `title` is a common
    first input. A second, narrower trap in the same family: **Go's `encoding/json` unconditionally
    rewrites U+2028 (LINE SEPARATOR) and U+2029 (PARAGRAPH SEPARATOR) to the six-character escapes
    `\u2028`/`\u2029` on every `Marshal` call**, with no equivalent opt-out for this specific pair —
    unlike the general non-ASCII question above, this one is not about a library default a caller
    can flip, so a Go port needs a custom writer (or a pre/post-processing step) to avoid it. A
    reader **MUST** accept an incoming `\uXXXX` escape (and a valid surrogate pair for an astral
    character) as equivalent to the raw character on decode — this rule constrains what a conformant
    writer of *this* protocol produces, not what a reader must tolerate from a merely
    RFC-8259-conformant one. *(Verified against the reference encoder: a control character encodes
    as `\u00XX`; Cyrillic, an emoji outside the Basic Multilingual Plane, and U+2028 all encode as
    raw UTF-8 bytes with no escape at all; `/` encodes as `\/`; the six short escapes are used where
    they apply. Pinned by `wire_encoding.json`'s `accept_display_name_cyrillic_raw_utf8`,
    `accept_display_name_non_bmp_emoji_raw_utf8`,
    `accept_display_name_uXXXX_escapes_normalize_to_raw_utf8` — the last of which feeds the encoder
    an already-`\uXXXX`-escaped, non-canonical spelling of the same Cyrillic-plus-emoji
    `display_name` and asserts the canonical output is identical raw-UTF-8 bytes, exercising the
    reader-leniency half of this rule at the same time — and
    `accept_title_line_separator_not_escaped`, whose `title` field is one this protocol encrypts
    (§7). All four land in a field this protocol actually signs, hashes, or encrypts — never an
    isolated string with no downstream consequence.)*
15. **Closed string enumerations are compared case-sensitively, byte-for-byte, always.** `body_type`
    ([MESSAGES.md §9.3](MESSAGES.md#93-body_type--the-nine-values-and-one-absence)), `intent`
    ([MESSAGES.md §9.4](MESSAGES.md#94-intent-registry)), the `outcome` discriminator
    ([MESSAGES.md §10.4](MESSAGES.md#104-negotiationoutcome)), and the `did:key:` method prefix (§3.2)
    are all matched against their pinned spellings by exact equality — no case-folding, no trimming,
    no Unicode normalization. `"Proposal"`, `"PROPOSAL"` and `" proposal"` are all **not** `"proposal"`
    and **MUST** be rejected exactly as any other unrecognised value would be. The only
    case-insensitive comparisons in this protocol are the ones a rule says so explicitly: hex digits
    in a decoded finalize `nonce` (rule 11). The base58btc `did:key` payload has no case-insensitive
    alternative spellings to begin with — its alphabet simply excludes ambiguous characters (§3.2) —
    which is a property of the alphabet, not a comparison rule, and does not generalise to anything
    else.
16. **A JSON object MUST NOT contain the same key twice, and a reader MUST reject a document in
    which one does.** Reject the document — do not pick a winner, do not take the first occurrence,
    do not take the last. A conformant writer cannot produce a duplicate key at all (rules 2 and 3
    give every object one sorted, distinct key set), so this rule refuses nothing any honest sender
    can send.
    **Compare keys after resolving escapes and byte-for-byte thereafter**: rule 14 makes an incoming
    `\uXXXX` escape equivalent to the raw character, so a key spelled both ways is one key twice;
    and rule 15's no-normalization discipline applies here too, so two keys differing only by
    Unicode normalization are two keys, not one. *(That second half is a real trap in one language:
    Swift's native string equality is canonical-equivalence based, so a reader comparing decoded
    strings rather than bytes would refuse a document every other implementation accepts.)*
    **Why this is a rule and not an aesthetic.** Duplicate resolution is not specified by RFC 8259,
    and the stock JSON implementations historically disagreed — Swift's `JSONDecoder` and
    `JSONSerialization` took the **first** occurrence, while Go's `encoding/json` (struct and
    `map[string]any` alike), Python's `json.loads` and JavaScript's `JSON.parse` took the
    **last**. A signature is over the transmitted bytes (§6.3), and there is exactly one byte
    string here; the AEAD authenticates that same one string; a key-confirmation tag digests it.
    **So without this rule one signed message with a duplicated `session_id` could verify on both
    sides and then mean two different things.** Every implementation here rejects the document before
    choosing a winner, so the disagreement cannot cross an authenticated boundary.
    **Where to check it.** Before decode, over the received bytes, at every boundary where the bytes
    came from a peer — a relay body, a JWS payload, an opened AEAD plaintext, a link fragment, a
    scanned QR payload. The reference does this in
    `Sources/DaywardKit/Lifecycle/WireDuplicateKeys.swift` (`DaywardWireCoding.decode(_:from:)`), and
    the ports apply equivalent recursive preflights at their public protocol, JWS-wrapper, link and
    relay boundaries. Checking after decode is not equivalent: by then the winner has already been
    picked and the losing value is gone.
    *(This rule and the reader half of rule 1 have no shared conformance vector; each implementation
    covers the hostile forms in its own test suite.)*

### 6.2 Worked examples

These are byte-exact and are pinned by the reference test suite.

**`TimeSlot`**
```json
{"end":"2026-08-02T13:00:00Z","start":"2026-08-02T12:00:00Z"}
```
Note `end` sorts before `start`.

**`ConnectRequest`** (`agreement_public_key` abbreviated as `<B64(32 bytes)>`)
```json
{"agreement_public_key":"<B64(32 bytes)>","display_name":"Alex","sent_at":"2026-08-02T12:34:56Z","session_id":"<uuid>","signing_did":"did:key:z6Mk…"}
```
Key order: `agreement_public_key` < `display_name` < `sent_at` < `session_id` < `signing_did`.
`sent_at` before `session_id` because `n` < `s` at position 2.

> **Every placeholder above (`<B64(32 bytes)>`, `<uuid>`, `did:key:z6Mk…`) is abbreviated for
> legibility and, by construction, contains no `/` character — do not let that give the false
> impression that solidus escaping (rule 12) is rare.** A real `agreement_public_key` is
> 44 characters of standard base64, whose alphabet includes `/`: about half of all keys contain at
> least one, and the longer a `sealed` value is, the more it contains. Every occurrence **MUST** be
> written as `\/`. `wire_encoding.json`'s
> `accept_sealed_envelope_data_is_standard_base64` vector carries a real, byte-exact example with an
> escaped solidus in it — treat that vector, not the abbreviated examples on this page, as the
> byte-level reference.

**`ConnectAck`** with a `key_confirmation` of 32 bytes each `0x4B`:
```json
{"accept_hash":"<64 lowercase hex>","key_confirmation":"S0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0s=","session_id":"<uuid>","signing_did":"did:key:z6Mk…"}
```

**`NegotiationOutcome`, declined**
```json
{"outcome":"declined"}
```

**`NegotiationOutcome`, finalized**
```json
{"nonce":"000102030405060708090a0b0c0d0e0f","outcome":"finalized","slot":{"end":"…","start":"…"}}
```

### 6.3 The rule that catches ports out

> **Never re-serialize a value in order to verify a signature over it, and never re-serialize a JWS
> payload before hashing it.**

`request_hash` and `accept_hash` are digests of the **exact transmitted UTF-8 bytes of the compact
JWS string**. If you decode a `ConnectRequest`, re-encode it, and hash that, you will get a digest
that differs from the peer's whenever any encoding detail differs — and it will differ, because the
peer's writer is not yours. Keep the received string.

---

## 7. The envelope

### 7.1 Shape

A message body crosses the wire as a `SealedEnvelope` (ciphertext plus routing metadata) wrapped in a
`SignedEnvelope` (the whole thing signed). **Encrypt-then-sign**, in that order.

`SealedEnvelope`:

| Key | Type | Rule |
|---|---|---|
| `sealed` | string, `B64(bytes)` | the AEAD output, §7.4 |
| `sender_did` | string | MUST decode as a `did:key` (§3.3) at construction *and* at decode |
| `recipient_did` | string | MUST decode as a `did:key` at construction *and* at decode |
| `pair_id` | string | MUST be non-empty and contain no ASCII control character (`< 0x20`, or `0x7F`) and no `Bidi_Control=Yes` scalar ([SECURITY.md §15.4](SECURITY.md#154-text-you-render-is-attacker-controlled)) — an identifier is not rendered, so the bidi half is there to close the class, not to stop a reordering. Note: **not** required to be 64-hex at this layer, even though every real value is |

`SignedEnvelope`:

| Key | Type | Rule |
|---|---|---|
| `jws` | string | a compact JWS (§5.1) signed under purpose **envelope**, whose payload is the canonical encoding (§6) of the `SealedEnvelope` |

### 7.2 Key derivation

**An active pair (wire 0.2)** derives its message key from the pair's `PairSecret` (§8.9), never from
raw X25519:

```
K   = HKDF-SHA256( IKM  = PairSecret (32 bytes),
                   salt = UTF8("dayward-v2"),
                   info = LP32([ UTF8("dayward/envelope/v2"), UTF8(pairId) ]),
                   L    = 32 )
```

The AAD, the AEAD and the wire shape (§7.3–§7.5) are unchanged; only the key source differs, so an
envelope does not grow. `envelope.json` pins it (`key_source: pair_secret`).

**The bootstrap key**, below, is now used ONLY for the one-scan first-contact messages before a pair
secret exists (TRANSPORT.md §13.10). It is classical-only — see
[SECURITY.md §15.7](SECURITY.md#157-post-quantum-hybrid-wire-02).

```
Z   = X25519( myAgreementPrivateKey , peerAgreementPublicKey )
K   = HKDF-SHA256( IKM  = Z,
                   salt = UTF8("rendezvous-v1"),
                   info = UTF8(pairId),
                   L    = 32 )
```

* `salt` is the exact ASCII string `rendezvous-v1`, 13 bytes. **Pinned forever.** (`rendezvous` and
  the `rdv` in other constants come from the protocol's earlier name. They are wire values.)
* `info` is the `pairId` string's UTF-8 bytes with **no framing of any kind** — no length prefix, no
  separator, no wrapper. For a real `pairId` this is exactly 64 bytes of lowercase hex ASCII.
* Output is exactly 32 bytes.
* X25519 is commutative here: both sides derive the identical `K` from their own private key and the
  other's public key.
* HKDF is the standard RFC 5869 two-step Extract-then-Expand. Verified equivalence: this is plain
  `HKDF(IKM=Z, salt, info, L)` with no extra framing around `info`.

Binding `pairId` into `info` means the same two agreement keys derive a **different** message key per
relationship context.

### 7.3 The additional authenticated data — exact byte layout

```
AAD = LP32([ UTF8(sender_did), UTF8(recipient_did) ])
    = U32BE(len(sender_did))  ‖ UTF8(sender_did)
    ‖ U32BE(len(recipient_did)) ‖ UTF8(recipient_did)
```

Concretely, for two 56-character DIDs (§3.2), the AAD is 4 + 56 + 4 + 56 = **120 bytes**, beginning
`00 00 00 38 64 69 64 3a 6b 65 79 3a …` (`0x38` = 56, then `did:key:`).

* Lengths are **UTF-8 byte counts**, not character counts.
* **There is no separator byte.** Do not join with `|`, `\0`, or anything else.
* Field order is sender first, recipient second, always.
* **`pairId` is deliberately NOT in the AAD.** It is already cryptographically bound to this exact
  key through the HKDF `info` (§7.2). Adding it again would be redundant, and adding it would change
  the tag and break interoperability.

### 7.4 The AEAD

```
sealedBytes = ChaCha20-Poly1305-Seal( key   = K,
                                      nonce = <12 fresh random bytes>,
                                      plaintext,
                                      aad   = AAD )
sealed      = B64( nonce ‖ ciphertext ‖ tag )
```

* **IETF ChaCha20-Poly1305** (RFC 8439): 96-bit nonce, 128-bit tag.
* The `sealed` field is the **combined** form: `nonce (12) ‖ ciphertext (n) ‖ tag (16)`. Total length
  is `n + 28` bytes. A reader **MUST** split it that way.
* The nonce **MUST** be freshly drawn from a CSPRNG for every seal. It is never derived, never a
  counter, never reused. With random 96-bit nonces under one key, the collision bound is ≈2³²
  messages per pair, which is unreachable in this application.
* **Tag verification MUST be constant-time.** Do not implement this as a raw stream-cipher decrypt
  followed by a separately-computed, short-circuiting byte comparison of the tag — that leaks timing
  information proportional to the first mismatched byte. Use your AEAD library's own authenticated
  decryption entry point, which checks the tag internally, in constant time, before releasing any
  plaintext. The reference uses CryptoKit's `ChaChaPoly.open`, which does exactly this.

### 7.5 Sealing and opening — the required steps

**Seal:**

1. Derive `K` (§7.2) from your agreement private key and the recipient's agreement public key.
2. Build the AAD (§7.3) from **your own** DID and the recipient's DID.
3. Encrypt.
4. Construct the `SealedEnvelope`, validating all four fields.
5. Serialize it canonically (§6) and sign that byte string under purpose **envelope**; the result is
   the `SignedEnvelope`.

**Open** — this order is normative:

1. **Verify the signature first.** Verify the `jws` under purpose **envelope** using the signing
   public key you have on record for this pair's peer — never a key derived from anything inside the
   message.
2. **Check sender binding.** Re-encode the verifying public key as a `did:key` and require it to
   equal the decoded `sender_did`. A `SignedEnvelope` that verifies but whose `sender_did` names
   someone else **MUST** be rejected.
3. Require `sealed.pair_id` to equal the `pairId` you are opening under. Reject before any crypto
   work.
4. **SHOULD** require `sealed.recipient_did` to equal your own DID for this pair; **MUST** for an
   envelope opened under a one-scan `mid`
   ([TRANSPORT.md §13.10](TRANSPORT.md#1310-the-one-scan-bootstrap-mailbox--a-capability-not-a-pairid)),
   because a `mid` binds no DID. (See §7.6.)
5. Derive `K` from your agreement private key and the peer's agreement public key **taken from your
   own verified record for this pair**, never resolved from `sealed.sender_did`.
6. Recompute the AAD from `sealed.sender_did` and `sealed.recipient_did` **as carried in this
   envelope**.
7. Decrypt and verify the tag. Any failure is an authentication failure — do not distinguish causes
   to the peer.

Step 2 is what closes strip-and-re-sign: `sender_did`, `recipient_did` and `pair_id` are *plaintext*
metadata. Without the binding check, anyone who intercepts an envelope can strip the signature,
re-sign the identical `SealedEnvelope` bytes with their own key, and hand it on — a genuinely valid
signature by the wrong party, with `sender_did` still naming the original sender.

Step 5 is an application contract that a library cannot enforce for you. Resolving the peer's
agreement key *from the message's own `sender_did`* defeats step 2 entirely.

### 7.6 The recipient check

Step 4 is a **SHOULD** for a pair's ordinary messages because it is normally redundant there: the
`pairId` is a hash of both DIDs, and the message key is derived from the *recipient's own private
key*, so an envelope addressed elsewhere fails to decrypt. Perform it anyway — a later policy that
reads `recipient_did` would otherwise be reading a field nothing compared. In one-scan pairing the
`pair_id` is `mid`, which names neither party, so the check is the only thing that ties the envelope
to this recipient's DID, and it is a **MUST**.

In the reference, `expectedRecipientDID` is an optional parameter of `Envelope.open` and of
`openMessage`, and a required parameter of `OneScanFirstContactMessage.open`. **Pass it whenever you
know your own DID for the pair.**

### 7.7 What the envelope does not provide

* **No forward secrecy** (§1.2). Static-static X25519, long-term per-pair keys.
* **No replay protection.** An identical `SignedEnvelope` delivered twice verifies twice and decrypts
  twice. **A receiver MUST deduplicate on `(pair_id, header.message_id)` before performing any side
  effect** — see [MESSAGES.md §9.5](MESSAGES.md#95-deduplication-is-mandatory).
* **No ordering.** Nothing in the envelope establishes an order between two messages.
* **No freshness.** `header.sent_at` is a claim by the sender, signed but not verified against
  anything at this layer.

---

## 8. The connect handshake

### 8.1 What it is and what it establishes

Three signed messages, each carried to the other device by a human (a link pasted into a chat, a
scanned code, a shared file — the protocol does not care). This handshake and one-scan pairing
([TRANSPORT.md §13.10](TRANSPORT.md#1310-the-one-scan-bootstrap-mailbox--a-capability-not-a-pairid))
are the only ways a pair comes into existence; there is no cold outreach and no directory.

```
 A (initiator)                                    B (responder)
 ─────────────                                    ─────────────
 mint session_id, pair identity
 leg 1: SignedConnectRequest ─────── human ──────►
 (Ed25519; commits to A's ML-DSA pk)
 row: pending                                     verify PoP, session_id, freshness
                                                  human sees display_name, accepts
                                                  mint pair identity
                                    ◄── relay ──── POST accept carrier (composite-signed:
                                                  B's ML-DSA pk, X-Wing pk) to its mailbox
                                    ◄─── human ─── leg 2: SignedConnectAccept  (Ed25519;
                                                  X25519-keyed key_confirmation,
                                                  carrier capability + hash)
 verify PoP, session_id, freshness,
 request_hash, key_confirmation (rdv-kc-v1)
 GET accept carrier, check hash, verify it
 encapsulate to B's X-Wing pk → PairSecret
 POST ack carrier (composite-signed:  ── relay ──►
 A's ML-DSA pk, X-Wing ct)
 row: pending → ACTIVE
 leg 3: SignedConnectAck ─────────── human ──────►
 (Ed25519; PairSecret-keyed key_confirmation,     verify PoP, session_id, signer, accept_hash,
  carrier capability + hash)                      GET ack carrier, check hash, check ML-DSA pk
                                                  against leg-1 commitment, verify it,
                                                  decapsulate → PairSecret, key_confirmation
                                                  row: awaitingInitiatorAck → ACTIVE
```

Each carrier is posted to the relay **before** the link that names it is shared, so the receiver of a
link can always fetch its carrier (§8.10, [TRANSPORT.md §13.12](TRANSPORT.md#1312-the-connect-pq-carrier-mailbox)).

After leg 2, A is active. After leg 3, B is active. **Neither side may send or accept any other
Dayward message type on a pair until its own side is active.** In particular B **MUST** refuse all
protocol traffic — sending and receiving — from the moment it produces leg 2 until it has verified a
leg 3.

### 8.2 The three message types

**`ConnectRequest`** — signed under purpose **connect request**.

| Key | Type | Validation |
|---|---|---|
| `display_name` | string | non-empty after trimming (the 26-scalar trim set in the note below, **not** a built-in `trim`); no ASCII control character and no `Bidi_Control=Yes` scalar anywhere in the untrimmed value ([SECURITY.md §15.4](SECURITY.md#154-text-you-render-is-attacker-controlled) — this is the field that clause exists for); **≤ 256 UTF-8 bytes** (wire 0.2; not Unicode scalars — see the note below). Any failure: `invalid_display_name` |
| `signing_did` | string | MUST decode as a `did:key` (§3.3) |
| `agreement_public_key` | `B64(32 bytes)` | MUST be 32 bytes and canonical (§3.5) |
| `sent_at` | timestamp | whole-second, floored at construction and decode |
| `session_id` | string | non-empty after trimming (same 26-scalar set); no ASCII control character and no `Bidi_Control=Yes` scalar; ≤ 256 Unicode scalars |
| `initiator_pq_signing_key_commitment` | `B64(32 bytes)` | SHA-256 of the initiator's ML-DSA-65 public key (§3.6); MUST be 32 bytes. Leg 1 carries no post-quantum key and is signed classically (EdDSA, §5.1) |

**`ConnectAccept`** — signed under purpose **connect accept** (classical EdDSA). The first five of the
above (everything but the commitment), **plus**:

| Key | Type | Validation |
|---|---|---|
| `request_hash` | string | exactly 64 characters, each `0-9` or lowercase `a-f` |
| `key_confirmation` | `B64(32 bytes)` | MUST be exactly 32 bytes; X25519-keyed (rdv-kc-v1, §8.5) |
| `pq_carrier_capability` | `B64(16 bytes)` | fresh random per link; names the leg-2 carrier's relay mailbox (§8.10); MUST be 16 bytes (`invalid_pq_carrier_capability`) |
| `pq_carrier_hash` | `B64(32 bytes)` | SHA-256 of the exact leg-2 carrier bytes (§8.10); MUST be 32 bytes (`invalid_pq_carrier_hash`) |

> **`display_name` is capped in UTF-8 BYTES (wire 0.2).** Dayward 0.6 capped it at 256 Unicode scalars,
> which let a name of 4-byte characters reach 1 KB and push the accept link past its 1536-byte ceiling
> ([TRANSPORT.md §14.4](TRANSPORT.md#144-size-caps--checked-before-decoding)). The rule is the same for
> every message that carries a display name (`ConnectRequest`, `ConnectAccept`, and the one-scan
> `initiator_display_name` and `responder_display_name`):
>
> * A **receiver MUST refuse** a value longer than 256 UTF-8 bytes as `invalid_display_name`, before
>   showing it to anyone. The cap is inclusive: exactly 256 bytes is legal (`wire_encoding.json`,
>   `accept_display_name_256_utf8_bytes_multibyte` / `reject_display_name_257_utf8_bytes`).
> * A **sender MUST NOT send** a longer one. It does not refuse a long name a person typed: it truncates
>   it to the longest prefix of whole **extended grapheme clusters** (Unicode UAX #29) that fits in 256
>   bytes, so no emoji sequence, flag or letter-with-marks is cut in half (reference:
>   `ConnectDisplayName.truncated`, applied by `ConnectFlow.makeRequest`/`makeAccept`). The result is a
>   byte prefix of the original. The other `display_name` checks run on the truncated value.

**`ConnectAck`** — signed under purpose **connect ack** (classical EdDSA). A deliberately small, distinct shape — an
ack conveys no new identity, so there is nothing in it for a role-confusion attack to reuse.

| Key | Type | Validation |
|---|---|---|
| `session_id` | string | as above |
| `signing_did` | string | MUST decode as a `did:key`; A's own DID |
| `accept_hash` | string | exactly 64 lowercase hex characters |
| `key_confirmation` | `B64(32 bytes)` | MUST be exactly 32 bytes; PairSecret-keyed (dayward/kc/v2, §8.5) |
| `pq_carrier_capability` | `B64(16 bytes)` | fresh random per link; names the leg-3 carrier's relay mailbox (§8.10) |
| `pq_carrier_hash` | `B64(32 bytes)` | SHA-256 of the exact leg-3 carrier bytes (§8.10) |

The post-quantum keys, the X-Wing ciphertext and the composite signatures are not in these messages:
they ride the carriers of §8.10.

> **On every field in this specification validated as "non-empty after trimming whitespace"**
> (`display_name`, `session_id` here; `title` in
> [MESSAGES.md §10.2](MESSAGES.md#102-proposal-and-counterproposal)): **the trim is a validation-only
> step.** The length cap (UTF-8 bytes for `display_name`, Unicode scalars for `session_id` and
> `title`) is measured on, and the wire carries, the **original, untrimmed** string — leading or trailing whitespace that survives validation is preserved on the
> wire and is part of the signed bytes. **Do not normalize the value by re-encoding the trimmed
> form** — a sender and a receiver that disagree about this produce different signed bytes for the
> identical logical input, and every downstream signature check fails.

> **The trim set is this exact list of 26 Unicode scalars, and no others** — the same set
> [MESSAGES.md §9.8](MESSAGES.md#the-trim-set-enumerated-because-naming-it-was-not-enough) enumerates
> for `ask.text`/`tell.text`, reproduced here in full rather than cross-referenced, because this is
> the clause a port implements `display_name`, `session_id` and `title` from:
>
> ```
> U+0009  CHARACTER TABULATION       U+2004  THREE-PER-EM SPACE
> U+000A  LINE FEED                  U+2005  FOUR-PER-EM SPACE
> U+000B  LINE TABULATION            U+2006  SIX-PER-EM SPACE
> U+000C  FORM FEED                  U+2007  FIGURE SPACE
> U+000D  CARRIAGE RETURN            U+2008  PUNCTUATION SPACE
> U+0020  SPACE                      U+2009  THIN SPACE
> U+0085  NEXT LINE (NEL)            U+200A  HAIR SPACE
> U+00A0  NO-BREAK SPACE             U+200B  ZERO WIDTH SPACE
> U+1680  OGHAM SPACE MARK           U+2028  LINE SEPARATOR
> U+2000  EN QUAD                    U+2029  PARAGRAPH SEPARATOR
> U+2001  EM QUAD                    U+202F  NARROW NO-BREAK SPACE
> U+2002  EN SPACE                   U+205F  MEDIUM MATHEMATICAL SPACE
> U+2003  EM SPACE                   U+3000  IDEOGRAPHIC SPACE
> ```
>
> **This is NOT Unicode's `White_Space=Yes` property.** `U+200B` ZERO WIDTH SPACE was **removed** from
> `White_Space` in Unicode 4.0.1, and the reference's `CharacterSet.whitespacesAndNewlines` trims it
> anyway. The set above is `White_Space=Yes` **plus `U+200B`** — 26 scalars, not 25 — which is why the
> list is spelled out instead of named.
>
> **It is also not any language's built-in `trim`.** Go's `strings.TrimSpace`/`unicode.IsSpace` omits
> `U+200B` (25 scalars). Python's `str.strip()` omits `U+200B` and additionally strips
> `U+001C`–`U+001F` (which changes no verdict here — those four are ASCII control characters and are
> refused by the control-character check either way — but is still not this set). JavaScript's
> `String.prototype.trim()` omits `U+200B` **and** `U+0085`, and
> strips `U+FEFF`, which is **not** in the set. `U+FEFF`, `U+180E`, `U+200C`, `U+200D`, `U+2060`,
> `U+2800` and `U+3164` are all **content**, not emptiness, and a value made only of one of them is
> valid. See MESSAGES.md §9.8 for the per-language correction table.
>
> **A note on vectors.** `wire_encoding.json` pins the trim set in detail on `ask.text`/`tell.text`,
> and pins the `U+200B` case on `display_name`, `session_id` and `title`. The separate `Bidi_Control`
> rule ([SECURITY.md §15.4](SECURITY.md#154-text-you-render-is-attacker-controlled)) is pinned on
> `display_name`, `session_id`, `title`, `pair_id` and thread text alike.

> **`key_confirmation` is REQUIRED on legs 2 and 3 and MUST NOT be treated as optional.** An
> implementation **MUST** fail decoding when the key is absent, before any signature or transcript
> check runs. An optional-with-fallback field is a downgrade oracle: an attacker simply omits it.
> It also **MUST** live inside the signed payload — as a sibling of `jws` an attacker strips it and
> the signature still verifies.

**`ConnectAck` carries no `sent_at`** and therefore has no freshness check, structurally. See §8.7.

### 8.3 Proof of possession, and its unavoidable decode-before-verify

Each leg is wrapped: `{"jws": "<compact JWS>"}` (on a connect link the compact JWS itself is the
fragment, [TRANSPORT.md §14.2](TRANSPORT.md#142-common-shape)). The signing key is the one the message *itself*
advertises, so verification is:

1. **Check the protected header** equals the expected purpose's bytes (§5.3). No key, no signature,
   no payload decode.
2. Decode the payload segment (base64url, then canonical JSON) into the expected type. **This is
   unauthenticated.** Its only purpose is to learn `signing_did`.
3. Decode `signing_did` into a public key, running every check in §3.3.
4. **Verify the whole compact JWS** — header, payload, signature — against that key and that purpose.
   This is the actual cryptographic check.
5. Only if step 4 succeeds, return the value from step 2. If it fails, the peeked value **MUST** be
   discarded and never observed by anything else.

A signer **MUST** refuse to sign a `ConnectRequest`/`Accept`/`Ack` whose `signing_did` does not equal
its own signing key's `did:key`. This makes it impossible for a message to exist claiming a DID it
was not signed by.

**What PoP proves:** whoever produced this message controls the private key for the DID it
advertises, and the signature covers the whole payload including the agreement key bytes — so an
attacker cannot mix and match a DID from one party with an agreement key from another *in a message
they relay*.

**What PoP does not prove:** that the DID belongs to the human you meant (§1.3), and — critically —
that the sender holds the private half of the **X25519** key inside the message. That second gap is
what §8.5 exists to close.

### 8.4 Transcript binding

The signed payload alone is not enough. Three values tie the legs together:

**`session_id`** — minted by A, carried inside the signed payload of all three legs, and *also* in
the unsigned link path (see [TRANSPORT.md §14.3](TRANSPORT.md#143-connect-links)).

> **A receiver MUST compare the signed `session_id` against the unsigned path segment it arrived
> under and MUST reject any mismatch, before trusting either.**

Without this, an accept genuinely produced for one session can be replayed under another session's
path: same purpose, same shape, different path, and the wrong pending identity gets activated.

Connect links additionally require `session_id` to be a UUID string in the link path. That is a
link-layer convention; the protocol layer only requires the shape in §8.2. See
[TRANSPORT.md §14.3](TRANSPORT.md#143-connect-links) for the exact grammar.

**`request_hash`** — carried in leg 2:

```
request_hash = HEX( SHA256( UTF8( <the leg-1 compact JWS string, exactly as received> ) ) )
```

**`accept_hash`** — carried in leg 3, computed the same way over the leg-2 compact JWS string.

> **Both hashes MUST be computed over the exact transmitted bytes of the compact JWS string, never
> over a re-serialization of the decoded message.** See §6.3.

The initiator **MUST** persist the `request_hash` of the request it actually sent, alongside its
pending state, and **MUST** compare an incoming accept's `request_hash` against that stored value —
not against a value recomputed from the accept, and not merely against "some request". The responder
does the mirror for `accept_hash`.

### 8.5 Key confirmation — `rdv-kc-v1`

#### 8.5.1 The attack this closes

A signature can be made over *any* bytes the signer chooses, including bytes describing somebody
else's public key. Nothing in §8.3 requires a party to demonstrate that it holds the X25519 private
half of the agreement key it advertised.

So: Mallory sends B a leg 1 advertising `{signing_did: DID_M, agreement_public_key: X_Alice}`, signed
with Mallory's own real Ed25519 key. PoP verifies — that is the premise. B records the peer as
`(DID_M, X_Alice)` and, without key confirmation, could go active on that binding. B then seals
messages to a key **only Alice can open**, while believing it is talking to Mallory. That is an
unknown key share.

**"Sign more fields" is not the fix.** The misbinding attack survives even when each peer includes
its own identity under the signature — which these legs already do. The fix must be a statement about
*a computation the attacker cannot perform*: Mallory holds neither Alice's X25519 private key (she
copied only public bytes) nor B's, and deriving the confirmation key from `X_Alice` and `X_B` alone is
CDH on Curve25519.

#### 8.5.2 The confirmation key

**Wire 0.2: leg 3 (`ConnectAck`) and the one-scan claim leg key from the `PairSecret`** (§8.9), so a
valid tag also proves the sender derived the same KEM secret. **Leg 2 (`ConnectAccept`) is
X25519-keyed (the `rdv-kc-v1` derivation below)**: the responder sends it before the initiator has
encapsulated, so no PairSecret exists yet. Consequence: in the link flow only the responder receives a
PairSecret-keyed tag; the initiator goes active on an X25519-keyed tag, a composite signature and
its own encapsulation ([SECURITY.md §15.7](SECURITY.md)).

```
K_conf = HKDF-SHA256( IKM  = PairSecret,
                      salt = UTF8("dayward-v2"),
                      info = LP32([ UTF8("dayward/kc/v2"), UTF8(session_id) ]),
                      L    = 32 )
```

The transcript (§8.5.3) and the tag (`HMAC-SHA256(K_conf, transcript)`) are unchanged.
`key_confirmation.json` pins this derivation from a given pair secret. The X25519 derivation below is
used for leg 2 and for the one-scan bootstrap legs that run before a pair secret exists (deposit,
check code, decline, lock receipt — TRANSPORT.md §13.10); a leg is keyed one way or the other, never
both, and
the reference refuses the wrong key source (`leg_requires_pair_secret`,
`leg_requires_agreement_keys`).

```
Z      = X25519( myAgreementPrivateKey , peerAdvertisedAgreementPublicKey )
K_conf = HKDF-SHA256( IKM  = Z,
                      salt = UTF8("rendezvous-connect-confirm-v1"),
                      info = LP32([ UTF8("rdv-kc-v1"), UTF8(session_id) ]),
                      L    = 32 )
```

* `salt` is the exact ASCII string `rendezvous-connect-confirm-v1`, 29 bytes. **Pinned forever.**
  It is deliberately different from the envelope's `rendezvous-v1` (§7.2). HKDF-Extract is
  `HMAC(salt, IKM)`, so two different salts give two independent pseudorandom keys from the same `Z`
  — that alone is sufficient key separation, and the differing `info` shapes make it
  over-determined. `K_conf` is never the message key; a test pins the non-equality.
* `info` is **length-prefixed with no separator.** `session_id` is permitted to contain `|`, so a
  `"rdv-kc-v1|<session_id>"` join would be genuinely ambiguous, not merely ambiguous on principle.
  Concretely `info` begins `00 00 00 09 72 64 76 2d 6b 63 2d 76 31 …` (`0x09` = 9, then `rdv-kc-v1`).
* Binding `session_id` into `info` means a confirmation key **cannot outlive its handshake**, which
  matters precisely because `Z` itself is long-lived.

> **An implementation MUST fail closed if the ECDH fails, and MUST additionally reject an all-zero
> shared secret.** These are two separate conditions and both **MUST** map to the same failure to the
> caller. On Apple platforms the ECDH throws for every low-order input so the all-zero branch is
> unreachable — but that behaviour is undocumented and other backends (notably BoringSSL-based ones)
> do **not** reject the contributory case. **This is a testing trap: a test that feeds a low-order
> point may pass via your library's throw and never exercise your zero check at all.** Test the zero
> check directly.

> **Tag comparison MUST be constant-time.** When checking a received `key_confirmation` against the
> tag you compute, use your library's constant-time MAC-verification entry point (an
> `hmac.isValid(...)` / `compare_digest`-style API) — never a short-circuiting `==` on the raw bytes,
> which leaks timing information proportional to the position of the first mismatched byte. The
> reference uses CryptoKit's `HMAC<SHA256>.isValidAuthenticationCode(_:authenticating:)`, which is
> constant-time by construction, and never compares tag bytes with `==`.

#### 8.5.3 The transcript

```
transcript = LP32([ UTF8(label),
                    UTF8(session_id),
                    UTF8(binding_hash),
                    UTF8(initiator_did),
                    initiator_agreement_public_key,      # raw 32 bytes
                    UTF8(responder_did),
                    responder_agreement_public_key ])    # raw 32 bytes
```

| Leg | `label` | `binding_hash` | `K_conf` keyed from (§8.5.2) | Tag carried in | Proves |
|---|---|---|---|---|---|
| 2 | `rdv-kc-accept-v1` (16 bytes) | the accept's `request_hash` | **X25519** `Z` (`rdv-kc-v1`): B has no `PairSecret` yet | `ConnectAccept.key_confirmation` | B holds the private half of B's advertised X25519 key |
| 3 | `rdv-kc-ack-v1` (13 bytes) | the ack's `accept_hash` | the **`PairSecret`** (`dayward/kc/v2`) | `ConnectAck.key_confirmation` | A derived the same `PairSecret`: A holds the private half of A's X25519 key AND encapsulated to B's X-Wing key with the exact carriers both sides used |

The one-scan **claim** leg (`.oneScanClaim`, in `OneScanConfirm`) is also `PairSecret`-keyed; the other
four one-scan legs are X25519-keyed. A verifier keyed the wrong way refuses with
`leg_requires_pair_secret` / `leg_requires_agreement_keys` (§8.5.2). `key_confirmation.json` publishes
`hkdf_salt_utf8`, `hkdf_info_b64` and `confirmation_key_b64` for both connect legs.

**This same construction is reused, unchanged, by five more legs for the one-scan bootstrap flow**
([TRANSPORT.md §13.10](TRANSPORT.md#1310-the-one-scan-bootstrap-mailbox--a-capability-not-a-pairid)) —
`.oneScanDeposit`, `.oneScanClaim`, `.checkCode`, `.oneScanDecline`, `.oneScanReceipt` — with
`K_conf` derived exactly as in §8.5.2 from the invite's `session_id`. They are pinned in the same
table format, byte lengths included, in
[SECURITY.md §15.4a](SECURITY.md#154a-the-one-scan-checkcode--specter--msc4388).

```
tag = HMAC-SHA256( K_conf , transcript )      # exactly 32 bytes
```

**Leg 3 binds `accept_hash` only, not `request_hash`, and that is sufficient**: `accept_hash` is a
digest of the leg-2 JWS, whose payload contains `request_hash` *and* the leg-2 tag, so it
transitively covers the entire prior transcript. This is exactly the running-transcript structure of
TLS `Finished`. A responder therefore never needs to store `request_hash` to verify leg 3.

**Leg 1 carries no tag, and that is safe.** At leg 1 the initiator does not know the responder at
all, so there is no shared secret to prove. A tag on leg 1 would require a fourth flight. The gap is
harmless because **confirmation always precedes use**: B refuses all traffic until a verified leg 3
arrives, and A stays pending until a verified leg 2 arrives. Neither side becomes usable before the
tag covering it verifies.

**Reflection between legs is closed three times over** — the labels differ in content *and* in length
(16 vs 13, so the `U32BE` prefixes diverge at byte 3), and `binding_hash` digests a different message.
A leg-2 tag presented as a leg-3 tag fails on three independent grounds.

#### 8.5.4 THE ROLE-SLOT RULE — read this twice

> **Transcript slots 4–7 are keyed by ROLE — initiator and responder — NEVER by sender and receiver.
> `initiator_*` is the party that sent leg 1 and `responder_*` is the party that sent leg 2,
> regardless of which device is building the transcript.**
>
> **Furthermore: a device filling its OWN role's slots MUST use its own local identity, and a device
> filling its PEER's role's slots MUST use what it PERSISTED for that peer — never a value echoed
> out of the message currently in hand.**

This is not a naming preference. It is the entire mechanism.

Keying by role is what makes the two sides' transcripts identical for a given leg, so the MAC can be
checked at all. Sourcing every slot from local state is what makes the oracle attack impossible: **no
honest device anywhere can be induced to emit a tag that places someone else's key beside a DID that
is not its owner's.**

**What breaks if you get it wrong, and why your tests will not catch it.** Fill the slots by "who
sent this message" instead of "who initiated", and direction 2 of the attack — the responder
substituting — stays wide open. That direction turns on **exactly one field: slot 6,
`responder_did`.** Bob's transcript carries `DID_B`; a relaying Mallory needs A's transcript to carry
`DID_M`. If slot 6 is filled from the message rather than from the persisted record, the two
transcripts agree and A accepts. **Your own tests will still pass**, because in a two-party honest
test "sender" and "role" coincide for every message. The regression test that catches this is one
that computes a tag over a peer's DID in place of the device's own role slot and asserts it fails —
write it.

Concretely, the four call sites:

| Where | Slot 4/5 (initiator) | Slot 6/7 (responder) | ECDH peer key |
|---|---|---|---|
| **Leg 2, produce** (B) | the peer identity B **persisted** from leg 1 | B's **own** identity | the persisted leg-1 key |
| **Leg 2, verify** (A) | A's **own** persisted identity + local private key | the DID and key carried by the accept | the accept's key |
| **Leg 3, produce** (A) | A's **own** identity | the DID and key from the accept A just verified | the accept's key |
| **Leg 3, verify** (B) | the peer identity **on B's row** | B's **own** identity | the peer key **on B's row**, never anything echoed from the ack |

The `binding_hash` on a verify path **MUST** come from the stored row, not from the message —
they are equal by the time the check runs (the hash gate ran first), but the discipline must be
explicit, because the day the gates are reordered the message-sourced version becomes exploitable.

#### 8.5.5 Golden transcript vectors

Leg 2, 296 bytes, with `session_id = "session-kc-1"`, `binding_hash` = 64 `'9'` characters, and two
fixed identities:

```
000000107264762d6b632d6163636570742d76310000000c73657373696f6e2d6b632d31
000000403939393939393939393939393939393939393939393939393939393939393939
393939393939393939393939393939393939393939393939393939393939393900000038
6469643a6b65793a7a364d6b7339333161656d584c6d5444477261736241705838617261
756350577852687a503869714c37584868586543000000203c5c6ce2dd99e10d2c3de05d
773aa15e3e6d971ed4e41389c93b4bbdda177212000000386469643a6b65793a7a364d6b
6a45766f656d6f62563263626e346336686136317153636b514d6a6566514b756f52426e
4e4352616b6a705200000020db48257e1237976a74ad8cfedca00213408fe89ac6251f1b
930245f242b5c31a
```

Leg 3, 293 bytes, same identities, `binding_hash` = 64 `'7'` characters:

```
0000000d7264762d6b632d61636b2d76310000000c73657373696f6e2d6b632d31000000
403737373737373737373737373737373737373737373737373737373737373737373737
373737373737373737373737373737373737373737373737373737373700000038646964
3a6b65793a7a364d6b7339333161656d584c6d5444477261736241705838617261756350
577852687a503869714c37584868586543000000203c5c6ce2dd99e10d2c3de05d773aa1
5e3e6d971ed4e41389c93b4bbdda177212000000386469643a6b65793a7a364d6b6a4576
6f656d6f62563263626e346336686136317153636b514d6a6566514b756f52426e4e4352
616b6a705200000020db48257e1237976a74ad8cfedca00213408fe89ac6251f1b930245
f242b5c31a
```

Structural checks a reader can run by eye: the encoding **begins with a length prefix**, not with
label bytes; the two legs' first four bytes differ (`00000010` vs `0000000d`); and the byte `0x7c`
(`|`) appears nowhere.

### 8.6 The required order of checks, per leg

Order matters for two reasons: cheap gates before expensive crypto, and — more importantly — the
*right* diagnosis for the common benign failure.

**Leg 1, received by B**

1. Parse the link; **MUST** reject a scheme other than `https`, a wrong host, a wrong path prefix.
2. Enforce the link and payload size caps **before** any decode
   ([TRANSPORT.md §14.4](TRANSPORT.md#144-size-caps--checked-before-decoding): `link_too_long`,
   `payload_too_large`).
3. Verify PoP (§8.3).
4. Require the signed `session_id` to equal the unsigned path segment.
5. Check freshness (§8.7).
6. Show `display_name` to a human and obtain an affirmative action. **Nothing may be persisted as a
   relationship before this.**
7. Create the responder pair identity; record the peer as `(signing_did, agreement_public_key)`;
   record `session_id`; state = **awaiting-initiator-ack**.
8. Build the leg-2 carrier, **POST it to its mailbox**, then produce leg 2 (§8.5.3, produce row) and
   only then share the link (§8.10.2).

**Leg 2, received by A**

1–5 as above (with purpose **connect accept**).
6. Look up the pending row by `session_id`; unknown ⇒ reject. The signed `session_id` of the accept
   MUST equal the request's: `session_mismatch`.
7. Reject if the accept's `signing_did` equals A's own DID for this session (self-connect):
   `peer_mismatch`.
8. **Compare `request_hash` against the stored value** (`request_hash_mismatch`). *This cheap gate MUST run before the ECDH.*
   It keeps the common benign error ("the wrong link got pasted") reporting as a hash mismatch rather
   than as the alarming key-confirmation failure, and it means the ECDH never runs on
   attacker-chosen input a cheaper check already rejects.
9. **Verify `key_confirmation`** with the transcript built per §8.5.4 (X25519-keyed). A missing stored
   hash or a missing stored peer key is a **mismatch, never a skip**. Failure: `tag_mismatch`.
10. **Fetch and verify the leg-2 carrier** (§8.10.3): GET the mailbox named by
    `pq_carrier_capability`, select the body whose SHA-256 is `pq_carrier_hash`, verify it against the
    accept. Then encapsulate to its `kem_public_key` and derive the `PairSecret` (§8.9, connect
    transcript).
11. Build the leg-3 carrier and **POST it before anything irreversible** (§8.8), then derive `pairId`
    (§4), install keys, transition pending → **active**.
12. Produce leg 3.

**Leg 3, received by B**

1–4 as leg 1 (with purpose **connect ack**; there is no freshness check — §8.7).
5. Look up the row by `session_id`; unknown ⇒ reject.
6. Require the ack's `signing_did` to equal **the specific peer DID B recorded for this row** — not
   merely "some valid DID" (`peer_mismatch`), and its `session_id` to equal the row's
   (`session_mismatch`).
7. Reject a self-ack — a request whose `signing_did` is B's own (`peer_mismatch`).
8. **Compare `accept_hash` against the stored value** — cheap gate before ECDH
   (`accept_hash_mismatch`).
9. **Fetch and verify the leg-3 carrier** (§8.10.3), including its ML-DSA-65 key against leg 1's
   `initiator_pq_signing_key_commitment`; decapsulate its `kem_ciphertext` and derive the `PairSecret`
   (§8.9, connect transcript).
10. **Verify `key_confirmation`** per §8.5.4 (PairSecret-keyed). A `null` stored peer agreement key
    is a mismatch, never a skip. Failure: `tag_mismatch`.
11. Transition awaiting-initiator-ack → **active**.

Steps 1–4 of each leg are the link parser's ([TRANSPORT.md §14.3](TRANSPORT.md#143-connect-links)) and
report its reasons. Every reason above and below is listed once in §8.11.

> **Nothing may be written before the key-confirmation check passes.** Every gate above it is a pure
> read. This is what makes a key-confirmation failure recoverable: the row stays in its prior state
> and the human can abandon and retry.

Replay is closed on every leg by making the state transition itself the guard: leg 2's activation
requires the row to be *pending* and renames its primary key on success; leg 3's update is
conditioned on the row being *awaiting-initiator-ack*. A second delivery of either finds the wrong
state and is refused.

### 8.7 Freshness

| Leg | `sent_at` present | Max age | Future tolerance |
|---|---|---|---|
| 1 | yes | 72 hours | 5 minutes |
| 2 | yes | 72 hours | 5 minutes |
| 3 | **no field exists** | — | — |

```
age  = now - sent_at ;  reject if age  > maxAge
skew = sent_at - now ;  reject if skew > futureTolerance
```

Exactly at either boundary is **not** a failure.

The two bounds are deliberately asymmetric, not one symmetric window. A `sent_at` long in the past
has a mundane explanation (a human took a while to open a forwarded link), so `maxAge` is generous. A
`sent_at` in the future has no mundane explanation beyond clock drift, so the tolerance is tight —
but not zero, because *the receiver's own clock is not trustworthy either* and a slow local clock
makes an honest message look future-dated.

The 72 h / 5 min numbers are **application policy, not protocol constants**. A conformant peer must
tolerate any values another implementation picks; what is normative is that the check exists on legs
1 and 2 and uses a caller-supplied "now".

**Leg 3 has no freshness and structurally cannot** — `ConnectAck` has six fields (`session_id`,
`signing_did`, `accept_hash`, `key_confirmation`, `pq_carrier_capability`, `pq_carrier_hash`) and none
of them is a timestamp; adding one is a wire change, not a code change. The argument that the
request/accept pair bounds the exchange's timing is true of *production* time and false of *delivery*
time: the ack link is a static string a human forwards whenever. Combined with awaiting-ack rows
never being swept, an ack minted months ago still flips a responder to active. Replay is nonetheless
dead (the state-conditioned update, §8.6) and no third party can mint an ack.

**Link expiry against carrier retention.** A leg-2 or leg-3 link is useless without its carrier, and
the relay keeps a stored message for **30 days** (`MESSAGE_TTL_SECONDS`, TRANSPORT.md §13.12). Legs 1
and 2 expire after 72 hours, well inside that window, so a leg-2 link that is still fresh always
finds its carrier unless the relay lost it. Leg 3 has no timestamp, but its carrier is gone 30 days
after it was posted: an ack link older than that fails as `carrier_missing`. That is the de facto
upper bound on leg 3's delivery time — a side effect of retention, not a freshness check, and a
client should say "ask for a new link" rather than "expired".

> **Practical warning for implementers and for support:** a device clock more than 5 minutes off
> makes every connect link report as *expired*, forever, no matter how many times it is re-minted.
> Surface the two directions distinguishably in your diagnostics even if your UI collapses them.

### 8.8 Failure states you must plan for

Neither of these is a protocol defect you can fix by reading harder; a client has to plan for both.

* **A lost leg 3 strands the two devices permanently.** An initiator that performs its pending →
  active transition *before* building the ack link, and holds that link only in transient UI state,
  loses the ack if the human dismisses the screen: a second attempt reports "unknown session", the
  initiator is active and will happily send, and the responder is stuck awaiting-ack forever, refused
  by its own directory. **Mint or persist the ack link before the irreversible transition** — and
  post the ack carrier before it too, so the link is never shared without its carrier.
* **A link whose carrier never reached the relay is dead on arrival.** The receiver reports
  `carrier_missing`. A sender whose POST failed MUST NOT share the link; it retries the POST with the
  same bytes (the relay deduplicates by `messageId` = the carrier hash, so the retry is idempotent).
* **Leaving the active state is a local act.** A pair that nobody removes keeps rendering as active
  and stays selectable as a send target. **Implement local removal.** The peer can be told with an
  optional `unpair_notice` ([MESSAGES.md §9.7](MESSAGES.md#97-unpairnotice--the-pair-lifecycle-body));
  delivery is best effort, and the notice is not key revocation. The protocol has no revoke and no
  mute ([MESSAGES.md §12](MESSAGES.md#12-consent-and-delegation-l4--defined-not-deliverable)).

### 8.9 The pair secret (X25519 + X-Wing, wire 0.2)

Every active pair holds ONE 32-byte **`PairSecret`**, derived once during pairing and stored by the
application with the pair row (it is a long-term secret: keep it in the platform keychain). The
envelope key (§7.2), the confirmation key (§8.5.2) and the mailbox address
([TRANSPORT.md §13.11](TRANSPORT.md#1311-the-long-term-mailbox-address--derived-from-the-shared-secret-not-from-the-pairid)) all derive from it.

```
parties     = (initiatorDID, initiatorAgreementKey, initiatorMLDSAKey,
               responderDID, responderAgreementKey, responderMLDSAKey, responderKEMPublicKey)
commitment  = SHA256(initiatorMLDSAKey)                         — §3.6
(ct, ss)    = XWing.Encapsulate(responderKEMPublicKey)          — by the INITIATOR
ss          = XWing.Decapsulate(responderKEMPrivateKey, ct)     — by the RESPONDER
Z           = X25519( myAgreementPrivateKey , peerAgreementPublicKey )
transcript  = LP32([ UTF8("dayward/pair-secret-transcript/v2"),
                     UTF8(initiatorDID), initiatorAgreementKey, initiatorMLDSAKey, commitment,
                     UTF8(responderDID), responderAgreementKey, responderMLDSAKey,
                     responderKEMPublicKey, ct ])
connect     = LP32([ UTF8("dayward/pair-secret-transcript/connect/v2"),
                     … the same nine fields after the label …,
                     acceptCarrierCapability, acceptCarrierHash,
                     ackCarrierCapability, ackCarrierHash ])          — three-leg connect only
PairSecret  = HKDF-SHA256( IKM  = Z ‖ ss,
                           salt = UTF8("dayward-v2"),
                           info = LP32([ UTF8("dayward/pair-secret/v2"), UTF8(pairId), SHA256(transcript) ]),
                           L    = 32 )
```

| Flow | Advertises the X-Wing key (responder) | Encapsulates, sends `ct` (initiator) | Decapsulates (responder) |
|---|---|---|---|
| three-leg connect (§8.2) | B, in the leg-2 carrier `ConnectAcceptCarrier.kem_public_key` | A, in the leg-3 carrier `ConnectAckCarrier.kem_ciphertext` | B, on leg 3 |
| one-scan (TRANSPORT.md §13.10) | scanner, in `OneScanDeposit.responder_kem_public_key` | shower, in `OneScanConfirm.kem_ciphertext` | scanner, on the confirm |

* `Z` is the static-static X25519 secret (§7.2): it is all-zero-checked exactly as §8.5.2 says.
* Both IKM halves are 32 bytes; `Z` comes first. HKDF over the concatenation is a dual-PRF combiner:
  the output is pseudorandom if EITHER half is.
* The transcript binds both identities in role order, both ML-DSA keys, the initiator's key
  commitment, the KEM public key and the ciphertext, so a substituted key or ciphertext yields a different `PairSecret` — and therefore a
  `key_confirmation` tag (§8.5.2) the other side refuses. ML-KEM decapsulation never fails outright
  for a well-formed but wrong ciphertext (implicit rejection); the tag is what catches it.
* **The three-leg connect uses the `connect` transcript**: its own label and four more fields, the
  `pq_carrier_capability` and `pq_carrier_hash` of legs 2 and 3 (§8.10). A connect transcript can
  never equal a one-scan one, and the `PairSecret` — and with it the leg-3 `key_confirmation` — exists
  only for the exact carriers both sides used. The one-scan flow keeps the ten-field transcript.
* A `ct` or key of the wrong length is refused before any KEM work (`invalid_kem_ciphertext`,
  `invalid_kem_public_key`, §3.6), and an X-Wing public key failing the FIPS 203 modulus check is
  refused before encapsulation (`invalid_kem_public_key`).
* **A low-order X25519 ciphertext part is refused (`decapsulation_failed`).** The last 32 bytes of the
  X-Wing ciphertext (`ct_X`) are an X25519 public value. If it is one of the seven low-order
  u-coordinates — `0`, `1`, the two points of order 8
  (`e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800`,
  `5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157`), `p−1`, `p` and `p+1`, compared
  with the top bit of byte 31 cleared, as X25519 clears it — the classical half of X-Wing contributes
  32 zero bytes for every private key. Some X-Wing libraries raise, others return a secret built on
  those zeros. The decapsulating side **MUST** check `ct_X` against that list explicitly (before
  decapsulating, or by refusing an all-zero X25519 output) and refuse with `decapsulation_failed`,
  whatever its library does (`pq_keys.json`, `reject_xwing_decapsulate_x25519_part_*`). A library error
  during decapsulation is also `decapsulation_failed`.
* **`pairId` is not validated before the derivation.** Each side computes it itself from the two DIDs
  (§4.1) — it is never read from the wire here — so there is nothing to validate; the reference passes
  its own `PairID.derive` output straight into `info`. (Where a `pairId` IS an input, as in the mailbox
  address of [TRANSPORT.md §13.11](TRANSPORT.md#1311-the-long-term-mailbox-address--derived-from-the-shared-secret-not-from-the-pairid),
  it is validated there: `invalid_pair_id`.)
* **A stored `PairSecret` of 32 zero bytes is refused** (`degenerate_pair_secret`) when it is loaded,
  before any key derives from it: a real derivation yields it with probability 2⁻²⁵⁶, so it is always a
  blank or corrupted value. A stored value of another length is `invalid_pair_secret_length`
  (`key_confirmation.json`).
* The `PairSecret` is never on the wire and has no JSON form. `pair_secret.json` publishes `Z`, `ss`,
  every transcript field, the transcript, its SHA-256 and the `PairSecret` in hex.

Known answers (computed independently, pinned in `PostQuantumTests`): with `Z` = the RFC 7748 §6.1
shared secret, `ss` = bytes `0x20…0x3f`, `pairId` = `"0123456789abcdef"`×4 and
`transcript` = `UTF8("dayward-test-transcript")`, `PairSecret` =
`fd86a87dfdd41ea56e23380d9d6e65520a9902b77e38cb51a49067cb0864cfee`.

### 8.10 The PQ carriers (connect legs 2 and 3, wire 0.2)

A connect link is pasted into a chat or shown as a QR, so it must stay small (≤ 1.5 KB; everyday
names ≤ 1 KB). A 1952-byte ML-DSA-65 key, a 1216-byte X-Wing key or a 1120-byte ciphertext, plus a
3373-byte composite signature, do not fit. Legs 2 and 3 therefore each come with a **PQ carrier**: a
composite-signed message posted to the relay before the link is shared, and named and pinned by the
link.

#### 8.10.1 The two carrier messages

**`ConnectAcceptCarrier`** — signed by the responder under purpose **connect accept carrier**
(composite, §5.2).

| Key | Type | Validation |
|---|---|---|
| `session_id` | string | as §8.2; MUST equal the accept link's |
| `signing_did` | string | the responder's DID; MUST equal the accept link's (`carrier_signer_mismatch`) |
| `request_hash` | string | 64 lowercase hex; MUST equal the accept link's |
| `pq_carrier_capability` | `B64(16 bytes)` | MUST equal the accept link's |
| `pq_signing_public_key` | `B64(1952 bytes)` | the responder's ML-DSA-65 key; the composite signature verifies under it and the DID's Ed25519 key |
| `kem_public_key` | `B64(1216 bytes)` | the responder's X-Wing key; the initiator encapsulates to it |

**`ConnectAckCarrier`** — signed by the initiator under purpose **connect ack carrier** (composite).

| Key | Type | Validation |
|---|---|---|
| `session_id` | string | MUST equal the ack link's |
| `signing_did` | string | the initiator's DID; MUST equal the ack link's |
| `accept_hash` | string | 64 lowercase hex; MUST equal the ack link's |
| `pq_carrier_capability` | `B64(16 bytes)` | MUST equal the ack link's |
| `pq_signing_public_key` | `B64(1952 bytes)` | the initiator's ML-DSA-65 key; its SHA-256 MUST equal leg 1's `initiator_pq_signing_key_commitment`, checked BEFORE the signature (`pq_signing_key_commitment_mismatch`) |
| `kem_ciphertext` | `B64(1120 bytes)` | the X-Wing ciphertext to the leg-2 carrier's `kem_public_key` |

The carrier's bytes are the **UTF-8 bytes of its compact JWS**. `pq_carrier_hash` in the link is
`SHA256(carrier bytes)`.

**Why the carrier does not sign its link's hash.** The link carries the carrier's hash, so the carrier
cannot also carry the link's hash — that is a cycle. The two are bound the other way round: the link
pins the carrier by SHA-256 (any change to the carrier is a different hash), the carrier signs the
link's fresh `pq_carrier_capability`, `session_id`, signer DID and the previous leg's hash, and the
connect transcript (§8.9) binds both capabilities and both hashes into the `PairSecret`. A carrier
cannot be moved to another link (different capability), another session, or another signer.

#### 8.10.2 Sending

1. Draw a fresh 16-byte `pq_carrier_capability` from a CSPRNG.
2. Build and composite-sign the carrier; compute `pq_carrier_hash`.
3. Build and Ed25519-sign the link leg carrying both values.
4. **POST the carrier** to the mailbox `lowercase-hex(SHA-256("rdv-pq-carrier-v1" ‖ capability))`
   with `messageId` = `lowercase-hex(pq_carrier_hash)` and `body` = the compact JWS string
   ([TRANSPORT.md §13.12](TRANSPORT.md#1312-the-connect-pq-carrier-mailbox)).
5. Only after the POST succeeded, share the link.

#### 8.10.3 Receiving — the order of checks

1. GET the mailbox named by the link's `pq_carrier_capability`. An empty mailbox is
   **`carrier_missing`** (never posted, or older than the relay's 30-day retention).
2. Anyone holding the link can append to that mailbox, so **select** the body whose SHA-256 equals
   `pq_carrier_hash`; skip, unhashed, every body over **16384 bytes**. None hashed:
   **`carrier_too_large`**; none matches: **`carrier_hash_mismatch`**. Nothing in a body is decoded
   before its hash matches.
3. Check the compact-JWS shape and the pinned carrier header (§5.3); decode the payload. A carrier's
   JWS errors **pass through unchanged** — `wrong_part_count`, `unexpected_padding`, `malformed_base64`,
   `invalid_header`, `legacy_protocol` (a 0.6 header) as in `jws.json` — and a payload that is not the
   carrier type, or a field that fails its own check, is `malformed_payload` or that field's reason
   (§3.6). (A connect LINK reports its JWS failures differently: TRANSPORT.md §14.3.)
4. `signing_did` MUST equal the link's: **`carrier_signer_mismatch`**.
5. `session_id`, `pq_carrier_capability` and `request_hash`/`accept_hash` MUST equal the link's:
   **`carrier_binding_mismatch`**.
6. Leg 3 only: SHA-256 of `pq_signing_public_key` MUST equal leg 1's commitment:
   **`pq_signing_key_commitment_mismatch`**.
7. Verify the composite signature under the DID's Ed25519 key and the carrier's ML-DSA-65 key:
   `signature_verification_failed` (or `invalid_signature_length`), as in `jws.json`.

The hash check runs first because it is the one that cannot be fooled; the binding checks run before
the expensive signature so a misrouted carrier reports as what it is.

### 8.11 Refusal reasons of the pairing flows (normative)

Every refusal of the two pairing flows has ONE reason string, and this table is where it is defined.
A port reports exactly these strings; the vector sets that pin a reason are named. A reason marked
"advisory" in a vector (VECTOR_FORMAT.md rule 4) still has the name given here. The connect flow
(§8.2–§8.10), the one-scan flow ([TRANSPORT.md §13.10](TRANSPORT.md#1310-the-one-scan-bootstrap-mailbox--a-capability-not-a-pairid))
and the link grammar ([TRANSPORT.md §14.3](TRANSPORT.md#143-connect-links)) share it.

| Reason | Where | When |
|---|---|---|
| `wrong_scheme`, `wrong_host`, `unsupported_path` | link parse (TRANSPORT §14.3) | scheme not `https`; host off the allowlist; wrong path prefix for the expected leg (`links.json`) |
| `invalid_link` | link parse | a connect path segment that is not a UUID; a space, control character, query, port, user info, percent-escape or dot segment in the raw link (`links.json`) |
| `missing_fragment` | link parse | no `#`, or an empty fragment |
| `legacy_protocol` | link parse; JWS; QR | a `#p=` fragment on a connect path (`links.json` `reject_connect_link_with_p_fragment`); one of the five 0.6 JWS headers (`jws.json`), also inside a `#j=` connect link, where it is NOT collapsed into `proof_of_possession_failed` (TRANSPORT §14.3 step 11; `links.json` `reject_connect_link_with_v06_jws`); a 0.6 one-scan QR without `initiator_pq_signing_key_commitment` (`one_scan.json`) |
| `invalid_fragment_payload` | link parse | a connect fragment that does not start with `j=` (and is not `p=`), is empty after it, or is not three base64url segments joined by two dots (`links.json`) |
| `link_too_long` | link build (MUST); link parse (SHOULD) | a connect link over 1536 UTF-8 bytes (TRANSPORT §14.4; `links.json`, advisory on the receive side) |
| `payload_too_large` | link parse | fragment over 32 768 UTF-8 bytes, or decoded payload over 24 576 bytes (TRANSPORT §14.4) |
| `malformed_payload` | decode | a payload that is not valid canonical JSON of the expected type; a required field missing (e.g. `key_confirmation`, §8.2); a canonical one-scan invite MESSAGE without its commitment |
| `proof_of_possession_failed` | connect link parse | ANY failure of the leg's JWS except a 0.6 header (`legacy_protocol`, above): wrong purpose header (including another leg's), bad signature, signer not the advertised DID (§8.3). The JWS layer itself names these `invalid_header` / `signature_verification_failed` (`jws.json`); a link parser collapses them (`links.json` `reject_connect_accept_on_connect_path`) |
| `session_mismatch` | link parse; connect flow; one-scan | the path's session id ≠ the signed `session_id`; two legs of one handshake name different sessions; a one-scan message's `session_id` ≠ the invite's |
| `expired`, `sent_in_future` | connect legs 1–2; one-scan invite | freshness (§8.7): `sent_at` older than the maximum age, or ahead by more than the tolerance (reference `ConnectFreshnessError.expired` / `.sentInFuture`); a one-scan invite past its deadline is `expired` (TRANSPORT §13.10.5). No vector: the windows are policy |
| `peer_mismatch` | connect flow | the ack is signed by another DID than the request; self-connect (an accept signed by the initiator's own DID) or self-ack (a request from the responder's own DID) |
| `request_hash_mismatch` | connect leg 2 | `ConnectAccept.request_hash` ≠ the stored request hash |
| `accept_hash_mismatch` | connect leg 3 | `ConnectAck.accept_hash` ≠ the stored accept hash |
| `invalid_request_hash`, `invalid_accept_hash` | decode; transcript | a binding hash that is not 64 lowercase hex: `request_hash` (leg 2), `accept_hash` (leg 3, `key_confirmation.json`) |
| `invalid_display_name` | decode | `display_name` empty after the trim, carrying a control or `Bidi_Control` scalar, or over 256 UTF-8 bytes (§8.2) |
| `invalid_pq_signing_key`, `invalid_kem_public_key`, `invalid_kem_ciphertext`, `invalid_pq_signing_key_commitment`, `invalid_pq_carrier_capability`, `invalid_pq_carrier_hash` | decode | §3.6's table, including the FIPS 203 modulus check (`pq_keys.json`) |
| `carrier_missing`, `carrier_too_large`, `carrier_hash_mismatch` | carrier fetch | §8.10.3 steps 1–2 (`pq_carrier.json`) |
| `carrier_signer_mismatch`, `carrier_binding_mismatch` | carrier | §8.10.3 steps 4–5 |
| `pq_signing_key_commitment_mismatch` | leg-3 carrier; one-scan scanner | an ML-DSA-65 key whose SHA-256 ≠ the commitment of leg 1 or of the QR (§3.6) |
| `pinned_pq_signing_key_mismatch` | one-scan | the shower's check that the wrapper's `sender_pq_signing_public_key` equals the deposit's `responder_pq_signing_public_key`; any later message whose wrapper carries another key than the pinned one (TRANSPORT §13.10.3) |
| `sender_agreement_key_mismatch` | one-scan | the wrapper's `sender_agreement_public_key` ≠ the signed key it must equal: the deposit's `responder_agreement_public_key` (shower), the QR's `initiator_agreement_public_key` (scanner) or the pinned key (TRANSPORT §13.10.3) |
| `responder_did_mismatch` | one-scan | the deposit's `responder_did` ≠ the DID that signed its envelope |
| `qr_payload_hash_mismatch` | one-scan (shower) | the deposit's `qr_payload_hash` ≠ the hash of the QR this device showed |
| `deposit_hash_mismatch` | one-scan | a receipt's `accepted_deposit_hash`, a confirm's `deposit_hash` or a decline's `declined_deposit_hash` ≠ the `deposit_binding_hash` the receiver holds |
| `tag_mismatch` | key confirmation | a key-confirmation tag that does not verify, on connect legs 2 and 3 (inside the flow too) and on the one-scan deposit, claim, check-code and decline legs (`key_confirmation.json`, `one_scan.json`) |
| `key_confirmation_mismatch` | one-scan receipt | the `.oneScanReceipt` tag does not verify (`one_scan_receipt.json`). Named differently from `tag_mismatch` for history only; kept to avoid churn |
| `degenerate_agreement_key` | key confirmation; pair secret | X25519 refused the peer key or gave 32 zero bytes (§8.5.2, §8.9; `pair_secret.json`) |
| `decapsulation_failed` | pair secret | an X-Wing ciphertext with a low-order X25519 part; a library decapsulation error; a shared secret that is not 32 bytes (§8.9; `pq_keys.json`, `pair_secret.json`) |
| `degenerate_pair_secret`, `invalid_pair_secret_length` | pair secret load | a stored `PairSecret` of 32 zero bytes, or not 32 bytes (§8.9; `key_confirmation.json`) |
| `leg_requires_pair_secret`, `leg_requires_agreement_keys` | key confirmation | a leg keyed the wrong way (§8.5.2) |
| JWS reasons (`wrong_part_count`, `unexpected_padding`, `malformed_base64`, `invalid_header`, `invalid_signature_length`, `signature_verification_failed`) | carriers; one-scan envelopes | passed through unchanged from the JWS layer (§5, `jws.json`); only a connect LINK collapses them into `proof_of_possession_failed` |

Order inside each leg is §8.6, §8.10.3 and TRANSPORT §13.10.3: cheap shape and hash gates first, the
key-confirmation tag last, so the common benign failure reports as what it is.

---

Continue to [MESSAGES.md](MESSAGES.md) → §9 Protocol message framing.
