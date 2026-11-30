# Test-vector file format (normative)

Vectors are the **authority for interoperability**. A port in any language is conformant when it
reproduces every vector byte-for-byte. Prose can be misread; a vector cannot.

Every vector file lives in `Spec/vectors/`, is UTF-8 JSON, and has this envelope:

```json
{
  "vector_set": "did_key",
  "spec_version": "0.1",
  "generated_from": "DaywardKit 0.0.1 @ 7930d46",
  "description": "One sentence: what a port proves by passing these.",
  "cases": [ { "name": "...", "...": "..." } ]
}
```

`generated_from` is a fixed historical label. It does not name a release or a commit in this
repository, and it is kept because rewriting it would rewrite every file.

## Rules that make a vector usable from another language

1. **Every binary value is base64url without padding**, and the field name ends in `_b64`. Never raw
   base64, never hex, except where the protocol itself specifies hex (`pair_id`, `request_hash`,
   `accept_hash`, `nonce`, `mailbox_address`, and the one-scan `mailbox_id_hex`, `deposit_hash_hex` and
   `binding_hash`) — those keep their protocol encoding. `one_scan.json`'s `wrapper_canonical_hash_hex`
   is also hex: it is a test-only SHA-256, shown beside `deposit_hash_hex` to prove the two differ.
2. **Every case is self-contained.** All inputs needed to compute the output are in the case. No
   cross-references, no "same key as above". A port must be able to run one case in isolation.
3. **Deterministic only.** No vector may depend on a clock, a random draw, or a hash-map ordering.
   Ed25519 signing in CryptoKit is *hedged* (non-deterministic), so signature vectors are
   **verify-only**: they carry a signature to check, never a signature to reproduce. A set that
   MIXES reproducible and hedged-signature content (e.g. `links.json`, whose `/i/` case carries no
   signature but its three `/connect*` cases do) marks reproducibility PER CASE, with a
   `signature_reproducibility` field (`"full"` or `"verify_only"`) on every accept case — the
   file-level description alone is not enough once a set is mixed.
4. **Failure cases are first-class.** A port that accepts what it must reject is broken in the
   direction that matters. Every set carries `expected: "accept" | "reject"`, and rejects name the
   reason as a stable string. Where two independently-correct implementations can legitimately
   report DIFFERENT reason strings for the same input (e.g. a strict RFC 8032 decoder vs. one that
   defers to a small-order blacklist), the case sets `"reason_advisory": true` next to `reason` — the
   `expected` accept/reject verdict is still normative, only the reason string is advisory for that
   case.
5. **Names are stable.** A case name is an API. Renaming one breaks every port's test report.
   Rename only when the current name actively misleads about what the case checks, and record the
   rename (old → new) wherever the set's changes are described.
6. **`cases` holds only executable, checkable content.** Every entry must be something a port can
   actually run and score pass/fail on. Reference material a port cannot execute from this package
   alone (e.g. an HTTP endpoint's shape, transcribed from a DTO file rather than exercised) belongs in
   a separate, sibling top-level field — never in `cases` with a vacuous `expected: "accept"` — so a
   port that counts cases cannot score a free pass for content it never touched.

## The sets, and what each one proves

| File | Proves |
|---|---|
| `did_key.json` | `did:key` encode/decode, multicodec framing, base58btc, and the **rejection** of small-order and non-canonical Ed25519 points |
| `pair_id.json` | `pairId` derivation is byte-identical, including the sorted-DID rule; the envelope key, deduplication and the mailbox address depend on it |
| `jws.json` | Compact JWS shape, the five pinned purpose headers, verification, and the rejection of a wrong-purpose header |
| `wire_encoding.json` | Canonical JSON: key ordering, whole-second dates, `nil`-omission, solidus escaping, standard-vs-base64url flavour, raw-UTF-8 non-ASCII (with `\uXXXX` reader-leniency), the `body_type` and intent closed sets, `unpair_notice`, `ask` and `tell`, and the character classes a peer-supplied field refuses ([SECURITY.md §15.4](SECURITY.md#154-text-you-render-is-attacker-controlled)), including the ZWJ/ZWNJ cases that must be accepted. Two ports must produce the same bytes or every signature and hash diverges |
| `envelope.json` | X25519 → HKDF → ChaCha20-Poly1305 including the AAD binding; open-only, since sealing draws a random nonce |
| `key_confirmation.json` | The `rdv-kc-v1` transcript encoding and the confirmation tag — the construction that closes the unknown-key-share |
| `links.json` | The `/i/` and `/connect*` link shapes: host, path, fragment, size caps |
| `relay_http.json` | The mailbox binding: paths, status codes, error codes, cursor semantics |
| `one_scan.json` | One-scan pairing: `mid` derivation from a capability, the QR payload's canonical encoding and scannable-string form, the deposit/confirm/decline messages' canonical encoding, and four `rdv-kc-v1` legs (`.oneScanDeposit`/`.oneScanClaim`/`.checkCode`/`.oneScanDecline`) — additive to `key_confirmation.json`'s `.accept`/`.ack` coverage; `.checkCode` also pins the digit-rendering step (`check_code_digits` cases) that turns its tag into the human-compared CheckCode ([SECURITY.md §15.4a](SECURITY.md#154a-the-one-scan-checkcode--specter--msc4388)); the `deposit_binding_hash` case pins that `deposit_hash` covers the SIGNED `envelope.jws` and not the unsigned wrapper that carries it, by hashing the same message twice — canonical and reserialized ([SECURITY.md §15.4c](SECURITY.md#154c-the-deposit-binding-hash-covers-the-signed-jws-never-the-wrapper)); `decline_canonical_encoding` pins that a confirm's canonical bytes do not decode as a decline ([SECURITY.md §15.4b](SECURITY.md#154b-the-one-scan-decline--what-a-no-does-and-does-not-guarantee)); `reject_bidi_control_display_name` pins that an `initiator_display_name` carrying a `Bidi_Control=Yes` scalar is refused as `invalid_display_name`. The messages are defined in [TRANSPORT.md §13.10](TRANSPORT.md#1310-the-one-scan-bootstrap-mailbox--a-capability-not-a-pairid) |
| `timestamps.json` | The one [PROTOCOL.md §6.1 rule 7](PROTOCOL.md#61-the-rules-exhaustively) timestamp receive grammar: every accepted form with the whole-second Unix time it decodes to (`epoch_seconds`), and every edge refused with `invalid_timestamp` — leap second, hour 24, `+02`/`+0200`, out-of-range offsets, lowercase `z`/`t`, more than nine fraction digits, non-ASCII digits, trailing bytes, and instants outside years 0001–9999. Input is the decoded string (`input`) |
| `one_scan_receipt.json` | Additive to `one_scan.json` (which is unchanged), with the same case kinds: the `rdv-kc-v1` `.oneScanReceipt` leg (and its refusal under a substituted key or a claim tag presented as a receipt), the `OneScanLockReceipt` canonical encoding and an uppercase-hash refusal, and the `OneScanFirstContactMessage` wrapper's canonical encoding with an opaque `jws` (a hedged signature cannot sit in a reproducible set), and its refusal without an envelope |
| `mailbox_address.json` | The secret long-term mailbox address of an active pair ([TRANSPORT.md §13.11](TRANSPORT.md#1311-the-long-term-mailbox-address--derived-from-the-shared-secret-not-from-the-pairid)). Two case kinds, named by `kind`: `key_agreement` (`my_agreement_private_key_b64`, `peer_agreement_public_key_b64`, `pair_id`) runs X25519 then HKDF, and `shared_secret` (`shared_secret_b64`, `pair_id`) runs the HKDF step alone. Accept cases give `mailbox_address` (64 lowercase hex, the protocol's own encoding) and, as intermediates, `hkdf_info_utf8` and — on `key_agreement` cases — the X25519 output `shared_secret_b64`. The RFC 7748 §6.1 key pair from both sides, a second key pair from both sides, the same keys under another `pairId`, and refusals: an all-zero shared secret and a low-order peer key (`degenerate_agreement_key`), and an uppercase, short, newline-terminated or empty `pairId` (`invalid_pair_id`) |

## The pinned manifest

`Spec/vector_manifest.json` (deliberately outside `Spec/vectors/`) pins each set's case count and
one SHA-256 over every vector file: files sorted by name, and for each file the 8-byte big-endian
length and bytes of its name, then of its contents. Every gate — Swift `vectorManifestIsPinned`,
Python `release_gate`, Go `release_gate_test.go`, TypeScript `harness.ts`, Kotlin `Harness.kt`, Rust
`src/conformance.rs` — recomputes both and fails on any difference, so deleting or adding a case
cannot pass silently. A gate reads the manifest from `$DAYWARD_VECTOR_MANIFEST`, else from
`vector_manifest.json` next to the vectors directory. After a deliberate change to the vectors,
re-pin with:

```
python3 tools/interop/pin_vectors.py          # rewrite the manifest
python3 tools/interop/pin_vectors.py --check  # what CI runs
```

## What a conformant port must do

Run every case in every set. Report per-case pass/fail with the case name. A port that skips a set
must say so — silence about a set is not a pass.
