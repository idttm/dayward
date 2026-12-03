# Test-vector file format (normative)

Vectors are the **authority for interoperability**. A port in any language is conformant when it
reproduces every vector byte-for-byte. Prose can be misread; a vector cannot.

Every vector file lives in `Spec/vectors/`, is UTF-8 JSON, and has this envelope:

```json
{
  "vector_set": "did_key",
  "spec_version": "0.2",
  "generated_from": "DaywardKit 0.0.1 @ 7930d46",
  "description": "One sentence: what a port proves by passing these.",
  "cases": [ { "name": "...", "...": "..." } ]
}
```

`generated_from` is a fixed historical label. It does not name a release or a commit in this
repository, and it is kept because rewriting it would rewrite every file.

**Wire 0.2 (Dayward 0.7).** `spec_version` is `"0.2"`. Every refusal reason a pairing vector names is
defined once, in [PROTOCOL.md §8.11](PROTOCOL.md#811-refusal-reasons-of-the-pairing-flows-normative). The frozen wire-0.1 corpus (Dayward 0.6) is kept
in `Spec/v0.6/vectors/` with its own `Spec/v0.6/vector_manifest.json` as an archive; no gate runs it,
and every port under `ports/` runs `Spec/vectors/`.

## Rules that make a vector usable from another language

1. **Every binary value is base64url without padding**, and the field name ends in `_b64`. Never raw
   base64, never hex, except where the protocol itself specifies hex (`pair_id`, `request_hash`,
   `accept_hash`, `nonce`, `mailbox_address`, and the one-scan `mailbox_id_hex`, `deposit_hash_hex` and
   `binding_hash`) — those keep their protocol encoding. `one_scan.json`'s `wrapper_canonical_hash_hex`
   is also hex: it is a test-only SHA-256, shown beside `deposit_hash_hex` to prove the two differ.
2. **Every case is self-contained.** All inputs needed to compute the output are in the case. No
   cross-references, no "same key as above". A port must be able to run one case in isolation.
3. **Deterministic only.** No vector may depend on a clock, a random draw, or a hash-map ordering.
   Ed25519 signing in CryptoKit is *hedged* (non-deterministic), and so are ML-DSA-65 signing
   (FIPS 204 hedged mode) and X-Wing encapsulation, so signature and ciphertext vectors are
   **verify-only**: they carry a signature or ciphertext to check, never one to reproduce.
   **The 0.2 choice for the post-quantum material:** (a) every composite signature is verify-only
   (`jws.json`, `links.json`, `envelope.json`), each case carrying the signer's ML-DSA-65 public key
   (`pq_public_key_b64`) beside the DID; (b) the sets that pin a KEY SCHEDULE take the 32-byte
   `pair_secret_b64` as a given input (`key_confirmation.json`, `mailbox_address.json`,
   `envelope.json`'s `pair_secret` cases, the one-scan claim leg), so they stay deterministic and
   byte-compared; (c) the step that MAKES the pair secret (X25519 ‖ X-Wing → HKDF) is pinned by
   known-answer values in `PostQuantumTests` and in PROTOCOL.md §8.9, computed independently of the
   reference; (d) where a message must carry a ciphertext in a deterministic set
   (`wire_encoding.json`, `one_scan.json`), it is fixed filler of the right length (1120 bytes of
   `0x42`), never a real one. Deterministic ML-DSA keys come from fixed 32-byte seeds
   (`seedRepresentation`). A set that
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
| `jws.json` | Compact JWS shape, the seven pinned purpose headers (alg `DW-MLDSA65-Ed25519-v1`, Dayward's own composite, for envelope, mandate and the two connect PQ carriers; plain `EdDSA` under the `-v2` typ for the three connect link legs), composite verification against the DID's Ed25519 key and the given ML-DSA-65 key with the ML-DSA context `dayward-composite-v1`, the `legacy_protocol` refusal of the exact 0.6 headers (checked before the purpose), and the rejection of a wrong-purpose header, the IETF draft's alg name, a composite signature under the classical header, an ML-DSA half made without the context, an Ed25519-only or ML-DSA-only or one-byte-short signature, a wrong key for either half, and a tampered half |
| `wire_encoding.json` | Canonical JSON: key ordering, whole-second dates, `nil`-omission, solidus escaping, standard-vs-base64url flavour, raw-UTF-8 non-ASCII (with `\uXXXX` reader-leniency), the `body_type` and intent closed sets, `unpair_notice`, `ask` and `tell`, and the character classes a peer-supplied field refuses ([SECURITY.md §15.4](SECURITY.md#154-text-you-render-is-attacker-controlled)), including the ZWJ/ZWNJ cases that must be accepted, and the `display_name` cap of 256 UTF-8 BYTES (`accept_display_name_256_utf8_bytes_multibyte`, `reject_display_name_257_utf8_bytes`: both 86 scalars, so only a byte count tells them apart). Two ports must produce the same bytes or every signature and hash diverges |
| `envelope.json` | HKDF → ChaCha20-Poly1305 including the AAD binding; open-only, since sealing draws a random nonce. `key_source` names the key: `pair_secret` (an active pair, wire 0.2: `pair_secret_b64`) or `bootstrap_x25519` (one-scan first contact: X25519 then HKDF) |
| `key_confirmation.json` | The `.accept`/`.ack` transcript encoding. The `.ack` tag is keyed from a given `pair_secret_b64` (`dayward/kc/v2`) — the construction that closes the unknown-key-share and proves the initiator holds the same hybrid secret; includes a wrong-secret refusal (what a swapped KEM ciphertext produces). The `.accept` tag (`accept_leg2_tag_x25519`) is X25519-keyed (`rdv-kc-v1`, given `my_agreement_private_key_b64` and `peer_agreement_public_key_b64`), because the responder has no PairSecret when it sends leg 2; like the `.ack` accept cases it publishes `hkdf_salt_utf8` (`rendezvous-connect-confirm-v1`), `hkdf_info_b64` and `confirmation_key_b64`, so the HKDF step is checkable on its own. `reject_pair_secret_all_zero` pins `degenerate_pair_secret` and `reject_pair_secret_wrong_length` `invalid_pair_secret_length` |
| `links.json` | The `/i/` and `/connect*` link shapes: host, path, fragment, size caps. `/i/` fragments are `p=` + base64url of canonical JSON; connect fragments are `j=` + the compact JWS verbatim (`payload_jws`), and every connect link is at most 1536 UTF-8 bytes (`url_utf8_bytes`). All three connect legs are EdDSA-signed. Legs 2 and 3 also give their PQ carrier (`carrier_b64u`, base64url of the carrier's UTF-8 compact JWS; `carrier_bytes`; `carrier_hash_hex` = the link's `pq_carrier_hash`; `carrier_mailbox`; `carrier_message_id`): the leg-2 carrier holds the responder's ML-DSA-65 and X-Wing keys, the leg-3 carrier the initiator's ML-DSA-65 key and the X-Wing ciphertext; both are verify-only. **Connect-case fields:** `payload_jws` is the leg's compact JWS exactly as it appears after `#j=` (verify it, hash it for `request_hash`/`accept_hash`); `carrier_b64u` is base64url (no padding) of the carrier's bytes, which are the UTF-8 text of the carrier's compact JWS — decode it once to get the JWS text the relay `body` carries. The leg-3 case also gives `leg1_initiator_pq_signing_key_commitment_b64` (the commitment `accept_connect_link_leg1` signs), so [PROTOCOL.md §8.10.3](PROTOCOL.md#8103-receiving--the-order-of-checks) step 6 is checkable from the case alone. `accept_connect_accept_link_max_display_name` is the accept link with a 256-UTF-8-byte name (still ≤ 1536 bytes). Rejects pin the connect-link reasons of [TRANSPORT.md §14.3](TRANSPORT.md#143-connect-links): `reject_connect_link_with_p_fragment` (the 0.6 `p=` grammar, **`legacy_protocol`** since the 2026-12-03 spec pass, renamed from `invalid_link` — recorded in the file's `reason_string_renames`), `reject_connect_link_with_v06_jws` (a well-formed 0.6 EdDSA JWS under `#j=`: **`legacy_protocol`**, passed through from the JWS layer, not collapsed), `reject_connect_link_fragment_not_a_compact_jws` (`invalid_fragment_payload`), `reject_connect_link_over_1536_bytes` (`link_too_long`, advisory) and `reject_connect_accept_on_connect_path` (`proof_of_possession_failed`: a link parser collapses the JWS layer's `invalid_header`) |
| `relay_http.json` | The mailbox binding: paths, status codes, error codes, cursor semantics |
| `one_scan.json` | One-scan pairing: `mid` derivation from a capability, the QR payload's canonical encoding and scannable-string form, the deposit/confirm/decline messages' canonical encoding, and four key-confirmation legs (`.oneScanDeposit`/`.checkCode`/`.oneScanDecline` on `rdv-kc-v1` X25519, `.oneScanClaim` on the PairSecret, given as `pair_secret_b64`) — additive to `key_confirmation.json`'s `.accept`/`.ack` coverage; `.checkCode` also pins the digit-rendering step (`check_code_digits` cases) that turns its tag into the human-compared CheckCode ([SECURITY.md §15.4a](SECURITY.md#154a-the-one-scan-checkcode--specter--msc4388)); the `deposit_binding_hash` case pins that `deposit_hash` covers the SIGNED `envelope.jws` and not the unsigned wrapper that carries it, by hashing the same message twice — canonical and reserialized (its opaque JWS carries the pinned envelope header `{"alg":"DW-MLDSA65-Ed25519-v1","typ":"rdv-env+jws"}`, never verified) ([SECURITY.md §15.4c](SECURITY.md#154c-the-deposit-binding-hash-covers-the-signed-jws-never-the-wrapper)); `decline_canonical_encoding` pins that a confirm's canonical bytes do not decode as a decline ([SECURITY.md §15.4b](SECURITY.md#154b-the-one-scan-decline--what-a-no-does-and-does-not-guarantee)); `reject_bidi_control_display_name` pins that an `initiator_display_name` carrying a `Bidi_Control=Yes` scalar is refused as `invalid_display_name`. Since 0.7 the invite carries `initiator_pq_signing_key_commitment` (32 bytes, SHA-256 of the shower's ML-DSA-65 key): `reject_wrong_length_pq_signing_key_commitment` and `reject_invite_without_pq_signing_key_commitment` pin its checks, and `reject_qr_legacy_invite` pins that a 0.6 QR is refused as `legacy_protocol`; `reject_invite_display_name_over_256_utf8_bytes` pins the byte cap on the invite. The messages are defined in [TRANSPORT.md §13.10](TRANSPORT.md#1310-the-one-scan-bootstrap-mailbox--a-capability-not-a-pairid) |
| `timestamps.json` | The one [PROTOCOL.md §6.1 rule 7](PROTOCOL.md#61-the-rules-exhaustively) timestamp receive grammar: every accepted form with the whole-second Unix time it decodes to (`epoch_seconds`), and every edge refused with `invalid_timestamp` — leap second, hour 24, `+02`/`+0200`, out-of-range offsets, lowercase `z`/`t`, more than nine fraction digits, non-ASCII digits, trailing bytes, and instants outside years 0001–9999. Input is the decoded string (`input`) |
| `one_scan_receipt.json` | Additive to `one_scan.json` (which is unchanged), with the same case kinds: the `rdv-kc-v1` `.oneScanReceipt` leg (and its refusal under a substituted key or a claim tag presented as a receipt), the `OneScanLockReceipt` canonical encoding and an uppercase-hash refusal, and the `OneScanFirstContactMessage` wrapper's canonical encoding with an opaque `jws` (a hedged signature cannot sit in a reproducible set; its header is the pinned `rdv-env+jws` one), and its refusal without an envelope |
| `pair_secret.json` | The hybrid `PairSecret` ([PROTOCOL.md §8.9](PROTOCOL.md#89-the-pair-secret-x25519--x-wing-wire-02)), all in hex: `z_hex` (X25519 output), `ss_hex` (X-Wing shared secret, a fixed stand-in), `pair_id`, the ten `transcript_fields` in order (fourteen for the `connect_flow_*` cases: label `dayward/pair-secret-transcript/connect/v2` and, last, the accept and ack carriers' capability and hash), `transcript_hex`, `transcript_sha256_hex`, `hkdf_salt_utf8`, `hkdf_info_hex` and `pair_secret_hex`; a role-swapped case; refusals for an all-zero `Z` (`degenerate_agreement_key`) and a 31-byte `ss` (`decapsulation_failed`). Needs only SHA-256 and HKDF |
| `pq_keys.json` | The PQ primitives in isolation, by `kind`: `mldsa65_keygen` (32-byte seed → 1952-byte public key), `xwing_keygen` (32-byte seed → 1216-byte public key), `xwing_decapsulate` ((seed, ciphertext) → shared secret, including a garbled-ciphertext case that pins ML-KEM's implicit-rejection output), the refusal of a ciphertext whose X25519 part is a low-order point (`reject_xwing_decapsulate_x25519_part_*`, `decapsulation_failed`, [PROTOCOL.md §8.9](PROTOCOL.md#89-the-pair-secret-x25519--x-wing-wire-02)), `xwing_public_key_check` (the FIPS 203 modulus check on the ML-KEM part: `accept_xwing_public_key_coefficient_q_minus_1`, `reject_xwing_public_key_coefficient_q` → `invalid_kem_public_key`), and one `composite_signature` from fixed seeds with `m_prime_hex`, the context, and the 3373-byte signature (verify-only). Generated by CryptoKit. **Independently cross-checked (2026-12-03):** `accept_xwing_draft09_vector1_seed` uses the seed of draft-connolly-cfrg-xwing-kem-09 Appendix C vector 1 (`7f9c2ba4…ef26`), and the X-Wing implementations of the ports reproduce the draft's Appendix C vectors 1–3 — TypeScript (@noble/post-quantum 0.7.1), Python (cryptography 51.0.0) and Rust (x-wing 0.1.1, its KAT); Go reproduces the crypto/hpke MLKEM768-X25519 vectors (KEM id `0x647a`); Python passes the FIPS 203 ML-KEM-768 and FIPS 204 ML-DSA-65 KATs; Kotlin (BouncyCastle bcprov-jdk18on 1.85) reproduces every value in this file. So `pq_keys.json` agrees with the draft and with five independent libraries |
| `mailbox_address.json` | The secret long-term mailbox address of an active pair ([TRANSPORT.md §13.11](TRANSPORT.md#1311-the-long-term-mailbox-address--derived-from-the-shared-secret-not-from-the-pairid)), from a given 32-byte `pair_secret_b64` and `pair_id` (HKDF-SHA256, salt `dayward-v2`, info `"dayward/mailbox-address/v2|" ‖ pair_id`). Accept cases give `mailbox_address` (64 lowercase hex) and `hkdf_info_utf8`; refusals: a 31-byte secret (`invalid_pair_secret_length`) and an uppercase, short, newline-terminated or empty `pairId` (`invalid_pair_id`). Both peers hold the same secret, so there is no per-side case |
| `pq_carrier.json` | The connect PQ carrier ([TRANSPORT.md §13.12](TRANSPORT.md#1312-the-connect-pq-carrier-mailbox)): the carrier mailbox `lowercase-hex(SHA-256("rdv-pq-carrier-v1" ‖ capability))` from a 16-byte `capability_hex` (refusals for 15 and 17 bytes, `invalid_pq_carrier_capability`), and selection by hash: from `candidates` (each `hex`, or `repeat_unit_utf8` × `repeat_count`), the body whose SHA-256 is `expected_hash_hex` (`selected_index`), skipping bodies over 16384 bytes unhashed; refusals `carrier_missing`, `carrier_hash_mismatch` (including a body exactly at the cap) and `carrier_too_large`. Fully deterministic, SHA-256 only |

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
