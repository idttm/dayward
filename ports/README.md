# Ports

Five independent implementations of Dayward: [TypeScript](typescript/), [Python](python/),
[Go](go/), [Kotlin](kotlin/) and [Rust](rust/). Each has its own README with install steps, a sample
and the list of what it does not implement.

> **Status: wire 0.2 (Dayward 0.7), every port.** Each one passes all 343 cases of the fifteen vector
> sets in [`Spec/vectors/`](../Spec/vectors/) against the pinned manifest, and CI blocks on every one.

| Port | Status | Vectors | Post-quantum crypto |
|---|---|---|---|
| TypeScript | wire 0.2 (0.7.0) | 343/343 | `@noble/post-quantum` 0.7.1 (ML-DSA-65, X-Wing); Node's `crypto` for the rest |
| Python | wire 0.2 (0.7.0) | 343/343 | `cryptography` 51.0.0 (ML-DSA-65, ML-KEM-768, X25519) |
| Go | wire 0.2 (0.7.0) | 343/343 | standard library, Go 1.27+ (`crypto/mldsa`, `crypto/mlkem`, `crypto/ecdh`); `golang.org/x/crypto` v0.59.0 for ChaCha20-Poly1305 |
| Kotlin | wire 0.2 (0.7.0) | 343/343 | BouncyCastle `bcprov-jdk18on` 1.85 (JDK 17, Kotlin 2.1.21) |
| Rust | wire 0.2 (0.7.0) | 343/343 | RustCrypto `ml-dsa` 0.1.2 and `x-wing` 0.1.1 |

A 0.6 (wire 0.1) peer, JWS, link or QR is refused as `legacy_protocol`. The frozen 0.6 corpus stays in
[`Spec/v0.6/`](../Spec/v0.6/) as an archive; no gate runs it.

CI also pairs the six runtimes (the five ports and the Swift reference) directly on wire 0.2: every
ordered pair, each runtime with itself included, 36 role assignments. See
[`docs/CONFORMANCE.md`](../docs/CONFORMANCE.md).

## The rule

**A port is built from `Spec/` and `Spec/vectors/`, not from the Swift code and not from another port.**
A translation proves nothing. Independent readings of one text are an oracle: when two ports disagree,
one is wrong; when all ports agree and differ from Swift, the specification is probably wrong. If you
had to read another implementation to resolve something, report it as a specification defect.

## One-scan entry points

| Port | Where |
|---|---|
| Python | `dayward.one_scan` |
| TypeScript | `src/one-scan.ts` |
| Go | `one_scan.go` |
| Kotlin | `OneScan.kt` |
| Rust | `src/one_scan.rs`, with a session state machine in `src/state.rs` |

These are protocol primitives. The application must authenticate and check the deposit, lock one
claimant atomically and durably, verify the signed lock receipt against the exact persisted deposit
before it shows a check code, and keep human approval separate from both. All of it must survive a crash.

## Traps

Each of these has caught at least one implementation. The vectors cover most of them; the reasons are
worth knowing before you start.

**1. Ed25519 and X25519 canonicality are opposite.** For Ed25519, mask bit 255 before comparing with
`p`. For X25519, do not mask. Getting the first wrong rejects about half of all honest signing keys
([PROTOCOL §3.4](../Spec/PROTOCOL.md#34-the-two-point-validation-rules-and-why-they-are-not-optional),
[§3.5](../Spec/PROTOCOL.md#35-the-x25519-agreement-key--and-why-its-rule-is-inverted)).

**2. Key-confirmation slots follow the role, not the sender.** Initiator and responder values keep their
places in every leg. An API with no "sender" parameter makes the mistake impossible to write.

**3. A connect link carries an unsigned session id in its path.** Compare it with the signed one inside
the payload, inside the library and not in the caller.

**4. No language's built-in trim is the right trim.** The set is 26 scalars: Unicode `White_Space` plus
`U+200B`. Copy the list
([MESSAGES §9.8](../Spec/MESSAGES.md#the-trim-set-enumerated-because-naming-it-was-not-enough)).

| Built-in | What it gets wrong |
|---|---|
| Go `strings.TrimSpace` | misses `U+200B` |
| Python `str.strip()` | misses `U+200B`; also strips `U+001C`–`U+001F` |
| JavaScript `trim()` and `\s` | miss `U+200B` and `U+0085`; strip `U+FEFF`, which is content |

Use one set for thread text, `display_name`, `session_id` and `title`. Do not trim `proposal_id`. The trim
only validates: lengths, the wire and the signature use the original text.

**5. `U+0085` is not an ASCII control character.** It reaches the emptiness check, so it is
`thread_text_empty` and not `thread_text_control_character`.

**6. JSON libraries are too helpful.** They accept duplicate keys, match member names case-insensitively
(Go), accept a byte-order mark or UTF-16, or expand `1e600000000` into a huge integer. Read strict UTF-8,
compare names exactly, bound depth and number size, and only then decode
([PROTOCOL §6.1](../Spec/PROTOCOL.md#61-the-rules-exhaustively)).

**7. Verify the bytes you received, never a re-encoding of them.** Signatures and binding hashes cover
received bytes. Reject padded and non-canonical base64url, or one signed message has several spellings
with different hashes.

**8. Platform timestamp parsers accept too much.** Implement the grammar of §6.1 rule 7 directly.

**9. A relay response is hostile input.** Bound its size, depth and total time, and never treat a cut-off
body as complete.

**10. The long-term mailbox is not the `pairId`.** Use the derived address
([TRANSPORT §13.11](../Spec/TRANSPORT.md#1311-the-long-term-mailbox-address--derived-from-the-shared-secret-not-from-the-pairid)).
