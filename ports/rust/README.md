# Dayward for Rust

An independent Rust implementation of the Dayward protocol, **wire 0.2** (Dayward 0.7):
identities, composite-signed sealed envelopes, three-leg connect with post-quantum relay
carriers, one-scan pairing, the hybrid `PairSecret`, messages and the relay client. It was
written from [`Spec/`](../../Spec) and the shared vectors, not translated from another
implementation. (The 0.6 port read a few one-scan points from the Swift reference; the
wire 0.2 port used only the specification and vectors.)

**Status: wire 0.2.** Envelopes, mandates and the connect carriers are signed
`DW-MLDSA65-Ed25519-v1` (ML-DSA-65 with context and Ed25519, both halves required); the
pair key is X25519 combined with X-Wing (`PairSecret`, PROTOCOL.md §8.9). A Dayward 0.6
peer, header or QR is refused as `legacy_protocol`; there is no fallback.

This is pre-1.0 code. It has had no independent security audit. Passing the vectors
does not prove that an application is deployed safely or that the peer's human agreed
to anything.

## Requirements and install

Rust **1.99+** (CI uses 1.99.1). The crate is not on crates.io, and publication is
disabled in the manifest. Depend on a tag or on a checkout:

```toml
[dependencies]
dayward = { git = "https://github.com/idttm/dayward", tag = "v0.7.0" }
# or: dayward = { path = "../dayward/ports/rust" }
```

The default `http-client` feature supplies a blocking HTTPS adapter backed by
reqwest/rustls. Disable default features for protocol-only use with an injected
transport. `Cargo.lock` is committed for reproducible repository checks; downstream
packages choose their own resolution.

Post-quantum primitives come from RustCrypto: `ml-dsa` 0.1.2 (FIPS 204 ML-DSA-65, signing
with the `dayward-composite-v1` context) and `x-wing` 0.1.1 (X25519 + ML-KEM-768). Both
build on Rust 1.85+, so the crate's `rust-version` stays 1.99.

## Example

Pair over the three connect links with their post-quantum carriers, then seal a message
under the `PairSecret` and address the pair's relay mailbox. The links carry only Ed25519
signatures, a commitment and carrier hashes (≤ 1536 bytes); the ML-DSA-65 keys and the
X-Wing key and ciphertext travel in composite-signed carriers posted to the relay first.
The mailbox of an active pair is the derived **mailbox address**
([TRANSPORT.md §13.11](../../Spec/TRANSPORT.md#1311-the-long-term-mailbox-address--derived-from-the-shared-secret-not-from-the-pairid)),
never the bare `pairId`. There is no public relay: `MemoryCarrierRelay` stands in, and
`transport::RelayClient` implements the same `CarrierRelay` trait over HTTPS.

```rust
use dayward::connect::{
    complete_as_responder, make_accept, make_ack, make_request, CarrierRelay,
    MemoryCarrierRelay, VerifiedLeg,
};
use dayward::crypto::{did_decode, open_signed, seal_signed, KeySource, PairIdentity};
use dayward::pq::carrier_mailbox;
use dayward::transport::{LinkKind, LinkPolicy};

fn main() -> dayward::Result<()> {
    let policy = LinkPolicy::new(&["share.example.com"])?;
    let now = 1_793_534_400;
    let session = "6f1d5b2c-0a34-4f7e-9c11-8b2d3e4f5a60";
    let mut relay = MemoryCarrierRelay::new();
    // Each side generates a fresh identity for this one relationship.
    let alice = PairIdentity::generate()?;
    let bob = PairIdentity::generate()?;

    // Leg 1 (Alice): commits to her ML-DSA-65 key.
    let request = make_request(&alice, "Alice", now, session, &policy)?;
    // Leg 2 (Bob, after his human accepts): POST the carrier, then share the link.
    let leg1 = VerifiedLeg::from_link(&request.link, LinkKind::ConnectRequest, &policy, now)?;
    let accept = make_accept(&leg1, &bob, "Bob", now, &policy)?;
    relay.post(&accept.carrier)?;
    // Leg 3 (Alice): fetch and verify Bob's carrier, encapsulate, POST her carrier.
    let leg2 = VerifiedLeg::from_link(&accept.link, LinkKind::ConnectAccept, &policy, now)?;
    let mailbox = carrier_mailbox(&capability(&leg2))?;
    let ack = make_ack(&request.jws, &leg2, &relay.fetch(&mailbox)?, &alice, &policy)?;
    relay.post(&ack.carrier)?;
    // Bob completes: the carrier's key must match leg 1's commitment; he decapsulates.
    let leg3 = VerifiedLeg::from_link(&ack.link, LinkKind::ConnectAck, &policy, now)?;
    let mailbox = carrier_mailbox(&capability(&leg3))?;
    let bobs = complete_as_responder(&request.jws, &accept.jws, &leg3, &relay.fetch(&mailbox)?, &bob)?;
    let alices = ack.pair;
    assert!(alices.pair_secret == bobs.pair_secret);
    for link in [&request.link, &accept.link, &ack.link] {
        assert!(link.len() <= 1536);
    }

    // Traffic: sealed under the PairSecret, composite-signed, verified under the PINNED key.
    let jws = seal_signed(
        &alice,
        &alices.peer_did,
        KeySource::PairSecret(&alices.pair_secret),
        &alices.pair_id,
        b"hello",
    )?;
    let plaintext = open_signed(
        &jws,
        &did_decode(&bobs.peer_did)?,
        &bobs.peer_pq_signing_key,
        KeySource::PairSecret(&bobs.pair_secret),
        &bobs.pair_id,
        &bob.did()?,
    )?;
    assert_eq!(plaintext, b"hello");
    // Both derive the same relay mailbox address; append `{"jws": …}` there.
    assert_eq!(
        alices.pair_secret.mailbox_address(&alices.pair_id)?,
        bobs.pair_secret.mailbox_address(&bobs.pair_id)?
    );
    Ok(())
}

fn capability(leg: &VerifiedLeg) -> Vec<u8> {
    use base64::Engine;
    let b64 = leg.value()["pq_carrier_capability"].as_str().expect("validated");
    base64::engine::general_purpose::STANDARD.decode(b64).expect("validated")
}
```

The example is compiled and run as a documentation test. The stateful `connect::begin`,
`accept_request`, `receive_accept` and `receive_ack` do the same with durable rows. Generate
each relay message ID from a CSPRNG (a carrier's is the hex SHA-256 of its body), persist
it, and reuse it when an append is retried.

## Checks

From the repository root:

```sh
cargo test --locked --manifest-path ports/rust/Cargo.toml --all-features --all-targets
cargo test --locked --manifest-path ports/rust/Cargo.toml --no-default-features
cargo fmt --manifest-path ports/rust/Cargo.toml --check
cargo clippy --locked --manifest-path ports/rust/Cargo.toml --all-features --all-targets -- -D warnings
cargo run --locked --manifest-path ports/rust/Cargo.toml --bin dayward-conformance -- Spec/vectors
```

The second command also runs the documentation tests.

## API map

| Module | Responsibility |
|---|---|
| `wire` | Bounded, recursively duplicate-rejecting JSON; exact integers; canonical bytes; the one timestamp grammar (`parse_timestamp`, PROTOCOL.md §6.1 rule 7); text rules |
| `messages` | Validated immutable `WireValue`, all nine body types, connect legs, envelope models; unknown-field tolerance |
| `pq` | ML-DSA-65 and X-Wing keys, the composite signature, the `PairSecret` and its transcripts, the mailbox address, PQ carrier mailbox/hash/selection |
| `crypto` | Pairwise identities (Ed25519, X25519, ML-DSA-65, X-Wing seeds), the seven pinned JWS headers and `legacy_protocol` refusal, sender/recipient/pair-bound envelopes keyed by `KeySource` (PairSecret, or X25519 for one-scan first contact), all confirmation legs, zeroizing key containers |
| `connect` | The three-leg handshake as pure functions (`make_request`, `make_accept`, `verify_carrier`, `make_ack`, `complete_as_responder`) and with state-conditioned durable CAS; carriers through the `CarrierRelay` trait (`MemoryCarrierRelay`, `RelayClient`); validated storage recovery |
| `one_scan` | QR (with the ML-DSA-65 commitment)/deposit/claim/decline/lock receipt; every body a `FirstContact` wrapper carrying the sender's agreement and ML-DSA-65 keys (both unsigned: the scanner checks the QR commitment and pins, the shower requires the deposit's signed key); the shower encapsulates at confirm time and the claim tag is PairSecret-keyed; receipt before CheckCode, persisted before it is sent; durable local approval; fresh decline check and recoverable confirmation outbox |
| `transport` | Bounded link grammar, real signature/path/freshness verification; relay preflight/error/cursor/client rules; 8 MiB ceiling per list response, paging down when hit (default page 100) |
| `http_client` | HTTPS-only, verified TLS, no redirects or inherited proxy; one wall-clock deadline (the configured timeout) for the whole exchange, connect, headers and every body read, enforced as the request's total timeout; a read that ends at or after it, or a request that times out before its headers, is `response_timeout`; bounded streamed responses |
| `conformance` | The shared-vector gate behind `dayward-conformance` |
| `state` | Active-pair authenticated messages; atomic pair-scoped dedupe, counter sequencing/replay and finalize/nonce binding |

Use `transport::parse_link` rather than the explicitly untrusted/raw parsing seam. A
link's scheme and host are case-sensitive, and whitespace is refused: your application
trims pasted text before it parses a link. The `http_client` timeout is per HTTP
exchange, and one `list` call that pages down makes several.
Use `state::AuthenticatedMessage::open` (or `open_one_scan`) before rendering or
acting on peer text. Generic cryptographic primitives intentionally do not pretend
to enforce application state. Keep pair identities fresh per relationship.

The complete three-leg example runs in `tests/connect.rs`; one-scan, receipt and
restart examples run in `tests/one_scan_security.rs`.

Two binaries ship for the repository's gates, not for applications:
`dayward-conformance` (the vector gate) and `dayward-interop` (the JSON-lines adapter
for `tools/interop/matrix.py`, which takes synthetic keys on stdin; never feed it
production keys). For wire 0.2 the adapter also takes `pq_signing` and `kem` seeds,
`pq_public` and `pair_secret`; the matrix itself still speaks 0.6 until it is updated.

## Storage and human-action obligations

The crate ships no storage. Implement
`connect::SessionStore`, `one_scan::DurableStore`, and `state::DurableStore` with
real durable transactions. Their contracts require atomic insert-if-absent/CAS,
rollback on any failure, and atomic inbox/dedupe/cursor/outbox updates. Persist
secret keys separately in your application's protected key store. Session snapshots
contain capability-bearing links: protect them and never log them. Restore through
the validated APIs, not through untrusted peer JSON. Local storage rollback is not
prevented cryptographically.

`HumanApproval`/`LocalGate` represent the application's actual affirmative human
interaction; they cannot prove that interaction occurred, especially on the peer.
The calendar outbox worker **MUST recheck current human approval and fresh free/busy
immediately before the actual effect**, not merely at enqueue time. Use an
idempotent/conditional calendar write and durably record completion. A database
trait cannot make an external calendar update atomic. Never render `note` as
peer-human prose.

For one-scan, retain the exact scanned QR bytes. Never show the scanner's CheckCode
before authenticated lock-receipt verification. Use `emit_confirmation` before
shower activation; it durably retains/retries the same signed confirmation and
requires successful append. A fresh mailbox-fetch failure blocks activation;
unauthenticated/unrelated decline junk does not veto a real pair.

## What is and is not verified

`dayward-conformance` has the same contract as the other ports' gates: the vectors
directory comes from its argument or `DAYWARD_VECTORS`; it requires the fifteen wire 0.2
sets (342 cases, including `pair_secret`, `pq_carrier` and `pq_keys`), each non-empty with unique case names, and no unknown set; it compares
per-set counts and the framed vectors digest with `Spec/vector_manifest.json`
(`DAYWARD_VECTOR_MANIFEST` overrides the path); it prints one `DAYWARD_RECEIPT` line
and exits non-zero unless every case ran and passed. It has only the full profile, so
`DAYWARD_REQUIRE_FULL=1` changes nothing. An unregistered case kind or leg fails its
case even when the case expects a rejection. `tests/conformance_gate.rs` runs the
binary against the committed corpus and against missing, empty, partial, duplicate
and unknown inventories, a missing manifest and a wrong expected output, and checks that
`DAYWARD_VECTORS` selects the corpus. `tests/pq.rs` rebuilds X-Wing key generation from an
independent ML-KEM-768 (`ml-kem`) and SHAKE256 and checks it, and `pq_keys.json`
(including draft-09 Appendix C vector 1), against `x-wing`.

Two X-Wing input checks are explicit in `pq`, not left to the library (PROTOCOL.md §3.6,
§8.9): a ciphertext whose X25519 part is one of the seven low-order u-coordinates is
refused before decapsulating (`decapsulation_failed`; `x-wing` 0.1.1 itself returns a
shared secret built on the all-zero X25519 output), and every X-Wing public key passes the
FIPS 203 modulus check at decode and before encapsulating (`invalid_kem_public_key`;
`x-wing` 0.1.1 also refuses a coefficient of 3329 in `EncapsulationKey::try_from`). A
sender truncates `display_name` to 256 UTF-8 bytes at an extended grapheme cluster
boundary (`unicode-segmentation`); a receiver refuses a longer one.

The `Protocol validation` workflow runs formatting, clippy, the tests, the dependency
audit and this gate. It also runs Rust as one of the six runtimes of the direct matrix:
Rust pairs with Swift, Python, TypeScript, Go and Kotlin in both roles, and every
security value (QR hash, mailbox, deposit binding hash, tag checks) comes from this
crate's own code. Additional tests cover JSON ambiguity, numeric precision, role
confusion, replay and state failure, restart and outbox recovery, receipt re-send after
a crash, slow-drip response bodies and real loopback TLS. What the workflow proves and
does not prove for all ports is in [docs/CONFORMANCE.md](../../docs/CONFORMANCE.md).

Platform key stores, user interface, a deployed relay, and calendar and storage
adapters are not exercised here.

`messages` refuses a `body_type` under an intent that does not carry it
(`intent_body_mismatch`). No shared vector covers that combination.

L4 consent/mandate lifecycle and ICS export are not implemented here. They are
outside the interoperable L1-L3 wire surface, and L4 has no protocol carriage.
The JWS mandate purpose is recognized to prevent cross-purpose confusion; that
is not a claim of consent enforcement.

## Security limits

No forward secrecy, post-compromise recovery, first-contact human identity proof,
metadata privacy from the relay, availability guarantee, or cryptographic proof
of peer-human approval. The `PairSecret` resists a future quantum attacker only while
X-Wing does; an attacker with both the X25519 and the X-Wing private key of a device
reads that pair's history. These are protocol limitations, not features a port may
silently change.

Cryptographic operations use existing Rust crates rather than handwritten primitives.
CI checks the locked dependencies against the RustSec advisory database; that is not a
proof of cryptographic safety. This crate forbids unsafe Rust; its dependencies may use
unsafe internally. Report vulnerabilities as described in
[SECURITY.md](../../SECURITY.md).

## Licence

Apache-2.0; see the package-local [`LICENSE`](LICENSE).
