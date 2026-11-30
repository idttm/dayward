# Dayward for Rust

An independent Rust implementation of the Dayward v0.1 protocol: identities, sealed
envelopes, three-leg connect, one-scan pairing, messages and the relay client. It was
written from [`Spec/`](../../Spec) and the shared vectors, not translated from another
implementation; a few one-scan points were read from the Swift reference while the
specification did not yet cover them.

This is pre-1.0 code. It has had no independent security audit. Passing the vectors
does not prove that an application is deployed safely or that the peer's human agreed
to anything.

## Requirements and install

Rust **1.99+** (CI uses 1.99.1). The crate is not on crates.io, and publication is
disabled in the manifest. Depend on a tag or on a checkout:

```toml
[dependencies]
dayward = { git = "https://github.com/idttm/dayward", tag = "v0.6.0" }
# or: dayward = { path = "../dayward/ports/rust" }
```

The default `http-client` feature supplies a blocking HTTPS adapter backed by
reqwest/rustls. Disable default features for protocol-only use with an injected
transport. `Cargo.lock` is committed for reproducible repository checks; downstream
packages choose their own resolution.

## Example

Seal a message, carry it through a relay, open it. The relay mailbox of an active pair
is the derived **mailbox address**
([TRANSPORT.md §13.11](../../Spec/TRANSPORT.md#1311-the-long-term-mailbox-address--derived-from-the-shared-secret-not-from-the-pairid)),
never the bare `pairId`, which anyone who saw both DIDs can compute. There is no public
relay; `relay.example.com` stands for yours.

```rust
use dayward::crypto::{mailbox_address, open_signed, pair_id, seal_signed, PairIdentity};
use dayward::transport::{ClientError, HttpTransport, RelayClient};
use dayward::wire::{canonical_json, parse_json};

/// Append one signed envelope, then read the mailbox back.
fn exchange<T: HttpTransport>(
    transport: T,
    mailbox: &str,
    message_id: &str,
    jws: &str,
) -> Result<Vec<String>, ClientError> {
    let mut relay = RelayClient::new("https://relay.example.com", transport, false)?;
    let body = canonical_json(&serde_json::json!({ "jws": jws }))?;
    let body = String::from_utf8(body).expect("canonical JSON is UTF-8");
    relay.append(mailbox, message_id, &body)?;
    let mut received = Vec::new();
    for message in relay.list_default(mailbox, 0)?.messages {
        // Anyone holding the mailbox id can write to it: skip a row that does not decode.
        let Ok(wrapper) = parse_json(message.body.as_bytes()) else {
            continue;
        };
        if let Some(jws) = wrapper["jws"].as_str() {
            received.push(jws.to_owned());
        }
    }
    Ok(received)
}

fn main() -> dayward::Result<()> {
    // Each side generates a fresh identity for this one relationship.
    let alice = PairIdentity::generate()?;
    let bob = PairIdentity::generate()?;
    let (alice_did, bob_did) = (alice.did()?, bob.did()?);
    let pair = pair_id(&alice_did, &bob_did)?;

    let jws = seal_signed(&alice, &bob_did, &bob.agreement_public(), &pair, b"hello")?;
    let mailbox = mailbox_address(alice.agreement_secret(), &bob.agreement_public(), &pair)?;
    // With the `http-client` feature, pass an `http_client::HttpsTransport` to `exchange`:
    // exchange(transport, &mailbox, message_id, &jws)

    let plaintext = open_signed(
        &jws,
        &alice.signing_public(),
        bob.agreement_secret(),
        &alice.agreement_public(),
        &pair,
        &bob_did,
    )?;
    assert_eq!(plaintext, b"hello");
    assert_eq!(
        mailbox,
        mailbox_address(bob.agreement_secret(), &alice.agreement_public(), &pair)?
    );
    Ok(())
}
```

The example is compiled and run as a documentation test. Generate each message ID from
a CSPRNG, persist it, and reuse it when an append is retried.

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
| `crypto` | Pairwise identities, strict DID/JWS, sender/recipient/pair-bound envelopes, the mailbox address, all confirmation legs, zeroizing key containers |
| `connect` | Complete three-leg handshake with state-conditioned durable CAS; ACK retained before activation; validated storage recovery |
| `one_scan` | QR/deposit/claim/decline/lock receipt; `FirstContact` wrapper seal/open (its agreement key is unsigned: use the key inside the opened deposit); receipt before CheckCode, persisted before it is sent; durable local approval; fresh decline check and recoverable confirmation outbox |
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
production keys).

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
directory comes from its argument or `DAYWARD_VECTORS`; it requires the twelve sets
(286 cases), each non-empty with unique case names, and no unknown set; it compares
per-set counts and the framed vectors digest with `Spec/vector_manifest.json`
(`DAYWARD_VECTOR_MANIFEST` overrides the path); it prints one `DAYWARD_RECEIPT` line
and exits non-zero unless every case ran and passed. It has only the full profile, so
`DAYWARD_REQUIRE_FULL=1` changes nothing. An unregistered case kind or leg fails its
case even when the case expects a rejection. `tests/conformance_gate.rs` runs the
binary against the committed corpus and against missing, empty, partial, duplicate
and unknown inventories, a missing manifest and a wrong expected output.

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
of peer-human approval. A compromised agreement key compromises that pair's
history. These are v0.1 limitations, not features a port may silently change.

Cryptographic operations use existing Rust crates rather than handwritten primitives.
CI checks the locked dependencies against the RustSec advisory database; that is not a
proof of cryptographic safety. This crate forbids unsafe Rust; its dependencies may use
unsafe internally. Report vulnerabilities as described in
[SECURITY.md](../../SECURITY.md).

## Licence

Apache-2.0; see the package-local [`LICENSE`](LICENSE).
