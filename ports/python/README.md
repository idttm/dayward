# dayward: the Dayward protocol in Python

A library for the [Dayward protocol](../../README.md): `did:key` identities, the three-leg connect
handshake and one-scan QR pairing, the hybrid post-quantum pair secret, sealed and composite-signed
envelopes, link carriage and the relay mailbox client. It implements the message formats and the
cryptography; storage, user interface and human approval are yours.

> **Status: wire 0.2 (Dayward 0.7).** All 330 cases of the fifteen vector sets in
> [`Spec/vectors/`](../../Spec/vectors/) pass. Pairing is hybrid: X25519 and X-Wing
> (ML-KEM-768 + X25519, draft-connolly-cfrg-xwing-kem-09) feed the `PairSecret`, and envelopes and
> PQ carriers carry a composite ML-DSA-65 + Ed25519 signature (`DW-MLDSA65-Ed25519-v1`). Wire 0.1
> (Dayward 0.6) peers are refused as `legacy_protocol`, never served.

Requires Python 3.11 or later. The only runtime dependency is
[`cryptography`](https://pypi.org/project/cryptography/) **51.0.0 or later**: it provides Ed25519,
X25519, HKDF, ChaCha20-Poly1305, ML-DSA-65 with a context string and ML-KEM-768 from a 64-byte seed.
The X-Wing combiner (SHAKE256 key expansion, SHA3-256 combiner) is written here from the draft with
`hashlib`. No pure-Python lattice code is involved. The port is checked against the draft's Appendix C
vectors and the FIPS 203/204 known-answer files shipped with `cryptography_vectors` 51.0.0.

## Install

The package is not on PyPI. Install it from a tag:

```bash
pip install "dayward @ git+https://github.com/idttm/dayward.git@v0.7.0#subdirectory=ports/python"
```

or from a checkout:

```bash
pip install -e ports/python
```

## Identity

```python
from dayward import Identity

alice = Identity.generate()      # Ed25519 + X25519 + ML-DSA-65 + X-Wing; one identity PER PEER
seeds = dict(
    signing=alice.signing_private_bytes,           # 32 bytes each: persist these four
    agreement=alice.agreement_private_bytes,
    pq_signing_seed=alice.pq_signing_seed,
    kem_seed=alice.kem_key.seed,
)
assert Identity.from_private_bytes(**seeds).did == alice.did
```

The DID is still the Ed25519 `did:key`. The ML-DSA-65 key is not in the DID: a peer learns it during
pairing (committed to by SHA-256 in leg 1 or the QR) and **pins** it.

## Connect two peers

The handshake is three EdDSA-signed links that a **human** carries, plus two composite-signed PQ
carriers that ride the relay because they do not fit in a link (a link stays under 1 536 bytes).
Each carrier is POSTed **before** its link is shared. Both devices are in one process here.

```python
from datetime import datetime, timezone
from dayward import (
    Identity, LinkKind, RelayClient, complete_as_responder, make_accept, make_ack, make_request,
    open_connect_link,
)

relay = RelayClient("https://relay.example.com")           # your own relay
fetch = lambda mailbox: [m.body for m in relay.drain(mailbox)]
alice, bob = Identity.generate(), Identity.generate()
now = datetime.now(timezone.utc)

# leg 1 (Alice): persist `request`; it holds the exact JWS the ack is checked against.
request = make_request(alice, display_name="Alice")
send_to_bob(request.link)

# leg 2 (Bob): grammar, caps, pinned purpose, proof of possession, session binding, freshness.
leg1 = open_connect_link(request.link, LinkKind.CONNECT_REQUEST, now=now)
# Show leg1.body.display_name to a human and get an affirmative action HERE.
accept = make_accept(bob, leg1, display_name="Bob")
relay.append(accept.carrier.mailbox, message_id=accept.carrier.message_id, body=accept.carrier.body)
store(accept.awaiting)                                     # Bob's awaiting-ack row
send_to_alice(accept.link)

# leg 3 (Alice): session, peer, request_hash, X25519 tag, then the accept carrier; encapsulate.
leg2 = open_connect_link(accept.link, LinkKind.CONNECT_ACCEPT, now=now)
ack = make_ack(alice, request, leg2, fetch_carriers=fetch)
relay.append(ack.carrier.mailbox, message_id=ack.carrier.message_id, body=ack.carrier.body)
store(ack.link)                                            # mint and keep it BEFORE activating
activate(ack.pair)
send_to_bob(ack.link)

# Bob: session, signer = recorded initiator, accept_hash, ack carrier + leg-1 commitment,
# decapsulate, PairSecret-keyed ack tag.  Nothing is written before it returns.
leg3 = open_connect_link(ack.link, LinkKind.CONNECT_ACK)
activate(complete_as_responder(bob, accept.awaiting, leg3, fetch_carriers=fetch))
```

Every refusal is a `DaywardError` with a stable `reason`: `LinkError` (`stage` says which gate),
`ConnectFlowError` (`session_mismatch`, `peer_mismatch`, `request_hash_mismatch`,
`accept_hash_mismatch`, `key_confirmation_failed`, `carrier_missing`, `carrier_too_large`,
`carrier_hash_mismatch`, `carrier_signer_mismatch`, `carrier_binding_mismatch`,
`pq_signing_key_commitment_mismatch`), `JWSError`, `PairSecretError`. An ack link older than the
relay's 30-day retention fails as `carrier_missing`: ask for a new link.

## One-scan pairing

```python
from datetime import timedelta
from dayward import one_scan as os

shown = os.make_invite(alice, display_name="Alice", session_id=sid, expires_at=now + timedelta(minutes=5))
show_qr(shown.qr_text)                                     # the QR commits to Alice's ML-DSA-65 key

scanned = os.scan_invite(qr_text)                          # Bob; hashes the RAW scanned bytes
sent = os.make_deposit(scanned, bob, display_name="Bob")   # post sent.body to scanned.mid

received = os.open_deposit(body, shown=shown, initiator=alice)   # lock ONE deposit durably first
receipt = os.make_lock_receipt(received, shown=shown, initiator=alice)

_, pinned = os.open_lock_receipt(receipt, scanned=scanned, responder=bob, sent=sent)
# Both show os.shower_check_code(...) / os.scanner_check_code(...); each human confirms.
confirm, alice_pair = os.make_confirm(received, shown=shown, initiator=alice)   # X-Wing encapsulation
bob_pair = os.open_confirm(confirm, scanned=scanned, responder=bob, sent=sent,
                           pinned_pq_signing_public_key=pinned)
```

The scanner checks the shower's ML-DSA-65 key against the QR commitment **before** it verifies
anything, then pins it; the shower requires the wrapper's keys to equal the signed deposit's. A
Dayward 0.6 QR (no commitment) is refused as `legacy_protocol`. Decline with
`make_shower_decline` / `make_scanner_decline` and check for one immediately before activating.

## Seal a message

```python
from dayward import open_signed_envelope, seal_signed_envelope

signed = seal_signed_envelope(
    b"hello", signing_key=alice.composite_signing_key, pair_secret=alice_pair.pair_secret,
    sender_did=alice.did, recipient_did=bob.did, pair_id=alice_pair.pair_id,
)
_, plaintext = open_signed_envelope(
    signed,
    peer_verifying_key=bob_pair.peer_verifying_key,        # DID key + PINNED ML-DSA-65 key, from YOUR record
    pair_secret=bob_pair.pair_secret, pair_id=bob_pair.pair_id, expected_recipient_did=bob.did,
)
relay.append(alice_pair.mailbox_address, message_id=str(uuid4()), body=signed.to_canonical_bytes().decode())
```

`mailbox_address` is the relay mailbox id of an active pair
([TRANSPORT §13.11](../../Spec/TRANSPORT.md)), keyed from the `PairSecret`. Never use the bare
`pair_id` there: anyone who saw both DIDs can compute it. The `pair_id` stays the envelope's
`pair_id` and the dedupe key; the one-scan bootstrap mailbox keeps its own id.

## Send it through a relay

There is no public relay. Run your own and use its origin. Anyone who holds a mailbox id can write
to it, so a body that fails to parse or to open must be skipped, not treated as a reason to stop.
`drain` pages until an empty page, asks for smaller pages when one is over `max_response_bytes`, and
advances its cursor only for a safe, self-consistent page. Reuse a `message_id` on retry; a carrier's
`message_id` is its hash, so its retry is idempotent by construction. Network failures are `OSError`.

## Rules the library cannot enforce for you

* `peer_verifying_key` (the DID's Ed25519 key and the **pinned** ML-DSA-65 key) and the `PairSecret`
  come from **your own stored record** of the pair, never from the message you are opening.
* Persist `OutgoingRequest` (initiator) and `AwaitingAck` (responder); the next leg is checked against
  them, never against the message in hand.
* POST a carrier before sharing its link; persist the ack link before activating (PROTOCOL §8.8).
* Deduplicate on `(pair_id, header.message_id)` before any side effect.
* Keep the compact JWS string as received. `request_hash` and `accept_hash` are digests of that string.
* One-scan: lock one deposit atomically and durably, verify the lock receipt before showing the check
  code, keep human approval separate, re-read the clock before every irreversible step.
* `LINK_HOST` is the host the conformance vectors use. Pass your own `host`.

## API map

| Module | What it holds |
|---|---|
| `did_key` | `did:key` encode and decode, point validation |
| `pair_id`, `mailbox_address` | the pair identifier; the PairSecret-keyed mailbox address |
| `identity` | Ed25519, X25519, ML-DSA-65 and X-Wing keys and the DID |
| `pq` | X-Wing (draft-09), ML-DSA-65 from seed, the composite signature and its `M'` |
| `pair_secret` | the hybrid `PairSecret` (§8.9), both transcripts, `EstablishedPair` |
| `jws` | compact JWS with seven pinned purposes; legacy 0.6 headers refused first |
| `canonical` | canonical JSON, strict JSON decoding, timestamps |
| `wire` | message header, every `body_type`, connect legs and carriers, envelope types |
| `envelope` | PairSecret and bootstrap (one-scan) seal and open, composite sign and verify |
| `key_confirmation` | `rdv-kc-v1` X25519 tags and `dayward/kc/v2` PairSecret tags |
| `connect` | the connect flow, PQ carriers, leg hashes, freshness, role slots |
| `one_scan` | QR, deposit, receipt, confirm, decline, check code, first-contact wrapper, the flow |
| `links` | `/i/` (`#p=`) and `/connect*` (`#j=<compact JWS>`) links, size caps before decode |
| `relay` | relay DTOs, error mapping, cursor rule, synchronous HTTP client |
| `errors` | one exception per domain, each with a stable reason string |
| `conformance` | the vector runner |

## Conformance

```bash
cd ports/python
pip install -e ".[test]"
python -m pytest
python -m dayward.conformance --profile full --json
```

The full profile runs all 330 cases of the fifteen vector sets in `Spec/vectors` (override with
`DAYWARD_VECTORS` or `--vectors`) and checks their counts and digest against
`Spec/vector_manifest.json`. A missing set or a skipped case fails it. There is also a `core`
profile that leaves out one-scan and never claims full conformance. See
[docs/CONFORMANCE.md](../../docs/CONFORMANCE.md). Conformance does not certify an application's
storage, consent or user interface.

## Not implemented

| | Why |
|---|---|
| Persistence and the state transitions | Their security rests on values in your storage. The flow functions return what to store. |
| Deduplication | Mandatory ([MESSAGES §9.5](../../Spec/MESSAGES.md)) and storage-shaped. |
| Derandomized X-Wing encapsulation | `cryptography` encapsulates with fresh randomness only; the draft's encapsulation vectors are checked by decapsulation. |
| `Mandate` | No `body_type` carries one. `JWSPurpose.MANDATE` verifies one you already hold. |
| Retry scheduling | `RelayError.retry_after_seconds` and `RelayErrorCode.is_retryable` say what to do. |
| An async client | Override `RelayClient._request` to use another HTTP library. |
| `meet.group.v1`, `task.handoff.v1` | Reserved names with no wire shape. |

## Choices the specification leaves open

* A `/connect*` link reports every grammar failure as `invalid_link` (a 0.6 `#p=` fragment included),
  but keeps `payload_too_large` and `wrong_host` distinct. A 0.6 leg inside a `#j=` link is
  `legacy_protocol` at the purpose gate.
* `build_connect_link` refuses a link over 1 536 UTF-8 bytes (`link_too_long`); `parse_link` applies
  only the 32 768-byte fragment and 24 576-byte payload caps.
* A low-order X25519 point inside an X-Wing ciphertext is refused (`decapsulation_failed`) instead of
  yielding an all-zero `ss_X`.
* A later one-scan message whose ML-DSA-65 key differs from the pinned one is
  `pinned_pq_signing_key_mismatch`.
* `undecodable` and `response_too_large` are this client's own relay codes.

## Licence

Apache-2.0, see [LICENSE](LICENSE).
