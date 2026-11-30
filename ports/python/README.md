# dayward: the Dayward protocol in Python

A library for the [Dayward protocol](../../README.md): `did:key` identities, the three-leg connect
handshake, sealed and signed envelopes, link carriage and the relay mailbox client. It implements the
message formats and the cryptography; storage, user interface and human approval are yours.

Requires Python 3.11 or later. The only runtime dependency is
[`cryptography`](https://pypi.org/project/cryptography/). Install a current release of it; the port is
tested with 46.0.

## Install

The package is not on PyPI. Install it from a tag:

```bash
pip install "dayward @ git+https://github.com/idttm/dayward.git@v0.6.0#subdirectory=ports/python"
```

or from a checkout:

```bash
pip install -e ports/python
```

## Seal a message

```python
from dayward import (
    Identity, derive_mailbox_address, derive_pair_id, open_signed_envelope, seal_signed_envelope,
)

alice, bob = Identity.generate(), Identity.generate()      # one identity PER PEER
pair_id = derive_pair_id(alice.did, bob.did)               # sorted, so both sides agree

signed = seal_signed_envelope(
    b"hello",
    signing_private_key=alice.signing_key,
    sender_agreement_private_key=alice.agreement_private_bytes,
    recipient_agreement_public_key=bob.agreement_public_key,
    sender_did=alice.did, recipient_did=bob.did, pair_id=pair_id,
)

_, plaintext = open_signed_envelope(
    signed,
    peer_signing_public_key=alice.signing_public_key,      # from YOUR record of the pair
    recipient_agreement_private_key=bob.agreement_private_bytes,
    sender_agreement_public_key=alice.agreement_public_key,
    pair_id=pair_id, expected_recipient_did=bob.did,
)

mailbox = derive_mailbox_address(
    private_key=alice.agreement_private_bytes,
    peer_public_key=bob.agreement_public_key,
    pair_id=pair_id,
)
```

`mailbox` is the relay mailbox id of an active pair
([TRANSPORT §13.11](../../Spec/TRANSPORT.md#1311-the-long-term-mailbox-address--derived-from-the-shared-secret-not-from-the-pairid)).
Never use the bare `pair_id` there: anyone who saw both DIDs can compute it and fill the mailbox. The
`pair_id` stays the envelope's `pair_id` and the dedupe key, and the one-scan deposit mailbox keeps
its own id. Both peers must use the same rule.

## Send it through a relay

There is no public relay. Run your own and use its origin.

```python
from uuid import uuid4
from dayward import DaywardError, RelayClient, SignedEnvelope

relay = RelayClient("https://relay.example.com")
relay.append(
    mailbox,
    message_id=str(uuid4()),                               # reuse the id on retry
    body=signed.to_canonical_bytes().decode(),             # {"jws":"…"}
)

for message in relay.drain(mailbox, since=0):
    try:
        envelope, plaintext = open_signed_envelope(
            SignedEnvelope.from_canonical_bytes(message.body),
            peer_signing_public_key=alice.signing_public_key,
            recipient_agreement_private_key=bob.agreement_private_bytes,
            sender_agreement_public_key=alice.agreement_public_key,
            pair_id=pair_id, expected_recipient_did=bob.did,
        )
    except DaywardError:
        continue                                           # not from this peer, skip the row
```

Anyone who holds the mailbox id can write to it, so a body that fails to parse or to open must be
skipped, not treated as a reason to stop. `drain` pages until an empty page, asks for smaller pages
when one is over `max_response_bytes`, and advances its cursor only for a safe, self-consistent page.
`RelayError` with `RESPONSE_TOO_LARGE` means one row alone did not fit. Network failures are `OSError`
(`urllib.error.URLError`, `TimeoutError`, `ConnectionError`). `timeout` is per HTTP exchange: one call
that asks for smaller pages, or drains several, makes several exchanges and can take several times as
long.

## Connect two peers

The handshake is three signed messages that a **human** carries: a link pasted into a chat, a scanned
code. Both devices are in one process here for brevity.

```python
from datetime import datetime, timezone
from uuid import uuid4

from dayward import (
    ConfirmationLeg, ConnectAccept, ConnectAck, ConnectRequest, Identity, JWSPurpose, LinkKind,
    SignedEnvelope, build_connect_link, confirmation_tag, decode_did_key, parse_link,
    verify_compact, verify_confirmation_tag,
)
from dayward.connect import (
    check_freshness, jws_digest, role_slots_for_produce, role_slots_for_verify,
)

HOST = "share.example.com"                                 # your own link host
alice, bob = Identity.generate(), Identity.generate()
session_id, now = str(uuid4()), datetime.now(timezone.utc)


def wrap(jws: str) -> bytes:
    return SignedEnvelope(jws=jws).to_canonical_bytes()    # {"jws":"…"}, the same for every leg


# ---- leg 1: Alice mints a request and sends the link to Bob, out of band.
request = ConnectRequest(
    display_name="Alice", signing_did=alice.did,
    agreement_public_key=alice.agreement_public_key,
    sent_at=now, session_id=session_id,
)
leg1 = alice.sign(request.to_canonical_bytes(), JWSPurpose.CONNECT_REQUEST)
link1 = build_connect_link(
    kind=LinkKind.CONNECT_REQUEST, session_id=session_id, payload=wrap(leg1), host=HOST,
)

# ---- leg 2: Bob parses, verifies, ASKS A HUMAN, then answers with a confirmation tag.
received = parse_link(link1, host=HOST).decode_payload()   # grammar, size caps, pinned purpose
verify_compact(received.jws, JWSPurpose.CONNECT_REQUEST,   # proof of possession
               decode_did_key(received.body.signing_did))
check_freshness(received.body.sent_at, now=now)
# Show received.body.display_name to a human and get an affirmative action HERE.
# Nothing may be persisted as a relationship before that.
bob_slots = role_slots_for_produce(                        # keyed by ROLE, never by sender
    my_did=bob.did, my_agreement_public_key=bob.agreement_public_key,
    peer_did=received.body.signing_did,
    peer_agreement_public_key=received.body.agreement_public_key,
    i_am_initiator=False,
)
accept = ConnectAccept(
    display_name="Bob", signing_did=bob.did,
    agreement_public_key=bob.agreement_public_key,
    sent_at=now, session_id=session_id,
    request_hash=jws_digest(received.jws),                 # over the STRING as sent
    key_confirmation=confirmation_tag(
        leg=ConfirmationLeg.ACCEPT, session_id=session_id,
        binding_hash=jws_digest(received.jws), slots=bob_slots,
        my_agreement_private_key=bob.agreement_private_bytes,
        peer_agreement_public_key=received.body.agreement_public_key,
    ),
)
leg2 = bob.sign(accept.to_canonical_bytes(), JWSPurpose.CONNECT_ACCEPT)
link2 = build_connect_link(
    kind=LinkKind.CONNECT_ACCEPT, session_id=session_id, payload=wrap(leg2), host=HOST,
)

# ---- leg 3: Alice verifies Bob's tag against the request SHE sent, and acknowledges.
reply = parse_link(link2, host=HOST).decode_payload()
verify_compact(reply.jws, JWSPurpose.CONNECT_ACCEPT, decode_did_key(reply.body.signing_did))
check_freshness(reply.body.sent_at, now=now)
assert reply.body.request_hash == jws_digest(leg1)
alice_slots = role_slots_for_verify(
    my_did=alice.did, my_agreement_public_key=alice.agreement_public_key,
    peer_did=reply.body.signing_did,
    peer_agreement_public_key=reply.body.agreement_public_key,
    i_am_initiator=True,
)
verify_confirmation_tag(
    reply.body.key_confirmation, leg=ConfirmationLeg.ACCEPT, session_id=session_id,
    binding_hash=jws_digest(leg1), slots=alice_slots,
    my_agreement_private_key=alice.agreement_private_bytes,
    peer_agreement_public_key=reply.body.agreement_public_key,
)
# Alice's human approves here as well, before she stores the pair.
ack = ConnectAck(
    session_id=session_id, signing_did=alice.did, accept_hash=jws_digest(reply.jws),
    key_confirmation=confirmation_tag(
        leg=ConfirmationLeg.ACK, session_id=session_id,
        binding_hash=jws_digest(reply.jws), slots=alice_slots,
        my_agreement_private_key=alice.agreement_private_bytes,
        peer_agreement_public_key=reply.body.agreement_public_key,
    ),
)
leg3 = alice.sign(ack.to_canonical_bytes(), JWSPurpose.CONNECT_ACK)
link3 = build_connect_link(
    kind=LinkKind.CONNECT_ACK, session_id=session_id, payload=wrap(leg3), host=HOST,
)

# ---- Bob checks leg 3 against his STORED row (bob_slots, leg2), never against the ack itself.
final = parse_link(link3, host=HOST).decode_payload()
verify_compact(final.jws, JWSPurpose.CONNECT_ACK, decode_did_key(bob_slots.initiator_did))
assert final.body.signing_did == bob_slots.initiator_did
assert final.body.accept_hash == jws_digest(leg2)
verify_confirmation_tag(
    final.body.key_confirmation, leg=ConfirmationLeg.ACK, session_id=session_id,
    binding_hash=jws_digest(leg2), slots=bob_slots,
    my_agreement_private_key=bob.agreement_private_bytes,
    peer_agreement_public_key=bob_slots.initiator_agreement_public_key,
)
```

## Rules the library cannot enforce for you

* `peer_signing_public_key` and `sender_agreement_public_key` come from **your own stored record** of
  the pair, never from the message you are opening. `open_signed_envelope` derives the signer's DID
  from that key and requires it to equal `sender_did`, so nobody can strip the signature and sign the
  same bytes with their own key.
* Role slots are keyed by **initiator/responder**, not by who sent the leg.
* Deduplicate on `(pair_id, header.message_id)` before any side effect. The envelope has no replay
  protection.
* Keep the compact JWS string as received. `request_hash` and `accept_hash` are digests of that
  string.
* `OneScanFirstContactMessage.open` does not authenticate the wrapper's
  `sender_agreement_public_key`. Use the key inside the signed payload and reject the message when the
  two differ. See also [one-scan entry points](../README.md#one-scan-entry-points).
* `LINK_HOST` is the host the conformance vectors use. Pass your own `host`.
* A link's scheme and host are case-sensitive, and whitespace is refused. Your application trims pasted
  text before it calls `parse_link`.

## API map

| Module | What it holds |
|---|---|
| `did_key` | `did:key` encode and decode, point validation |
| `pair_id`, `mailbox_address` | the pair identifier; the secret mailbox address |
| `identity` | an Ed25519 and X25519 key pair and its DID |
| `jws` | compact JWS with five pinned purposes |
| `canonical` | canonical JSON, strict JSON decoding, timestamps |
| `wire` | message header, all nine `body_type` values, connect legs, envelope types |
| `envelope` | seal, open, sign, verify |
| `key_confirmation`, `connect` | `rdv-kc-v1` tags; leg hashes, freshness, role slots |
| `one_scan` | QR, deposit, receipt, confirm, decline, check code, first-contact envelope |
| `links` | `/i/` and `/connect*` links, size caps before decode |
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

The full profile runs all 286 cases of the twelve vector sets and checks their counts and digest
against `Spec/vector_manifest.json`. A missing set or a skipped case fails it. There is also a `core`
profile that leaves out one-scan and never claims full conformance. See
[docs/CONFORMANCE.md](../../docs/CONFORMANCE.md). Conformance does not certify an application's
storage, consent or user interface.

## Not implemented

| | Why |
|---|---|
| The connect state machine and persistence | Its security rests on values in your storage. `dayward.connect` gives you the arithmetic. |
| Deduplication | Mandatory ([MESSAGES §9.5](../../Spec/MESSAGES.md#95-deduplication-is-mandatory)) and storage-shaped. |
| Freshness at parse time | `check_freshness` takes your `now`; the 72 h / 5 min numbers are application policy. |
| `Mandate` | No `body_type` carries one. `JWSPurpose.MANDATE` verifies one you already hold. |
| Retry scheduling | `RelayError.retry_after_seconds` and `RelayErrorCode.is_retryable` say what to do. `mailbox_full` is not retryable. |
| An async client | Override `RelayClient._request` to use another HTTP library. |
| `meet.group.v1`, `task.handoff.v1` | Reserved names with no wire shape. |
| Task delivery (MESSAGES §11) | `TaskState` and its transition rule are here; nothing transmits a task. |

## Choices the specification leaves open

* A `/connect*` link reports every grammar failure as `invalid_link`, but keeps `payload_too_large`
  and `wrong_host` distinct.
* `undecodable` and `response_too_large` are this client's own relay codes and are never adopted from
  a response body.
* Links are checked on the raw string: exactly `https://<host>/`, with no userinfo, port, query,
  percent-escape, dot segment, space or control character.

## Licence

Apache-2.0, see [LICENSE](LICENSE).
