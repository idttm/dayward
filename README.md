# Dayward

[![Protocol validation](https://github.com/idttm/dayward/actions/workflows/protocol-validation.yml/badge.svg)](https://github.com/idttm/dayward/actions/workflows/protocol-validation.yml)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**An open protocol that lets two people's AI assistants work out a plan together, and leaves the
commitment to the people.**

Your assistant and mine exchange candidate times, a title and a place as structured, end-to-end
encrypted proposals. Then they stop. An assistant may only ever *propose*; saying yes is a human act
on both sides.

This repository holds the specification, the conformance vectors, a Swift reference implementation
and five independent ports: Python, TypeScript, Go, Kotlin and Rust.

> **Status: pre-1.0, protocol version `0.1`, not independently audited.** Message bytes are pinned by
> the vectors. APIs can change, and a release before 1.0 can change behaviour that both peers must
> agree on; [`CHANGELOG.md`](CHANGELOG.md) says so each time. Both peers should run compatible
> releases. See [`docs/VERSIONING.md`](docs/VERSIONING.md).

## How it works

```mermaid
sequenceDiagram
    autonumber
    actor Alice
    participant A as Alice's assistant
    participant R as Relay (blind mailbox)
    participant B as Bob's assistant
    actor Bob

    Note over Alice,Bob: Pairing: three signed links carried by the people themselves
    A->>B: ConnectRequest (Alice's fresh keys for this pair)
    Bob->>B: accepts the pairing
    B->>A: ConnectAccept (Bob's fresh keys + key confirmation)
    A->>B: ConnectAck (key confirmation)
    Note over A,B: Both derive the pairId and a secret mailbox address

    Note over Alice,Bob: Planning: signed, encrypted messages through the relay
    A->>R: Proposal (times, title, place)
    R->>B: ciphertext only
    B->>R: CounterProposal (at most 2 rounds)
    R->>A: ciphertext only
    A-->>Alice: "Thursday 18:00?"
    B-->>Bob: "Thursday 18:00?"
    Alice->>A: confirms
    Bob->>B: confirms
    A->>R: Finalize
    R->>B: ciphertext only
```

Four ideas carry the design:

- **Propose only.** The protocol has no message that commits a person to something. Each side owes
  its own human a confirmation step. Nothing on the wire can prove that the *other* human looked.
- **Pairwise identity.** Each relationship gets its own signing and agreement keys. There is no
  directory, no account and no key that links a person across their contacts.
- **Blind relay.** The relay stores ciphertext in mailboxes and never holds a decryption key.
- **Vectors beat prose.** Every implementation runs the same JSON files. If a vector and the text
  disagree, the text has the bug.

## What it does not protect

Please read this before you build on it.

- **End-to-end encryption is not metadata privacy.** The relay sees both identifiers, the `pairId`,
  message sizes, timing and IP addresses ([TRANSPORT §13.9](Spec/TRANSPORT.md#139-what-a-blind-mailbox-can-still-see)).
- **No forward secrecy and no recovery after a key is stolen.** Agreement keys are static for the life
  of a pair.
- **No defence against an attacker who replaces the first link.** Compare fingerprints over another
  channel if that matters.
- **No version negotiation, key rotation, groups, or wire-level consent enforcement.**

The complete list is [SECURITY §15.2](Spec/SECURITY.md#152-what-v01-does-not-guarantee); the threat
model is [PROTOCOL §1.2](Spec/PROTOCOL.md#12-the-threat-model-stated-plainly).

## Implementations

| Language | Path | Package | Requires | Relay HTTP client |
|---|---|---|---|---|
| Swift (reference) | [`Sources/DaywardKit`](Sources/DaywardKit) | `DaywardKit` | Swift 6.0+ · iOS 26+, macOS 26+, Linux | No, transport is a protocol |
| Python | [`ports/python`](ports/python) | `dayward` | Python 3.11+ | Yes |
| TypeScript | [`ports/typescript`](ports/typescript) | `@dayward/kit` | Node 22.18+ | Yes |
| Go | [`ports/go`](ports/go) | `github.com/idttm/dayward/ports/go` | Go 1.27+ | Yes |
| Kotlin | [`ports/kotlin`](ports/kotlin) | `dayward:dayward-kotlin` | JVM 17+, Kotlin 2.1 | No, types and preflight only |
| Rust | [`ports/rust`](ports/rust) | `dayward` | Rust 1.99+ | Yes, optional feature |

Each port was written from [`Spec/`](Spec) and the vectors, not translated from the Swift code (its
README names any exception). That is what makes a disagreement between them informative. All of them run every vector set, one-scan
pairing included. They are protocol libraries: storage, human approval and UI belong to your
application.

## Install

Nothing is published to a package registry yet. Install from this repository. If a package
called `dayward` or `@dayward/kit` appears on PyPI, npm, crates.io or Maven Central, it is not ours
unless this README says so.

**Swift**

```swift
.package(url: "https://github.com/idttm/dayward.git", .upToNextMinor(from: "0.7.1"))
// then: .product(name: "DaywardKit", package: "dayward")
```

**Python**

```bash
pip install "dayward @ git+https://github.com/idttm/dayward.git@v0.6.0#subdirectory=ports/python"
```

**Go** (its tags carry the `ports/go/` prefix; you still write the plain version)

```bash
go get github.com/idttm/dayward/ports/go@v0.6.0
```

**Rust**

```toml
[dependencies]
dayward = { git = "https://github.com/idttm/dayward.git", tag = "v0.6.0" }
```

**TypeScript** (npm cannot install a subdirectory of a git repository, so clone and build)

```bash
git clone --branch v0.6.0 https://github.com/idttm/dayward.git
cd dayward/ports/typescript && npm ci && npm run build
npm install /path/to/dayward/ports/typescript   # from your own project
```

**Kotlin**: see [`ports/kotlin/README.md`](ports/kotlin/README.md).

## Quick start

Two parties, one encrypted message, and the mailbox both of them address. In a real client the peer's
keys come from a completed pairing ([PROTOCOL §8](Spec/PROTOCOL.md#8-the-connect-handshake)), never
from a message.

**Swift**

```swift
import Foundation
import DaywardKit

let alice = PairIdentity(), bob = PairIdentity()   // fresh for every relationship
let pairId = PairID.derive(alice.did, bob.did)

let sealed = try Envelope.seal(plaintext: Data("hello".utf8), from: alice,
                               to: bob.publicIdentity, pairId: pairId)
let signed = try SignedEnvelope.sign(sealed, with: alice.signing)

let received = try signed.verifyAndExtract(with: alice.signing.publicKey)
let plaintext = try Envelope.open(received, with: bob.agreement,
                                  senderAgreementKey: alice.agreement.publicKey,
                                  pairId: pairId, expectedRecipientDID: bob.did)

let mailbox = try MailboxAddress.derive(myAgreementKey: alice.agreement,
                                        peerAgreementKey: bob.agreement.publicKey,
                                        pairId: pairId)
```

<details>
<summary><b>Python</b></summary>

```python
from dayward import (Identity, derive_mailbox_address, derive_pair_id,
                     open_signed_envelope, seal_signed_envelope)

alice, bob = Identity.generate(), Identity.generate()
pair_id = derive_pair_id(alice.did, bob.did)

signed = seal_signed_envelope(
    b"hello",
    signing_private_key=alice.signing_key,
    sender_agreement_private_key=alice.agreement_private_bytes,
    recipient_agreement_public_key=bob.agreement_public_key,
    sender_did=alice.did, recipient_did=bob.did, pair_id=pair_id,
)
_, plaintext = open_signed_envelope(
    signed,
    peer_signing_public_key=alice.signing_public_key,
    recipient_agreement_private_key=bob.agreement_private_bytes,
    sender_agreement_public_key=alice.agreement_public_key,
    pair_id=pair_id, expected_recipient_did=bob.did,
)
mailbox = derive_mailbox_address(
    private_key=alice.agreement_private_bytes,
    peer_public_key=bob.agreement_public_key, pair_id=pair_id,
)
```

</details>

<details>
<summary><b>TypeScript</b></summary>

```ts
import { Ed25519PrivateKey, X25519PrivateKey, derivePairIdChecked, seal, openSigned,
         deriveMailboxAddress } from '@dayward/kit';

const alice = { sign: Ed25519PrivateKey.generate(), agree: X25519PrivateKey.generate() };
const bob = { sign: Ed25519PrivateKey.generate(), agree: X25519PrivateKey.generate() };
const pairId = derivePairIdChecked(alice.sign.toDid(), bob.sign.toDid());

const jws = seal({
  plaintext: new TextEncoder().encode('hello'),
  myAgreementPrivateKey: alice.agree, mySigningPrivateKey: alice.sign,
  peerAgreementPublicKey: bob.agree.publicKey,
  senderDid: alice.sign.toDid(), recipientDid: bob.sign.toDid(), pairId,
});
const plaintext = openSigned({
  compactJws: jws, peerSigningPublicKey: alice.sign.publicKey,
  myAgreementPrivateKey: bob.agree, peerAgreementPublicKey: alice.agree.publicKey,
  pairId, expectedRecipientDid: bob.sign.toDid(),
});
const mailbox = deriveMailboxAddress(alice.agree, bob.agree.publicKey, pairId);
```

</details>

Go, Kotlin and Rust samples are in [`ports/go`](ports/go/README.md),
[`ports/kotlin`](ports/kotlin/README.md) and [`ports/rust`](ports/rust/README.md).

There is no public relay. [`Spec/TRANSPORT.md`](Spec/TRANSPORT.md) defines the HTTP API of one; run
your own.

## Read next

| If you want to… | Read |
|---|---|
| Implement Dayward in another language | [`Spec/PROTOCOL.md`](Spec/PROTOCOL.md), then [`MESSAGES`](Spec/MESSAGES.md), [`TRANSPORT`](Spec/TRANSPORT.md), [`SECURITY`](Spec/SECURITY.md) |
| Check an implementation byte for byte | [`Spec/VECTOR_FORMAT.md`](Spec/VECTOR_FORMAT.md) and [`Spec/vectors/`](Spec/vectors) |
| Claim conformance, or run the gates | [`docs/CONFORMANCE.md`](docs/CONFORMANCE.md) |
| Avoid the mistakes ports make | [`ports/README.md`](ports/README.md) |
| Validate structure with JSON Schema | [`Sources/DaywardKit/Schemas`](Sources/DaywardKit/Schemas/README.md) |
| Report a vulnerability | [`SECURITY.md`](SECURITY.md) |
| Contribute | [`CONTRIBUTING.md`](CONTRIBUTING.md) |

## Repository layout

```
Spec/                 normative specification, conformance vectors and their pinned manifest
Sources/DaywardKit/   Swift reference implementation and JSON Schemas
Tests/                Swift test suite, including the vector runner
ports/                independent ports: go, kotlin, python, rust, typescript
tools/                cross-runtime interoperability matrix and release-gate checks
docs/                 conformance, versioning and proposals
```

## Licence

[Apache-2.0](LICENSE). Each `ports/*` directory carries its own copy because each can be packaged
alone.
