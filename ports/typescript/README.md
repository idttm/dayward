# @dayward/kit: the Dayward protocol in TypeScript

A library for the [Dayward protocol](../../README.md): hybrid post-quantum pair identities
(`did:key` Ed25519 + ML-DSA-65, X25519 + X-Wing), the three-leg connect handshake with its PQ
carriers, the one-scan flow, sealed and composite-signed envelopes, link carriage and the relay
mailbox client. It implements the message formats and the cryptography; storage, user interface and
human approval are yours.

**Status: wire 0.2 (Dayward 0.7).** Version 0.7.0 of this package speaks only wire 0.2; a Dayward 0.6
token or QR is refused as `legacy_protocol`, so both devices must run 0.7.

Requires Node 22.18 or later. ESM only, strict TypeScript. Classical cryptography is `node:crypto`;
ML-DSA-65 and X-Wing come from [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum)
0.7.1, pinned exactly (with `@noble/curves`, `@noble/hashes` and `@noble/ciphers` 2.4.0 under it).

## Install

The package is not on npm. Build it from a checkout, then install it by path:

```bash
git clone --branch v0.7.0 https://github.com/idttm/dayward.git
cd dayward/ports/typescript && npm ci && npm run build
cd /path/to/your/project && npm install /path/to/dayward/ports/typescript
```

## Connect two peers

Three EdDSA-signed legs, each carried to the other device **by a human** as a link of at most 1536
bytes (`https://<host>/connect…/<session UUID>#j=<compact JWS>`), plus two composite-signed PQ
carriers that the legs name by capability and hash and that travel through a relay mailbox. Both
devices are in one process here for brevity; `relay` is any `RelayClient`.

```ts
import { randomUUID } from 'node:crypto';
import {
  Instant, PairIdentity, buildConnectLink, checkFreshness, completeConnectAsResponder,
  fetchConnectCarrierCandidates, makeConnectAccept, makeConnectAck, makeConnectRequest,
  parseConnectLink, postConnectCarrier,
} from '@dayward/kit';

const LINKS = { host: 'share.example.com' };                 // your own link host
const sessionId = randomUUID();

// ─── A, the initiator. A per-relationship identity: never reused across relationships. ───
const a = PairIdentity.generate();                           // persist its seeds in the keychain
const request = makeConnectRequest({ initiator: a, displayName: 'Alex', sentAt: Instant.now(), sessionId });
const link1 = buildConnectLink('request', request.compactJws, sessionId, LINKS);   // to B, by hand

// ─── B receives the link. Show displayName (unverified) and get an affirmative action. ───
const seenByB = parseConnectLink(link1, 'request', LINKS);
checkFreshness(seenByB.value.sentAt, Instant.now());
const b = PairIdentity.generate();
const accepted = makeConnectAccept({ receivedRequest: seenByB, responder: b, displayName: 'Bailey', sentAt: Instant.now() });
await postConnectCarrier(relay, accepted.carrier);           // X-Wing + ML-DSA keys, composite-signed
const link2 = buildConnectLink('accept', accepted.accept.compactJws, sessionId, LINKS);

// ─── A verifies leg 2 and its carrier, encapsulates, and derives the PairSecret. ───
const seenByA = parseConnectLink(link2, 'accept', LINKS);
const acked = makeConnectAck({
  sentRequest: request,                                      // from A's OWN row
  receivedAccept: seenByA,
  acceptCarrierCandidates: await fetchConnectCarrierCandidates(relay, seenByA.value.pqCarrierCapability),
  initiator: a,
});
await postConnectCarrier(relay, acked.carrier);
const link3 = buildConnectLink('ack', acked.ack.compactJws, sessionId, LINKS);
// acked.pairId, acked.pairSecret, acked.peer (pin peer.pqSigningPublicKey): A is active.

// ─── B checks leg 3 and its carrier against B's OWN record, then decapsulates. ───
const seenAck = parseConnectLink(link3, 'ack', LINKS);
const done = completeConnectAsResponder({
  receivedRequest: seenByB, sentAccept: accepted.accept, receivedAck: seenAck,
  ackCarrierCandidates: await fetchConnectCarrierCandidates(relay, seenAck.value.pqCarrierCapability),
  responder: b,
});
// done.pairSecret equals acked.pairSecret.
```

The carrier is selected by its SHA-256 among everything in the carrier mailbox, so junk written there
by anyone else is skipped; a missing, altered or oversized carrier is `carrier_missing`,
`carrier_hash_mismatch` or `carrier_too_large`, and A's ML-DSA key must hash to the leg-1 commitment
(`pq_signing_key_commitment_mismatch`). The lower-level pieces (`signConnectRequest`,
`verifyConnectAcceptCarrier`, `roleKeyedInputs`, `derivePairSecret`, …) stay exported.

## Seal a message

```ts
import {
  CompositeVerifyingKey, decodeSignedEnvelope, deriveMailboxAddress, encodeSignedEnvelope, openSigned, seal,
} from '@dayward/kit';

const jws = seal({
  plaintext: new TextEncoder().encode('hello'),
  mySigningKey: a.signing,                                   // Ed25519 + ML-DSA-65
  senderDid: a.did, recipientDid: b.did,
  pairId: acked.pairId, pairSecret: acked.pairSecret,
});
const body = encodeSignedEnvelope(jws);                      // {"jws":"…"}

const opened = openSigned({
  compactJws: decodeSignedEnvelope(body),
  peerSigningKey: CompositeVerifyingKey.fromDid(done.peer.did, done.peer.pqSigningPublicKey),   // YOUR record
  pairSecret: done.pairSecret, pairId: done.pairId, expectedRecipientDid: b.did,
});

const mailbox = deriveMailboxAddress(done.pairSecret, done.pairId);
```

`mailbox` is the relay mailbox id of an active pair
([TRANSPORT §13.11](../../Spec/TRANSPORT.md)), derived from the PairSecret. Never use the bare
`pairId` there: anyone who saw both DIDs can compute it and fill the mailbox. The `pairId` stays the
envelope's `pair_id` and the dedupe key, and the one-scan deposit mailbox keeps its own id.

## Send it through a relay

There is no public relay. Run your own and use its origin.

```ts
import { randomUUID } from 'node:crypto';
import { DaywardError, RelayClient } from '@dayward/kit';

const relay = new RelayClient({ baseUrl: 'https://relay.example.com' });
await relay.append(mailbox, { messageId: randomUUID(), body });   // reuse the id on retry

for await (const m of relay.drain(mailbox, 0)) {
  try {
    const compactJws = decodeSignedEnvelope(m.body);
    // openSigned(...) as above, then dedupe on (pairId, header.message_id) BEFORE any side effect.
  } catch (e) {
    if (!(e instanceof DaywardError)) throw e;                    // not from this peer: skip the row
  }
}
```

Anyone who holds the mailbox id can write to it, so a body that fails to parse or to open must be
skipped, not treated as a reason to stop. `drain` pages until an empty page, asks for smaller pages
when one is over `maxResponseBytes`, and advances its cursor only for a safe, self-consistent page.

A server's answer is a `RelayError` with a `case`. Everything else is a `DaywardError` with a `code`:
`transport_failed` and `response_timeout` are retryable network failures, `response_too_large` means
one row alone did not fit, and `insecure_relay_url` means the base URL was refused. `timeoutMs` is per
HTTP exchange: one call that asks for smaller pages, or drains several, makes several exchanges and can
take several times as long.

## One scan

The QR carries `initiator_pq_signing_key_commitment`; the deposit carries the scanner's X-Wing and
ML-DSA-65 keys; the confirm carries the X-Wing ciphertext; every first-contact wrapper carries its
sender's ML-DSA-65 key. `sealFirstContact` / `openFirstContact` (with `senderPq: { commitment }` and
the QR's `senderAgreementPublicKey` on the scanner's side, `{ pinned }` afterwards),
`checkDepositAgainstWrapper`, `checkOneScanBinding` (session and hash gates, run before the tag),
`oneScanPairSecretParties` with `encapsulatePairSecret` / `decapsulatePairSecret`, and a
PairSecret-keyed `one_scan_claim` tag make up the flow; `test/one-scan.test.ts` runs it end to end
and `test/spec-pass.test.ts` checks every refusal of TRANSPORT.md §13.10.3.

`encodeOneScan` and `encodeOneScanQR` are the sender's encoders: they truncate a display name to
whole grapheme clusters within 256 UTF-8 bytes (`truncatedDisplayName`). `makeConnectRequest` and
`makeConnectAccept` do the same. Every decoder refuses a longer name as `invalid_display_name`.

## Rules the library cannot enforce for you

- **Role slots are keyed by role.** `roleKeyedInputs` takes `myRole`, `me` and `peer`, never a
  "sender": `initiator` is whoever sent leg 1, on both devices, for every leg.
- **`me` is your local identity, `peer` is what you persisted**, never a value taken out of the
  message you are verifying. The same holds for `peerSigningKey` and `peerAgreementPublicKey`.
- **Pin the peer's ML-DSA-65 key** when the pair goes active and verify every envelope against it.
- **The PairSecret is long-term key material.** Keep it (and the identity seeds) in the keychain.
- **Deduplicate** on `(pairId, header.message_id)` before any side effect. The envelope has no replay
  protection.
- **Keep the compact JWS string as received.** `requestHash` and `acceptHash` are digests of it.
- `openFirstContact` cross-checks the wrapper's `senderAgreementPublicKey` against the key you pass
  (the QR's, or the pinned one) and opens with yours (`sender_agreement_key_mismatch`). Opening a
  deposit, call `checkDepositAgainstWrapper` before anything else. See also
  [one-scan entry points](../README.md#one-scan-entry-points).
- `DEFAULT_LINK_CONFIG` names the host the conformance vectors use. Pass your own `LinkConfig`.
- A link's scheme and host are case-sensitive, and whitespace is refused. Your application trims pasted
  text before it parses a link.

## API map

| Module | What it holds |
|---|---|
| `keys` | Ed25519 and X25519 keys, `did:key`, point validation |
| `pq` | ML-DSA-65, X-Wing, the composite key, `PairIdentity`, the key commitment |
| `pair-secret` | the hybrid PairSecret, its ten- and fourteen-field transcripts |
| `pair-id`, `mailbox-address` | the pair identifier; the secret mailbox address |
| `jws` | compact JWS with seven pinned purposes; 0.6 headers refused as `legacy_protocol` |
| `wire` | message header and all nine `body_type` values |
| `connect` | the three legs and two carriers, signing, proof of possession, carrier selection |
| `connect-flow` | make request / accept / ack, complete as responder, carrier relay glue |
| `envelope` | seal, open, `{"jws":"…"}`; PairSecret key, bootstrap key for first contact |
| `key-confirmation` | `rdv-kc-v1` (X25519) and `dayward/kc/v2` (PairSecret) keys and tags |
| `one-scan` | QR, deposit, receipt, confirm, decline, check code, first-contact envelope |
| `links` | `/i/` and `/connect*` links, size caps, freshness |
| `relay` | mailbox client, preflight, cursor, error mapping |
| `internal/` | strict and canonical JSON, base58, bytes, time, text validation |

## Conformance

```bash
npm ci
npm test
npm run typecheck
npm run build
```

`npm test` runs the unit tests and then all 343 cases of the fifteen vector sets, and checks their
counts and digest against `Spec/vector_manifest.json`. A missing set or a skipped case fails it. See
[docs/CONFORMANCE.md](../../docs/CONFORMANCE.md). Conformance does not certify an application's
storage, consent or user interface.

## Not implemented

- Persistence, the pending/active state machine, deduplication, the finalize nonce seen-set, the
  counter-round record and the finalize-to-proposal binding. They need your storage.
- Human confirmation and any user interface. Show a peer's `display_name` as unverified.
- `ConsentGrant` and `Mandate`: no `body_type` carries one. The `mandate` JWS purpose is pinned.
- The negotiation state machine of MESSAGES §10.6.

The protocol does not give forward secrecy, protection against a man in the middle at first contact,
metadata privacy from the relay, or protection against denial of service by someone who holds the
mailbox id. See [Spec/SECURITY.md](../../Spec/SECURITY.md).

## Choices the specification leaves open

- A `/connect*` link is parsed in the twelve steps of TRANSPORT.md §14.3, with its reasons; every
  JWS failure of a link leg is `proof_of_possession_failed`, except a 0.6 header inside `#j=`, which
  is `legacy_protocol`. A link over 1536 bytes is refused as
  `link_too_long` when built (MUST) and when parsed (SHOULD).
- X-Wing inputs are checked explicitly, whatever `@noble/post-quantum` does: a ciphertext whose X25519
  part is one of the seven low-order points is `decapsulation_failed` before decapsulating (noble
  0.7.1 itself throws on them), and a public key with a 12-bit coefficient ≥ 3329 is
  `invalid_kem_public_key` at decode and before encapsulating (noble throws on it when encapsulating).
- `protocol_version` is checked once, in `decodeProtocolMessage`, so every path inherits it.
- Links are checked on the raw string: exactly `https://<host>/`, with no userinfo, port, query,
  percent-escape, dot segment, space or control character.
- Integers are exact up to 2^53 − 1; a larger one is refused.

## Licence

Apache-2.0, see [LICENSE](LICENSE).
