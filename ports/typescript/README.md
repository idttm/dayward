# @dayward/kit: the Dayward protocol in TypeScript

A library for the [Dayward protocol](../../README.md): `did:key` identities, the three-leg connect
handshake, sealed and signed envelopes, link carriage and the relay mailbox client. It implements the
message formats and the cryptography; storage, user interface and human approval are yours.

Requires Node 22.18 or later. ESM only, strict TypeScript. No runtime dependencies: the cryptography
is `node:crypto`.

## Install

The package is not on npm. Build it from a checkout, then install it by path:

```bash
git clone --branch v0.6.0 https://github.com/idttm/dayward.git
cd dayward/ports/typescript && npm ci && npm run build
cd /path/to/your/project && npm install /path/to/dayward/ports/typescript
```

## Seal a message

```ts
import {
  Ed25519PrivateKey, X25519PrivateKey, decodeSignedEnvelope, deriveMailboxAddress,
  derivePairIdChecked, encodeSignedEnvelope, openSigned, seal,
} from '@dayward/kit';

const alice = { sign: Ed25519PrivateKey.generate(), agree: X25519PrivateKey.generate() };
const bob = { sign: Ed25519PrivateKey.generate(), agree: X25519PrivateKey.generate() };
const pair = derivePairIdChecked(alice.sign.toDid(), bob.sign.toDid());   // the same on both sides

const jws = seal({
  plaintext: new TextEncoder().encode('hello'),
  myAgreementPrivateKey: alice.agree, mySigningPrivateKey: alice.sign,
  peerAgreementPublicKey: bob.agree.publicKey,
  senderDid: alice.sign.toDid(), recipientDid: bob.sign.toDid(), pairId: pair,
});
const body = encodeSignedEnvelope(jws);                                   // {"jws":"…"}

const opened = openSigned({
  compactJws: decodeSignedEnvelope(body),
  peerSigningPublicKey: alice.sign.publicKey,                             // from YOUR record of the pair
  myAgreementPrivateKey: bob.agree, peerAgreementPublicKey: alice.agree.publicKey,
  pairId: pair, expectedRecipientDid: bob.sign.toDid(),
});

const mailbox = deriveMailboxAddress(alice.agree, bob.agree.publicKey, pair);
```

`mailbox` is the relay mailbox id of an active pair
([TRANSPORT §13.11](../../Spec/TRANSPORT.md#1311-the-long-term-mailbox-address--derived-from-the-shared-secret-not-from-the-pairid)).
Never use the bare `pairId` there: anyone who saw both DIDs can compute it and fill the mailbox. The
`pairId` stays the envelope's `pair_id` and the dedupe key, and the one-scan deposit mailbox keeps
its own id. Both peers must use the same rule.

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

## Connect two peers

Three signed legs, each carried to the other device **by a human**: a link pasted into a chat, a
scanned code. Both devices are in one process here for brevity.

```ts
import { randomUUID } from 'node:crypto';
import {
  Ed25519PrivateKey, Instant, X25519PrivateKey, buildConnectLink, checkFreshness, compactJwsHash,
  computeTag, derivePairIdChecked, parseConnectLink, roleKeyedInputs, signConnectAccept,
  signConnectAck, signConnectRequest, verifyTag,
} from '@dayward/kit';

const LINKS = { host: 'share.example.com' };                  // your own link host

// ─── A, the initiator. A per-relationship identity: never reused across relationships. ───
const aSign = Ed25519PrivateKey.generate();
const aAgree = X25519PrivateKey.generate();
const aDid = aSign.toDid();
const sessionId = randomUUID();

const leg1 = signConnectRequest({
  displayName: 'Alex', signingDid: aDid, agreementPublicKey: aAgree.publicKey,
  sentAt: Instant.now(), sessionId,
}, aSign);

const link1 = buildConnectLink('request', leg1, sessionId, LINKS);   // send this to B, by hand
const aRequestHash = compactJwsHash(leg1.jws);                // persist it — see below

// ─── B receives the link. ───
const seen = parseConnectLink(link1, 'request', LINKS);
checkFreshness(seen.value.sentAt, Instant.now());
// Show seen.value.displayName to a human and get an affirmative action.
// NOTHING may be persisted as a relationship before that, and the name is NOT verified.

const bSign = Ed25519PrivateKey.generate();
const bAgree = X25519PrivateKey.generate();
const bDid = bSign.toDid();
const bPeer = { did: seen.value.signingDid, agreementPublicKey: seen.value.agreementPublicKey };
const me   = { did: bDid, agreementPublicKey: bAgree.publicKey };

const tag2 = computeTag(roleKeyedInputs({
  leg: 'accept',
  sessionId,
  bindingHash: compactJwsHash(seen.compactJws),
  myRole: 'responder',        // B sent leg 2 → B is the responder, on BOTH devices, forever
  me,                         // always your OWN local identity
  peer: bPeer,                // always what you PERSISTED for the peer
  myAgreementPrivateKey: bAgree,
}));

const leg2 = signConnectAccept({
  displayName: 'Bailey', signingDid: bDid, agreementPublicKey: bAgree.publicKey,
  sentAt: Instant.now(), sessionId,
  requestHash: compactJwsHash(seen.compactJws),
  keyConfirmation: tag2,
}, bSign);
const link2 = buildConnectLink('accept', leg2, sessionId, LINKS);

// ─── A verifies leg 2. A's human approves here too, before A stores the pair. ───
const acc = parseConnectLink(link2, 'accept', LINKS);
checkFreshness(acc.value.sentAt, Instant.now());
if (acc.value.requestHash !== aRequestHash) throw new Error('wrong link pasted');  // cheap gate FIRST
const aPeer = { did: acc.value.signingDid, agreementPublicKey: acc.value.agreementPublicKey };

verifyTag(roleKeyedInputs({
  leg: 'accept', sessionId,
  bindingHash: aRequestHash,          // from A's OWN row, never from the message
  myRole: 'initiator',
  me: { did: aDid, agreementPublicKey: aAgree.publicKey },
  peer: aPeer,
  myAgreementPrivateKey: aAgree,
}), acc.value.keyConfirmation);

const pairId = derivePairIdChecked(aDid, aPeer.did);   // both sides get the same string

// ─── Leg 3 closes it. ───
const acceptHash = compactJwsHash(acc.compactJws);
const leg3 = signConnectAck({
  sessionId, signingDid: aDid, acceptHash,
  keyConfirmation: computeTag(roleKeyedInputs({
    leg: 'ack', sessionId, bindingHash: acceptHash, myRole: 'initiator',
    me: { did: aDid, agreementPublicKey: aAgree.publicKey }, peer: aPeer,
    myAgreementPrivateKey: aAgree,
  })),
}, aSign);
const link3 = buildConnectLink('ack', leg3, sessionId, LINKS);

// ─── B checks leg 3 against B's OWN record, never against the ack itself. ───
const ack = parseConnectLink(link3, 'ack', LINKS);
if (ack.value.signingDid !== bPeer.did) throw new Error('not the peer of this session');
if (ack.value.acceptHash !== compactJwsHash(leg2.jws)) throw new Error('not an answer to this accept');
verifyTag(roleKeyedInputs({
  leg: 'ack', sessionId, bindingHash: compactJwsHash(leg2.jws), myRole: 'responder',
  me, peer: bPeer, myAgreementPrivateKey: bAgree,
}), ack.value.keyConfirmation);
```

## Rules the library cannot enforce for you

- **Role slots are keyed by role.** `roleKeyedInputs` takes `myRole`, `me` and `peer`, never a
  "sender": `initiator` is whoever sent leg 1, on both devices, for every leg.
- **`me` is your local identity, `peer` is what you persisted**, never a value taken out of the
  message you are verifying. The same holds for `peerSigningPublicKey` and `peerAgreementPublicKey`.
- **Deduplicate** on `(pairId, header.message_id)` before any side effect. The envelope has no replay
  protection.
- **Keep the compact JWS string as received.** `requestHash` and `acceptHash` are digests of it.
- `openFirstContact` does not authenticate the wrapper's `senderAgreementPublicKey`. Use the key
  inside the signed payload and reject the message when the two differ. See also
  [one-scan entry points](../README.md#one-scan-entry-points).
- `DEFAULT_LINK_CONFIG` names the host the conformance vectors use. Pass your own `LinkConfig`.
- A link's scheme and host are case-sensitive, and whitespace is refused. Your application trims pasted
  text before it parses a link.

## API map

| Module | What it holds |
|---|---|
| `keys` | Ed25519 and X25519 keys, `did:key`, point validation |
| `pair-id`, `mailbox-address` | the pair identifier; the secret mailbox address |
| `jws` | compact JWS with five pinned purposes |
| `wire` | message header and all nine `body_type` values |
| `connect` | the three legs, signing, proof of possession |
| `envelope` | seal, open, `{"jws":"…"}` |
| `key-confirmation` | `rdv-kc-v1` transcript, key and tag |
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

`npm test` runs the unit tests and then all 286 cases of the twelve vector sets, and checks their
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

- A `/connect*` link reports every segment failure as `invalid_link`.
- `protocol_version` is checked once, in `decodeProtocolMessage`, so every path inherits it.
- Links are checked on the raw string: exactly `https://<host>/`, with no userinfo, port, query,
  percent-escape, dot segment, space or control character.
- Integers are exact up to 2^53 − 1; a larger one is refused.

## Licence

Apache-2.0, see [LICENSE](LICENSE).
