import { deepStrictEqual, notStrictEqual, ok, strictEqual, throws } from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { describe, it } from 'node:test';

import {
  CompositeSigningKey,
  Instant,
  MlDsa65PrivateKey,
  PairIdentity,
  PairSecret,
  buildConnectLink,
  checkFreshness,
  compactJwsHash,
  decodeProtocolMessage,
  deriveMailboxAddress,
  derivePairIdChecked,
  fetchConnectCarrierCandidates,
  completeConnectAsResponder,
  makeConnectAccept,
  makeConnectAck,
  makeConnectRequest,
  makeProposal,
  makeTimeSlot,
  openSigned,
  parseConnectLink,
  postConnectCarrier,
  protocolMessageBytes,
  seal,
  signConnectRequest,
  CompositeVerifyingKey,
  type CarrierRelay,
  type ProtocolMessage,
} from '../src/index.ts';

/**
 * Wire 0.2 end to end: three EdDSA connect legs carried as links, two composite-signed PQ
 * carriers carried through a relay mailbox, the hybrid PairSecret on both sides, then a sealed
 * message under it. This is also the worked example in the README, kept here so it cannot rot.
 */

/** A relay mailbox in memory: append-only, deduplicated by messageId, like the real one. */
class MemoryRelay implements CarrierRelay {
  readonly boxes = new Map<string, { messageId: string; body: string }[]>();
  async append(mailbox: string, m: { readonly messageId: string; readonly body: string }): Promise<unknown> {
    const box = this.boxes.get(mailbox) ?? [];
    if (!box.some((x) => x.messageId === m.messageId)) box.push({ messageId: m.messageId, body: m.body });
    this.boxes.set(mailbox, box);
    return {};
  }
  async list(mailbox: string): Promise<{ readonly messages: readonly { readonly body: string }[] }> {
    return { messages: this.boxes.get(mailbox) ?? [] };
  }
}

const code = (c: string) => (e: { code?: string }) => e.code === c;

/** Legs 1 and 2 as links, the accept carrier posted; returns everything leg 3 needs. */
async function throughLeg2(relay: MemoryRelay) {
  const now = Instant.now();
  const sessionId = randomUUID();
  const a = PairIdentity.generate();
  const b = PairIdentity.generate();

  const request = makeConnectRequest({ initiator: a, displayName: 'Alex', sentAt: now, sessionId });
  const leg1Link = buildConnectLink('request', request.compactJws, sessionId);
  const seenByB = parseConnectLink(leg1Link, 'request');
  checkFreshness(seenByB.value.sentAt, now);
  strictEqual(seenByB.value.displayName, 'Alex');

  const accepted = makeConnectAccept({ receivedRequest: seenByB, responder: b, displayName: 'Bailey', sentAt: now });
  await postConnectCarrier(relay, accepted.carrier);
  const leg2Link = buildConnectLink('accept', accepted.accept.compactJws, sessionId);
  const seenByA = parseConnectLink(leg2Link, 'accept');
  return { now, sessionId, a, b, request, seenByB, accepted, seenByA };
}

describe('a complete pairing', () => {
  it('three legs, two carriers, one PairSecret, then an end-to-end-encrypted message', async () => {
    const relay = new MemoryRelay();
    const { now, sessionId, a, b, request, seenByB, accepted, seenByA } = await throughLeg2(relay);

    // ─── A fetches the accept carrier named by leg 2, encapsulates, and sends leg 3 ───
    const acceptCandidates = await fetchConnectCarrierCandidates(relay, seenByA.value.pqCarrierCapability);
    const acked = makeConnectAck({ sentRequest: request, receivedAccept: seenByA, acceptCarrierCandidates: acceptCandidates, initiator: a });
    await postConnectCarrier(relay, acked.carrier);
    const leg3Link = buildConnectLink('ack', acked.ack.compactJws, sessionId);

    // ─── B verifies leg 3 and its carrier, decapsulates, and derives the same secret ───
    const ackSeenByB = parseConnectLink(leg3Link, 'ack');
    const ackCandidates = await fetchConnectCarrierCandidates(relay, ackSeenByB.value.pqCarrierCapability);
    const done = completeConnectAsResponder({
      receivedRequest: seenByB,
      sentAccept: accepted.accept,
      receivedAck: ackSeenByB,
      ackCarrierCandidates: ackCandidates,
      responder: b,
    });

    deepStrictEqual(done.pairSecret.bytes, acked.pairSecret.bytes, 'both sides hold the same PairSecret');
    strictEqual(done.pairId, acked.pairId);
    strictEqual(done.pairId, derivePairIdChecked(a.did, b.did));
    strictEqual(deriveMailboxAddress(done.pairSecret, done.pairId), deriveMailboxAddress(acked.pairSecret, acked.pairId));
    strictEqual(done.peer.did, a.did);
    deepStrictEqual(done.peer.pqSigningPublicKey, a.pqSigningPublicKey, 'B pinned A\'s ML-DSA key');
    deepStrictEqual(acked.peer.pqSigningPublicKey, b.pqSigningPublicKey, 'A pinned B\'s ML-DSA key');

    // ─── Both active. A sends B a proposal, sealed under the PairSecret. ───
    const message: ProtocolMessage = {
      header: { protocolVersion: '0.2', contextId: 'ctx-demo-0001', messageId: randomUUID(), sentAt: now },
      intent: 'meet.invite.v1',
      body: {
        bodyType: 'proposal',
        proposal: makeProposal({
          proposalId: 'p-1',
          title: 'Coffee',
          location: 'Kyiv',
          slots: [makeTimeSlot(Instant.parse('2026-08-02T12:00:00Z'), Instant.parse('2026-08-02T13:00:00Z'))],
        }),
      },
    };
    const compact = seal({
      plaintext: Buffer.from(protocolMessageBytes(message), 'utf8'),
      mySigningKey: a.signing,
      senderDid: a.did,
      recipientDid: b.did,
      pairId: acked.pairId,
      pairSecret: acked.pairSecret,
    });
    const plaintext = openSigned({
      compactJws: compact,
      peerSigningKey: CompositeVerifyingKey.fromDid(done.peer.did, done.peer.pqSigningPublicKey),
      pairSecret: done.pairSecret,
      pairId: done.pairId,
      expectedRecipientDid: b.did,
    });
    const received = decodeProtocolMessage(plaintext);
    strictEqual(received.header.contextId, 'ctx-demo-0001');
    strictEqual(received.body.bodyType, 'proposal');
  });

  it('the carrier is selected by hash: junk in the mailbox before it does not matter', async () => {
    const relay = new MemoryRelay();
    const { a, request, seenByA, accepted } = await throughLeg2(relay);
    const candidates = ['{"jws":"junk"}', 'x'.repeat(20_000), accepted.carrier.body];
    makeConnectAck({ sentRequest: request, receivedAccept: seenByA, acceptCarrierCandidates: candidates, initiator: a });
  });

  it('refuses a missing, an altered or an oversized carrier', async () => {
    const relay = new MemoryRelay();
    const { a, request, seenByA, accepted } = await throughLeg2(relay);
    const ack = (candidates: string[]) =>
      makeConnectAck({ sentRequest: request, receivedAccept: seenByA, acceptCarrierCandidates: candidates, initiator: a });
    throws(() => ack([]), code('carrier_missing'));
    const body = accepted.carrier.body;
    const altered = body.slice(0, -2) + (body.endsWith('AA') ? 'BA' : 'AA');
    throws(() => ack([altered]), code('carrier_hash_mismatch'));
    throws(() => ack(['A'.repeat(16_385)]), code('carrier_too_large'));
  });

  it('refuses an ack carrier whose ML-DSA key does not match the leg-1 commitment', async () => {
    const relay = new MemoryRelay();
    const { a, b, request, seenByB, accepted, seenByA } = await throughLeg2(relay);
    // Same DID, same X25519 and X-Wing keys, a DIFFERENT ML-DSA-65 key than leg 1 committed to.
    const impostor = new PairIdentity(new CompositeSigningKey(a.signing.ed25519, MlDsa65PrivateKey.generate()), a.agreement, a.kem);
    const acked = makeConnectAck({
      sentRequest: request,
      receivedAccept: seenByA,
      acceptCarrierCandidates: [accepted.carrier.body],
      initiator: impostor,
    });
    throws(
      () =>
        completeConnectAsResponder({
          receivedRequest: seenByB,
          sentAccept: accepted.accept,
          receivedAck: acked.ack,
          ackCarrierCandidates: [acked.carrier.body],
          responder: b,
        }),
      code('pq_signing_key_commitment_mismatch'),
    );
  });

  it('refuses an accept that answers another request', async () => {
    const relay = new MemoryRelay();
    const { now, sessionId, a, seenByA, accepted } = await throughLeg2(relay);
    const other = makeConnectRequest({ initiator: a, displayName: 'Alex (again)', sentAt: now, sessionId });
    notStrictEqual(compactJwsHash(other.compactJws), seenByA.value.requestHash);
    throws(
      () => makeConnectAck({ sentRequest: other, receivedAccept: seenByA, acceptCarrierCandidates: [accepted.carrier.body], initiator: a }),
      code('request_hash_mismatch'),
    );
  });

  it('connect links stay under 1536 bytes, even with a 256-character name', () => {
    const a = PairIdentity.generate();
    const b = PairIdentity.generate();
    const sessionId = randomUUID();
    const name = 'n'.repeat(256);
    const request = makeConnectRequest({ initiator: a, displayName: name, sentAt: Instant.now(), sessionId });
    const accepted = makeConnectAccept({ receivedRequest: request, responder: b, displayName: name, sentAt: Instant.now() });
    const acked = makeConnectAck({ sentRequest: request, receivedAccept: accepted.accept, acceptCarrierCandidates: [accepted.carrier.body], initiator: a });
    for (const [leg, jws] of [['request', request.compactJws], ['accept', accepted.accept.compactJws], ['ack', acked.ack.compactJws]] as const) {
      const link = buildConnectLink(leg, jws, sessionId);
      ok(Buffer.byteLength(link, 'utf8') <= 1536, `${leg} link is ${Buffer.byteLength(link, 'utf8')} bytes`);
      ok(link.includes('#j=ey'), 'the fragment is the compact JWS itself');
    }
    // The ML-DSA keys and the KEM material ride the carriers, which are far larger than a link.
    ok(accepted.carrier.body.length > 4096);
  });

  it('an envelope re-signed by a third party fails the sender binding', () => {
    const a = PairIdentity.generate();
    const b = PairIdentity.generate();
    const pairId = derivePairIdChecked(a.did, b.did);
    const pairSecret = makeSecret();
    const compact = seal({ plaintext: Buffer.from('hello'), mySigningKey: a.signing, senderDid: a.did, recipientDid: b.did, pairId, pairSecret });

    // Mallory re-signs the IDENTICAL SealedEnvelope bytes with her own composite key. The
    // signature is genuinely valid; `sender_did` still names Alice.
    const mallory = PairIdentity.generate();
    const [header, payload] = compact.split('.') as [string, string, string];
    const reSigned = `${header}.${payload}.${Buffer.from(mallory.signing.sign(Buffer.from(`${header}.${payload}`, 'ascii'))).toString('base64url')}`;
    throws(
      () => openSigned({ compactJws: reSigned, peerSigningKey: mallory.signing.publicKey, pairSecret, pairId, expectedRecipientDid: b.did }),
      code('sender_binding_mismatch'),
    );
  });

  it('freshness: exactly at either boundary is not a failure', () => {
    const now = Instant.fromEpochSeconds(1_800_000_000);
    checkFreshness(Instant.fromEpochSeconds(now.epochSeconds - 72 * 3600), now);
    checkFreshness(Instant.fromEpochSeconds(now.epochSeconds + 300), now);
    throws(() => checkFreshness(Instant.fromEpochSeconds(now.epochSeconds - 72 * 3600 - 1), now), code('link_expired'));
    throws(() => checkFreshness(Instant.fromEpochSeconds(now.epochSeconds + 301), now), code('link_from_the_future'));
  });

  it('a signer refuses to claim a DID it does not hold', () => {
    const a = PairIdentity.generate();
    const b = PairIdentity.generate();
    throws(
      () =>
        signConnectRequest(
          {
            displayName: 'Alex',
            signingDid: b.did, // not a's own
            agreementPublicKey: a.agreement.publicKey,
            sentAt: Instant.now(),
            sessionId: randomUUID(),
            initiatorPqSigningKeyCommitment: a.pqSigningKeyCommitment,
          },
          a.signing.ed25519,
        ),
      code('sender_binding_mismatch'),
    );
  });
});

function makeSecret(): PairSecret {
  // Any non-zero 32 bytes: the envelope only needs both sides to hold the same secret.
  return PairSecret.fromBytes(Uint8Array.from({ length: 32 }, (_, i) => i + 1));
}
