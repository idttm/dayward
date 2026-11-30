import { deepStrictEqual, strictEqual, throws } from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { describe, it } from 'node:test';

import {
  Ed25519PrivateKey,
  Ed25519PublicKey,
  Instant,
  X25519PrivateKey,
  buildConnectLink,
  checkFreshness,
  compactJwsHash,
  computeTag,
  decodeProtocolMessage,
  derivePairIdChecked,
  makeProposal,
  makeTimeSlot,
  openSigned,
  parseConnectLink,
  protocolMessageBytes,
  roleKeyedInputs,
  seal,
  signConnectAccept,
  signConnectAck,
  signConnectRequest,
  verifyTag,
  type Did,
  type PartyIdentity,
  type ProtocolMessage,
} from '../src/index.ts';

/**
 * The whole of L1 end to end: three connect legs carried as links, then a sealed message.
 *
 * This is also the worked example in the README, kept here so it cannot rot.
 */

function newIdentity(): {
  signing: Ed25519PrivateKey;
  agreement: X25519PrivateKey;
  did: Did;
  party: PartyIdentity;
} {
  const signing = Ed25519PrivateKey.generate();
  const agreement = X25519PrivateKey.generate();
  const did = signing.toDid();
  return { signing, agreement, did, party: { did, agreementPublicKey: agreement.publicKey } };
}

describe('a complete pairing', () => {
  it('three legs, then an end-to-end-encrypted message', () => {
    const now = Instant.now();
    const sessionId = randomUUID();

    // ─── A, the initiator, mints a per-relationship identity and leg 1 ───
    const a = newIdentity();
    const leg1 = signConnectRequest(
      {
        displayName: 'Alex',
        signingDid: a.did,
        agreementPublicKey: a.agreement.publicKey,
        sentAt: now,
        sessionId,
      },
      a.signing,
    );
    const leg1Link = buildConnectLink('request', leg1, sessionId);
    // A persists what it sent. `request_hash` is over the EXACT transmitted compact string.
    const aRequestHash = compactJwsHash(leg1.jws);

    // ─── B receives the link from a human, checks it, and answers ───
    const seenByB = parseConnectLink(leg1Link, 'request');
    checkFreshness(seenByB.value.sentAt, now);
    // A human sees `display_name` and acts. NOTHING is persisted before that.
    strictEqual(seenByB.value.displayName, 'Alex');

    const b = newIdentity();
    const bPeer: PartyIdentity = {
      did: seenByB.value.signingDid,
      agreementPublicKey: seenByB.value.agreementPublicKey,
    };
    const bRequestHash = compactJwsHash(seenByB.compactJws);
    strictEqual(bRequestHash, aRequestHash, 'both sides digest the same bytes');

    const leg2Tag = computeTag(
      roleKeyedInputs({
        leg: 'accept',
        sessionId,
        bindingHash: bRequestHash,
        myRole: 'responder', // B sent leg 2, so B is the responder — forever, on both devices
        me: b.party,
        peer: bPeer,
        myAgreementPrivateKey: b.agreement,
      }),
    );

    const leg2 = signConnectAccept(
      {
        displayName: 'Bailey',
        signingDid: b.did,
        agreementPublicKey: b.agreement.publicKey,
        sentAt: now,
        sessionId,
        requestHash: bRequestHash,
        keyConfirmation: leg2Tag,
      },
      b.signing,
    );
    const leg2Link = buildConnectLink('accept', leg2, sessionId);

    // ─── A verifies leg 2 and goes active ───
    const seenByA = parseConnectLink(leg2Link, 'accept');
    checkFreshness(seenByA.value.sentAt, now);
    // The cheap gate FIRST: a hash mismatch is "you pasted the wrong link", not an alarm.
    strictEqual(seenByA.value.requestHash, aRequestHash);
    const aPeer: PartyIdentity = {
      did: seenByA.value.signingDid,
      agreementPublicKey: seenByA.value.agreementPublicKey,
    };
    verifyTag(
      roleKeyedInputs({
        leg: 'accept',
        sessionId,
        bindingHash: aRequestHash, // from A's OWN stored row, not from the message
        myRole: 'initiator',
        me: a.party,
        peer: aPeer,
        myAgreementPrivateKey: a.agreement,
      }),
      seenByA.value.keyConfirmation,
    );

    const pairId = derivePairIdChecked(a.did, aPeer.did);
    strictEqual(pairId, derivePairIdChecked(bPeer.did, b.did), 'both sides derive the same mailbox');

    // ─── Leg 3 ───
    const aAcceptHash = compactJwsHash(seenByA.compactJws);
    const leg3Tag = computeTag(
      roleKeyedInputs({
        leg: 'ack',
        sessionId,
        bindingHash: aAcceptHash,
        myRole: 'initiator',
        me: a.party,
        peer: aPeer,
        myAgreementPrivateKey: a.agreement,
      }),
    );
    const leg3 = signConnectAck(
      { sessionId, signingDid: a.did, acceptHash: aAcceptHash, keyConfirmation: leg3Tag },
      a.signing,
    );
    const leg3Link = buildConnectLink('ack', leg3, sessionId);

    const ackSeenByB = parseConnectLink(leg3Link, 'ack');
    // Not merely "some valid DID" — the specific peer DID B recorded for this row.
    strictEqual(ackSeenByB.value.signingDid, bPeer.did);
    strictEqual(ackSeenByB.value.acceptHash, compactJwsHash(leg2.jws));
    verifyTag(
      roleKeyedInputs({
        leg: 'ack',
        sessionId,
        bindingHash: compactJwsHash(leg2.jws),
        myRole: 'responder',
        me: b.party,
        peer: bPeer, // the peer identity on B's ROW, never anything echoed from the ack
        myAgreementPrivateKey: b.agreement,
      }),
      ackSeenByB.value.keyConfirmation,
    );

    // ─── Both active. A sends B a proposal. ───
    const start = Instant.parse('2026-08-02T12:00:00Z');
    const message: ProtocolMessage = {
      header: {
        protocolVersion: '0.1',
        contextId: 'ctx-demo-0001',
        messageId: randomUUID(),
        sentAt: now,
      },
      intent: 'meet.invite.v1',
      body: {
        bodyType: 'proposal',
        proposal: makeProposal({
          proposalId: 'p-1',
          title: 'Coffee',
          location: 'Kyiv',
          slots: [makeTimeSlot(start, Instant.parse('2026-08-02T13:00:00Z'))],
        }),
      },
    };

    const compact = seal({
      plaintext: Buffer.from(protocolMessageBytes(message), 'utf8'),
      myAgreementPrivateKey: a.agreement,
      mySigningPrivateKey: a.signing,
      peerAgreementPublicKey: aPeer.agreementPublicKey,
      senderDid: a.did,
      recipientDid: aPeer.did,
      pairId,
    });

    const plaintext = openSigned({
      compactJws: compact,
      myAgreementPrivateKey: b.agreement,
      peerAgreementPublicKey: bPeer.agreementPublicKey,
      peerSigningPublicKey: Ed25519PublicKey.fromDid(bPeer.did),
      pairId,
      expectedRecipientDid: b.did,
    });

    const received = decodeProtocolMessage(plaintext);
    deepStrictEqual(received.header.contextId, 'ctx-demo-0001');
    strictEqual(received.body.bodyType, 'proposal');
  });

  it('an envelope re-signed by a third party fails the sender binding', () => {
    const a = newIdentity();
    const b = newIdentity();
    const pairId = derivePairIdChecked(a.did, b.did);
    const compact = seal({
      plaintext: Buffer.from('hello'),
      myAgreementPrivateKey: a.agreement,
      mySigningPrivateKey: a.signing,
      peerAgreementPublicKey: b.agreement.publicKey,
      senderDid: a.did,
      recipientDid: b.did,
      pairId,
    });

    // Mallory strips the signature and re-signs the IDENTICAL SealedEnvelope bytes. The
    // signature is genuinely valid; `sender_did` still names Alice.
    const mallory = Ed25519PrivateKey.generate();
    const [, payload] = compact.split('.') as [string, string, string];
    const reSigned = `${compact.split('.')[0] as string}.${payload}.${Buffer.from(
      mallory.sign(Buffer.from(`${compact.split('.')[0] as string}.${payload}`, 'ascii')),
    ).toString('base64url')}`;

    throws(
      () =>
        openSigned({
          compactJws: reSigned,
          myAgreementPrivateKey: b.agreement,
          peerAgreementPublicKey: a.agreement.publicKey,
          peerSigningPublicKey: mallory.publicKey,
          pairId,
          expectedRecipientDid: b.did,
        }),
      (e: { code?: string }) => e.code === 'sender_binding_mismatch',
    );
  });

  it('freshness: exactly at either boundary is not a failure', () => {
    const now = Instant.fromEpochSeconds(1_800_000_000);
    checkFreshness(Instant.fromEpochSeconds(now.epochSeconds - 72 * 3600), now);
    checkFreshness(Instant.fromEpochSeconds(now.epochSeconds + 300), now);
    throws(
      () => checkFreshness(Instant.fromEpochSeconds(now.epochSeconds - 72 * 3600 - 1), now),
      (e: { code?: string }) => e.code === 'link_expired',
    );
    throws(
      () => checkFreshness(Instant.fromEpochSeconds(now.epochSeconds + 301), now),
      (e: { code?: string }) => e.code === 'link_from_the_future',
    );
  });

  it('a signer refuses to claim a DID it does not hold', () => {
    const a = newIdentity();
    const b = newIdentity();
    throws(
      () =>
        signConnectRequest(
          {
            displayName: 'Alex',
            signingDid: b.did, // not a's own
            agreementPublicKey: a.agreement.publicKey,
            sentAt: Instant.now(),
            sessionId: randomUUID(),
          },
          a.signing,
        ),
      (e: { code?: string }) => e.code === 'sender_binding_mismatch',
    );
  });
});
