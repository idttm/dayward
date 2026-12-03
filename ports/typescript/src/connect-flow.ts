import { randomBytes } from 'node:crypto';

import { fail } from './errors.ts';
import type { Did, X25519PublicKey } from './keys.ts';
import { compactJwsHash } from './jws.ts';
import { derivePairId, type PairId } from './pair-id.ts';
import { xwingEncapsulate, type PairIdentity } from './pq.ts';
import { decapsulatePairSecret, derivePairSecret, type PairSecret, type PairSecretParties } from './pair-secret.ts';
import { roleKeyedInputs, verifyTag, computeTag } from './key-confirmation.ts';
import {
  PQ_CARRIER_CAPABILITY_BYTES,
  carrierHash,
  carrierMailbox,
  carrierMessageId,
  signConnectAccept,
  signConnectAcceptCarrier,
  signConnectAck,
  signConnectAckCarrier,
  signConnectRequest,
  verifyConnectAcceptCarrier,
  verifyConnectAckCarrier,
  type ConnectAccept,
  type ConnectAck,
  type ConnectRequest,
} from './connect.ts';
import type { Instant } from './internal/time.ts';
import { truncatedDisplayName } from './internal/validate.ts';

/**
 * The three-leg connect flow of wire 0.2 (PROTOCOL.md §8.1, §8.6, §8.9, §8.10), as four calls:
 *
 * ```
 * A: makeConnectRequest            → leg-1 link
 * B: makeConnectAccept             → POST accept carrier, then share the leg-2 link
 * A: makeConnectAck                → POST ack carrier, then go active, then share the leg-3 link
 * B: completeConnectAsResponder    → active
 * ```
 *
 * These are pure functions: they do not touch the relay, the clock or storage. The caller parses
 * links (`parseConnectLink`, which checks PoP and the path's session id), checks freshness
 * (`checkFreshness`) on legs 1 and 2, posts each carrier with `postConnectCarrier` BEFORE the link
 * that names it is shared, fetches candidates with `fetchConnectCarrierCandidates`, persists the
 * returned state, and makes the state transitions its own replay guard (§8.6).
 */

/** A leg as it actually travelled: the verified value and the exact compact JWS string. */
export interface ConnectLegMessage<T> {
  readonly value: T;
  readonly compactJws: string;
}

/** A carrier ready to POST: mailbox, idempotent `messageId` (its hash), body (its compact JWS). */
export interface OutgoingCarrier {
  readonly mailbox: string;
  readonly messageId: string;
  readonly body: string;
}

/** The peer as a device records it on activation. */
export interface ConnectPeer {
  readonly did: Did;
  readonly agreementPublicKey: X25519PublicKey;
  /** Pinned: every later composite signature from this DID verifies against it (§3.6). */
  readonly pqSigningPublicKey: Uint8Array;
}

export interface ConnectEstablishedPair {
  readonly pairId: PairId;
  readonly pairSecret: PairSecret;
  readonly peer: ConnectPeer;
}

/** Leg 1, by the initiator. Persist it with the pending row; its `compactJws` is what you hash. */
export function makeConnectRequest(params: {
  readonly initiator: PairIdentity;
  readonly displayName: string;
  readonly sentAt: Instant;
  readonly sessionId: string;
}): ConnectLegMessage<ConnectRequest> {
  const value: ConnectRequest = {
    // A sender truncates, never refuses, a long name (PROTOCOL.md §8.2).
    displayName: truncatedDisplayName(params.displayName),
    signingDid: params.initiator.did,
    agreementPublicKey: params.initiator.agreement.publicKey,
    sentAt: params.sentAt,
    sessionId: params.sessionId,
    initiatorPqSigningKeyCommitment: params.initiator.pqSigningKeyCommitment,
  };
  return { value, compactJws: signConnectRequest(value, params.initiator.signing.ed25519).jws };
}

export interface ConnectOutgoingAccept {
  readonly accept: ConnectLegMessage<ConnectAccept>;
  /** POST this, and only after the POST succeeded share the accept link (§8.10.2). */
  readonly carrier: OutgoingCarrier;
}

/**
 * Leg 2, by the responder, after a human accepted the verified, fresh leg 1. Builds and
 * composite-signs the leg-2 carrier, then the Ed25519-signed accept naming it. The key
 * confirmation is X25519-keyed (`rdv-kc-v1`): no pair secret exists yet (§8.5.2).
 */
export function makeConnectAccept(params: {
  readonly receivedRequest: ConnectLegMessage<ConnectRequest>;
  readonly responder: PairIdentity;
  readonly displayName: string;
  readonly sentAt: Instant;
}): ConnectOutgoingAccept {
  const request = params.receivedRequest.value;
  const responder = params.responder;
  if (request.signingDid === responder.did) fail('peer_mismatch', 'a device cannot connect to itself');
  const requestHash = compactJwsHash(params.receivedRequest.compactJws);
  const capability = new Uint8Array(randomBytes(PQ_CARRIER_CAPABILITY_BYTES));

  const carrierJws = signConnectAcceptCarrier({
    sessionId: request.sessionId,
    signingDid: responder.did,
    requestHash,
    pqCarrierCapability: capability,
    pqSigningPublicKey: responder.pqSigningPublicKey,
    kemPublicKey: responder.kem.publicKey,
  }, responder.signing);

  // Leg 2, produce (§8.5.4): initiator slots from the PERSISTED leg 1, responder slots our own.
  const keyConfirmation = computeTag(roleKeyedInputs({
    leg: 'accept',
    sessionId: request.sessionId,
    bindingHash: requestHash,
    myRole: 'responder',
    me: { did: responder.did, agreementPublicKey: responder.agreement.publicKey },
    peer: { did: request.signingDid, agreementPublicKey: request.agreementPublicKey },
    key: responder.agreement,
  }));

  const value: ConnectAccept = {
    displayName: truncatedDisplayName(params.displayName),
    signingDid: responder.did,
    agreementPublicKey: responder.agreement.publicKey,
    sentAt: params.sentAt,
    sessionId: request.sessionId,
    requestHash,
    keyConfirmation,
    pqCarrierCapability: capability,
    pqCarrierHash: carrierHash(carrierJws),
  };
  return {
    accept: { value, compactJws: signConnectAccept(value, responder.signing.ed25519).jws },
    carrier: outgoing(capability, carrierJws),
  };
}

export interface ConnectOutgoingAck extends ConnectEstablishedPair {
  readonly ack: ConnectLegMessage<ConnectAck>;
  /** POST this BEFORE the irreversible pending → active transition (§8.8), then share the link. */
  readonly carrier: OutgoingCarrier;
}

/**
 * Leg 3, by the initiator, on a verified, fresh leg 2 (§8.6, "Leg 2, received by A").
 * `sentRequest` is the request THIS device persisted; `acceptCarrierCandidates` are the bodies
 * of the accept's carrier mailbox. Returns the pair to activate and the ack + carrier to send.
 */
export function makeConnectAck(params: {
  readonly sentRequest: ConnectLegMessage<ConnectRequest>;
  readonly receivedAccept: ConnectLegMessage<ConnectAccept>;
  readonly acceptCarrierCandidates: readonly (string | Uint8Array)[];
  readonly initiator: PairIdentity;
}): ConnectOutgoingAck {
  const initiator = params.initiator;
  const request = params.sentRequest.value;
  const accept = params.receivedAccept.value;
  if (request.signingDid !== initiator.did) fail('peer_mismatch', 'the stored request is not this identity\'s');
  if (accept.sessionId !== request.sessionId) fail('session_mismatch', 'the accept answers another session');
  if (accept.signingDid === initiator.did) fail('peer_mismatch', 'a self-accept');
  // 8. The cheap gate before any ECDH: against the hash of the request WE sent.
  const storedRequestHash = compactJwsHash(params.sentRequest.compactJws);
  if (accept.requestHash !== storedRequestHash) fail('request_hash_mismatch', 'the accept answers another request');

  // 9. Leg 2, verify (§8.5.4): our own identity in the initiator slots, the accept's in the responder's.
  verifyTag(roleKeyedInputs({
    leg: 'accept',
    sessionId: request.sessionId,
    bindingHash: storedRequestHash,
    myRole: 'initiator',
    me: { did: initiator.did, agreementPublicKey: initiator.agreement.publicKey },
    peer: { did: accept.signingDid, agreementPublicKey: accept.agreementPublicKey },
    key: initiator.agreement,
  }), accept.keyConfirmation);

  // 10. The leg-2 carrier: select by hash, check binding, verify the composite signature.
  const { carrier: acceptCarrier } = verifyConnectAcceptCarrier(params.acceptCarrierCandidates, accept);
  const { ciphertext, sharedSecret } = xwingEncapsulate(acceptCarrier.kemPublicKey);

  // 11. The leg-3 carrier, then the pair secret over the fourteen-field connect transcript.
  const acceptHash = compactJwsHash(params.receivedAccept.compactJws);
  const capability = new Uint8Array(randomBytes(PQ_CARRIER_CAPABILITY_BYTES));
  const carrierJws = signConnectAckCarrier({
    sessionId: request.sessionId,
    signingDid: initiator.did,
    acceptHash,
    pqCarrierCapability: capability,
    pqSigningPublicKey: initiator.pqSigningPublicKey,
    kemCiphertext: ciphertext,
  }, initiator.signing);
  const ackCarrierHash = carrierHash(carrierJws);

  const parties: PairSecretParties = {
    initiatorDid: initiator.did,
    initiatorAgreementPublicKey: initiator.agreement.publicKey,
    initiatorPqSigningPublicKey: initiator.pqSigningPublicKey,
    responderDid: accept.signingDid,
    responderAgreementPublicKey: accept.agreementPublicKey,
    responderPqSigningPublicKey: acceptCarrier.pqSigningPublicKey,
    responderKemPublicKey: acceptCarrier.kemPublicKey,
  };
  const pairSecret = derivePairSecret({
    myAgreementPrivateKey: initiator.agreement,
    peerAgreementPublicKey: accept.agreementPublicKey,
    parties,
    sharedSecret,
    kemCiphertext: ciphertext,
    connectCarriers: {
      acceptCarrierCapability: accept.pqCarrierCapability,
      acceptCarrierHash: accept.pqCarrierHash,
      ackCarrierCapability: capability,
      ackCarrierHash,
    },
  });

  // 12. Leg 3, produce: PairSecret-keyed (dayward/kc/v2).
  const keyConfirmation = computeTag(roleKeyedInputs({
    leg: 'ack',
    sessionId: request.sessionId,
    bindingHash: acceptHash,
    myRole: 'initiator',
    me: { did: initiator.did, agreementPublicKey: initiator.agreement.publicKey },
    peer: { did: accept.signingDid, agreementPublicKey: accept.agreementPublicKey },
    key: pairSecret,
  }));
  const value: ConnectAck = {
    sessionId: request.sessionId,
    signingDid: initiator.did,
    acceptHash,
    keyConfirmation,
    pqCarrierCapability: capability,
    pqCarrierHash: ackCarrierHash,
  };
  return {
    ack: { value, compactJws: signConnectAck(value, initiator.signing.ed25519).jws },
    carrier: outgoing(capability, carrierJws),
    pairId: derivePairId(initiator.did, accept.signingDid),
    pairSecret,
    peer: { did: accept.signingDid, agreementPublicKey: accept.agreementPublicKey, pqSigningPublicKey: acceptCarrier.pqSigningPublicKey },
  };
}

/**
 * Leg 3 received by the responder (§8.6, "Leg 3, received by B"). `receivedRequest` and
 * `sentAccept` come from THIS device's row; nothing in the ack is trusted until the tag verifies.
 * Every gate is a pure read: on any refusal the row stays awaiting-initiator-ack.
 */
export function completeConnectAsResponder(params: {
  readonly receivedRequest: ConnectLegMessage<ConnectRequest>;
  readonly sentAccept: ConnectLegMessage<ConnectAccept>;
  readonly receivedAck: ConnectLegMessage<ConnectAck>;
  readonly ackCarrierCandidates: readonly (string | Uint8Array)[];
  readonly responder: PairIdentity;
}): ConnectEstablishedPair {
  const responder = params.responder;
  const request = params.receivedRequest.value;
  const accept = params.sentAccept.value;
  const ack = params.receivedAck.value;
  if (accept.signingDid !== responder.did) fail('peer_mismatch', 'the stored accept is not this identity\'s');
  if (ack.sessionId !== request.sessionId || accept.sessionId !== request.sessionId) {
    fail('session_mismatch', 'the ack answers another session');
  }
  // 6–7. The specific peer this row recorded; never a self-ack.
  if (ack.signingDid !== request.signingDid) fail('peer_mismatch', 'the ack is signed by another DID than leg 1');
  if (ack.signingDid === responder.did) fail('peer_mismatch', 'a self-ack');
  // 8. The cheap gate, from the stored accept.
  const storedAcceptHash = compactJwsHash(params.sentAccept.compactJws);
  if (ack.acceptHash !== storedAcceptHash) fail('accept_hash_mismatch', 'the ack answers another accept');

  // 9. The leg-3 carrier, its key checked against leg 1's commitment; then decapsulate.
  const { carrier } = verifyConnectAckCarrier(params.ackCarrierCandidates, ack, request.initiatorPqSigningKeyCommitment);
  const parties: PairSecretParties = {
    initiatorDid: request.signingDid,
    initiatorAgreementPublicKey: request.agreementPublicKey,
    initiatorPqSigningPublicKey: carrier.pqSigningPublicKey,
    responderDid: responder.did,
    responderAgreementPublicKey: responder.agreement.publicKey,
    responderPqSigningPublicKey: responder.pqSigningPublicKey,
    responderKemPublicKey: responder.kem.publicKey,
  };
  const pairSecret = decapsulatePairSecret({
    myAgreementPrivateKey: responder.agreement,
    myKemPrivateKey: responder.kem,
    parties,
    kemCiphertext: carrier.kemCiphertext,
    connectCarriers: {
      acceptCarrierCapability: accept.pqCarrierCapability,
      acceptCarrierHash: accept.pqCarrierHash,
      ackCarrierCapability: ack.pqCarrierCapability,
      ackCarrierHash: ack.pqCarrierHash,
    },
  });

  // 10. Leg 3, verify (§8.5.4): the peer from the row, ourselves in the responder slots.
  verifyTag(roleKeyedInputs({
    leg: 'ack',
    sessionId: request.sessionId,
    bindingHash: storedAcceptHash,
    myRole: 'responder',
    me: { did: responder.did, agreementPublicKey: responder.agreement.publicKey },
    peer: { did: request.signingDid, agreementPublicKey: request.agreementPublicKey },
    key: pairSecret,
  }), ack.keyConfirmation);

  return {
    pairId: derivePairId(request.signingDid, responder.did),
    pairSecret,
    peer: { did: request.signingDid, agreementPublicKey: request.agreementPublicKey, pqSigningPublicKey: carrier.pqSigningPublicKey },
  };
}

function outgoing(capability: Uint8Array, carrierJws: string): OutgoingCarrier {
  return { mailbox: carrierMailbox(capability), messageId: carrierMessageId(carrierJws), body: carrierJws };
}

// ---------------------------------------------------------------------------
// Relay glue (TRANSPORT.md §13.12): structural, so any mailbox client fits
// ---------------------------------------------------------------------------

/** The two relay calls the carriers need; `RelayClient` satisfies it. */
export interface CarrierRelay {
  append(mailbox: string, request: { readonly messageId: string; readonly body: string }): Promise<unknown>;
  list(mailbox: string, since: number, limit?: number): Promise<{ readonly messages: readonly { readonly body: string }[] }>;
}

/** POSTs a carrier. Retry with the same value on failure: the relay deduplicates by `messageId`. */
export async function postConnectCarrier(relay: CarrierRelay, carrier: OutgoingCarrier): Promise<void> {
  await relay.append(carrier.mailbox, { messageId: carrier.messageId, body: carrier.body });
}

/** Lists the carrier mailbox named by a link's capability (one page is enough for an honest exchange). */
export async function fetchConnectCarrierCandidates(relay: CarrierRelay, capability: Uint8Array): Promise<string[]> {
  const page = await relay.list(carrierMailbox(capability), 0);
  return page.messages.map((m) => m.body);
}
