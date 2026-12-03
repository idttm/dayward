package dayward

import (
	"crypto/rand"
	"encoding/hex"
)

// The three-leg connect flow of wire 0.2 (PROTOCOL.md §8.2, §8.6, §8.9, §8.10).
//
// These functions are pure: they never touch the network. Each Make* that
// produces a carrier returns its bytes, mailbox and messageId; the application
// POSTs the carrier to the relay (TRANSPORT.md §13.12) and only after that POST
// succeeded shares the link. A receiver GETs the carrier mailbox named by the
// link and hands every listed body to the next call as candidates.
//
// Freshness (sent_at) is the link layer's job (LinkConfig.VerifyConnect*Link
// plus CheckFreshness); the JWS strings passed here are the exact strings the
// links carried, because request_hash and accept_hash digest them verbatim.

// ConnectOutgoingRequest is leg 1, ready to share as a /connect/ link.
type ConnectOutgoingRequest struct {
	Request *ConnectRequest
	// JWS is the EdDSA-signed compact JWS the link carries. Keep it: leg 2's
	// request_hash is its digest.
	JWS string
}

// ConnectOutgoingAccept is leg 2 and its carrier. POST CarrierBytes (as the
// body string) to CarrierMailbox with messageId CarrierMessageID, then share
// the /connect-accept/ link carrying JWS. Keep JWS: leg 3's accept_hash is its
// digest.
type ConnectOutgoingAccept struct {
	Accept           *ConnectAccept
	JWS              string
	Carrier          *ConnectAcceptCarrier
	CarrierBytes     []byte
	CarrierMailbox   string
	CarrierMessageID string
}

// ConnectEstablishedPair is what a side stores when it goes active: the
// pairId, the PairSecret (keychain), the long-term mailbox address, and the
// peer's DID, agreement key and PINNED ML-DSA-65 key.
type ConnectEstablishedPair struct {
	PairID                 string
	PairSecret             PairSecret
	MailboxAddress         string
	PeerDID                string
	PeerAgreementPublicKey []byte
	PeerPQSigningPublicKey []byte
}

// PeerVerifyingKey is the composite key every later message from the peer is
// verified against.
func (p *ConnectEstablishedPair) PeerVerifyingKey() (CompositeVerifyingKey, error) {
	ed, err := DecodeDIDKey(p.PeerDID)
	if err != nil {
		return CompositeVerifyingKey{}, err
	}
	return CompositeVerifyingKey{Ed25519: ed, MLDSA65: p.PeerPQSigningPublicKey}, nil
}

// ConnectOutgoingAck is leg 3 and its carrier, plus the initiator's
// established pair. POST the carrier BEFORE anything irreversible (§8.8), then
// persist Pair, then share the /connect-ack/ link carrying JWS.
type ConnectOutgoingAck struct {
	Ack              *ConnectAck
	JWS              string
	Carrier          *ConnectAckCarrier
	CarrierBytes     []byte
	CarrierMailbox   string
	CarrierMessageID string
	Pair             ConnectEstablishedPair
}

func checkIdentity(id *PairIdentity) error {
	if id == nil || id.PQSigningKey == nil || id.KEMKey == nil || len(id.SigningPrivateKey) == 0 {
		return fail(ReasonInvalidKeyLength, "a wire-0.2 identity needs Ed25519, X25519, ML-DSA-65 and X-Wing keys")
	}
	return nil
}

func freshCapability() ([]byte, error) {
	c := make([]byte, PQCarrierCapabilitySize)
	if _, err := rand.Read(c); err != nil {
		return nil, failCause(ReasonInvalidPQCarrierCapability, "drawing a carrier capability failed", err)
	}
	return c, nil
}

// MakeConnectRequest builds and Ed25519-signs leg 1. It carries the
// commitment to the initiator's ML-DSA-65 key, never the key.
func MakeConnectRequest(initiator *PairIdentity, displayName string, sentAt Time, sessionID string) (*ConnectOutgoingRequest, error) {
	if err := checkIdentity(initiator); err != nil {
		return nil, err
	}
	req := &ConnectRequest{
		DisplayName:                     TruncateDisplayName(displayName),
		SigningDID:                      initiator.DID,
		AgreementPublicKey:              initiator.AgreementPublicKey,
		SentAt:                          sentAt,
		SessionID:                       sessionID,
		InitiatorPQSigningKeyCommitment: initiator.PQSigningKeyCommitment(),
	}
	compact, err := SignConnectLeg(PurposeConnectRequest, req, initiator.DID, initiator.SigningPrivateKey)
	if err != nil {
		return nil, err
	}
	return &ConnectOutgoingRequest{Request: req, JWS: compact}, nil
}

// MakeConnectAccept answers a received leg 1: verifies it (proof of
// possession), refuses a self-connect (peer_mismatch), builds the leg-2 carrier
// (the responder's ML-DSA-65 and X-Wing keys, composite-signed) and leg 2 with
// its X25519-keyed key_confirmation (rdv-kc-v1) and the carrier's capability
// and hash.
func MakeConnectAccept(requestJWS string, responder *PairIdentity, displayName string, sentAt Time) (*ConnectOutgoingAccept, error) {
	if err := checkIdentity(responder); err != nil {
		return nil, err
	}
	req, err := VerifyConnectRequestJWS(requestJWS)
	if err != nil {
		return nil, err
	}
	if DIDKeyEquals(req.SigningDID, responder.DID) {
		return nil, fail(ReasonPeerMismatch, "refusing to connect to oneself")
	}
	requestHash := JWSDigest(requestJWS)
	capability, err := freshCapability()
	if err != nil {
		return nil, err
	}
	carrier := &ConnectAcceptCarrier{
		SessionID:           req.SessionID,
		SigningDID:          responder.DID,
		RequestHash:         requestHash,
		PQCarrierCapability: capability,
		PQSigningPublicKey:  responder.PQSigningPublicKey(),
		KEMPublicKey:        responder.KEMPublicKey(),
	}
	carrierBytes, carrierHash, err := signCarrier(PurposeConnectAcceptCarrier, carrier, responder.CompositeSigningKey())
	if err != nil {
		return nil, err
	}
	mailbox, err := PQCarrierMailbox(capability)
	if err != nil {
		return nil, err
	}
	tr := Transcript{
		Leg: LegAccept, SessionID: req.SessionID, BindingHash: requestHash,
		Initiator: PartyIdentity{DID: req.SigningDID, AgreementPublicKey: req.AgreementPublicKey},
		Responder: PartyIdentity{DID: responder.DID, AgreementPublicKey: responder.AgreementPublicKey},
	}
	tag, err := tr.Tag(responder.AgreementPrivateKey, req.AgreementPublicKey)
	if err != nil {
		return nil, err
	}
	acc := &ConnectAccept{
		DisplayName:         TruncateDisplayName(displayName),
		SigningDID:          responder.DID,
		AgreementPublicKey:  responder.AgreementPublicKey,
		SentAt:              sentAt,
		SessionID:           req.SessionID,
		RequestHash:         requestHash,
		KeyConfirmation:     tag,
		PQCarrierCapability: capability,
		PQCarrierHash:       carrierHash,
	}
	compact, err := SignConnectLeg(PurposeConnectAccept, acc, responder.DID, responder.SigningPrivateKey)
	if err != nil {
		return nil, err
	}
	return &ConnectOutgoingAccept{
		Accept: acc, JWS: compact, Carrier: carrier, CarrierBytes: carrierBytes,
		CarrierMailbox: mailbox, CarrierMessageID: hex.EncodeToString(carrierHash),
	}, nil
}

// MakeConnectAck is the initiator's receive of leg 2 (§8.6) and production of
// leg 3: verify the accept, its session, its request_hash
// (request_hash_mismatch), the peer (peer_mismatch), its X25519 key
// confirmation; select and verify the leg-2 carrier from the mailbox's bodies;
// encapsulate to the responder's X-Wing key; build and sign the leg-3 carrier;
// derive the PairSecret over the fourteen-field connect transcript; and sign
// leg 3 with its PairSecret-keyed key_confirmation.
func MakeConnectAck(sentRequestJWS, receivedAcceptJWS string, acceptCarrierCandidates [][]byte, initiator *PairIdentity) (*ConnectOutgoingAck, error) {
	if err := checkIdentity(initiator); err != nil {
		return nil, err
	}
	req, err := VerifyConnectRequestJWS(sentRequestJWS)
	if err != nil {
		return nil, err
	}
	if !DIDKeyEquals(req.SigningDID, initiator.DID) {
		return nil, fail(ReasonNotOwnMessage, "the sent request is not this identity's")
	}
	acc, err := VerifyConnectAcceptJWS(receivedAcceptJWS)
	if err != nil {
		return nil, err
	}
	if acc.SessionID != req.SessionID {
		return nil, fail(ReasonSessionMismatch, "the accept answers another session")
	}
	if DIDKeyEquals(acc.SigningDID, initiator.DID) {
		return nil, fail(ReasonPeerMismatch, "the accept is signed by this identity (self-connect)")
	}
	requestHash := JWSDigest(sentRequestJWS)
	if !bytesEqualConstantTime([]byte(acc.RequestHash), []byte(requestHash)) {
		return nil, fail(ReasonRequestHashMismatch, "request_hash is not the digest of the request this side sent")
	}
	tr := Transcript{
		Leg: LegAccept, SessionID: req.SessionID, BindingHash: requestHash,
		Initiator: PartyIdentity{DID: initiator.DID, AgreementPublicKey: initiator.AgreementPublicKey},
		Responder: PartyIdentity{DID: acc.SigningDID, AgreementPublicKey: acc.AgreementPublicKey},
	}
	if err := tr.VerifyTag(initiator.AgreementPrivateKey, acc.AgreementPublicKey, acc.KeyConfirmation); err != nil {
		return nil, err
	}
	_, carrierBytes, err := SelectPQCarrier(acceptCarrierCandidates, acc.PQCarrierHash)
	if err != nil {
		return nil, err
	}
	accCarrier, err := VerifyAcceptCarrier(carrierBytes, acc)
	if err != nil {
		return nil, err
	}
	ss, ct, err := XWingEncapsulate(accCarrier.KEMPublicKey)
	if err != nil {
		return nil, err
	}
	acceptHash := JWSDigest(receivedAcceptJWS)
	capability, err := freshCapability()
	if err != nil {
		return nil, err
	}
	ackCarrier := &ConnectAckCarrier{
		SessionID:           req.SessionID,
		SigningDID:          initiator.DID,
		AcceptHash:          acceptHash,
		PQCarrierCapability: capability,
		PQSigningPublicKey:  initiator.PQSigningPublicKey(),
		KEMCiphertext:       ct,
	}
	ackCarrierBytes, ackCarrierHash, err := signCarrier(PurposeConnectAckCarrier, ackCarrier, initiator.CompositeSigningKey())
	if err != nil {
		return nil, err
	}
	mailbox, err := PQCarrierMailbox(capability)
	if err != nil {
		return nil, err
	}
	parties := PairSecretParties{
		InitiatorDID:                initiator.DID,
		InitiatorAgreementPublicKey: initiator.AgreementPublicKey,
		InitiatorPQSigningPublicKey: initiator.PQSigningPublicKey(),
		ResponderDID:                acc.SigningDID,
		ResponderAgreementPublicKey: acc.AgreementPublicKey,
		ResponderPQSigningPublicKey: accCarrier.PQSigningPublicKey,
		ResponderKEMPublicKey:       accCarrier.KEMPublicKey,
	}
	carriers := &ConnectCarrierBinding{
		AcceptCarrierCapability: acc.PQCarrierCapability, AcceptCarrierHash: acc.PQCarrierHash,
		AckCarrierCapability: capability, AckCarrierHash: ackCarrierHash,
	}
	ps, err := parties.DeriveAsInitiator(initiator.AgreementPrivateKey, ss, ct, carriers)
	if err != nil {
		return nil, err
	}
	ackTr := Transcript{
		Leg: LegAck, SessionID: req.SessionID, BindingHash: acceptHash,
		Initiator: tr.Initiator, Responder: tr.Responder,
	}
	tag, err := ackTr.TagWithPairSecret(ps)
	if err != nil {
		return nil, err
	}
	ack := &ConnectAck{
		SessionID: req.SessionID, SigningDID: initiator.DID, AcceptHash: acceptHash,
		KeyConfirmation: tag, PQCarrierCapability: capability, PQCarrierHash: ackCarrierHash,
	}
	compact, err := SignConnectLeg(PurposeConnectAck, ack, initiator.DID, initiator.SigningPrivateKey)
	if err != nil {
		return nil, err
	}
	pair, err := establish(parties.PairID(), ps, acc.SigningDID, acc.AgreementPublicKey, accCarrier.PQSigningPublicKey)
	if err != nil {
		return nil, err
	}
	return &ConnectOutgoingAck{
		Ack: ack, JWS: compact, Carrier: ackCarrier, CarrierBytes: ackCarrierBytes,
		CarrierMailbox: mailbox, CarrierMessageID: hex.EncodeToString(ackCarrierHash), Pair: *pair,
	}, nil
}

// CompleteConnectAsResponder is the responder's receive of leg 3 (§8.6):
// verify the ack, its session, its signer against leg 1's (peer_mismatch), its
// accept_hash (accept_hash_mismatch); select and verify the leg-3 carrier,
// including its ML-DSA-65 key against leg 1's commitment; decapsulate; derive
// the PairSecret; and only then verify the PairSecret-keyed key confirmation.
// Nothing may be written before this returns successfully.
func CompleteConnectAsResponder(receivedRequestJWS, sentAcceptJWS, receivedAckJWS string, ackCarrierCandidates [][]byte, responder *PairIdentity) (*ConnectEstablishedPair, error) {
	if err := checkIdentity(responder); err != nil {
		return nil, err
	}
	req, err := VerifyConnectRequestJWS(receivedRequestJWS)
	if err != nil {
		return nil, err
	}
	acc, err := VerifyConnectAcceptJWS(sentAcceptJWS)
	if err != nil {
		return nil, err
	}
	if !DIDKeyEquals(acc.SigningDID, responder.DID) {
		return nil, fail(ReasonNotOwnMessage, "the sent accept is not this identity's")
	}
	ack, err := VerifyConnectAckJWS(receivedAckJWS)
	if err != nil {
		return nil, err
	}
	if ack.SessionID != req.SessionID || acc.SessionID != req.SessionID {
		return nil, fail(ReasonSessionMismatch, "the ack answers another session")
	}
	if DIDKeyEquals(ack.SigningDID, responder.DID) || !DIDKeyEquals(ack.SigningDID, req.SigningDID) {
		return nil, fail(ReasonPeerMismatch, "the ack is not signed by leg 1's initiator")
	}
	acceptHash := JWSDigest(sentAcceptJWS)
	if !bytesEqualConstantTime([]byte(ack.AcceptHash), []byte(acceptHash)) {
		return nil, fail(ReasonAcceptHashMismatch, "accept_hash is not the digest of the accept this side sent")
	}
	_, carrierBytes, err := SelectPQCarrier(ackCarrierCandidates, ack.PQCarrierHash)
	if err != nil {
		return nil, err
	}
	ackCarrier, err := VerifyAckCarrier(carrierBytes, ack, req.InitiatorPQSigningKeyCommitment)
	if err != nil {
		return nil, err
	}
	parties := PairSecretParties{
		InitiatorDID:                req.SigningDID,
		InitiatorAgreementPublicKey: req.AgreementPublicKey,
		InitiatorPQSigningPublicKey: ackCarrier.PQSigningPublicKey,
		ResponderDID:                responder.DID,
		ResponderAgreementPublicKey: responder.AgreementPublicKey,
		ResponderPQSigningPublicKey: responder.PQSigningPublicKey(),
		ResponderKEMPublicKey:       responder.KEMPublicKey(),
	}
	carriers := &ConnectCarrierBinding{
		AcceptCarrierCapability: acc.PQCarrierCapability, AcceptCarrierHash: acc.PQCarrierHash,
		AckCarrierCapability: ack.PQCarrierCapability, AckCarrierHash: ack.PQCarrierHash,
	}
	ps, err := parties.DeriveAsResponder(responder.AgreementPrivateKey, responder.KEMKey, ackCarrier.KEMCiphertext, carriers)
	if err != nil {
		return nil, err
	}
	tr := Transcript{
		Leg: LegAck, SessionID: req.SessionID, BindingHash: acceptHash,
		Initiator: PartyIdentity{DID: req.SigningDID, AgreementPublicKey: req.AgreementPublicKey},
		Responder: PartyIdentity{DID: responder.DID, AgreementPublicKey: responder.AgreementPublicKey},
	}
	if err := tr.VerifyTagWithPairSecret(ps, ack.KeyConfirmation); err != nil {
		return nil, err
	}
	return establish(parties.PairID(), ps, req.SigningDID, req.AgreementPublicKey, ackCarrier.PQSigningPublicKey)
}

func establish(pairID string, ps PairSecret, peerDID string, peerAgreement, peerPQ []byte) (*ConnectEstablishedPair, error) {
	mailbox, err := ps.MailboxAddress(pairID)
	if err != nil {
		return nil, err
	}
	return &ConnectEstablishedPair{
		PairID: pairID, PairSecret: ps, MailboxAddress: mailbox, PeerDID: peerDID,
		PeerAgreementPublicKey: append([]byte(nil), peerAgreement...),
		PeerPQSigningPublicKey: append([]byte(nil), peerPQ...),
	}, nil
}
