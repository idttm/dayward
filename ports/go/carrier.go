package dayward

import (
	"crypto/sha256"
	"encoding/hex"
)

// The connect PQ carriers (PROTOCOL.md §8.10, TRANSPORT.md §13.12). A connect
// link must stay under 1.5 KB, so connect legs 2 and 3 each name a
// composite-signed carrier, posted to the relay before the link is shared, by a
// fresh 16-byte capability and the SHA-256 of the carrier's bytes.
const (
	// PQCarrierCapabilitySize is the length of pq_carrier_capability.
	PQCarrierCapabilitySize = 16
	// PQCarrierHashSize is the length of pq_carrier_hash.
	PQCarrierHashSize = 32
	// MaxPQCarrierBytes: a body over this is skipped, unhashed, when selecting.
	MaxPQCarrierBytes = 16384
	// PQCarrierMailboxLabel is prepended, unframed, to the capability.
	PQCarrierMailboxLabel = "rdv-pq-carrier-v1"
)

// PQCarrierMailbox is lowercase-hex(SHA-256("rdv-pq-carrier-v1" ‖ capability)).
func PQCarrierMailbox(capability []byte) (string, error) {
	if len(capability) != PQCarrierCapabilitySize {
		return "", fail(ReasonInvalidPQCarrierCapability, "a carrier capability is 16 bytes")
	}
	h := sha256.New()
	h.Write([]byte(PQCarrierMailboxLabel))
	h.Write(capability)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// PQCarrierHash is SHA-256 of the carrier's exact bytes (the UTF-8 bytes of its
// compact JWS). Its lowercase hex is also the relay messageId.
func PQCarrierHash(carrier []byte) []byte {
	sum := sha256.Sum256(carrier)
	return sum[:]
}

// SelectPQCarrier picks, from the bodies listed in a carrier mailbox, the one
// whose SHA-256 equals expectedHash. Anyone holding the link can append, so the
// first body is never assumed to be the carrier. Bodies over 16384 bytes are
// skipped unhashed. Empty list: carrier_missing; every body oversize:
// carrier_too_large; nothing matches: carrier_hash_mismatch. Nothing in a body
// is decoded before its hash matches.
func SelectPQCarrier(candidates [][]byte, expectedHash []byte) (index int, body []byte, err error) {
	if len(expectedHash) != PQCarrierHashSize {
		return -1, nil, fail(ReasonInvalidPQCarrierHash, "a carrier hash is 32 bytes")
	}
	if len(candidates) == 0 {
		return -1, nil, fail(ReasonCarrierMissing, "the carrier mailbox is empty (never posted, or past the relay's 30-day retention)")
	}
	hashed := 0
	for i, c := range candidates {
		if len(c) > MaxPQCarrierBytes {
			continue
		}
		hashed++
		if bytesEqualConstantTime(PQCarrierHash(c), expectedHash) {
			return i, c, nil
		}
	}
	if hashed == 0 {
		return -1, nil, fail(ReasonCarrierTooLarge, "every body in the carrier mailbox is over 16384 bytes")
	}
	return -1, nil, fail(ReasonCarrierHashMismatch, "no body in the carrier mailbox has the link's pq_carrier_hash")
}

// ---------------------------------------------------------------------------
// ConnectAcceptCarrier (leg 2) and ConnectAckCarrier (leg 3)
// ---------------------------------------------------------------------------

// ConnectAcceptCarrier is the responder's composite-signed leg-2 carrier: its
// ML-DSA-65 key and its X-Wing key.
type ConnectAcceptCarrier struct {
	SessionID           string
	SigningDID          string
	RequestHash         string
	PQCarrierCapability []byte
	PQSigningPublicKey  []byte
	KEMPublicKey        []byte
}

// Validate checks every field's shape.
func (c *ConnectAcceptCarrier) Validate() error {
	if err := validateIdentifier(c.SessionID, "session_id", MaxSessionIDScalars, ReasonInvalidSessionID); err != nil {
		return err
	}
	if err := ValidateDIDKey(c.SigningDID); err != nil {
		return failCause(ReasonInvalidDID, "signing_did is not a valid did:key", err)
	}
	if !isLowercaseHex(c.RequestHash, 64) {
		return fail(ReasonInvalidRequestHash, "request_hash must be 64 lowercase hex characters")
	}
	if len(c.PQCarrierCapability) != PQCarrierCapabilitySize {
		return fail(ReasonInvalidPQCarrierCapability, "pq_carrier_capability must be 16 bytes")
	}
	if err := ValidatePQSigningPublicKey(c.PQSigningPublicKey); err != nil {
		return err
	}
	return ValidateKEMPublicKey(c.KEMPublicKey)
}

// CanonicalJSON returns the canonical encoding.
func (c *ConnectAcceptCarrier) CanonicalJSON() ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return canonicalBytes(obj{
		"kem_public_key":        c.KEMPublicKey,
		"pq_carrier_capability": c.PQCarrierCapability,
		"pq_signing_public_key": c.PQSigningPublicKey,
		"request_hash":          c.RequestHash,
		"session_id":            c.SessionID,
		"signing_did":           c.SigningDID,
	})
}

// DecodeConnectAcceptCarrier decodes and validates a carrier payload.
func DecodeConnectAcceptCarrier(data []byte) (*ConnectAcceptCarrier, error) {
	var raw struct {
		SessionID           *string `json:"session_id"`
		SigningDID          *string `json:"signing_did"`
		RequestHash         *string `json:"request_hash"`
		PQCarrierCapability *string `json:"pq_carrier_capability"`
		PQSigningPublicKey  *string `json:"pq_signing_public_key"`
		KEMPublicKey        *string `json:"kem_public_key"`
	}
	if err := UnmarshalStrictJSON(data, &raw); err != nil {
		return nil, failCause(ReasonMalformedPayload, "accept carrier is not valid JSON", err)
	}
	if raw.SessionID == nil || raw.SigningDID == nil || raw.RequestHash == nil ||
		raw.PQCarrierCapability == nil || raw.PQSigningPublicKey == nil || raw.KEMPublicKey == nil {
		return nil, fail(ReasonMalformedPayload, "accept carrier is missing a required member")
	}
	c := &ConnectAcceptCarrier{SessionID: *raw.SessionID, SigningDID: *raw.SigningDID, RequestHash: *raw.RequestHash}
	var err error
	if c.PQCarrierCapability, err = decodeStdBase64(*raw.PQCarrierCapability, "pq_carrier_capability", ReasonInvalidPQCarrierCapability); err != nil {
		return nil, err
	}
	if c.PQSigningPublicKey, err = decodeStdBase64(*raw.PQSigningPublicKey, "pq_signing_public_key", ReasonInvalidPQSigningKey); err != nil {
		return nil, err
	}
	if c.KEMPublicKey, err = decodeStdBase64(*raw.KEMPublicKey, "kem_public_key", ReasonInvalidKEMPublicKey); err != nil {
		return nil, err
	}
	return c, c.Validate()
}

// ConnectAckCarrier is the initiator's composite-signed leg-3 carrier: its
// ML-DSA-65 key (committed to on leg 1) and the X-Wing ciphertext.
type ConnectAckCarrier struct {
	SessionID           string
	SigningDID          string
	AcceptHash          string
	PQCarrierCapability []byte
	PQSigningPublicKey  []byte
	KEMCiphertext       []byte
}

// Validate checks every field's shape.
func (c *ConnectAckCarrier) Validate() error {
	if err := validateIdentifier(c.SessionID, "session_id", MaxSessionIDScalars, ReasonInvalidSessionID); err != nil {
		return err
	}
	if err := ValidateDIDKey(c.SigningDID); err != nil {
		return failCause(ReasonInvalidDID, "signing_did is not a valid did:key", err)
	}
	if !isLowercaseHex(c.AcceptHash, 64) {
		return fail(ReasonInvalidAcceptHash, "accept_hash must be 64 lowercase hex characters")
	}
	if len(c.PQCarrierCapability) != PQCarrierCapabilitySize {
		return fail(ReasonInvalidPQCarrierCapability, "pq_carrier_capability must be 16 bytes")
	}
	if err := ValidatePQSigningPublicKey(c.PQSigningPublicKey); err != nil {
		return err
	}
	if len(c.KEMCiphertext) != XWingCiphertextSize {
		return fail(ReasonInvalidKEMCiphertext, "kem_ciphertext must be 1120 bytes")
	}
	return nil
}

// CanonicalJSON returns the canonical encoding.
func (c *ConnectAckCarrier) CanonicalJSON() ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return canonicalBytes(obj{
		"accept_hash":           c.AcceptHash,
		"kem_ciphertext":        c.KEMCiphertext,
		"pq_carrier_capability": c.PQCarrierCapability,
		"pq_signing_public_key": c.PQSigningPublicKey,
		"session_id":            c.SessionID,
		"signing_did":           c.SigningDID,
	})
}

// DecodeConnectAckCarrier decodes and validates a carrier payload.
func DecodeConnectAckCarrier(data []byte) (*ConnectAckCarrier, error) {
	var raw struct {
		SessionID           *string `json:"session_id"`
		SigningDID          *string `json:"signing_did"`
		AcceptHash          *string `json:"accept_hash"`
		PQCarrierCapability *string `json:"pq_carrier_capability"`
		PQSigningPublicKey  *string `json:"pq_signing_public_key"`
		KEMCiphertext       *string `json:"kem_ciphertext"`
	}
	if err := UnmarshalStrictJSON(data, &raw); err != nil {
		return nil, failCause(ReasonMalformedPayload, "ack carrier is not valid JSON", err)
	}
	if raw.SessionID == nil || raw.SigningDID == nil || raw.AcceptHash == nil ||
		raw.PQCarrierCapability == nil || raw.PQSigningPublicKey == nil || raw.KEMCiphertext == nil {
		return nil, fail(ReasonMalformedPayload, "ack carrier is missing a required member")
	}
	c := &ConnectAckCarrier{SessionID: *raw.SessionID, SigningDID: *raw.SigningDID, AcceptHash: *raw.AcceptHash}
	var err error
	if c.PQCarrierCapability, err = decodeStdBase64(*raw.PQCarrierCapability, "pq_carrier_capability", ReasonInvalidPQCarrierCapability); err != nil {
		return nil, err
	}
	if c.PQSigningPublicKey, err = decodeStdBase64(*raw.PQSigningPublicKey, "pq_signing_public_key", ReasonInvalidPQSigningKey); err != nil {
		return nil, err
	}
	if c.KEMCiphertext, err = decodeStdBase64(*raw.KEMCiphertext, "kem_ciphertext", ReasonInvalidKEMCiphertext); err != nil {
		return nil, err
	}
	return c, c.Validate()
}

// VerifyAcceptCarrier runs PROTOCOL.md §8.10.3 steps 3–7 for a leg-2 carrier
// already selected by hash: shape and pinned header, decode, signer
// (carrier_signer_mismatch), binding (carrier_binding_mismatch), then the
// composite signature under the accept's DID and the carrier's ML-DSA-65 key.
// A JWS shape or header failure passes through (shared resolution 11).
func VerifyAcceptCarrier(carrier []byte, accept *ConnectAccept) (*ConnectAcceptCarrier, error) {
	payload, err := PeekJWSPayload(string(carrier), PurposeConnectAcceptCarrier)
	if err != nil {
		return nil, err
	}
	c, err := DecodeConnectAcceptCarrier(payload)
	if err != nil {
		return nil, err
	}
	if !DIDKeyEquals(c.SigningDID, accept.SigningDID) {
		return nil, fail(ReasonCarrierSignerMismatch, "the carrier's signing_did is not the accept's")
	}
	if c.SessionID != accept.SessionID || c.RequestHash != accept.RequestHash ||
		!bytesEqualConstantTime(c.PQCarrierCapability, accept.PQCarrierCapability) {
		return nil, fail(ReasonCarrierBindingMismatch, "the carrier is bound to another session, request or link")
	}
	if err := verifyCarrierSignature(carrier, PurposeConnectAcceptCarrier, c.SigningDID, c.PQSigningPublicKey); err != nil {
		return nil, err
	}
	return c, nil
}

// VerifyAckCarrier is VerifyAcceptCarrier for leg 3, plus step 6: SHA-256 of
// the carrier's ML-DSA-65 key MUST equal leg 1's commitment, checked BEFORE the
// signature (pq_signing_key_commitment_mismatch).
func VerifyAckCarrier(carrier []byte, ack *ConnectAck, initiatorPQSigningKeyCommitment []byte) (*ConnectAckCarrier, error) {
	payload, err := PeekJWSPayload(string(carrier), PurposeConnectAckCarrier)
	if err != nil {
		return nil, err
	}
	c, err := DecodeConnectAckCarrier(payload)
	if err != nil {
		return nil, err
	}
	if !DIDKeyEquals(c.SigningDID, ack.SigningDID) {
		return nil, fail(ReasonCarrierSignerMismatch, "the carrier's signing_did is not the ack's")
	}
	if c.SessionID != ack.SessionID || c.AcceptHash != ack.AcceptHash ||
		!bytesEqualConstantTime(c.PQCarrierCapability, ack.PQCarrierCapability) {
		return nil, fail(ReasonCarrierBindingMismatch, "the carrier is bound to another session, accept or link")
	}
	if len(initiatorPQSigningKeyCommitment) != PQSigningKeyCommitmentSize ||
		!bytesEqualConstantTime(PQSigningKeyCommitment(c.PQSigningPublicKey), initiatorPQSigningKeyCommitment) {
		return nil, fail(ReasonPQSigningKeyCommitmentMismatch, "the carrier's ML-DSA-65 key does not match leg 1's commitment")
	}
	if err := verifyCarrierSignature(carrier, PurposeConnectAckCarrier, c.SigningDID, c.PQSigningPublicKey); err != nil {
		return nil, err
	}
	return c, nil
}

func verifyCarrierSignature(carrier []byte, purpose Purpose, did string, pqKey []byte) error {
	ed, err := DecodeDIDKey(did)
	if err != nil {
		return failCause(ReasonInvalidDID, "signing_did is not a valid did:key", err)
	}
	_, err = VerifyJWS(string(carrier), purpose, CompositeVerifyingKey{Ed25519: ed, MLDSA65: pqKey})
	return err
}

// signCarrier composite-signs a carrier and returns its bytes (the UTF-8 of
// the compact JWS) and its hash.
func signCarrier(purpose Purpose, value interface{ CanonicalJSON() ([]byte, error) }, key CompositeSigningKey) ([]byte, []byte, error) {
	payload, err := value.CanonicalJSON()
	if err != nil {
		return nil, nil, err
	}
	compact, err := SignJWS(purpose, payload, key)
	if err != nil {
		return nil, nil, err
	}
	b := []byte(compact)
	return b, PQCarrierHash(b), nil
}
