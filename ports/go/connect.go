package dayward

import (
	"crypto/ed25519"
	"encoding/base64"
	"strings"
)

// The three connect legs (PROTOCOL.md §8.2). Each is signed under its own
// pinned JWS purpose, and the three shapes are deliberately not
// interchangeable: an ack conveys no new identity, so there is nothing in it
// for a role-confusion attack to reuse.
//
// key_confirmation is REQUIRED on legs 2 and 3. It is not an optional field
// with a fallback — an optional-with-fallback field is a downgrade oracle,
// because an attacker simply omits it. Decoding fails when it is absent,
// before any signature or transcript check runs.

// KeyConfirmationTagSize is the size of an rdv-kc-v1 confirmation tag.
const KeyConfirmationTagSize = 32

// ConnectRequest is leg 1: the initiator's identity, carried to the responder
// by a human.
type ConnectRequest struct {
	DisplayName        string
	SigningDID         string
	AgreementPublicKey []byte
	SentAt             Time
	SessionID          string
}

// BodyType implements Body.
func (r *ConnectRequest) BodyType() BodyType { return BodyTypeConnectRequest }

// Validate applies PROTOCOL.md §8.2.
func (r *ConnectRequest) Validate() error {
	if err := validateIdentifier(r.DisplayName, "display_name", MaxDisplayNameScalars, ReasonInvalidText); err != nil {
		return err
	}
	if err := ValidateDIDKey(r.SigningDID); err != nil {
		return failCause(ReasonInvalidDID, "signing_did is not a valid did:key", err)
	}
	if err := ValidateAgreementPublicKey(r.AgreementPublicKey); err != nil {
		return err
	}
	return validateIdentifier(r.SessionID, "session_id", MaxSessionIDScalars, ReasonInvalidSessionID)
}

func (r *ConnectRequest) canonical() (obj, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return obj{
		"agreement_public_key": r.AgreementPublicKey,
		"display_name":         r.DisplayName,
		"sent_at":              r.SentAt,
		"session_id":           r.SessionID,
		"signing_did":          r.SigningDID,
	}, nil
}

// CanonicalJSON implements CanonicalMarshaler.
func (r *ConnectRequest) CanonicalJSON() ([]byte, error) {
	o, err := r.canonical()
	if err != nil {
		return nil, err
	}
	return canonicalBytes(o)
}

// ConnectAccept is leg 2: the responder's identity, the digest of the exact
// leg-1 JWS it answers, and the responder's key-confirmation tag.
type ConnectAccept struct {
	DisplayName        string
	SigningDID         string
	AgreementPublicKey []byte
	SentAt             Time
	SessionID          string
	// RequestHash is the SHA-256 of the leg-1 compact JWS string exactly as
	// received, lowercase hex. Never recomputed from a re-serialized request.
	RequestHash string
	// KeyConfirmation is the 32-byte rdv-kc-v1 tag. Required.
	KeyConfirmation []byte
}

// BodyType implements Body.
func (a *ConnectAccept) BodyType() BodyType { return BodyTypeConnectAccept }

// Validate applies PROTOCOL.md §8.2.
func (a *ConnectAccept) Validate() error {
	if err := validateIdentifier(a.DisplayName, "display_name", MaxDisplayNameScalars, ReasonInvalidText); err != nil {
		return err
	}
	if err := ValidateDIDKey(a.SigningDID); err != nil {
		return failCause(ReasonInvalidDID, "signing_did is not a valid did:key", err)
	}
	if err := ValidateAgreementPublicKey(a.AgreementPublicKey); err != nil {
		return err
	}
	if err := validateIdentifier(a.SessionID, "session_id", MaxSessionIDScalars, ReasonInvalidSessionID); err != nil {
		return err
	}
	if !isLowercaseHex(a.RequestHash, 64) {
		return fail(ReasonInvalidRequestHash, "request_hash must be 64 lowercase hex characters")
	}
	if len(a.KeyConfirmation) != KeyConfirmationTagSize {
		return fail(ReasonMalformedPayload, "key_confirmation must be exactly 32 bytes")
	}
	return nil
}

func (a *ConnectAccept) canonical() (obj, error) {
	if err := a.Validate(); err != nil {
		return nil, err
	}
	return obj{
		"agreement_public_key": a.AgreementPublicKey,
		"display_name":         a.DisplayName,
		"key_confirmation":     a.KeyConfirmation,
		"request_hash":         a.RequestHash,
		"sent_at":              a.SentAt,
		"session_id":           a.SessionID,
		"signing_did":          a.SigningDID,
	}, nil
}

// CanonicalJSON implements CanonicalMarshaler.
func (a *ConnectAccept) CanonicalJSON() ([]byte, error) {
	o, err := a.canonical()
	if err != nil {
		return nil, err
	}
	return canonicalBytes(o)
}

// ConnectAck is leg 3. It carries no sent_at and therefore has no freshness
// check, structurally (PROTOCOL.md §8.7) — a conformant receiver must plan for
// an ack link a human forwards months later.
type ConnectAck struct {
	SessionID       string
	SigningDID      string
	AcceptHash      string
	KeyConfirmation []byte
}

// Validate applies PROTOCOL.md §8.2.
func (a *ConnectAck) Validate() error {
	if err := validateIdentifier(a.SessionID, "session_id", MaxSessionIDScalars, ReasonInvalidSessionID); err != nil {
		return err
	}
	if err := ValidateDIDKey(a.SigningDID); err != nil {
		return failCause(ReasonInvalidDID, "signing_did is not a valid did:key", err)
	}
	if !isLowercaseHex(a.AcceptHash, 64) {
		return fail(ReasonInvalidAcceptHash, "accept_hash must be 64 lowercase hex characters")
	}
	if len(a.KeyConfirmation) != KeyConfirmationTagSize {
		return fail(ReasonMalformedPayload, "key_confirmation must be exactly 32 bytes")
	}
	return nil
}

func (a *ConnectAck) canonical() (obj, error) {
	if err := a.Validate(); err != nil {
		return nil, err
	}
	return obj{
		"accept_hash":      a.AcceptHash,
		"key_confirmation": a.KeyConfirmation,
		"session_id":       a.SessionID,
		"signing_did":      a.SigningDID,
	}, nil
}

// CanonicalJSON implements CanonicalMarshaler.
func (a *ConnectAck) CanonicalJSON() ([]byte, error) {
	o, err := a.canonical()
	if err != nil {
		return nil, err
	}
	return canonicalBytes(o)
}

// ---------------------------------------------------------------------------
// Decoding
// ---------------------------------------------------------------------------

// decodeStdBase64 decodes a protocol-wire binary field. Binary on the
// Dayward wire is STANDARD base64 with padding (PROTOCOL.md §6.1 rule 8) —
// not the base64url the JWS segments and link fragments use.
func decodeStdBase64(s, field string, r Reason) ([]byte, error) {
	// encoding/base64 skips CR and LF even in Strict mode.
	if strings.ContainsAny(s, "\r\n") {
		return nil, fail(r, field+" contains a line break")
	}
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, failCause(r, field+" is not standard padded base64", err)
	}
	return b, nil
}

type rawConnectRequest struct {
	DisplayName        *string `json:"display_name"`
	SigningDID         *string `json:"signing_did"`
	AgreementPublicKey *string `json:"agreement_public_key"`
	SentAt             *Time   `json:"sent_at"`
	SessionID          *string `json:"session_id"`
}

func (r rawConnectRequest) decode() (*ConnectRequest, error) {
	if r.DisplayName == nil || r.SigningDID == nil || r.AgreementPublicKey == nil ||
		r.SentAt == nil || r.SessionID == nil {
		return nil, fail(ReasonMalformedPayload, "connect request is missing a required member")
	}
	key, err := decodeStdBase64(*r.AgreementPublicKey, "agreement_public_key", ReasonMalformedAgreementKey)
	if err != nil {
		return nil, err
	}
	out := &ConnectRequest{
		DisplayName:        *r.DisplayName,
		SigningDID:         *r.SigningDID,
		AgreementPublicKey: key,
		SentAt:             *r.SentAt,
		SessionID:          *r.SessionID,
	}
	return out, out.Validate()
}

// DecodeConnectRequest parses a leg-1 payload from its canonical wire bytes.
func DecodeConnectRequest(data []byte) (*ConnectRequest, error) {
	var raw rawConnectRequest
	if err := UnmarshalStrictJSON(data, &raw); err != nil {
		return nil, failCause(ReasonMalformedPayload, "connect request is not valid JSON", err)
	}
	return raw.decode()
}

type rawConnectAccept struct {
	DisplayName        *string `json:"display_name"`
	SigningDID         *string `json:"signing_did"`
	AgreementPublicKey *string `json:"agreement_public_key"`
	SentAt             *Time   `json:"sent_at"`
	SessionID          *string `json:"session_id"`
	RequestHash        *string `json:"request_hash"`
	KeyConfirmation    *string `json:"key_confirmation"`
}

func (r rawConnectAccept) decode() (*ConnectAccept, error) {
	if r.DisplayName == nil || r.SigningDID == nil || r.AgreementPublicKey == nil ||
		r.SentAt == nil || r.SessionID == nil || r.RequestHash == nil {
		return nil, fail(ReasonMalformedPayload, "connect accept is missing a required member")
	}
	// Required, and checked here rather than later on purpose: an
	// optional-with-fallback key_confirmation is a downgrade oracle.
	if r.KeyConfirmation == nil {
		return nil, fail(ReasonMalformedPayload, "connect accept is missing key_confirmation")
	}
	key, err := decodeStdBase64(*r.AgreementPublicKey, "agreement_public_key", ReasonMalformedAgreementKey)
	if err != nil {
		return nil, err
	}
	tag, err := decodeStdBase64(*r.KeyConfirmation, "key_confirmation", ReasonMalformedPayload)
	if err != nil {
		return nil, err
	}
	out := &ConnectAccept{
		DisplayName:        *r.DisplayName,
		SigningDID:         *r.SigningDID,
		AgreementPublicKey: key,
		SentAt:             *r.SentAt,
		SessionID:          *r.SessionID,
		RequestHash:        *r.RequestHash,
		KeyConfirmation:    tag,
	}
	return out, out.Validate()
}

// DecodeConnectAccept parses a leg-2 payload from its canonical wire bytes.
func DecodeConnectAccept(data []byte) (*ConnectAccept, error) {
	var raw rawConnectAccept
	if err := UnmarshalStrictJSON(data, &raw); err != nil {
		return nil, failCause(ReasonMalformedPayload, "connect accept is not valid JSON", err)
	}
	return raw.decode()
}

type rawConnectAck struct {
	SessionID       *string `json:"session_id"`
	SigningDID      *string `json:"signing_did"`
	AcceptHash      *string `json:"accept_hash"`
	KeyConfirmation *string `json:"key_confirmation"`
}

// ---------------------------------------------------------------------------
// Proof of possession
// ---------------------------------------------------------------------------

// Proof of possession is inherently decode-before-verify (PROTOCOL.md §8.3):
// the verifying key is the signing_did INSIDE the payload, so the payload must
// be read before a key can be chosen. That ordering cannot be removed. What can
// be ordered is the header check, and it comes first — so a wrong-purpose JWS
// is refused as a forgery before its payload ever reaches a decoder, and a
// right-purpose JWS that fails to decode is genuinely a shape problem rather
// than a cross-purpose substitution misreported as a version mismatch.
//
// What PoP proves: whoever produced this message controls the private key for
// the DID it advertises. What it does NOT prove: that the DID belongs to the
// human you meant, and — critically — that the sender holds the private half of
// the X25519 key inside the message. Closing that second gap is what the
// key confirmation of §8.5 is for. Verifying a leg is not the same as trusting
// it.

func verifyLeg[T any](compact string, purpose Purpose, decode func([]byte) (T, error), signingDID func(T) string) (T, error) {
	var zero T
	// 1. Header bytes, before anything else.
	payload, err := PeekJWSPayload(compact, purpose)
	if err != nil {
		return zero, err
	}
	// 2. Decode — UNAUTHENTICATED. Its only purpose is to learn signing_did.
	peeked, err := decode(payload)
	if err != nil {
		return zero, err
	}
	// 3. Turn that DID into a key, running every check of §3.3.
	public, err := DecodeDIDKey(signingDID(peeked))
	if err != nil {
		return zero, failCause(ReasonInvalidDID, "signing_did is not a valid did:key", err)
	}
	// 4. The actual cryptographic check, over the whole compact string.
	if _, err := VerifyJWS(compact, purpose, public); err != nil {
		// 5. On failure the peeked value is discarded here and is never
		// observed by anything else.
		return zero, err
	}
	return peeked, nil
}

// VerifyConnectRequestJWS verifies a leg-1 compact JWS by proof of possession.
func VerifyConnectRequestJWS(compact string) (*ConnectRequest, error) {
	return verifyLeg(compact, PurposeConnectRequest, DecodeConnectRequest,
		func(r *ConnectRequest) string { return r.SigningDID })
}

// VerifyConnectAcceptJWS verifies a leg-2 compact JWS by proof of possession.
func VerifyConnectAcceptJWS(compact string) (*ConnectAccept, error) {
	return verifyLeg(compact, PurposeConnectAccept, DecodeConnectAccept,
		func(a *ConnectAccept) string { return a.SigningDID })
}

// VerifyConnectAckJWS verifies a leg-3 compact JWS by proof of possession.
func VerifyConnectAckJWS(compact string) (*ConnectAck, error) {
	return verifyLeg(compact, PurposeConnectAck, DecodeConnectAck,
		func(a *ConnectAck) string { return a.SigningDID })
}

// SignConnectLeg signs a connect payload, refusing when the payload's
// signing_did is not the DID of the key doing the signing.
//
// That refusal is what makes it impossible for a message to exist claiming a
// DID it was not signed by.
func SignConnectLeg(purpose Purpose, value interface {
	CanonicalJSON() ([]byte, error)
}, signingDID string, private ed25519.PrivateKey) (string, error) {
	if len(private) != ed25519.PrivateKeySize {
		return "", fail(ReasonInvalidKeyLength, "ed25519 private key must be 64 bytes")
	}
	own, err := EncodeDIDKey(private.Public().(ed25519.PublicKey))
	if err != nil {
		return "", err
	}
	if !DIDKeyEquals(own, signingDID) {
		return "", fail(ReasonSenderMismatch, "refusing to sign a payload whose signing_did is not this key's DID")
	}
	payload, err := value.CanonicalJSON()
	if err != nil {
		return "", err
	}
	return SignJWS(purpose, payload, private)
}

// DecodeConnectAck parses a leg-3 payload from its canonical wire bytes.
func DecodeConnectAck(data []byte) (*ConnectAck, error) {
	var raw rawConnectAck
	if err := UnmarshalStrictJSON(data, &raw); err != nil {
		return nil, failCause(ReasonMalformedPayload, "connect ack is not valid JSON", err)
	}
	if raw.SessionID == nil || raw.SigningDID == nil || raw.AcceptHash == nil {
		return nil, fail(ReasonMalformedPayload, "connect ack is missing a required member")
	}
	if raw.KeyConfirmation == nil {
		return nil, fail(ReasonMalformedPayload, "connect ack is missing key_confirmation")
	}
	tag, err := decodeStdBase64(*raw.KeyConfirmation, "key_confirmation", ReasonMalformedPayload)
	if err != nil {
		return nil, err
	}
	out := &ConnectAck{
		SessionID:       *raw.SessionID,
		SigningDID:      *raw.SigningDID,
		AcceptHash:      *raw.AcceptHash,
		KeyConfirmation: tag,
	}
	return out, out.Validate()
}
