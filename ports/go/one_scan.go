package dayward

// One-scan wire primitives. The application must durably lock one claimant,
// authenticate its receipt before showing digits, and persist consent separately.
import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

type OneScanInvite struct {
	InitiatorDisplayName        string
	Capability                  string
	InitiatorDID                string
	InitiatorAgreementPublicKey []byte
	SessionID                   string
	ExpiresAt                   Time
}

func (v *OneScanInvite) Validate() error {
	if err := validateIdentifier(v.InitiatorDisplayName, "initiator_display_name", 256, Reason("invalid_display_name")); err != nil {
		return err
	}
	if !isLowercaseHex(v.Capability, 32) {
		return fail(Reason("invalid_capability_hex_string"), "invalid capability")
	}
	if err := ValidateDIDKey(v.InitiatorDID); err != nil {
		return err
	}
	if err := ValidateAgreementPublicKey(v.InitiatorAgreementPublicKey); err != nil {
		return failCause(Reason("invalid_agreement_key"), "invalid agreement key", err)
	}
	if err := validateIdentifier(v.SessionID, "session_id", 256, ReasonInvalidSessionID); err != nil {
		return err
	}
	return nil
}
func (v *OneScanInvite) CanonicalJSON() ([]byte, error) {
	if err := v.Validate(); err != nil {
		return nil, err
	}
	return canonicalBytes(obj{"initiator_display_name": v.InitiatorDisplayName, "capability": v.Capability, "initiator_did": v.InitiatorDID, "initiator_agreement_public_key": v.InitiatorAgreementPublicKey, "session_id": v.SessionID, "expires_at": v.ExpiresAt})
}
func DecodeOneScanInvite(data []byte) (*OneScanInvite, error) {
	var raw struct {
		InitiatorDisplayName        *string `json:"initiator_display_name"`
		Capability                  *string `json:"capability"`
		InitiatorDID                *string `json:"initiator_did"`
		InitiatorAgreementPublicKey *string `json:"initiator_agreement_public_key"`
		SessionID                   *string `json:"session_id"`
		ExpiresAt                   *Time   `json:"expires_at"`
	}
	if err := UnmarshalStrictJSON(data, &raw); err != nil {
		return nil, failCause(ReasonMalformedPayload, "invalid one-scan JSON", err)
	}
	if raw.InitiatorDisplayName == nil || raw.Capability == nil || raw.InitiatorDID == nil || raw.InitiatorAgreementPublicKey == nil || raw.SessionID == nil || raw.ExpiresAt == nil {
		return nil, fail(ReasonMalformedPayload, "missing required member")
	}
	InitiatorAgreementPublicKey, err := decodeStdBase64(*raw.InitiatorAgreementPublicKey, "initiator_agreement_public_key", Reason("invalid_agreement_key"))
	if err != nil {
		return nil, err
	}
	v := &OneScanInvite{InitiatorDisplayName: *raw.InitiatorDisplayName, Capability: *raw.Capability, InitiatorDID: *raw.InitiatorDID, InitiatorAgreementPublicKey: InitiatorAgreementPublicKey, SessionID: *raw.SessionID, ExpiresAt: *raw.ExpiresAt}
	return v, v.Validate()
}

type OneScanDeposit struct {
	ResponderDisplayName        string
	SessionID                   string
	QRPayloadHash               string
	ResponderDID                string
	ResponderAgreementPublicKey []byte
	KeyConfirmation             []byte
}

func (v *OneScanDeposit) Validate() error {
	if err := validateIdentifier(v.ResponderDisplayName, "responder_display_name", 256, Reason("invalid_display_name")); err != nil {
		return err
	}
	if err := validateIdentifier(v.SessionID, "session_id", 256, ReasonInvalidSessionID); err != nil {
		return err
	}
	if !isLowercaseHex(v.QRPayloadHash, 64) {
		return fail(Reason("invalid_qr_payload_hash"), "invalid binding hash")
	}
	if err := ValidateDIDKey(v.ResponderDID); err != nil {
		return err
	}
	if err := ValidateAgreementPublicKey(v.ResponderAgreementPublicKey); err != nil {
		return failCause(Reason("invalid_agreement_key"), "invalid agreement key", err)
	}
	if len(v.KeyConfirmation) != 32 {
		return fail(Reason("invalid_key_confirmation"), "invalid tag length")
	}
	return nil
}
func (v *OneScanDeposit) CanonicalJSON() ([]byte, error) {
	if err := v.Validate(); err != nil {
		return nil, err
	}
	return canonicalBytes(obj{"responder_display_name": v.ResponderDisplayName, "session_id": v.SessionID, "qr_payload_hash": v.QRPayloadHash, "responder_did": v.ResponderDID, "responder_agreement_public_key": v.ResponderAgreementPublicKey, "key_confirmation": v.KeyConfirmation})
}
func DecodeOneScanDeposit(data []byte) (*OneScanDeposit, error) {
	var raw struct {
		ResponderDisplayName        *string `json:"responder_display_name"`
		SessionID                   *string `json:"session_id"`
		QRPayloadHash               *string `json:"qr_payload_hash"`
		ResponderDID                *string `json:"responder_did"`
		ResponderAgreementPublicKey *string `json:"responder_agreement_public_key"`
		KeyConfirmation             *string `json:"key_confirmation"`
	}
	if err := UnmarshalStrictJSON(data, &raw); err != nil {
		return nil, failCause(ReasonMalformedPayload, "invalid one-scan JSON", err)
	}
	if raw.ResponderDisplayName == nil || raw.SessionID == nil || raw.QRPayloadHash == nil || raw.ResponderDID == nil || raw.ResponderAgreementPublicKey == nil || raw.KeyConfirmation == nil {
		return nil, fail(ReasonMalformedPayload, "missing required member")
	}
	ResponderAgreementPublicKey, err := decodeStdBase64(*raw.ResponderAgreementPublicKey, "responder_agreement_public_key", Reason("invalid_agreement_key"))
	if err != nil {
		return nil, err
	}
	KeyConfirmation, err := decodeStdBase64(*raw.KeyConfirmation, "key_confirmation", Reason("invalid_key_confirmation"))
	if err != nil {
		return nil, err
	}
	v := &OneScanDeposit{ResponderDisplayName: *raw.ResponderDisplayName, SessionID: *raw.SessionID, QRPayloadHash: *raw.QRPayloadHash, ResponderDID: *raw.ResponderDID, ResponderAgreementPublicKey: ResponderAgreementPublicKey, KeyConfirmation: KeyConfirmation}
	return v, v.Validate()
}

type OneScanConfirm struct {
	SessionID       string
	DepositHash     string
	KeyConfirmation []byte
}

func (v *OneScanConfirm) Validate() error {
	if err := validateIdentifier(v.SessionID, "session_id", 256, ReasonInvalidSessionID); err != nil {
		return err
	}
	if !isLowercaseHex(v.DepositHash, 64) {
		return fail(Reason("invalid_deposit_hash"), "invalid binding hash")
	}
	if len(v.KeyConfirmation) != 32 {
		return fail(Reason("invalid_key_confirmation"), "invalid tag length")
	}
	return nil
}
func (v *OneScanConfirm) CanonicalJSON() ([]byte, error) {
	if err := v.Validate(); err != nil {
		return nil, err
	}
	return canonicalBytes(obj{"session_id": v.SessionID, "deposit_hash": v.DepositHash, "key_confirmation": v.KeyConfirmation})
}
func DecodeOneScanConfirm(data []byte) (*OneScanConfirm, error) {
	var raw struct {
		SessionID       *string `json:"session_id"`
		DepositHash     *string `json:"deposit_hash"`
		KeyConfirmation *string `json:"key_confirmation"`
	}
	if err := UnmarshalStrictJSON(data, &raw); err != nil {
		return nil, failCause(ReasonMalformedPayload, "invalid one-scan JSON", err)
	}
	if raw.SessionID == nil || raw.DepositHash == nil || raw.KeyConfirmation == nil {
		return nil, fail(ReasonMalformedPayload, "missing required member")
	}
	KeyConfirmation, err := decodeStdBase64(*raw.KeyConfirmation, "key_confirmation", Reason("invalid_key_confirmation"))
	if err != nil {
		return nil, err
	}
	v := &OneScanConfirm{SessionID: *raw.SessionID, DepositHash: *raw.DepositHash, KeyConfirmation: KeyConfirmation}
	return v, v.Validate()
}

type OneScanDecline struct {
	SessionID           string
	DeclinedDepositHash string
	KeyConfirmation     []byte
}

func (v *OneScanDecline) Validate() error {
	if err := validateIdentifier(v.SessionID, "session_id", 256, ReasonInvalidSessionID); err != nil {
		return err
	}
	if !isLowercaseHex(v.DeclinedDepositHash, 64) {
		return fail(Reason("invalid_deposit_hash"), "invalid binding hash")
	}
	if len(v.KeyConfirmation) != 32 {
		return fail(Reason("invalid_key_confirmation"), "invalid tag length")
	}
	return nil
}
func (v *OneScanDecline) CanonicalJSON() ([]byte, error) {
	if err := v.Validate(); err != nil {
		return nil, err
	}
	return canonicalBytes(obj{"session_id": v.SessionID, "declined_deposit_hash": v.DeclinedDepositHash, "key_confirmation": v.KeyConfirmation})
}
func DecodeOneScanDecline(data []byte) (*OneScanDecline, error) {
	var raw struct {
		SessionID           *string `json:"session_id"`
		DeclinedDepositHash *string `json:"declined_deposit_hash"`
		KeyConfirmation     *string `json:"key_confirmation"`
	}
	if err := UnmarshalStrictJSON(data, &raw); err != nil {
		return nil, failCause(ReasonMalformedPayload, "invalid one-scan JSON", err)
	}
	if raw.SessionID == nil || raw.DeclinedDepositHash == nil || raw.KeyConfirmation == nil {
		return nil, fail(ReasonMalformedPayload, "missing required member")
	}
	KeyConfirmation, err := decodeStdBase64(*raw.KeyConfirmation, "key_confirmation", Reason("invalid_key_confirmation"))
	if err != nil {
		return nil, err
	}
	v := &OneScanDecline{SessionID: *raw.SessionID, DeclinedDepositHash: *raw.DeclinedDepositHash, KeyConfirmation: KeyConfirmation}
	return v, v.Validate()
}

type OneScanLockReceipt struct {
	SessionID           string
	AcceptedDepositHash string
	KeyConfirmation     []byte
}

func (v *OneScanLockReceipt) Validate() error {
	if err := validateIdentifier(v.SessionID, "session_id", 256, ReasonInvalidSessionID); err != nil {
		return err
	}
	if !isLowercaseHex(v.AcceptedDepositHash, 64) {
		return fail(Reason("invalid_deposit_hash"), "invalid binding hash")
	}
	if len(v.KeyConfirmation) != 32 {
		return fail(Reason("invalid_key_confirmation"), "invalid tag length")
	}
	return nil
}
func (v *OneScanLockReceipt) CanonicalJSON() ([]byte, error) {
	if err := v.Validate(); err != nil {
		return nil, err
	}
	return canonicalBytes(obj{"session_id": v.SessionID, "accepted_deposit_hash": v.AcceptedDepositHash, "key_confirmation": v.KeyConfirmation})
}
func DecodeOneScanLockReceipt(data []byte) (*OneScanLockReceipt, error) {
	var raw struct {
		SessionID           *string `json:"session_id"`
		AcceptedDepositHash *string `json:"accepted_deposit_hash"`
		KeyConfirmation     *string `json:"key_confirmation"`
	}
	if err := UnmarshalStrictJSON(data, &raw); err != nil {
		return nil, failCause(ReasonMalformedPayload, "invalid one-scan JSON", err)
	}
	if raw.SessionID == nil || raw.AcceptedDepositHash == nil || raw.KeyConfirmation == nil {
		return nil, fail(ReasonMalformedPayload, "missing required member")
	}
	KeyConfirmation, err := decodeStdBase64(*raw.KeyConfirmation, "key_confirmation", Reason("invalid_key_confirmation"))
	if err != nil {
		return nil, err
	}
	v := &OneScanLockReceipt{SessionID: *raw.SessionID, AcceptedDepositHash: *raw.AcceptedDepositHash, KeyConfirmation: KeyConfirmation}
	return v, v.Validate()
}

func OneScanMailbox(capability []byte) (string, error) {
	if len(capability) != 16 {
		return "", fail(Reason("invalid_capability_hex_string"), "expected 16 bytes")
	}
	h := sha256.New()
	h.Write([]byte("rdv-mbox-v1"))
	h.Write(capability)
	return hex.EncodeToString(h.Sum(nil)), nil
}
func (v *OneScanInvite) MailboxID() (string, error) {
	if err := v.Validate(); err != nil {
		return "", err
	}
	cap, _ := hex.DecodeString(v.Capability)
	return OneScanMailbox(cap)
}
func EncodeOneScanQR(v *OneScanInvite) (string, error) {
	raw, err := v.CanonicalJSON()
	if err != nil {
		return "", err
	}
	text := "rdv1p:" + base64.RawURLEncoding.EncodeToString(raw)
	if len(text) > 8192 {
		return "", fail(Reason("payload_too_large"), "QR exceeds limit")
	}
	return text, nil
}

// DecodeOneScanQR returns the exact scanned bytes. Bind these, not a re-encoding.
func DecodeOneScanQR(text string) (*OneScanInvite, []byte, error) {
	if !strings.HasPrefix(text, "rdv1p:") {
		return nil, nil, fail(Reason("invalid_scheme"), "expected rdv1p:")
	}
	if len(text) > 8192 {
		return nil, nil, fail(Reason("payload_too_large"), "QR exceeds limit")
	}
	encoded := text[6:]
	if strings.ContainsAny(encoded, "\r\n") {
		return nil, nil, fail(ReasonMalformedBase64, "invalid QR base64")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, nil, failCause(ReasonMalformedBase64, "invalid QR base64", err)
	}
	v, err := DecodeOneScanInvite(raw)
	if err != nil {
		return nil, nil, err
	}
	return v, raw, nil
}
func CheckOneScanFreshness(expiresAt, now time.Time) error {
	if now.After(expiresAt) {
		return fail(Reason("expired"), "invite expired")
	}
	return nil
}
func OneScanDeadline(expiresAt, now time.Time, maxLifetime time.Duration) (time.Time, error) {
	if maxLifetime <= 0 {
		return time.Time{}, fail(ReasonInvalidTimestamp, "positive lifetime required")
	}
	if deadline := now.Add(maxLifetime); deadline.Before(expiresAt) {
		return deadline, nil
	}
	return expiresAt, nil
}
func RenderOneScanCheckCode(material []byte) (string, error) {
	if len(material) != 32 {
		return "", fail(Reason("invalid_key_confirmation"), "expected 32-byte material")
	}
	n := 0
	for _, b := range material {
		n = (n*256 + int(b)) % 1000000
	}
	return fmt.Sprintf("%06d", n), nil
}
func OneScanCheckCode(tr Transcript, myPrivate, peerPublic []byte) (string, error) {
	tr.Leg = LegCheckCode
	tag, err := tr.Tag(myPrivate, peerPublic)
	if err != nil {
		return "", err
	}
	return RenderOneScanCheckCode(tag)
}

type OneScanFirstContactMessage struct {
	// SenderAgreementPublicKey is UNSIGNED. See Open.
	SenderAgreementPublicKey []byte
	Envelope                 SignedEnvelope
}

func (v *OneScanFirstContactMessage) CanonicalJSON() ([]byte, error) {
	if err := ValidateAgreementPublicKey(v.SenderAgreementPublicKey); err != nil {
		return nil, err
	}
	return canonicalBytes(obj{"sender_agreement_public_key": v.SenderAgreementPublicKey, "envelope": obj{"jws": v.Envelope.JWS}})
}
func DecodeOneScanFirstContactMessage(data []byte) (*OneScanFirstContactMessage, error) {
	var raw struct {
		Key      *string         `json:"sender_agreement_public_key"`
		Envelope *SignedEnvelope `json:"envelope"`
	}
	if err := UnmarshalStrictJSON(data, &raw); err != nil {
		return nil, failCause(ReasonMalformedPayload, "invalid first contact", err)
	}
	if raw.Key == nil || raw.Envelope == nil {
		return nil, fail(ReasonMalformedPayload, "missing first-contact member")
	}
	key, err := decodeStdBase64(*raw.Key, "sender_agreement_public_key", ReasonMalformedAgreementKey)
	if err != nil {
		return nil, err
	}
	if err := ValidateAgreementPublicKey(key); err != nil {
		return nil, err
	}
	return &OneScanFirstContactMessage{key, *raw.Envelope}, nil
}
func (v *OneScanFirstContactMessage) DepositBindingHash() string { return JWSDigest(v.Envelope.JWS) }

// Open authenticates and decrypts the message, returning the plaintext and the
// sender's DID. Success proves equal X25519 shared secrets, not equal key bytes:
// a relay can replace SenderAgreementPublicKey with a different key that gives
// the same secret. Take the peer's agreement key from the signed payload inside
// (OneScanDeposit.ResponderAgreementPublicKey), never from this wrapper, and
// reject the message when the two differ. Reject it too when the deposit's
// ResponderDID is not the returned DID: only that DID's key signed it.
func (v *OneScanFirstContactMessage) Open(private []byte, pairID, recipientDID string) ([]byte, string, error) {
	if err := ValidateDIDKey(recipientDID); err != nil {
		return nil, "", err
	}
	if err := ValidateAgreementPublicKey(v.SenderAgreementPublicKey); err != nil {
		return nil, "", err
	}
	raw, err := PeekJWSPayload(v.Envelope.JWS, PurposeEnvelope)
	if err != nil {
		return nil, "", err
	}
	claimed, err := DecodeSealedEnvelope(raw)
	if err != nil {
		return nil, "", err
	}
	key, err := DecodeDIDKey(claimed.SenderDID)
	if err != nil {
		return nil, "", err
	}
	e, pt, err := OpenSigned(&v.Envelope, key, OpenOptions{PairID: pairID, MyAgreementPrivateKey: private, PeerAgreementPublicKey: v.SenderAgreementPublicKey, ExpectedRecipientDID: recipientDID})
	if err != nil {
		return nil, "", err
	}
	return pt, e.SenderDID, nil
}
func SealOneScanFirstContact(plaintext []byte, opts SealOptions, signing ed25519.PrivateKey) (*OneScanFirstContactMessage, error) {
	private, err := ecdh.X25519().NewPrivateKey(opts.MyAgreementPrivateKey)
	if err != nil {
		return nil, err
	}
	e, err := Seal(plaintext, opts)
	if err != nil {
		return nil, err
	}
	signed, err := SignEnvelope(e, signing)
	if err != nil {
		return nil, err
	}
	return &OneScanFirstContactMessage{private.PublicKey().Bytes(), *signed}, nil
}
