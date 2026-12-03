package dayward

// One-scan wire primitives. The application must durably lock one claimant,
// authenticate its receipt before showing digits, and persist consent separately.
import (
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

type OneScanInvite struct {
	InitiatorDisplayName        string
	Capability                  string
	InitiatorDID                string
	InitiatorAgreementPublicKey []byte
	// InitiatorPQSigningKeyCommitment is SHA-256 of the shower's ML-DSA-65
	// key (32 bytes): since wire 0.2 the only PQ material in the QR.
	InitiatorPQSigningKeyCommitment []byte
	SessionID                       string
	ExpiresAt                       Time
}

func (v *OneScanInvite) Validate() error {
	if err := validateDisplayName(v.InitiatorDisplayName, "initiator_display_name"); err != nil {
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
	if len(v.InitiatorPQSigningKeyCommitment) != PQSigningKeyCommitmentSize {
		return fail(ReasonInvalidPQSigningKeyCommitment, "initiator_pq_signing_key_commitment must be 32 bytes")
	}
	if err := validateIdentifier(v.SessionID, "session_id", 256, ReasonInvalidSessionID); err != nil {
		return err
	}
	return nil
}

// CanonicalJSON encodes the invite. It is the sender's encoder, so it first
// truncates InitiatorDisplayName in place to 256 UTF-8 bytes at a grapheme
// cluster boundary (PROTOCOL.md §8.2): the invite the shower keeps is the one
// it shows.
func (v *OneScanInvite) CanonicalJSON() ([]byte, error) {
	v.InitiatorDisplayName = TruncateDisplayName(v.InitiatorDisplayName)
	if err := v.Validate(); err != nil {
		return nil, err
	}
	return canonicalBytes(obj{"initiator_display_name": v.InitiatorDisplayName, "capability": v.Capability, "initiator_did": v.InitiatorDID, "initiator_agreement_public_key": v.InitiatorAgreementPublicKey, "initiator_pq_signing_key_commitment": v.InitiatorPQSigningKeyCommitment, "session_id": v.SessionID, "expires_at": v.ExpiresAt})
}
func DecodeOneScanInvite(data []byte) (*OneScanInvite, error) {
	var raw struct {
		InitiatorDisplayName        *string `json:"initiator_display_name"`
		Capability                  *string `json:"capability"`
		InitiatorDID                *string `json:"initiator_did"`
		InitiatorAgreementPublicKey *string `json:"initiator_agreement_public_key"`
		Commitment                  *string `json:"initiator_pq_signing_key_commitment"`
		SessionID                   *string `json:"session_id"`
		ExpiresAt                   *Time   `json:"expires_at"`
	}
	if err := UnmarshalStrictJSON(data, &raw); err != nil {
		return nil, failCause(ReasonMalformedPayload, "invalid one-scan JSON", err)
	}
	if raw.InitiatorDisplayName == nil || raw.Capability == nil || raw.InitiatorDID == nil || raw.InitiatorAgreementPublicKey == nil || raw.SessionID == nil || raw.ExpiresAt == nil {
		return nil, fail(ReasonMalformedPayload, "missing required member")
	}
	if raw.Commitment == nil {
		// Every 0.6 field but no commitment. As a MESSAGE this is
		// malformed_payload; DecodeOneScanQR reports the same input as
		// legacy_protocol (shared resolution 1).
		return nil, &Error{Reason: ReasonMalformedPayload, Detail: "missing initiator_pq_signing_key_commitment", Cause: errLegacyInvite}
	}
	InitiatorAgreementPublicKey, err := decodeStdBase64(*raw.InitiatorAgreementPublicKey, "initiator_agreement_public_key", Reason("invalid_agreement_key"))
	if err != nil {
		return nil, err
	}
	commitment, err := decodeStdBase64(*raw.Commitment, "initiator_pq_signing_key_commitment", ReasonInvalidPQSigningKeyCommitment)
	if err != nil {
		return nil, err
	}
	v := &OneScanInvite{InitiatorDisplayName: *raw.InitiatorDisplayName, Capability: *raw.Capability, InitiatorDID: *raw.InitiatorDID, InitiatorAgreementPublicKey: InitiatorAgreementPublicKey, InitiatorPQSigningKeyCommitment: commitment, SessionID: *raw.SessionID, ExpiresAt: *raw.ExpiresAt}
	return v, v.Validate()
}

type OneScanDeposit struct {
	ResponderDisplayName        string
	SessionID                   string
	QRPayloadHash               string
	ResponderDID                string
	ResponderAgreementPublicKey []byte
	KeyConfirmation             []byte
	// ResponderKEMPublicKey is the scanner's X-Wing key (1216 bytes); the
	// shower encapsulates to it at confirm time.
	ResponderKEMPublicKey []byte
	// ResponderPQSigningPublicKey is the scanner's ML-DSA-65 key (1952 bytes);
	// it MUST equal the wrapper's sender_pq_signing_public_key and is pinned
	// by the shower.
	ResponderPQSigningPublicKey []byte
}

func (v *OneScanDeposit) Validate() error {
	if err := validateDisplayName(v.ResponderDisplayName, "responder_display_name"); err != nil {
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
	if err := ValidateKEMPublicKey(v.ResponderKEMPublicKey); err != nil {
		return err
	}
	return ValidatePQSigningPublicKey(v.ResponderPQSigningPublicKey)
}

// CanonicalJSON encodes the deposit, first truncating ResponderDisplayName in
// place to 256 UTF-8 bytes at a grapheme cluster boundary (PROTOCOL.md §8.2).
func (v *OneScanDeposit) CanonicalJSON() ([]byte, error) {
	v.ResponderDisplayName = TruncateDisplayName(v.ResponderDisplayName)
	if err := v.Validate(); err != nil {
		return nil, err
	}
	return canonicalBytes(obj{"responder_display_name": v.ResponderDisplayName, "session_id": v.SessionID, "qr_payload_hash": v.QRPayloadHash, "responder_did": v.ResponderDID, "responder_agreement_public_key": v.ResponderAgreementPublicKey, "key_confirmation": v.KeyConfirmation, "responder_kem_public_key": v.ResponderKEMPublicKey, "responder_pq_signing_public_key": v.ResponderPQSigningPublicKey})
}
func DecodeOneScanDeposit(data []byte) (*OneScanDeposit, error) {
	var raw struct {
		ResponderDisplayName        *string `json:"responder_display_name"`
		SessionID                   *string `json:"session_id"`
		QRPayloadHash               *string `json:"qr_payload_hash"`
		ResponderDID                *string `json:"responder_did"`
		ResponderAgreementPublicKey *string `json:"responder_agreement_public_key"`
		KeyConfirmation             *string `json:"key_confirmation"`
		ResponderKEMPublicKey       *string `json:"responder_kem_public_key"`
		ResponderPQSigningPublicKey *string `json:"responder_pq_signing_public_key"`
	}
	if err := UnmarshalStrictJSON(data, &raw); err != nil {
		return nil, failCause(ReasonMalformedPayload, "invalid one-scan JSON", err)
	}
	if raw.ResponderDisplayName == nil || raw.SessionID == nil || raw.QRPayloadHash == nil || raw.ResponderDID == nil || raw.ResponderAgreementPublicKey == nil || raw.KeyConfirmation == nil || raw.ResponderKEMPublicKey == nil || raw.ResponderPQSigningPublicKey == nil {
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
	kem, err := decodeStdBase64(*raw.ResponderKEMPublicKey, "responder_kem_public_key", ReasonInvalidKEMPublicKey)
	if err != nil {
		return nil, err
	}
	pq, err := decodeStdBase64(*raw.ResponderPQSigningPublicKey, "responder_pq_signing_public_key", ReasonInvalidPQSigningKey)
	if err != nil {
		return nil, err
	}
	v := &OneScanDeposit{ResponderDisplayName: *raw.ResponderDisplayName, SessionID: *raw.SessionID, QRPayloadHash: *raw.QRPayloadHash, ResponderDID: *raw.ResponderDID, ResponderAgreementPublicKey: ResponderAgreementPublicKey, KeyConfirmation: KeyConfirmation, ResponderKEMPublicKey: kem, ResponderPQSigningPublicKey: pq}
	return v, v.Validate()
}

type OneScanConfirm struct {
	SessionID   string
	DepositHash string
	// KEMCiphertext is the X-Wing ciphertext (1120 bytes) the shower
	// encapsulated to the deposit's responder_kem_public_key.
	KEMCiphertext []byte
	// KeyConfirmation is the .oneScanClaim tag, keyed from the PairSecret.
	KeyConfirmation []byte
}

func (v *OneScanConfirm) Validate() error {
	if err := validateIdentifier(v.SessionID, "session_id", 256, ReasonInvalidSessionID); err != nil {
		return err
	}
	if !isLowercaseHex(v.DepositHash, 64) {
		return fail(Reason("invalid_deposit_hash"), "invalid binding hash")
	}
	if len(v.KEMCiphertext) != XWingCiphertextSize {
		return fail(ReasonInvalidKEMCiphertext, "kem_ciphertext must be 1120 bytes")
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
	return canonicalBytes(obj{"session_id": v.SessionID, "deposit_hash": v.DepositHash, "kem_ciphertext": v.KEMCiphertext, "key_confirmation": v.KeyConfirmation})
}
func DecodeOneScanConfirm(data []byte) (*OneScanConfirm, error) {
	var raw struct {
		SessionID       *string `json:"session_id"`
		DepositHash     *string `json:"deposit_hash"`
		KEMCiphertext   *string `json:"kem_ciphertext"`
		KeyConfirmation *string `json:"key_confirmation"`
	}
	if err := UnmarshalStrictJSON(data, &raw); err != nil {
		return nil, failCause(ReasonMalformedPayload, "invalid one-scan JSON", err)
	}
	if raw.SessionID == nil || raw.DepositHash == nil || raw.KEMCiphertext == nil || raw.KeyConfirmation == nil {
		return nil, fail(ReasonMalformedPayload, "missing required member")
	}
	KeyConfirmation, err := decodeStdBase64(*raw.KeyConfirmation, "key_confirmation", Reason("invalid_key_confirmation"))
	if err != nil {
		return nil, err
	}
	ct, err := decodeStdBase64(*raw.KEMCiphertext, "kem_ciphertext", ReasonInvalidKEMCiphertext)
	if err != nil {
		return nil, err
	}
	v := &OneScanConfirm{SessionID: *raw.SessionID, DepositHash: *raw.DepositHash, KEMCiphertext: ct, KeyConfirmation: KeyConfirmation}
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
		if errors.Is(err, errLegacyInvite) {
			return nil, nil, failCause(ReasonLegacyProtocol, "a Dayward 0.6 QR (no initiator_pq_signing_key_commitment); the other phone must update", err)
		}
		return nil, nil, err
	}
	return v, raw, nil
}
func CheckOneScanFreshness(expiresAt, now time.Time) error {
	if now.After(expiresAt) {
		return fail(ReasonExpired, "invite expired")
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

// errLegacyInvite marks an invite with every 0.6 field but no commitment.
var errLegacyInvite = errors.New("dayward 0.6 one-scan invite")

// OneScanFirstContactMessage is the wrapper of EVERY one-scan body (wire 0.2):
// the deposit, the lock receipt, the confirm and a decline. It carries the
// sender's agreement key and ML-DSA-65 key in the clear, because the receiver
// cannot open the first envelope or verify the first composite signature
// without them. Both are UNSIGNED: see the Open* methods for what each side
// must check them against.
type OneScanFirstContactMessage struct {
	SenderAgreementPublicKey []byte
	SenderPQSigningPublicKey []byte
	Envelope                 SignedEnvelope
}

// CanonicalJSON returns the canonical encoding.
func (v *OneScanFirstContactMessage) CanonicalJSON() ([]byte, error) {
	if err := ValidateAgreementPublicKey(v.SenderAgreementPublicKey); err != nil {
		return nil, err
	}
	if err := ValidatePQSigningPublicKey(v.SenderPQSigningPublicKey); err != nil {
		return nil, err
	}
	return canonicalBytes(obj{
		"envelope":                     obj{"jws": v.Envelope.JWS},
		"sender_agreement_public_key":  v.SenderAgreementPublicKey,
		"sender_pq_signing_public_key": v.SenderPQSigningPublicKey,
	})
}

// DecodeOneScanFirstContactMessage decodes a wrapper.
func DecodeOneScanFirstContactMessage(data []byte) (*OneScanFirstContactMessage, error) {
	var raw struct {
		Key      *string         `json:"sender_agreement_public_key"`
		PQKey    *string         `json:"sender_pq_signing_public_key"`
		Envelope *SignedEnvelope `json:"envelope"`
	}
	if err := UnmarshalStrictJSON(data, &raw); err != nil {
		return nil, failCause(ReasonMalformedPayload, "invalid first contact", err)
	}
	if raw.Key == nil || raw.PQKey == nil || raw.Envelope == nil {
		return nil, fail(ReasonMalformedPayload, "missing first-contact member")
	}
	key, err := decodeStdBase64(*raw.Key, "sender_agreement_public_key", ReasonMalformedAgreementKey)
	if err != nil {
		return nil, err
	}
	if err := ValidateAgreementPublicKey(key); err != nil {
		return nil, err
	}
	pq, err := decodeStdBase64(*raw.PQKey, "sender_pq_signing_public_key", ReasonInvalidPQSigningKey)
	if err != nil {
		return nil, err
	}
	if err := ValidatePQSigningPublicKey(pq); err != nil {
		return nil, err
	}
	return &OneScanFirstContactMessage{SenderAgreementPublicKey: key, SenderPQSigningPublicKey: pq, Envelope: *raw.Envelope}, nil
}

// DepositBindingHash is SHA-256 of the SIGNED envelope.jws, never of the
// unsigned wrapper (SECURITY.md §15.4c).
func (v *OneScanFirstContactMessage) DepositBindingHash() string { return JWSDigest(v.Envelope.JWS) }

// claimedSender reads the envelope's sender_did WITHOUT verifying anything.
func (v *OneScanFirstContactMessage) claimedSender() (string, error) {
	raw, err := PeekJWSPayload(v.Envelope.JWS, PurposeEnvelope)
	if err != nil {
		return "", err
	}
	claimed, err := DecodeSealedEnvelope(raw)
	if err != nil {
		return "", err
	}
	return claimed.SenderDID, nil
}

func (v *OneScanFirstContactMessage) open(myAgreementPrivate []byte, mid, recipientDID, senderDID string, senderAgreement, senderPQ []byte) ([]byte, error) {
	if err := ValidateDIDKey(recipientDID); err != nil {
		return nil, err
	}
	ed, err := DecodeDIDKey(senderDID)
	if err != nil {
		return nil, failCause(ReasonInvalidSenderDID, "sender_did is not a valid did:key", err)
	}
	_, pt, err := OpenSigned(&v.Envelope, CompositeVerifyingKey{Ed25519: ed, MLDSA65: senderPQ}, OpenOptions{
		PairID: mid, MyAgreementPrivateKey: myAgreementPrivate, PeerAgreementPublicKey: senderAgreement,
		ExpectedRecipientDID: recipientDID,
	})
	return pt, err
}

// OpenFirstContact is the SHOWER opening the scanner's deposit: there is no
// record of this peer yet, so the wrapper's agreement and ML-DSA-65 keys are
// used, the composite verifying key is built from the envelope's sender DID and
// the wrapper's ML-DSA-65 key, and the envelope is opened with the bootstrap
// key under pair_id = mid. Returns the plaintext and the sender DID. Use
// OpenOneScanDeposit, which also cross-checks the deposit against the wrapper.
func (v *OneScanFirstContactMessage) OpenFirstContact(myAgreementPrivate []byte, mid, recipientDID string) ([]byte, string, error) {
	sender, err := v.claimedSender()
	if err != nil {
		return nil, "", err
	}
	pt, err := v.open(myAgreementPrivate, mid, recipientDID, sender, v.SenderAgreementPublicKey, v.SenderPQSigningPublicKey)
	if err != nil {
		return nil, "", err
	}
	return pt, sender, nil
}

// OpenCommitted is the SCANNER opening the first shower message it sees (a
// receipt, a confirm or a decline), in the order of TRANSPORT.md §13.10.3:
// (1) SHA-256 of the wrapper's ML-DSA-65 key MUST equal the QR's commitment
// (pq_signing_key_commitment_mismatch); (2) the wrapper's agreement key MUST
// equal the QR's initiator_agreement_public_key (sender_agreement_key_mismatch)
// — cross-checked, never trusted and never ignored; both BEFORE any signature
// work; (3) the composite signature under the QR's initiator_did and the
// envelope's own checks, opened with the QR's agreement key. On success the
// returned key is the one to pin: every later shower message goes through
// OpenPinned with it. Then decode, and run CheckBinding before the tag.
func (v *OneScanFirstContactMessage) OpenCommitted(myAgreementPrivate []byte, mid, recipientDID string, invite *OneScanInvite) (plaintext, pinnedPQSigningPublicKey []byte, err error) {
	if !bytesEqualConstantTime(PQSigningKeyCommitment(v.SenderPQSigningPublicKey), invite.InitiatorPQSigningKeyCommitment) {
		return nil, nil, fail(ReasonPQSigningKeyCommitmentMismatch, "the shower's ML-DSA-65 key does not match the QR's commitment")
	}
	if !bytesEqualConstantTime(v.SenderAgreementPublicKey, invite.InitiatorAgreementPublicKey) {
		return nil, nil, fail(ReasonSenderAgreementKeyMismatch, "the wrapper's agreement key is not the QR's")
	}
	pt, err := v.open(myAgreementPrivate, mid, recipientDID, invite.InitiatorDID, invite.InitiatorAgreementPublicKey, v.SenderPQSigningPublicKey)
	if err != nil {
		return nil, nil, err
	}
	return pt, append([]byte(nil), v.SenderPQSigningPublicKey...), nil
}

// OpenPinned opens a one-scan message from a peer whose keys are already
// pinned: the scanner's later shower messages, or a decline to the shower from
// the scanner whose deposit it locked. (1) A wrapper carrying a different
// ML-DSA-65 key is pinned_pq_signing_key_mismatch; (2) a wrapper agreement key
// that is not the pinned one is sender_agreement_key_mismatch; both before the
// signature. The envelope is opened with the pinned key, never the wrapper's.
func (v *OneScanFirstContactMessage) OpenPinned(myAgreementPrivate []byte, mid, recipientDID, senderDID string, senderAgreementPublicKey, senderPQSigningPublicKey []byte) ([]byte, error) {
	if !bytesEqualConstantTime(v.SenderPQSigningPublicKey, senderPQSigningPublicKey) {
		return nil, fail(ReasonPinnedPQSigningKeyMismatch, "the wrapper's ML-DSA-65 key is not the pinned one")
	}
	if !bytesEqualConstantTime(v.SenderAgreementPublicKey, senderAgreementPublicKey) {
		return nil, fail(ReasonSenderAgreementKeyMismatch, "the wrapper's agreement key is not the pinned one")
	}
	return v.open(myAgreementPrivate, mid, recipientDID, senderDID, senderAgreementPublicKey, senderPQSigningPublicKey)
}

// OpenOneScanDeposit is the shower's deposit receive: OpenFirstContact (the
// composite signature and the envelope's checks), decode, then step 4 of
// TRANSPORT.md §13.10.3 against the wrapper, in order: the signed deposit's
// responder_agreement_public_key equals the wrapper's
// (sender_agreement_key_mismatch; successful decryption is not that
// comparison), responder_did is the envelope's signer
// (responder_did_mismatch), and responder_pq_signing_public_key equals the
// wrapper's ML-DSA-65 key (pinned_pq_signing_key_mismatch). Then run
// CheckBinding (session_mismatch, qr_payload_hash_mismatch) before the tag.
func OpenOneScanDeposit(msg *OneScanFirstContactMessage, showerAgreementPrivate []byte, mid, showerDID string) (*OneScanDeposit, error) {
	pt, sender, err := msg.OpenFirstContact(showerAgreementPrivate, mid, showerDID)
	if err != nil {
		return nil, err
	}
	d, err := DecodeOneScanDeposit(pt)
	if err != nil {
		return nil, err
	}
	if !bytesEqualConstantTime(d.ResponderAgreementPublicKey, msg.SenderAgreementPublicKey) {
		return nil, fail(ReasonSenderAgreementKeyMismatch, "the wrapper's agreement key is not the deposit's")
	}
	if !DIDKeyEquals(d.ResponderDID, sender) {
		return nil, fail(ReasonResponderDIDMismatch, "responder_did is not the envelope's signer")
	}
	if !bytesEqualConstantTime(d.ResponderPQSigningPublicKey, msg.SenderPQSigningPublicKey) {
		return nil, fail(ReasonPinnedPQSigningKeyMismatch, "the wrapper's ML-DSA-65 key is not the deposit's")
	}
	return d, nil
}

// CheckBinding is the shower's session and hash gate for an opened deposit
// (TRANSPORT.md §13.10.3), run BEFORE the .oneScanDeposit tag: session_id
// equals the invite's (session_mismatch), then qr_payload_hash equals the hash
// of the QR the shower displayed (qr_payload_hash_mismatch).
func (v *OneScanDeposit) CheckBinding(invite *OneScanInvite, qrPayloadHash string) error {
	return checkOneScanBinding(v.SessionID, invite.SessionID, v.QRPayloadHash, qrPayloadHash, ReasonQRPayloadHashMismatch)
}

// CheckBinding is the scanner's gate for an opened receipt, run BEFORE the
// tag: session_id equals the invite's (session_mismatch), then
// accepted_deposit_hash equals the deposit_binding_hash of the deposit it
// sent (deposit_hash_mismatch).
func (v *OneScanLockReceipt) CheckBinding(invite *OneScanInvite, depositBindingHash string) error {
	return checkOneScanBinding(v.SessionID, invite.SessionID, v.AcceptedDepositHash, depositBindingHash, ReasonDepositHashMismatch)
}

// CheckBinding is the scanner's gate for an opened confirm, run BEFORE the
// decapsulation and the claim tag (session_mismatch, deposit_hash_mismatch).
func (v *OneScanConfirm) CheckBinding(invite *OneScanInvite, depositBindingHash string) error {
	return checkOneScanBinding(v.SessionID, invite.SessionID, v.DepositHash, depositBindingHash, ReasonDepositHashMismatch)
}

// CheckBinding is either side's gate for an opened decline, against the
// deposit it holds, run BEFORE the tag (session_mismatch,
// deposit_hash_mismatch).
func (v *OneScanDecline) CheckBinding(invite *OneScanInvite, depositBindingHash string) error {
	return checkOneScanBinding(v.SessionID, invite.SessionID, v.DeclinedDepositHash, depositBindingHash, ReasonDepositHashMismatch)
}

func checkOneScanBinding(sessionID, wantSessionID, hash, wantHash string, hashReason Reason) error {
	if sessionID != wantSessionID {
		return fail(ReasonSessionMismatch, "the message answers another session")
	}
	if !bytesEqualConstantTime([]byte(hash), []byte(wantHash)) {
		return fail(hashReason, "the binding hash is not the one this device holds")
	}
	return nil
}

// SealOneScanFirstContact seals plaintext under the X25519 bootstrap key,
// composite-signs it and wraps it with this side's agreement and ML-DSA-65
// public keys.
func SealOneScanFirstContact(plaintext []byte, opts SealOptions, signing CompositeSigningKey) (*OneScanFirstContactMessage, error) {
	if opts.PairSecret != nil {
		return nil, fail(ReasonLegRequiresAgreementKeys, "one-scan messages use the X25519 bootstrap key")
	}
	if signing.MLDSA65 == nil {
		return nil, fail(ReasonInvalidKeyLength, "one-scan messages are composite-signed")
	}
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
	return &OneScanFirstContactMessage{
		SenderAgreementPublicKey: private.PublicKey().Bytes(),
		SenderPQSigningPublicKey: signing.MLDSA65.PublicKey().Bytes(),
		Envelope:                 *signed,
	}, nil
}

// OneScanPairSecretParties are the PairSecret parties of a one-scan pairing:
// the shower is the initiator (QR), the scanner the responder (deposit).
func OneScanPairSecretParties(invite *OneScanInvite, showerPQSigningPublicKey []byte, deposit *OneScanDeposit) PairSecretParties {
	return PairSecretParties{
		InitiatorDID:                invite.InitiatorDID,
		InitiatorAgreementPublicKey: invite.InitiatorAgreementPublicKey,
		InitiatorPQSigningPublicKey: showerPQSigningPublicKey,
		ResponderDID:                deposit.ResponderDID,
		ResponderAgreementPublicKey: deposit.ResponderAgreementPublicKey,
		ResponderPQSigningPublicKey: deposit.ResponderPQSigningPublicKey,
		ResponderKEMPublicKey:       deposit.ResponderKEMPublicKey,
	}
}
