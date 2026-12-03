package dayward

import (
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
)

// PairSecretSize is the length of a PairSecret.
const PairSecretSize = 32

// PairSecretHKDFSalt is the salt of every wire-0.2 derivation: the PairSecret
// itself, and the envelope key, K_conf and mailbox address derived from it.
const PairSecretHKDFSalt = "dayward-v2"

// The labels of PROTOCOL.md §7.2, §8.5.2, §8.9 and TRANSPORT.md §13.11.
const (
	pairSecretInfoLabel          = "dayward/pair-secret/v2"
	pairSecretTranscriptLabel    = "dayward/pair-secret-transcript/v2"
	pairSecretConnectTranscLabel = "dayward/pair-secret-transcript/connect/v2"
	envelopeV2InfoLabel          = "dayward/envelope/v2"
	keyConfirmationV2InfoLabel   = "dayward/kc/v2"
	// MailboxAddressInfoPrefix is prepended, unframed, to the pairId.
	MailboxAddressInfoPrefix = "dayward/mailbox-address/v2|"
)

// PairSecret is the one 32-byte hybrid secret of an active pair (PROTOCOL.md
// §8.9): HKDF over the static X25519 secret Z ‖ the X-Wing shared secret. The
// envelope key, the leg-3 / one-scan-claim confirmation key and the long-term
// mailbox address all derive from it. It is a long-term secret: store it with
// the pair row in the platform keychain. It is never on the wire.
type PairSecret struct {
	b [PairSecretSize]byte
}

// NewPairSecret restores a PairSecret from its 32-byte persisted form. A wrong
// length is `invalid_pair_secret_length`; 32 zero bytes are
// `degenerate_pair_secret` (shared resolution 2): HKDF over a known IKM would
// give every derived key to anyone who knows the pairId.
func NewPairSecret(raw []byte) (PairSecret, error) {
	var p PairSecret
	if len(raw) != PairSecretSize {
		return p, fail(ReasonInvalidPairSecretLength, "a pair secret is exactly 32 bytes")
	}
	if subtle.ConstantTimeCompare(raw, make([]byte, PairSecretSize)) == 1 {
		return p, fail(ReasonDegeneratePairSecret, "a pair secret of 32 zero bytes is refused")
	}
	copy(p.b[:], raw)
	return p, nil
}

// Bytes returns the 32-byte persisted form (the persistence boundary).
func (p PairSecret) Bytes() []byte { return append([]byte(nil), p.b[:]...) }

func (p PairSecret) isZero() bool {
	var z [PairSecretSize]byte
	return subtle.ConstantTimeCompare(p.b[:], z[:]) == 1
}

func (p PairSecret) derive(info []byte) ([]byte, error) {
	if p.isZero() {
		return nil, fail(ReasonDegeneratePairSecret, "pair secret is unset or all zero")
	}
	k, err := hkdf.Key(sha256.New, p.b[:], []byte(PairSecretHKDFSalt), string(info), 32)
	if err != nil {
		return nil, failCause(ReasonDegeneratePairSecret, "HKDF failed", err)
	}
	return k, nil
}

// EnvelopeKey is K = HKDF-SHA256(PairSecret, "dayward-v2",
// LP32(["dayward/envelope/v2", pairId]), 32) (PROTOCOL.md §7.2).
func (p PairSecret) EnvelopeKey(pairID string) ([]byte, error) {
	return p.derive(EnvelopeV2KeyInfo(pairID))
}

// EnvelopeV2KeyInfo is LP32([UTF8("dayward/envelope/v2"), UTF8(pairId)]).
func EnvelopeV2KeyInfo(pairID string) []byte {
	return lp32([]byte(envelopeV2InfoLabel), []byte(pairID))
}

// ConfirmationKey is K_conf for a PairSecret-keyed leg (leg 3, one-scan claim):
// HKDF-SHA256(PairSecret, "dayward-v2", LP32(["dayward/kc/v2", session_id]), 32).
func (p PairSecret) ConfirmationKey(sessionID string) ([]byte, error) {
	if err := validateIdentifier(sessionID, "session_id", MaxSessionIDScalars, ReasonInvalidSessionID); err != nil {
		return nil, err
	}
	return p.derive(ConfirmationKeyV2Info(sessionID))
}

// ConfirmationKeyV2Info is LP32([UTF8("dayward/kc/v2"), UTF8(session_id)]).
func ConfirmationKeyV2Info(sessionID string) []byte {
	return lp32([]byte(keyConfirmationV2InfoLabel), []byte(sessionID))
}

// MailboxAddress is the pair's secret long-term mailbox (TRANSPORT.md §13.11):
// HEX(HKDF-SHA256(PairSecret, "dayward-v2", "dayward/mailbox-address/v2|" ‖
// pairId, 32)). The pairId must be 64 lowercase hex characters, checked before
// any derivation (`invalid_pair_id`).
func (p PairSecret) MailboxAddress(pairID string) (string, error) {
	if !isLowercaseHex(pairID, 64) {
		return "", fail(ReasonInvalidPairID, "pairId must be 64 lowercase hex characters")
	}
	k, err := p.derive([]byte(MailboxAddressInfoPrefix + pairID))
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(k), nil
}

// MailboxAddressFromPairSecret is MailboxAddress over a raw 32-byte secret, as
// read from storage.
func MailboxAddressFromPairSecret(raw []byte, pairID string) (string, error) {
	if !isLowercaseHex(pairID, 64) {
		return "", fail(ReasonInvalidPairID, "pairId must be 64 lowercase hex characters")
	}
	p, err := NewPairSecret(raw)
	if err != nil {
		return "", err
	}
	return p.MailboxAddress(pairID)
}

// ---------------------------------------------------------------------------
// Deriving the PairSecret (PROTOCOL.md §8.9)
// ---------------------------------------------------------------------------

// PairSecretParties are both sides' public keys, in ROLE order: the initiator
// encapsulates, the responder advertises the X-Wing key and decapsulates.
type PairSecretParties struct {
	InitiatorDID                string
	InitiatorAgreementPublicKey []byte
	InitiatorPQSigningPublicKey []byte
	ResponderDID                string
	ResponderAgreementPublicKey []byte
	ResponderPQSigningPublicKey []byte
	ResponderKEMPublicKey       []byte
}

// ConnectCarrierBinding is the four extra fields of the three-leg connect
// transcript: both carriers' capability (16 bytes) and hash (32 bytes).
type ConnectCarrierBinding struct {
	AcceptCarrierCapability []byte
	AcceptCarrierHash       []byte
	AckCarrierCapability    []byte
	AckCarrierHash          []byte
}

// PairID derives the pair's pairId from the two DIDs (§4).
func (p PairSecretParties) PairID() string {
	return DerivePairID(p.InitiatorDID, p.ResponderDID)
}

// Transcript is the LP32 transcript of §8.9: the ten-field one-scan form when
// carriers is nil, the fourteen-field connect form otherwise. Lengths are
// checked first; a wrong one is refused before any KEM work.
func (p PairSecretParties) Transcript(kemCiphertext []byte, carriers *ConnectCarrierBinding) ([]byte, error) {
	if err := ValidateAgreementPublicKey(p.InitiatorAgreementPublicKey); err != nil {
		return nil, err
	}
	if err := ValidateAgreementPublicKey(p.ResponderAgreementPublicKey); err != nil {
		return nil, err
	}
	if len(p.InitiatorPQSigningPublicKey) != MLDSA65PublicKeySize || len(p.ResponderPQSigningPublicKey) != MLDSA65PublicKeySize {
		return nil, fail(ReasonInvalidPQSigningKey, "an ML-DSA-65 public key is 1952 bytes")
	}
	if len(p.ResponderKEMPublicKey) != XWingPublicKeySize {
		return nil, fail(ReasonInvalidKEMPublicKey, "an X-Wing public key is 1216 bytes")
	}
	if len(kemCiphertext) != XWingCiphertextSize {
		return nil, fail(ReasonInvalidKEMCiphertext, "an X-Wing ciphertext is 1120 bytes")
	}
	label := pairSecretTranscriptLabel
	if carriers != nil {
		label = pairSecretConnectTranscLabel
	}
	fields := [][]byte{
		[]byte(label),
		[]byte(p.InitiatorDID), p.InitiatorAgreementPublicKey, p.InitiatorPQSigningPublicKey,
		PQSigningKeyCommitment(p.InitiatorPQSigningPublicKey),
		[]byte(p.ResponderDID), p.ResponderAgreementPublicKey, p.ResponderPQSigningPublicKey,
		p.ResponderKEMPublicKey, kemCiphertext,
	}
	if carriers != nil {
		for _, c := range [][]byte{carriers.AcceptCarrierCapability, carriers.AckCarrierCapability} {
			if len(c) != PQCarrierCapabilitySize {
				return nil, fail(ReasonInvalidPQCarrierCapability, "a carrier capability is 16 bytes")
			}
		}
		for _, h := range [][]byte{carriers.AcceptCarrierHash, carriers.AckCarrierHash} {
			if len(h) != PQCarrierHashSize {
				return nil, fail(ReasonInvalidPQCarrierHash, "a carrier hash is 32 bytes")
			}
		}
		fields = append(fields,
			carriers.AcceptCarrierCapability, carriers.AcceptCarrierHash,
			carriers.AckCarrierCapability, carriers.AckCarrierHash)
	}
	return lp32(fields...), nil
}

// PairSecretHKDFInfo is LP32([UTF8("dayward/pair-secret/v2"), UTF8(pairId), SHA256(transcript)]).
func PairSecretHKDFInfo(pairID string, transcript []byte) []byte {
	sum := sha256.Sum256(transcript)
	return lp32([]byte(pairSecretInfoLabel), []byte(pairID), sum[:])
}

// DerivePairSecret is the combiner: HKDF-SHA256(Z ‖ ss, "dayward-v2",
// PairSecretHKDFInfo(pairId, transcript), 32). An all-zero Z is
// `degenerate_agreement_key`; an ss that is not 32 bytes is
// `decapsulation_failed`. pairId is not validated here (shared resolution 18).
func DerivePairSecret(z, ss []byte, pairID string, transcript []byte) (PairSecret, error) {
	var out PairSecret
	if len(z) != AgreementKeySize || subtle.ConstantTimeCompare(z, make([]byte, AgreementKeySize)) == 1 {
		return out, fail(ReasonDegenerateAgreementKey, "the X25519 secret is all zero or not 32 bytes")
	}
	if len(ss) != XWingSharedSecretSize {
		return out, fail(ReasonDecapsulationFailed, "the X-Wing shared secret is not 32 bytes")
	}
	ikm := make([]byte, 0, 64)
	ikm = append(append(ikm, z...), ss...)
	k, err := hkdf.Key(sha256.New, ikm, []byte(PairSecretHKDFSalt), string(PairSecretHKDFInfo(pairID, transcript)), PairSecretSize)
	if err != nil {
		return out, failCause(ReasonDegenerateAgreementKey, "HKDF failed", err)
	}
	return NewPairSecret(k)
}

// DeriveAsInitiator derives the PairSecret on the side that encapsulated: Z from
// this side's agreement private key and the responder's agreement key, ss and
// ct from XWingEncapsulate(ResponderKEMPublicKey).
func (p PairSecretParties) DeriveAsInitiator(initiatorAgreementPrivateKey, ss, ct []byte, carriers *ConnectCarrierBinding) (PairSecret, error) {
	transcript, err := p.Transcript(ct, carriers)
	if err != nil {
		return PairSecret{}, err
	}
	z, err := agree(initiatorAgreementPrivateKey, p.ResponderAgreementPublicKey)
	if err != nil {
		return PairSecret{}, err
	}
	return DerivePairSecret(z, ss, p.PairID(), transcript)
}

// DeriveAsResponder decapsulates ct with the responder's X-Wing key and derives
// the PairSecret. The X-Wing key must be the one whose public half is
// ResponderKEMPublicKey.
func (p PairSecretParties) DeriveAsResponder(responderAgreementPrivateKey []byte, kem *XWingPrivateKey, ct []byte, carriers *ConnectCarrierBinding) (PairSecret, error) {
	transcript, err := p.Transcript(ct, carriers)
	if err != nil {
		return PairSecret{}, err
	}
	if kem == nil || subtle.ConstantTimeCompare(kem.PublicKey(), p.ResponderKEMPublicKey) != 1 {
		return PairSecret{}, fail(ReasonInvalidKEMPublicKey, "the X-Wing private key does not match the advertised public key")
	}
	ss, err := kem.Decapsulate(ct)
	if err != nil {
		return PairSecret{}, err
	}
	z, err := agree(responderAgreementPrivateKey, p.InitiatorAgreementPublicKey)
	if err != nil {
		return PairSecret{}, err
	}
	return DerivePairSecret(z, ss, p.PairID(), transcript)
}
