package dayward

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"

	"golang.org/x/crypto/chacha20poly1305"
)

// EnvelopeHKDFSalt is the HKDF salt for the message key. Pinned forever
// (PROTOCOL.md §7.2). It is deliberately different from the key-confirmation
// salt: HKDF-Extract is HMAC(salt, IKM), so two salts give two independent
// keys from the same shared secret.
const EnvelopeHKDFSalt = "rendezvous-v1"

// SealedEnvelope is the ciphertext plus its routing metadata (PROTOCOL.md
// §7.1). Everything except Sealed is PLAINTEXT on the wire: the relay, and
// anyone who decodes the JWS payload segment, reads both DIDs and the pairId
// verbatim.
type SealedEnvelope struct {
	// Sealed is nonce(12) ‖ ciphertext ‖ tag(16).
	Sealed []byte
	// SenderDID must decode as a did:key at construction AND at decode.
	SenderDID string
	// RecipientDID must decode as a did:key at construction AND at decode.
	RecipientDID string
	// PairID must be non-empty and free of ASCII control characters. It is
	// deliberately NOT required to be 64 hex at this layer, even though every
	// real value is.
	PairID string
}

const (
	aeadNonceSize = chacha20poly1305.NonceSize // 12
	aeadTagSize   = 16
)

// Validate applies the four field rules of PROTOCOL.md §7.1.
func (e *SealedEnvelope) Validate() error {
	if err := ValidateDIDKey(e.SenderDID); err != nil {
		return failCause(ReasonInvalidSenderDID, "sender_did is not a valid did:key", err)
	}
	if err := ValidateDIDKey(e.RecipientDID); err != nil {
		return failCause(ReasonInvalidRecipientDID, "recipient_did is not a valid did:key", err)
	}
	return validatePairIDField(e.PairID)
	// Deliberately no minimum length on Sealed. PROTOCOL.md §7.1 states four
	// field rules and a length is not among them, and wire_encoding.json's
	// accept_sealed_envelope_data_is_standard_base64 carries a 9-byte `sealed`
	// that a conformant decoder must accept. The nonce+tag floor belongs to
	// Open, where it is a fact about the AEAD rather than about the type.
}

func (e *SealedEnvelope) canonical() (obj, error) {
	if err := e.Validate(); err != nil {
		return nil, err
	}
	return obj{
		"pair_id":       e.PairID,
		"recipient_did": e.RecipientDID,
		"sealed":        e.Sealed,
		"sender_did":    e.SenderDID,
	}, nil
}

// CanonicalJSON implements CanonicalMarshaler.
func (e *SealedEnvelope) CanonicalJSON() ([]byte, error) {
	o, err := e.canonical()
	if err != nil {
		return nil, err
	}
	return canonicalBytes(o)
}

type rawSealedEnvelope struct {
	Sealed       *string `json:"sealed"`
	SenderDID    *string `json:"sender_did"`
	RecipientDID *string `json:"recipient_did"`
	PairID       *string `json:"pair_id"`
}

// DecodeSealedEnvelope parses a sealed envelope from its wire bytes and
// validates every field. A hand-built JSON cannot smuggle a malformed DID past
// this: the type cannot exist with one.
func DecodeSealedEnvelope(data []byte) (*SealedEnvelope, error) {
	var raw rawSealedEnvelope
	if err := UnmarshalStrictJSON(data, &raw); err != nil {
		return nil, failCause(ReasonMalformedPayload, "sealed envelope is not valid JSON", err)
	}
	if raw.Sealed == nil || raw.SenderDID == nil || raw.RecipientDID == nil || raw.PairID == nil {
		return nil, fail(ReasonMalformedPayload, "sealed envelope is missing a required member")
	}
	sealed, err := decodeStdBase64(*raw.Sealed, "sealed", ReasonMalformedPayload)
	if err != nil {
		return nil, err
	}
	e := &SealedEnvelope{
		Sealed:       sealed,
		SenderDID:    *raw.SenderDID,
		RecipientDID: *raw.RecipientDID,
		PairID:       *raw.PairID,
	}
	return e, e.Validate()
}

// BootstrapMessageKey derives the classical-only BOOTSTRAP AEAD key
// (PROTOCOL.md §7.2), used since wire 0.2 ONLY for the one-scan first-contact
// messages before a PairSecret exists (TRANSPORT.md §13.10). An active pair
// uses PairSecret.EnvelopeKey.
//
//	Z = X25519(myAgreementPrivateKey, peerAgreementPublicKey)
//	K = HKDF-SHA256(IKM: Z, salt: "rendezvous-v1", info: UTF8(pairId), L: 32)
//
// info is the pairId's bytes with NO framing at all — no length prefix, no
// separator, no wrapper.
func BootstrapMessageKey(myPrivate, peerPublic []byte, pairID string) ([]byte, error) {
	shared, err := agree(myPrivate, peerPublic)
	if err != nil {
		return nil, err
	}
	key, err := hkdf.Key(sha256.New, shared, []byte(EnvelopeHKDFSalt), pairID, 32)
	if err != nil {
		return nil, failCause(ReasonAEADAuthFailed, "HKDF failed", err)
	}
	return key, nil
}

// EnvelopeAAD builds the additional authenticated data (PROTOCOL.md §7.3):
//
//	AAD = LP32([UTF8(sender_did), UTF8(recipient_did)])
//
// Sender first, recipient second, always, with no separator byte. pairId is
// deliberately NOT in the AAD — it is already bound to this exact key through
// HKDF's info, and adding it would change the tag and break interoperability.
func EnvelopeAAD(senderDID, recipientDID string) []byte {
	return lp32([]byte(senderDID), []byte(recipientDID))
}

// SealOptions carries what Seal needs beyond the plaintext.
//
// The key source is EITHER PairSecret (an active pair, wire 0.2) OR the two
// X25519 fields (the one-scan bootstrap key), never both.
type SealOptions struct {
	// PairSecret, when set, keys the envelope from the pair's hybrid secret.
	PairSecret *PairSecret
	PairID     string
	// SenderDID is your own DID for this pair. It goes in the AAD.
	SenderDID string
	// RecipientDID is the peer's DID for this pair.
	RecipientDID string
	// MyAgreementPrivateKey is your X25519 private key for this pair.
	MyAgreementPrivateKey []byte
	// PeerAgreementPublicKey is the peer's X25519 public key AS YOU RECORDED IT
	// when the pair was formed — never a value resolved from a message.
	PeerAgreementPublicKey []byte
}

// Seal encrypts plaintext into a SealedEnvelope.
//
// The 12-byte nonce is drawn fresh from the system CSPRNG for every call. It is
// never derived, never a counter, never reused.
func Seal(plaintext []byte, opts SealOptions) (*SealedEnvelope, error) {
	key, err := envelopeKey(opts.PairSecret, opts.MyAgreementPrivateKey, opts.PeerAgreementPublicKey, opts.PairID)
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, failCause(ReasonAEADAuthFailed, "constructing the AEAD failed", err)
	}
	nonce := make([]byte, aeadNonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, failCause(ReasonAEADAuthFailed, "drawing a nonce failed", err)
	}
	aad := EnvelopeAAD(opts.SenderDID, opts.RecipientDID)
	sealed := aead.Seal(nonce, nonce, plaintext, aad)
	e := &SealedEnvelope{
		Sealed:       sealed,
		SenderDID:    opts.SenderDID,
		RecipientDID: opts.RecipientDID,
		PairID:       opts.PairID,
	}
	return e, e.Validate()
}

// OpenOptions carries what Open needs beyond the envelope. The key source is
// EITHER PairSecret OR the two X25519 fields (bootstrap), never both.
type OpenOptions struct {
	// PairSecret, when set, keys the envelope from the pair's hybrid secret
	// (an active pair). Leave nil for a one-scan bootstrap envelope.
	PairSecret *PairSecret
	// PairID is the pair you believe you are opening under. It is compared to
	// the envelope's own pair_id before any crypto work.
	PairID string
	// MyAgreementPrivateKey is your X25519 private key for this pair.
	MyAgreementPrivateKey []byte
	// PeerAgreementPublicKey is the peer's X25519 public key TAKEN FROM YOUR OWN
	// VERIFIED RECORD for this pair. Resolving it from the envelope's own
	// sender_did defeats the sender binding entirely, and no library can enforce
	// that for you — this is an application contract (PROTOCOL.md §7.5 step 5).
	PeerAgreementPublicKey []byte
	// ExpectedRecipientDID, when non-empty, requires the envelope to be
	// addressed to you. PROTOCOL.md §7.6 makes this a SHOULD. Enable it.
	ExpectedRecipientDID string
}

// errDegenerateAgreement is deliberately a plain error, not one of this
// package's *Error sentinels: PROTOCOL.md §7.5 step 7 says every failure on the
// open path is an authentication failure and the causes must not be
// distinguished. It exists so a local operator reading a wrapped error can see
// what happened, without giving a caller a branch on it.
var errDegenerateAgreement = errors.New("key agreement refused a degenerate peer key")

// Open decrypts a SealedEnvelope.
//
// This is the RAW open. It does NOT verify a signature, because a bare
// SealedEnvelope carries none — sender_did, recipient_did and pair_id are
// plaintext metadata that anyone can rewrite. Use OpenSigned unless you have
// already verified the enclosing signature yourself.
func (e *SealedEnvelope) Open(opts OpenOptions) ([]byte, error) {
	if err := e.Validate(); err != nil {
		return nil, err
	}
	if len(e.Sealed) < aeadNonceSize+aeadTagSize {
		return nil, fail(ReasonAEADAuthFailed, "sealed is shorter than a nonce plus a tag")
	}
	// Cheap, diagnosable gate before any key derivation.
	if e.PairID != opts.PairID {
		return nil, fail(ReasonPairIDMismatch, "envelope pair_id is not the pair being opened")
	}
	if opts.ExpectedRecipientDID != "" && !DIDKeyEquals(e.RecipientDID, opts.ExpectedRecipientDID) {
		return nil, fail(ReasonRecipientMismatch, "envelope is addressed to another recipient")
	}
	key, err := envelopeKey(opts.PairSecret, opts.MyAgreementPrivateKey, opts.PeerAgreementPublicKey, e.PairID)
	if err != nil {
		// Fail closed at key agreement rather than deriving some key from a
		// degenerate point and only failing at the tag — but report it as an
		// authentication failure, per §7.5 step 7.
		return nil, failCause(ReasonAEADAuthFailed, "message key could not be derived", errDegenerateAgreement)
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, failCause(ReasonAEADAuthFailed, "constructing the AEAD failed", err)
	}
	nonce, ciphertext := e.Sealed[:aeadNonceSize], e.Sealed[aeadNonceSize:]
	// AAD is recomputed from the DIDs AS CARRIED IN THIS ENVELOPE, so any
	// rewrite of either breaks the tag.
	aad := EnvelopeAAD(e.SenderDID, e.RecipientDID)
	plaintext, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, fail(ReasonAEADAuthFailed, "authenticated decryption failed")
	}
	return plaintext, nil
}

// SignedEnvelope is a SealedEnvelope wrapped in a signature: encrypt-then-sign,
// in that order.
type SignedEnvelope struct {
	// JWS is a compact JWS under purpose envelope whose payload is the
	// canonical encoding of the SealedEnvelope.
	JWS string
}

// SignEnvelope serializes e canonically and composite-signs those bytes
// (DW-MLDSA65-Ed25519-v1).
func SignEnvelope(e *SealedEnvelope, key CompositeSigningKey) (*SignedEnvelope, error) {
	payload, err := e.CanonicalJSON()
	if err != nil {
		return nil, err
	}
	compact, err := SignJWS(PurposeEnvelope, payload, key)
	if err != nil {
		return nil, err
	}
	return &SignedEnvelope{JWS: compact}, nil
}

// MarshalJSON writes {"jws":"…"}.
func (s *SignedEnvelope) MarshalJSON() ([]byte, error) {
	return canonicalBytes(obj{"jws": s.JWS})
}

// UnmarshalJSON reads {"jws":"…"}.
func (s *SignedEnvelope) UnmarshalJSON(data []byte) error {
	var raw struct {
		JWS *string `json:"jws"`
	}
	if err := UnmarshalStrictJSON(data, &raw); err != nil {
		return failCause(ReasonMalformedPayload, "signed envelope is not valid JSON", err)
	}
	if raw.JWS == nil || *raw.JWS == "" {
		return fail(ReasonMalformedPayload, "signed envelope is missing jws")
	}
	s.JWS = *raw.JWS
	return nil
}

// OpenSigned performs the full receive path of PROTOCOL.md §7.5, in the
// normative order.
//
// peer is the Ed25519 key and the PINNED ML-DSA-65 key you have ON RECORD for
// this pair's peer — never keys derived from anything inside the message. Both
// halves of the composite signature must verify. Step 2, re-encoding
// that key as a did:key and requiring it to equal the carried sender_did, is
// what closes strip-and-re-sign: without it, anyone who intercepts an envelope
// can re-sign the identical SealedEnvelope bytes with their own key and hand it
// on, with sender_did still naming the original sender.
func OpenSigned(s *SignedEnvelope, peer CompositeVerifyingKey, opts OpenOptions) (envelope *SealedEnvelope, plaintext []byte, err error) {
	payload, err := VerifyJWS(s.JWS, PurposeEnvelope, peer)
	if err != nil {
		return nil, nil, err
	}
	e, err := DecodeSealedEnvelope(payload)
	if err != nil {
		return nil, nil, err
	}
	signerDID, err := EncodeDIDKey(peer.Ed25519)
	if err != nil {
		return nil, nil, err
	}
	if !DIDKeyEquals(signerDID, e.SenderDID) {
		return nil, nil, fail(ReasonSenderMismatch, "the signature verifies but sender_did names somebody else")
	}
	pt, err := e.Open(opts)
	if err != nil {
		return nil, nil, err
	}
	return e, pt, nil
}

// envelopeKey picks the key source: the PairSecret for an active pair, else the
// X25519 bootstrap key. Supplying both is refused rather than guessed at.
func envelopeKey(ps *PairSecret, myPrivate, peerPublic []byte, pairID string) ([]byte, error) {
	if ps != nil {
		if len(myPrivate) != 0 || len(peerPublic) != 0 {
			return nil, fail(ReasonLegRequiresPairSecret, "an envelope is keyed from the pair secret OR the bootstrap X25519 keys, never both")
		}
		return ps.EnvelopeKey(pairID)
	}
	return BootstrapMessageKey(myPrivate, peerPublic, pairID)
}
