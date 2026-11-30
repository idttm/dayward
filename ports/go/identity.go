package dayward

import (
	"crypto/ed25519"
	"crypto/rand"

	"golang.org/x/crypto/curve25519"
)

// PairIdentity is the two keypairs one relationship uses (PROTOCOL.md §3.1).
//
// Ed25519 cannot do key agreement, which is why there are two keys and not one.
// The agreement key has NO did:key form and must never be given one — nothing
// in this protocol encodes an X25519 key as a DID.
//
// # Generate one per relationship. Never reuse either half.
//
// Reusing either across relationships makes a person's contacts linkable, which
// is the one privacy property the pairwise design exists to provide. There is
// no global identity here and no directory: a person's DID in one relationship
// is unrelated to their DID in another, by construction. Do not correlate them
// and do not build a feature that requires it.
//
// There is also no rotation and no revocation on the wire. A pair, once formed,
// has exactly one signing key and one agreement key on each side for its whole
// life, and no message type can revoke either.
type PairIdentity struct {
	// SigningPrivateKey signs every Dayward message this side produces.
	SigningPrivateKey ed25519.PrivateKey
	// DID is the did:key form of the signing public key.
	DID string
	// AgreementPrivateKey is the X25519 private half. Compromising it decrypts
	// this pair's entire history, past and future: the message key is derived
	// once from a static-static shared secret and there is no ratchet.
	AgreementPrivateKey []byte
	// AgreementPublicKey travels on the wire as raw 32 bytes, standard base64.
	AgreementPublicKey []byte
}

// SigningPublicKey returns the Ed25519 public half.
func (p *PairIdentity) SigningPublicKey() ed25519.PublicKey {
	return p.SigningPrivateKey.Public().(ed25519.PublicKey)
}

// NewPairIdentity generates a fresh identity from the system CSPRNG.
func NewPairIdentity() (*PairIdentity, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, failCause(ReasonInvalidKeyLength, "generating an Ed25519 key failed", err)
	}
	did, err := EncodeDIDKey(pub)
	if err != nil {
		// Unreachable for an honestly generated key: a clamped scalar's public
		// point is in the prime-order subgroup and RFC 8032 always encodes a
		// reduced y, so neither point rule can ever trip (PROTOCOL.md §3.4.3).
		// It is returned rather than ignored because "unreachable" is a proof,
		// not a guarantee about a future crypto backend.
		return nil, err
	}
	agreementPrivate := make([]byte, AgreementKeySize)
	if _, err := rand.Read(agreementPrivate); err != nil {
		return nil, failCause(ReasonMalformedAgreementKey, "drawing an X25519 private key failed", err)
	}
	agreementPublic, err := curve25519.X25519(agreementPrivate, curve25519.Basepoint)
	if err != nil {
		return nil, failCause(ReasonMalformedAgreementKey, "deriving the X25519 public key failed", err)
	}
	return &PairIdentity{
		SigningPrivateKey:   priv,
		DID:                 did,
		AgreementPrivateKey: agreementPrivate,
		AgreementPublicKey:  agreementPublic,
	}, nil
}
