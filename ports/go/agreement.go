package dayward

import (
	"crypto/subtle"

	"golang.org/x/crypto/curve25519"
)

// AgreementKeySize is the size of an X25519 public or private key.
const AgreementKeySize = 32

// ValidateAgreementPublicKey applies PROTOCOL.md §3.5 to a raw X25519 public
// key.
//
// THIS RULE IS THE EXACT INVERSE OF THE ED25519 ONE, AND THAT IS DELIBERATE.
// An X25519 public key is a bare Montgomery u-coordinate: there is no sign bit
// to carry, and 0 of 2000 honestly generated keys had bit 255 set. So we do NOT
// mask before comparing to p, and the single test value >= p catches the
// high-bit twin (anything with bit 255 set is >= 2^255 > p) along with the
// unreduced representatives p, p+1, p+2.
//
// Why it matters: X25519 masks bit 255 away internally before scalar
// multiplication, so a genuine public key and the same key with bit 255 set
// produce a byte-identical shared secret. Without this check a key-confirmation
// tag would prove possession of the private half of an equivalence class of
// byte strings rather than of the exact bytes the peer advertised — which is
// precisely the property the tag exists to establish.
func ValidateAgreementPublicKey(key []byte) error {
	if len(key) != AgreementKeySize {
		return fail(ReasonMalformedAgreementKey, "x25519 public key must be 32 bytes")
	}
	if !littleEndianLess(key, fieldPrime) {
		return fail(ReasonNonCanonicalAgreementKey, "x25519 public key value >= p (no masking is applied here)")
	}
	return nil
}

// agree performs X25519 and fails closed on a degenerate result.
//
// Two separate conditions, one indistinguishable outcome (PROTOCOL.md §8.5.2):
// the ECDH itself may reject a low-order input, and the derived secret may come
// back all-zero. Go's curve25519.X25519 returns an error for low-order points,
// but a library that returns the contributory zero instead is exactly the case
// the explicit zero check exists for — and a test that only feeds a low-order
// point passes via the library's error and never exercises it.
func agree(privateKey, peerPublicKey []byte) ([]byte, error) {
	if len(privateKey) != AgreementKeySize {
		return nil, fail(ReasonMalformedAgreementKey, "x25519 private key must be 32 bytes")
	}
	if len(peerPublicKey) != AgreementKeySize {
		return nil, fail(ReasonMalformedAgreementKey, "x25519 public key must be 32 bytes")
	}
	shared, err := curve25519.X25519(privateKey, peerPublicKey)
	if err != nil {
		return nil, fail(ReasonDegenerateAgreementKey, "key agreement refused a low-order point")
	}
	var zero [AgreementKeySize]byte
	if subtle.ConstantTimeCompare(shared, zero[:]) == 1 {
		return nil, fail(ReasonDegenerateAgreementKey, "key agreement produced an all-zero shared secret")
	}
	return shared, nil
}

// AgreementPublicKey derives the X25519 public key for a private key.
func AgreementPublicKey(privateKey []byte) ([]byte, error) {
	if len(privateKey) != AgreementKeySize {
		return nil, fail(ReasonMalformedAgreementKey, "x25519 private key must be 32 bytes")
	}
	return curve25519.X25519(privateKey, curve25519.Basepoint)
}
