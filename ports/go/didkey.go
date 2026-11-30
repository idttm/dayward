package dayward

import (
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/hex"
	"math/big"
	"strings"
)

// DIDKeyPrefix is the only DID method this protocol speaks.
const DIDKeyPrefix = "did:key:"

// MulticodecEd25519Pub is the unsigned-varint multicodec for ed25519-pub.
var MulticodecEd25519Pub = [2]byte{0xED, 0x01}

const (
	// maxBase58PayloadBytes bounds the base58 text BEFORE decoding. Every
	// genuine ed25519 did:key method-specific id is "z" plus exactly 47 base58
	// characters; base58 decoding is quadratic in its input and a DID arrives
	// from an unauthenticated link fragment, so the cap runs first
	// (PROTOCOL.md §3.3 step 3).
	maxBase58PayloadBytes = 47

	// DIDKeyLength is the exact length of every Ed25519 did:key string.
	DIDKeyLength = 56
)

// fieldPrime is p = 2^255 - 19.
var fieldPrime = func() *big.Int {
	p := new(big.Int).Lsh(big.NewInt(1), 255)
	return p.Sub(p, big.NewInt(19))
}()

// smallOrderEd25519 is libsodium's has_small_order blacklist, byte for byte:
// the 8 canonical small-order encodings, the 3 whose y + p still fits in 255
// bits, and the sign-bit twins that are not already in the list. 14 distinct
// strings (PROTOCOL.md §3.4.2).
var smallOrderEd25519 = mustHexSet(
	"0000000000000000000000000000000000000000000000000000000000000000",
	"0000000000000000000000000000000000000000000000000000000000000080",
	"0100000000000000000000000000000000000000000000000000000000000000",
	"0100000000000000000000000000000000000000000000000000000000000080",
	"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
	"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
	"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
	"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
	"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
	"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
	"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
)

func mustHexSet(hexes ...string) map[[32]byte]struct{} {
	m := make(map[[32]byte]struct{}, len(hexes))
	for _, h := range hexes {
		b, err := hex.DecodeString(h)
		if err != nil || len(b) != 32 {
			panic("dayward: malformed small-order blacklist entry " + h)
		}
		var k [32]byte
		copy(k[:], b)
		m[k] = struct{}{}
	}
	return m
}

// EncodeDIDKey renders a 32-byte Ed25519 public key as a did:key string.
// It validates the key with the same two point rules DecodeDIDKey applies, so a
// key that cannot be decoded can never be minted either.
func EncodeDIDKey(pub ed25519.PublicKey) (string, error) {
	if len(pub) != ed25519.PublicKeySize {
		return "", fail(ReasonInvalidKeyLength, "ed25519 public key must be 32 bytes")
	}
	if err := validateEd25519Point(pub); err != nil {
		return "", err
	}
	framed := make([]byte, 0, 2+len(pub))
	framed = append(framed, MulticodecEd25519Pub[0], MulticodecEd25519Pub[1])
	framed = append(framed, pub...)
	return DIDKeyPrefix + "z" + base58Encode(framed), nil
}

// DecodeDIDKey parses a did:key string into the Ed25519 public key it names.
//
// The nine checks of PROTOCOL.md §3.3 run in the specified order and the first
// failure wins. The order between canonicality and the small-order blacklist is
// load-bearing: it decides which of the two errors four of the blacklist
// entries report, and asking "is this point small-order?" about a string that
// is not even a legal spelling of a field element is meaningless.
func DecodeDIDKey(did string) (ed25519.PublicKey, error) {
	rest, ok := strings.CutPrefix(did, DIDKeyPrefix)
	if !ok {
		return nil, fail(ReasonMissingPrefix, "not a did:key")
	}
	if !strings.HasPrefix(rest, "z") {
		return nil, fail(ReasonInvalidMultibase, "method-specific id must start with the base58btc prefix 'z'")
	}
	payload := rest[1:]
	// Length before decode. See maxBase58PayloadBytes.
	if len(payload) > maxBase58PayloadBytes {
		return nil, fail(ReasonOversizedBase58Payload, "base58 payload longer than 47 bytes")
	}
	if !isBase58(payload) {
		return nil, fail(ReasonInvalidBase58, "character outside the base58btc alphabet")
	}
	decoded, ok := base58Decode(payload)
	if !ok {
		return nil, fail(ReasonInvalidBase58, "base58 decode failed")
	}
	if len(decoded) < 2 || decoded[0] != MulticodecEd25519Pub[0] || decoded[1] != MulticodecEd25519Pub[1] {
		return nil, fail(ReasonInvalidMulticodec, "multicodec is not ed25519-pub (0xED 0x01)")
	}
	key := decoded[2:]
	if len(key) != ed25519.PublicKeySize {
		return nil, fail(ReasonInvalidKeyLength, "ed25519 public key must be 32 bytes")
	}
	if err := validateEd25519Point(key); err != nil {
		return nil, err
	}
	out := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(out, key)
	return out, nil
}

// validateEd25519Point runs PROTOCOL.md §3.4.1 then §3.4.2, in that order.
func validateEd25519Point(key []byte) error {
	if !isCanonicalEd25519(key) {
		return fail(ReasonNonCanonicalPublicKey, "y >= p after masking bit 255")
	}
	var k [32]byte
	copy(k[:], key)
	if _, bad := smallOrderEd25519[k]; bad {
		return fail(ReasonSmallOrderPublicKey, "public key is one of the 14 small-order encodings")
	}
	return nil
}

// isCanonicalEd25519 reports whether an Ed25519 public key encoding is a legal
// spelling of a field element.
//
// THE MASK IS LOAD-BEARING, AND IT IS THE OPPOSITE OF THE X25519 RULE.
// In RFC 8032 point encoding bit 255 is NOT part of y — it carries the low bit
// of x so the verifier can pick a square root — and it is set for very close to
// half of all honestly generated keys (measured: 2040 of 4000). Comparing the
// raw 32 bytes against p without clearing that bit rejects roughly 51% of all
// legitimate identities: a total outage that presents as "the other person's
// link is broken sometimes". X25519 public keys are bare Montgomery
// u-coordinates with no sign bit, so isCanonicalX25519 must NOT mask. Do not
// factor these two into one helper.
func isCanonicalEd25519(key []byte) bool {
	if len(key) != 32 {
		return false
	}
	var y [32]byte
	copy(y[:], key)
	y[31] &= 0x7F
	return littleEndianLess(y[:], fieldPrime)
}

// littleEndianLess reports whether the little-endian value of b is < limit.
func littleEndianLess(b []byte, limit *big.Int) bool {
	be := make([]byte, len(b))
	for i := range b {
		be[len(b)-1-i] = b[i]
	}
	return new(big.Int).SetBytes(be).Cmp(limit) < 0
}

// ValidateDIDKey reports whether did is a well-formed Ed25519 did:key,
// returning the same error DecodeDIDKey would.
func ValidateDIDKey(did string) error {
	_, err := DecodeDIDKey(did)
	return err
}

// DIDKeyEquals compares two DID strings in constant time. DIDs are public, so
// this is hygiene rather than a requirement; it is here so call sites that
// compare a persisted DID against a message-carried one read uniformly.
func DIDKeyEquals(a, b string) bool {
	return len(a) == len(b) && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
