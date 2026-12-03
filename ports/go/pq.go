package dayward

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/hex"
)

// The post-quantum keys of wire 0.2 (PROTOCOL.md §3.6). Every secret and every
// signature is a hybrid: sound while EITHER the classical OR the post-quantum
// half holds.
//
// Primitives come from the Go standard library: crypto/mldsa (FIPS 204),
// crypto/mlkem (FIPS 203), crypto/ecdh (X25519) and crypto/sha3. The standard
// library implements X-Wing only inside crypto/hpke, where the raw KEM is not
// exported, so the X-Wing combiner below is written here, strictly per
// draft-connolly-cfrg-xwing-kem-09 §5, over those primitives. It is checked
// against Spec/vectors/pq_keys.json and against the X-Wing vectors Go ships for
// crypto/hpke (pq_test.go).
const (
	// MLDSA65PublicKeySize is the ML-DSA-65 public key length (FIPS 204).
	MLDSA65PublicKeySize = mldsa.MLDSA65PublicKeySize // 1952
	// MLDSA65SignatureSize is the ML-DSA-65 signature length.
	MLDSA65SignatureSize = mldsa.MLDSA65SignatureSize // 3309
	// PQSeedSize is the persisted private form of both PQ keys: a 32-byte seed.
	PQSeedSize = 32
	// XWingPublicKeySize is pk_M (1184) ‖ pk_X (32).
	XWingPublicKeySize = 1216
	// XWingCiphertextSize is ct_M (1088) ‖ ct_X (32).
	XWingCiphertextSize = 1120
	// XWingSharedSecretSize is the X-Wing shared secret length.
	XWingSharedSecretSize = 32
	// CompositeSignatureSize is ML-DSA-65 (3309) ‖ Ed25519 (64).
	CompositeSignatureSize = MLDSA65SignatureSize + ed25519.SignatureSize // 3373
	// PQSigningKeyCommitmentSize is SHA-256 of an ML-DSA-65 public key.
	PQSigningKeyCommitmentSize = 32

	// CompositeAlgorithm is the JWS alg of Dayward's own composite. It is NOT
	// the IETF draft-ietf-jose-pq-composite-sigs algorithm (PROTOCOL.md §5.1).
	CompositeAlgorithm = "DW-MLDSA65-Ed25519-v1"
	// CompositeLabel is both the domain label inside M' and the FIPS 204
	// context string of the ML-DSA half.
	CompositeLabel = "dayward-composite-v1"
)

const (
	xwingMLKEMPublicKeySize  = mlkem.EncapsulationKeySize768 // 1184
	xwingMLKEMCiphertextSize = mlkem.CiphertextSize768       // 1088
)

// xwingLabel is the draft's XWingLabel, the six ASCII bytes `\.//^\`.
var xwingLabel = []byte{0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c}

// ---------------------------------------------------------------------------
// ML-DSA-65
// ---------------------------------------------------------------------------

// NewMLDSA65PrivateKey expands a 32-byte seed ξ (FIPS 204 KeyGen_internal).
func NewMLDSA65PrivateKey(seed []byte) (*mldsa.PrivateKey, error) {
	if len(seed) != PQSeedSize {
		return nil, fail(ReasonInvalidKeyLength, "an ML-DSA-65 seed is 32 bytes")
	}
	k, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return nil, failCause(ReasonInvalidKeyLength, "ML-DSA-65 key generation failed", err)
	}
	return k, nil
}

// ValidatePQSigningPublicKey checks an ML-DSA-65 public key's length and that
// it decodes (`invalid_pq_signing_key`).
func ValidatePQSigningPublicKey(key []byte) error {
	if len(key) != MLDSA65PublicKeySize {
		return fail(ReasonInvalidPQSigningKey, "an ML-DSA-65 public key is 1952 bytes")
	}
	if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), key); err != nil {
		return failCause(ReasonInvalidPQSigningKey, "ML-DSA-65 public key does not decode", err)
	}
	return nil
}

// PQSigningKeyCommitment is SHA-256 of an ML-DSA-65 public key (§3.6): what
// leg 1 and the one-scan QR carry in place of the key itself.
func PQSigningKeyCommitment(pqSigningPublicKey []byte) []byte {
	sum := sha256.Sum256(pqSigningPublicKey)
	return sum[:]
}

// ---------------------------------------------------------------------------
// X-Wing (draft-connolly-cfrg-xwing-kem-09)
// ---------------------------------------------------------------------------

// XWingPrivateKey is an X-Wing decapsulation key held in its 32-byte seed form.
type XWingPrivateKey struct {
	seed [PQSeedSize]byte
	dkM  *mlkem.DecapsulationKey768
	skX  *ecdh.PrivateKey
	pkX  []byte
}

// NewXWingPrivateKey expands a 32-byte seed (draft-09 expandDecapsulationKey):
// SHAKE256(seed, 96) → ML-KEM-768 KeyGen_internal(d = [0:32], z = [32:64]) and
// the X25519 scalar [64:96].
func NewXWingPrivateKey(seed []byte) (*XWingPrivateKey, error) {
	if len(seed) != PQSeedSize {
		return nil, fail(ReasonInvalidKeyLength, "an X-Wing seed is 32 bytes")
	}
	expanded := sha3.SumSHAKE256(seed, 96)
	// crypto/mlkem's 64-byte seed is FIPS 203's d ‖ z, exactly the draft's order.
	dkM, err := mlkem.NewDecapsulationKey768(expanded[0:64])
	if err != nil {
		return nil, failCause(ReasonInvalidKeyLength, "ML-KEM-768 key generation failed", err)
	}
	skX, err := ecdh.X25519().NewPrivateKey(expanded[64:96])
	if err != nil {
		return nil, failCause(ReasonInvalidKeyLength, "X25519 key generation failed", err)
	}
	k := &XWingPrivateKey{dkM: dkM, skX: skX, pkX: skX.PublicKey().Bytes()}
	copy(k.seed[:], seed)
	return k, nil
}

// GenerateXWingPrivateKey draws a fresh seed from the system CSPRNG.
func GenerateXWingPrivateKey() (*XWingPrivateKey, error) {
	seed := make([]byte, PQSeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, failCause(ReasonInvalidKeyLength, "drawing an X-Wing seed failed", err)
	}
	return NewXWingPrivateKey(seed)
}

// Seed returns the 32-byte persisted form.
func (k *XWingPrivateKey) Seed() []byte { return append([]byte(nil), k.seed[:]...) }

// PublicKey returns pk_M ‖ pk_X (1216 bytes).
func (k *XWingPrivateKey) PublicKey() []byte {
	out := make([]byte, 0, XWingPublicKeySize)
	out = append(out, k.dkM.EncapsulationKey().Bytes()...)
	return append(out, k.pkX...)
}

// xwingLowOrderX25519 are the seven low-order u-coordinates of PROTOCOL.md
// §8.9, little-endian, top bit of byte 31 cleared: 0, 1, the two order-8
// points, p − 1, p and p + 1.
var xwingLowOrderX25519 = func() [][32]byte {
	hexes := []string{
		"0000000000000000000000000000000000000000000000000000000000000000",
		"0100000000000000000000000000000000000000000000000000000000000000",
		"e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
		"5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	}
	out := make([][32]byte, len(hexes))
	for i, h := range hexes {
		b, err := hex.DecodeString(h)
		if err != nil || len(b) != 32 {
			panic("dayward: bad low-order point table")
		}
		copy(out[i][:], b)
	}
	return out
}()

// XWingCiphertextHasLowOrderX25519Part reports whether ct_X (the last 32
// bytes of an X-Wing ciphertext), with the top bit of byte 31 masked, is one
// of the seven low-order X25519 points of PROTOCOL.md §8.9.
func XWingCiphertextHasLowOrderX25519Part(ciphertext []byte) bool {
	if len(ciphertext) < 32 {
		return false
	}
	var u [32]byte
	copy(u[:], ciphertext[len(ciphertext)-32:])
	u[31] &= 0x7f
	low := false
	for _, p := range xwingLowOrderX25519 {
		if subtle.ConstantTimeCompare(u[:], p[:]) == 1 {
			low = true
		}
	}
	return low
}

// Decapsulate recovers the shared secret from a 1120-byte ciphertext.
//
// ML-KEM never fails for a well-formed ciphertext (implicit rejection returns a
// pseudorandom secret). The X25519 half can: PROTOCOL.md §8.9 requires a
// ct_X that is one of the seven low-order points to be refused with
// decapsulation_failed, by an explicit check BEFORE decapsulating, whatever
// the library does. (Go's crypto/ecdh refuses them too, as "low order point";
// the explicit check does not rely on it.)
func (k *XWingPrivateKey) Decapsulate(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) != XWingCiphertextSize {
		return nil, fail(ReasonInvalidKEMCiphertext, "an X-Wing ciphertext is 1120 bytes")
	}
	if XWingCiphertextHasLowOrderX25519Part(ciphertext) {
		return nil, fail(ReasonDecapsulationFailed, "X-Wing ct_X is a low-order X25519 point")
	}
	ctM := ciphertext[:xwingMLKEMCiphertextSize]
	ctX := ciphertext[xwingMLKEMCiphertextSize:]
	ssM, err := k.dkM.Decapsulate(ctM)
	if err != nil {
		return nil, failCause(ReasonDecapsulationFailed, "ML-KEM-768 decapsulation failed", err)
	}
	peer, err := ecdh.X25519().NewPublicKey(ctX)
	if err != nil {
		return nil, failCause(ReasonDecapsulationFailed, "X-Wing ct_X is not an X25519 point", err)
	}
	ssX, err := k.skX.ECDH(peer)
	if err != nil {
		return nil, failCause(ReasonDecapsulationFailed, "X-Wing X25519 half refused a low-order ct_X", err)
	}
	return xwingCombiner(ssM, ssX, ctX, k.pkX), nil
}

// XWingEncapsulate encapsulates to a 1216-byte X-Wing public key with fresh
// randomness, returning (sharedSecret, ciphertext).
func XWingEncapsulate(publicKey []byte) (sharedSecret, ciphertext []byte, err error) {
	if err := ValidateKEMPublicKey(publicKey); err != nil {
		return nil, nil, err
	}
	ekM, _ := mlkem.NewEncapsulationKey768(publicKey[:xwingMLKEMPublicKeySize])
	pkX := publicKey[xwingMLKEMPublicKeySize:]
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, failCause(ReasonDecapsulationFailed, "drawing the X-Wing ephemeral key failed", err)
	}
	ssM, ctM := ekM.Encapsulate()
	return xwingEncapsulateWith(ssM, ctM, eph, pkX)
}

// xwingEncapsulateWith finishes Encapsulate given the ML-KEM half and the
// ephemeral X25519 key (split out so tests can derandomize it).
func xwingEncapsulateWith(ssM, ctM []byte, eph *ecdh.PrivateKey, pkX []byte) ([]byte, []byte, error) {
	peer, err := ecdh.X25519().NewPublicKey(pkX)
	if err != nil {
		return nil, nil, failCause(ReasonInvalidKEMPublicKey, "X-Wing pk_X is not an X25519 point", err)
	}
	ssX, err := eph.ECDH(peer)
	if err != nil {
		return nil, nil, failCause(ReasonInvalidKEMPublicKey, "X-Wing pk_X is a low-order point", err)
	}
	ctX := eph.PublicKey().Bytes()
	ct := make([]byte, 0, XWingCiphertextSize)
	ct = append(append(ct, ctM...), ctX...)
	return xwingCombiner(ssM, ssX, ctX, pkX), ct, nil
}

// xwingCombiner is SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ XWingLabel), draft-09 §5.3.
func xwingCombiner(ssM, ssX, ctX, pkX []byte) []byte {
	h := sha3.New256()
	h.Write(ssM)
	h.Write(ssX)
	h.Write(ctX)
	h.Write(pkX)
	h.Write(xwingLabel)
	return h.Sum(nil)
}

// mlkemQ is the ML-KEM modulus (FIPS 203).
const mlkemQ = 3329

// XWingPublicKeyPassesModulusCheck is the FIPS 203 encapsulation-key check on
// an X-Wing public key's ML-KEM-768 half: every 12-bit little-endian
// coefficient of the first 1152 bytes (t̂) is below q = 3329 (PROTOCOL.md
// §3.6). False for a key of the wrong length.
func XWingPublicKeyPassesModulusCheck(key []byte) bool {
	if len(key) != XWingPublicKeySize {
		return false
	}
	t := key[:1152]
	for i := 0; i < len(t); i += 3 {
		c0 := uint16(t[i]) | uint16(t[i+1]&0x0f)<<8
		c1 := uint16(t[i+1]>>4) | uint16(t[i+2])<<4
		if c0 >= mlkemQ || c1 >= mlkemQ {
			return false
		}
	}
	return true
}

// ValidateKEMPublicKey checks an X-Wing public key (`invalid_kem_public_key`):
// its length, the explicit FIPS 203 modulus check of PROTOCOL.md §3.6
// (whatever the library does), and that crypto/mlkem accepts the ML-KEM half.
// It runs at decode of kem_public_key / responder_kem_public_key and before
// every encapsulation.
func ValidateKEMPublicKey(key []byte) error {
	if len(key) != XWingPublicKeySize {
		return fail(ReasonInvalidKEMPublicKey, "an X-Wing public key is 1216 bytes")
	}
	if !XWingPublicKeyPassesModulusCheck(key) {
		return fail(ReasonInvalidKEMPublicKey, "an ML-KEM-768 coefficient of the X-Wing public key is not below 3329")
	}
	if _, err := mlkem.NewEncapsulationKey768(key[:xwingMLKEMPublicKeySize]); err != nil {
		return failCause(ReasonInvalidKEMPublicKey, "X-Wing ML-KEM half does not decode", err)
	}
	return nil
}

// ---------------------------------------------------------------------------
// The composite signature DW-MLDSA65-Ed25519-v1 (PROTOCOL.md §5.1)
// ---------------------------------------------------------------------------

// CompositeSigningKey is the private half of a composite signature.
type CompositeSigningKey struct {
	Ed25519 ed25519.PrivateKey
	MLDSA65 *mldsa.PrivateKey
}

// CompositeVerifyingKey is the DID's Ed25519 key and the PINNED ML-DSA-65 key.
// For a classical (EdDSA) purpose only Ed25519 is used.
type CompositeVerifyingKey struct {
	Ed25519 ed25519.PublicKey
	MLDSA65 []byte
}

// VerifyingKey returns the public halves.
func (k CompositeSigningKey) VerifyingKey() CompositeVerifyingKey {
	v := CompositeVerifyingKey{}
	if len(k.Ed25519) == ed25519.PrivateKeySize {
		v.Ed25519 = k.Ed25519.Public().(ed25519.PublicKey)
	}
	if k.MLDSA65 != nil {
		v.MLDSA65 = k.MLDSA65.PublicKey().Bytes()
	}
	return v
}

// CompositeMessage is M' = LP32([UTF8(label), ed25519Pub, mldsa65Pub, signingInput]).
func CompositeMessage(ed25519Public, mldsa65Public, signingInput []byte) []byte {
	return lp32([]byte(CompositeLabel), ed25519Public, mldsa65Public, signingInput)
}

var compositeMLDSAOptions = &mldsa.Options{Context: CompositeLabel}

func compositeSign(key CompositeSigningKey, signingInput []byte) ([]byte, error) {
	if len(key.Ed25519) != ed25519.PrivateKeySize || key.MLDSA65 == nil {
		return nil, fail(ReasonInvalidKeyLength, "a composite signature needs an Ed25519 and an ML-DSA-65 key")
	}
	edPub := key.Ed25519.Public().(ed25519.PublicKey)
	m := CompositeMessage(edPub, key.MLDSA65.PublicKey().Bytes(), signingInput)
	// Hedged (randomized) ML-DSA, FIPS 204 §3.4: the io.Reader is ignored by
	// crypto/mldsa, which draws its own entropy.
	pq, err := key.MLDSA65.Sign(nil, m, compositeMLDSAOptions)
	if err != nil {
		return nil, failCause(ReasonSignatureVerificationFail, "ML-DSA-65 signing failed", err)
	}
	return append(pq, ed25519.Sign(key.Ed25519, m)...), nil
}

// compositeVerify checks BOTH halves; either failing refuses the signature.
func compositeVerify(key CompositeVerifyingKey, signingInput, signature []byte) error {
	if len(key.Ed25519) != ed25519.PublicKeySize {
		return fail(ReasonInvalidKeyLength, "ed25519 public key must be 32 bytes")
	}
	if len(key.MLDSA65) != MLDSA65PublicKeySize {
		return fail(ReasonInvalidPQSigningKey, "a composite verification needs the pinned 1952-byte ML-DSA-65 key")
	}
	if len(signature) != CompositeSignatureSize {
		return fail(ReasonInvalidSignatureLength, "a composite signature is exactly 3373 bytes")
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), key.MLDSA65)
	if err != nil {
		return failCause(ReasonInvalidPQSigningKey, "ML-DSA-65 public key does not decode", err)
	}
	m := CompositeMessage(key.Ed25519, key.MLDSA65, signingInput)
	pqOK := mldsa.Verify(pk, m, signature[:MLDSA65SignatureSize], compositeMLDSAOptions) == nil
	edOK := ed25519.Verify(key.Ed25519, m, signature[MLDSA65SignatureSize:])
	if !pqOK || !edOK {
		return fail(ReasonSignatureVerificationFail, "composite signature does not verify (both halves are required)")
	}
	return nil
}
