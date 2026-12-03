package dayward

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
)

// A Purpose is one of the seven domain separations every Dayward signature is
// made under (PROTOCOL.md §5.2). Each carries a protected header that is a
// hard-coded byte string, pinned forever — never the output of a JSON encoder.
//
// A verifier compares the received header to the expected purpose's bytes for
// BYTE equality, never by parsing the JSON and comparing fields, and it does so
// BEFORE verifying the signature and before decoding the payload into any typed
// structure (§5.3). Two reasons, and the second is the subtle one:
//
//   - The message types are shape-compatible. ConnectRequest and ConnectAccept
//     share five fields and JSON decoders ignore unknown keys, so one payload can
//     decode as two types. Distinct pinned headers make a cross-purpose
//     substitution impossible at the cheapest possible check.
//   - It decides whether an attack is reported as an attack. Without the header
//     check first, a ConnectRequest relabelled as a ConnectAccept fails at DECODE,
//     on the missing key_confirmation — the same signal an older peer produces,
//     which an implementation reasonably answers with "you may be on different
//     versions". A cross-purpose substitution is not a version mismatch.
type Purpose struct {
	name      string
	header    string
	composite bool
}

// The seven purposes (wire 0.2). There are no others and there is no extension
// point. Envelope, mandate and the two connect PQ carriers are composite
// (DW-MLDSA65-Ed25519-v1); the three connect LINK legs are plain EdDSA under
// their -v2 headers, which keeps a connect link under 1.5 KB (PROTOCOL.md §5.1).
var (
	PurposeEnvelope             = Purpose{"envelope", `{"alg":"DW-MLDSA65-Ed25519-v1","typ":"rdv-env+jws"}`, true}
	PurposeMandate              = Purpose{"mandate", `{"alg":"DW-MLDSA65-Ed25519-v1","typ":"rdv-mnd+jws"}`, true}
	PurposeConnectRequest       = Purpose{"connect_request", `{"alg":"EdDSA","typ":"rdv-connect-req-v2+jws"}`, false}
	PurposeConnectAccept        = Purpose{"connect_accept", `{"alg":"EdDSA","typ":"rdv-connect-acc-v2+jws"}`, false}
	PurposeConnectAck           = Purpose{"connect_ack", `{"alg":"EdDSA","typ":"rdv-connect-ack-v2+jws"}`, false}
	PurposeConnectAcceptCarrier = Purpose{"connect_accept_carrier", `{"alg":"DW-MLDSA65-Ed25519-v1","typ":"rdv-connect-acc-pq+jws"}`, true}
	PurposeConnectAckCarrier    = Purpose{"connect_ack_carrier", `{"alg":"DW-MLDSA65-Ed25519-v1","typ":"rdv-connect-ack-pq+jws"}`, true}
)

var purposesByName = map[string]Purpose{
	PurposeEnvelope.name:             PurposeEnvelope,
	PurposeMandate.name:              PurposeMandate,
	PurposeConnectRequest.name:       PurposeConnectRequest,
	PurposeConnectAccept.name:        PurposeConnectAccept,
	PurposeConnectAck.name:           PurposeConnectAck,
	PurposeConnectAcceptCarrier.name: PurposeConnectAcceptCarrier,
	PurposeConnectAckCarrier.name:    PurposeConnectAckCarrier,
}

// legacyHeaders are the five exact Dayward 0.6 header literals. They are
// recognised BEFORE the purpose check and refused as legacy_protocol, whatever
// purpose the caller asked for (PROTOCOL.md §5.2). Still a refusal, never a
// fallback.
var legacyHeaders = map[string]bool{
	`{"alg":"EdDSA","typ":"rdv-env+jws"}`:         true,
	`{"alg":"EdDSA","typ":"rdv-mnd+jws"}`:         true,
	`{"alg":"EdDSA","typ":"rdv-connect-req+jws"}`: true,
	`{"alg":"EdDSA","typ":"rdv-connect-acc+jws"}`: true,
	`{"alg":"EdDSA","typ":"rdv-connect-ack+jws"}`: true,
}

// PurposeByName looks a purpose up by its machine name ("envelope",
// "connect_request", …). It exists for configuration and test-vector drivers;
// ordinary code names the variable.
func PurposeByName(name string) (Purpose, bool) {
	p, ok := purposesByName[name]
	return p, ok
}

// String returns the purpose's machine name.
func (p Purpose) String() string { return p.name }

// ProtectedHeader returns the exact header bytes this purpose pins.
func (p Purpose) ProtectedHeader() []byte { return []byte(p.header) }

// IsComposite reports whether the purpose is signed DW-MLDSA65-Ed25519-v1.
func (p Purpose) IsComposite() bool { return p.composite }

// signatureSize is the only signature length the purpose's algorithm admits.
func (p Purpose) signatureSize() int {
	if p.composite {
		return CompositeSignatureSize
	}
	return ed25519.SignatureSize
}

// b64url is the only base64 spelling a JWS segment may use: RFC 4648 §5,
// unpadded, and Strict so that a segment with non-zero trailing bits is
// refused. PROTOCOL.md §5.4 makes rejecting non-canonical base64url a MUST: a
// caller that indexes or dedupes on the digest of a compact string otherwise
// lets one message occupy several identities. Strict still skips CR and LF, so
// callers refuse those themselves.
var b64url = base64.RawURLEncoding.Strict()

// SignJWS produces a compact JWS over payload under purpose: composite
// (ML-DSA-65 ‖ Ed25519 over M') for a composite purpose, plain Ed25519 for a
// connect link leg. A classical purpose uses only key.Ed25519.
//
// The payload is signed as given. It is never re-serialized: for a protocol
// type, hand it the output of CanonicalJSON and keep that byte string.
func SignJWS(purpose Purpose, payload []byte, key CompositeSigningKey) (string, error) {
	if len(key.Ed25519) != ed25519.PrivateKeySize {
		return "", fail(ReasonInvalidKeyLength, "ed25519 private key must be 64 bytes")
	}
	signingInput := b64url.EncodeToString(purpose.ProtectedHeader()) + "." + b64url.EncodeToString(payload)
	var sig []byte
	if purpose.composite {
		var err error
		if sig, err = compositeSign(key, []byte(signingInput)); err != nil {
			return "", err
		}
	} else {
		sig = ed25519.Sign(key.Ed25519, []byte(signingInput))
	}
	return signingInput + "." + b64url.EncodeToString(sig), nil
}

// jwsParts holds a split compact string plus its decoded segments.
type jwsParts struct {
	header, payload, signature []byte
	signingInput               string
}

// splitJWS applies the shape rules of PROTOCOL.md §5.1 and §5.4 and then the
// header check of §5.3. It stops at the first failure, in the order that gives
// the honest diagnosis.
func splitJWS(compact string, purpose Purpose) (*jwsParts, error) {
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		return nil, fail(ReasonWrongPartCount, "a compact JWS is exactly three dot-separated segments")
	}
	for _, p := range parts {
		if p == "" {
			return nil, fail(ReasonWrongPartCount, "a compact JWS segment may not be empty")
		}
		if strings.ContainsRune(p, '=') {
			return nil, fail(ReasonUnexpectedPadding, "base64url on the wire is unpadded; '=' is refused, never stripped")
		}
		for i := 0; i < len(p); i++ {
			c := p[i]
			switch {
			case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
			default:
				// '+' and '/' belong to standard base64. Translating them
				// instead of refusing them would make two different strings
				// decode to the same bytes.
				return nil, fail(ReasonMalformedBase64, "segment contains a character outside the base64url alphabet")
			}
		}
	}
	header, err := b64url.DecodeString(parts[0])
	if err != nil {
		return nil, failCause(ReasonMalformedBase64, "protected header segment is not canonical base64url", err)
	}
	// A Dayward 0.6 header is reported apart, before the purpose check, so an
	// app can say "the other phone must update" (PROTOCOL.md §5.2).
	if legacyHeaders[string(header)] {
		return nil, fail(ReasonLegacyProtocol, "a Dayward 0.6 (wire 0.1) header; the peer must update")
	}
	// Byte equality, before any signature work and before the payload reaches
	// a decoder. See the Purpose doc comment.
	if !bytesEqualConstantTime(header, purpose.ProtectedHeader()) {
		return nil, fail(ReasonInvalidHeader, "protected header is not the pinned bytes for purpose "+purpose.name)
	}
	payload, err := b64url.DecodeString(parts[1])
	if err != nil {
		return nil, failCause(ReasonMalformedBase64, "payload segment is not canonical base64url", err)
	}
	sig, err := b64url.DecodeString(parts[2])
	if err != nil {
		return nil, failCause(ReasonMalformedBase64, "signature segment is not canonical base64url", err)
	}
	// Ed25519-only (64), ML-DSA-only (3309) or a composite under a classical
	// header are all refused here: the purpose fixes the algorithm, so it fixes
	// the length.
	if len(sig) != purpose.signatureSize() {
		return nil, fail(ReasonInvalidSignatureLength, "signature length does not match the purpose's algorithm (64 EdDSA, 3373 composite)")
	}
	return &jwsParts{
		header:       header,
		payload:      payload,
		signature:    sig,
		signingInput: parts[0] + "." + parts[1],
	}, nil
}

// VerifyJWS checks a compact JWS against purpose and key, returning the
// payload bytes exactly as transmitted. A composite purpose verifies BOTH
// halves, against key.Ed25519 (the DID's key) and key.MLDSA65 (the PINNED
// ML-DSA-65 key); a classical purpose uses key.Ed25519 only.
//
// The signing input is rebuilt from the compact string's OWN segments, never by
// re-encoding the decoded bytes (§5.4).
func VerifyJWS(compact string, purpose Purpose, key CompositeVerifyingKey) ([]byte, error) {
	if len(key.Ed25519) != ed25519.PublicKeySize {
		return nil, fail(ReasonInvalidKeyLength, "ed25519 public key must be 32 bytes")
	}
	p, err := splitJWS(compact, purpose)
	if err != nil {
		return nil, err
	}
	if purpose.composite {
		if err := compositeVerify(key, []byte(p.signingInput), p.signature); err != nil {
			return nil, err
		}
		return p.payload, nil
	}
	if !ed25519.Verify(key.Ed25519, []byte(p.signingInput), p.signature) {
		return nil, fail(ReasonSignatureVerificationFail, "signature does not verify under the given key")
	}
	return p.payload, nil
}

// PeekJWSPayload returns a compact JWS's payload after checking its purpose
// header but WITHOUT verifying the signature.
//
// The value is UNAUTHENTICATED. Its only legitimate use is proof of possession
// (§8.3), where the verifying key is the signing_did inside the payload and so
// must be read before a key can be chosen. If the subsequent verification
// fails, the peeked value MUST be discarded and never observed by anything
// else.
func PeekJWSPayload(compact string, purpose Purpose) ([]byte, error) {
	p, err := splitJWS(compact, purpose)
	if err != nil {
		return nil, err
	}
	return p.payload, nil
}

// JWSDigest returns HEX(SHA256(UTF8(compact))) — the request_hash and
// accept_hash construction of §8.4.
//
// It digests the exact transmitted string. Never call it on a re-serialization
// of a decoded message: the peer's writer is not yours and the digests will
// differ (§6.3).
func JWSDigest(compact string) string {
	sum := sha256.Sum256([]byte(compact))
	return hex.EncodeToString(sum[:])
}
