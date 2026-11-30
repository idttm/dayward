package dayward

import (
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
)

// MailboxAddressInfoPrefix is the fixed head of the mailbox address's HKDF
// info. The pairId follows it directly, with no framing.
const MailboxAddressInfoPrefix = "dayward/mailbox-address/v1|"

// MailboxAddress derives the secret long-term mailbox address of an active
// pair (TRANSPORT.md §13.11):
//
//	Z       = X25519(myAgreementPrivateKey, peerAgreementPublicKey)
//	address = HEX(HKDF-SHA256(IKM: Z, salt: "rendezvous-v1",
//	                          info: UTF8("dayward/mailbox-address/v1|" ‖ pairId), L: 32))
//
// A pairId is a hash of the two PUBLIC DIDs, so anyone who saw both — whoever
// photographed a one-scan QR code, or saw both connect links — can compute it
// and fill a mailbox addressed by it until real sends are refused. This address
// mixes in the X25519 shared secret, which only the two agreement private keys
// can produce. Both peers get the same 64 lowercase hex characters.
//
// It replaces the pairId ONLY as the relay mailbox id of an active pair (and
// any relay route keyed by that id). The envelope's pair_id, the envelope key's
// HKDF info, dedupe and consent keep the pairId; the one-scan deposit mailbox
// keeps OneScanMailbox. Both peers MUST use the same rule: a peer addressing
// the long-term mailbox by pairId never sees one using this address.
//
// peerPublic must come from your own verified record of the pair, never from
// message metadata. The pairId must be exactly 64 lowercase hex characters
// (ReasonInvalidPairID, checked before key agreement); a peer key that key
// agreement refuses or that yields an all-zero secret is
// ReasonDegenerateAgreementKey.
func MailboxAddress(myPrivate, peerPublic []byte, pairID string) (string, error) {
	if !isLowercaseHex(pairID, 64) {
		return "", fail(ReasonInvalidPairID, "pairId must be 64 lowercase hex characters")
	}
	shared, err := agree(myPrivate, peerPublic)
	if err != nil {
		return "", err
	}
	return MailboxAddressFromSharedSecret(shared, pairID)
}

// MailboxAddressFromSharedSecret is MailboxAddress from an already-computed
// X25519 output — for the conformance vectors, and for callers whose X25519
// lives elsewhere. An empty or all-zero secret is ReasonDegenerateAgreementKey.
func MailboxAddressFromSharedSecret(shared []byte, pairID string) (string, error) {
	if !isLowercaseHex(pairID, 64) {
		return "", fail(ReasonInvalidPairID, "pairId must be 64 lowercase hex characters")
	}
	if len(shared) == 0 || subtle.ConstantTimeCompare(shared, make([]byte, len(shared))) == 1 {
		return "", fail(ReasonDegenerateAgreementKey, "the shared secret is empty or all zero")
	}
	key, err := hkdf.Key(sha256.New, shared, []byte(EnvelopeHKDFSalt), MailboxAddressInfoPrefix+pairID, 32)
	if err != nil {
		return "", failCause(ReasonDegenerateAgreementKey, "HKDF failed", err)
	}
	return hex.EncodeToString(key), nil
}
