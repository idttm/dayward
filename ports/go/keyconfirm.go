package dayward

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
)

// KeyConfirmationHKDFSalt is the salt for the rdv-kc-v1 confirmation key.
// Pinned forever (PROTOCOL.md §8.5.2), and deliberately different from
// EnvelopeHKDFSalt: HKDF-Extract is HMAC(salt, IKM), so two salts give two
// independent pseudorandom keys from the same long-lived shared secret. The
// confirmation key is never the message key.
const KeyConfirmationHKDFSalt = "rendezvous-connect-confirm-v1"

// keyConfirmationInfoLabel is the first field of the HKDF info. The info is
// LENGTH-PREFIXED with no separator, because session_id is permitted to contain
// "|" and a "rdv-kc-v1|<session_id>" join would be genuinely ambiguous.
const keyConfirmationInfoLabel = "rdv-kc-v1"

// A ConfirmationLeg is which tagged leg a transcript is for. Every label is
// distinct, so a tag made for one leg never verifies for another, before the
// differing binding hash is even considered.
type ConfirmationLeg struct {
	name  string
	label string
	// pairSecret: keyed from the PairSecret (dayward/kc/v2) rather than X25519
	// (rdv-kc-v1). Wire 0.2: leg 3 (ack) and the one-scan claim. Leg 2 is
	// X25519-keyed because no PairSecret exists when the responder sends it.
	pairSecret bool
}

// The legs that carry a tag: two of the connect handshake, and the one-scan
// legs. Connect leg 1 carries none and that is safe: confirmation always
// precedes use, because neither side becomes usable before the tag covering it
// verifies.
var (
	LegAccept         = ConfirmationLeg{"accept", "rdv-kc-accept-v1", false}
	LegAck            = ConfirmationLeg{"ack", "rdv-kc-ack-v1", true}
	LegOneScanDeposit = ConfirmationLeg{"one_scan_deposit", "rdv-kc-osdep-v1", false}
	LegOneScanClaim   = ConfirmationLeg{"one_scan_claim", "rdv-kc-osclaim-v1", true}
	LegCheckCode      = ConfirmationLeg{"check_code", "rdv-checkcode-v1", false}
	LegOneScanDecline = ConfirmationLeg{"one_scan_decline", "rdv-kc-osdecline-v1", false}
	LegOneScanReceipt = ConfirmationLeg{"one_scan_receipt", "rdv-kc-oslockreceipt-v1", false}
)

// LegByName looks a leg up by its machine name ("accept", "one_scan_deposit", …).
func LegByName(name string) (ConfirmationLeg, bool) {
	switch name {
	case LegAccept.name:
		return LegAccept, true
	case LegAck.name:
		return LegAck, true
	case LegOneScanDeposit.name:
		return LegOneScanDeposit, true
	case LegOneScanClaim.name:
		return LegOneScanClaim, true
	case LegCheckCode.name:
		return LegCheckCode, true
	case LegOneScanDecline.name:
		return LegOneScanDecline, true
	case LegOneScanReceipt.name:
		return LegOneScanReceipt, true
	}
	return ConfirmationLeg{}, false
}

// String returns the leg's machine name.
func (l ConfirmationLeg) String() string { return l.name }

// Label returns the transcript label this leg pins.
func (l ConfirmationLeg) Label() string { return l.label }

// UsesPairSecret reports whether the leg's tag is keyed from the PairSecret
// (dayward/kc/v2) rather than X25519 (rdv-kc-v1).
func (l ConfirmationLeg) UsesPairSecret() bool { return l.pairSecret }

// mismatchReason is the refusal of a wrong tag: key_confirmation_mismatch for
// the lock receipt (as one_scan_receipt.json names it), tag_mismatch elsewhere.
func (l ConfirmationLeg) mismatchReason() Reason {
	if l == LegOneScanReceipt {
		return ReasonKeyConfirmationMismatch
	}
	return ReasonTagMismatch
}

func (l ConfirmationLeg) bindingHashReason() Reason {
	if l == LegAck {
		return ReasonInvalidAcceptHash
	}
	return ReasonInvalidRequestHash
}

// PartyIdentity is one side's public identity: the DID it signs under and the
// X25519 key it advertised.
type PartyIdentity struct {
	DID                string
	AgreementPublicKey []byte
}

// Transcript is the rdv-kc-v1 transcript of PROTOCOL.md §8.5.3.
//
// # THE ROLE-SLOT RULE — read this twice
//
// Initiator and Responder are keyed by ROLE, NEVER by sender and receiver.
// Initiator is the party that sent leg 1 and Responder is the party that sent
// leg 2, regardless of which device is building the transcript. Keying by role
// is what makes the two sides' transcripts identical for a given leg, so that
// the MAC can be checked at all.
//
// Furthermore: a device filling its OWN role's slots MUST use its own local
// identity, and a device filling its PEER's role's slots MUST use what it
// PERSISTED for that peer — never a value echoed out of the message currently
// in hand. Sourcing every slot from local state is what makes the oracle attack
// impossible: no honest device can then be induced to emit a tag that places
// someone else's key beside a DID that is not its owner's.
//
// Fill the slots by "who sent this message" instead and direction 2 of the
// attack stays wide open, turning on exactly one field: Responder.DID. YOUR OWN
// TESTS WILL STILL PASS, because in a two-party honest test "sender" and "role"
// coincide for every message. The regression test that catches it computes a
// tag over a peer's DID in place of the device's own role slot and asserts it
// fails. This package cannot write that test for you; it can only refuse to
// offer you an API with a "sender" slot to get wrong.
//
// The four call sites:
//
//	Leg 2, produce  (B): Initiator = the peer identity B PERSISTED from leg 1;
//	                     Responder = B's OWN identity; ECDH peer = persisted leg-1 key.
//	Leg 2, verify   (A): Initiator = A's OWN persisted identity + local private key;
//	                     Responder = the DID and key carried by the accept; ECDH peer = the accept's key.
//	Leg 3, produce  (A): Initiator = A's OWN identity;
//	                     Responder = the DID and key from the accept A just verified.
//	Leg 3, verify   (B): Initiator = the peer identity ON B'S ROW;
//	                     Responder = B's OWN identity; ECDH peer = the peer key ON B'S ROW,
//	                     never anything echoed from the ack.
//
// BindingHash on a verify path must come from the stored row, not from the
// message. They are equal by the time the check runs — the hash gate ran first —
// but the discipline must be explicit, because the day the gates are reordered
// the message-sourced version becomes exploitable.
type Transcript struct {
	Leg ConfirmationLeg
	// SessionID is minted by the initiator and appears in all three legs.
	SessionID string
	// BindingHash is the accept's request_hash on leg 2 and the ack's
	// accept_hash on leg 3. Leg 3 binds accept_hash only, and that suffices:
	// accept_hash digests the leg-2 JWS, whose payload contains request_hash and
	// the leg-2 tag, so it transitively covers the entire prior transcript.
	BindingHash string
	Initiator   PartyIdentity
	Responder   PartyIdentity
}

func (tr Transcript) validate() error {
	if _, ok := LegByName(tr.Leg.String()); !ok {
		return fail(ReasonMalformedPayload, "unknown confirmation leg")
	}
	if err := validateIdentifier(tr.SessionID, "session_id", MaxSessionIDScalars, ReasonInvalidSessionID); err != nil {
		return err
	}
	if !isLowercaseHex(tr.BindingHash, 64) {
		return fail(tr.Leg.bindingHashReason(), "binding hash must be 64 lowercase hex characters")
	}
	for _, p := range []struct {
		role string
		id   PartyIdentity
	}{{"initiator", tr.Initiator}, {"responder", tr.Responder}} {
		if err := ValidateDIDKey(p.id.DID); err != nil {
			return failCause(ReasonInvalidDID, p.role+"_did is not a valid did:key", err)
		}
		if err := ValidateAgreementPublicKey(p.id.AgreementPublicKey); err != nil {
			return err
		}
	}
	return nil
}

// Encode returns the transcript bytes:
//
//	LP32([label, session_id, binding_hash, initiator_did, initiator_key,
//	      responder_did, responder_key])
//
// Length-prefixed, no separator, ever. The encoding therefore BEGINS with a
// length prefix rather than with label bytes, and the byte 0x7c ("|") appears
// nowhere in it.
func (tr Transcript) Encode() ([]byte, error) {
	if err := tr.validate(); err != nil {
		return nil, err
	}
	return lp32(
		[]byte(tr.Leg.label),
		[]byte(tr.SessionID),
		[]byte(tr.BindingHash),
		[]byte(tr.Initiator.DID),
		tr.Initiator.AgreementPublicKey,
		[]byte(tr.Responder.DID),
		tr.Responder.AgreementPublicKey,
	), nil
}

// ConfirmationKeyInfo returns the HKDF info for a session:
//
//	LP32([UTF8("rdv-kc-v1"), UTF8(session_id)])
//
// It begins 00 00 00 09 72 64 76 2d 6b 63 2d 76 31 …
func ConfirmationKeyInfo(sessionID string) []byte {
	return lp32([]byte(keyConfirmationInfoLabel), []byte(sessionID))
}

// ConfirmationKey derives K_conf (PROTOCOL.md §8.5.2):
//
//	Z      = X25519(myAgreementPrivateKey, peerAdvertisedAgreementPublicKey)
//	K_conf = HKDF-SHA256(IKM: Z, salt: "rendezvous-connect-confirm-v1",
//	                     info: LP32(["rdv-kc-v1", session_id]), L: 32)
//
// Binding session_id into info means a confirmation key cannot outlive its
// handshake, which matters precisely because Z itself is long-lived.
//
// This fails closed on a degenerate agreement key: the ECDH may reject a
// low-order input, AND the derived secret may come back all-zero. Those are two
// separate conditions and both map to the same failure — a library that returns
// the contributory zero instead of erroring is exactly what the zero check
// exists for, and a test that only feeds a low-order point passes through the
// library's error and never exercises it.
func ConfirmationKey(myPrivate, peerPublic []byte, sessionID string) ([]byte, error) {
	if err := validateIdentifier(sessionID, "session_id", MaxSessionIDScalars, ReasonInvalidSessionID); err != nil {
		return nil, err
	}
	if err := ValidateAgreementPublicKey(peerPublic); err != nil {
		return nil, err
	}
	shared, err := agree(myPrivate, peerPublic)
	if err != nil {
		return nil, err
	}
	key, err := hkdf.Key(sha256.New, shared, []byte(KeyConfirmationHKDFSalt),
		string(ConfirmationKeyInfo(sessionID)), 32)
	if err != nil {
		return nil, failCause(ReasonDegenerateAgreementKey, "HKDF failed", err)
	}
	return key, nil
}

// Tag computes the 32-byte confirmation tag HMAC-SHA256(K_conf, transcript).
//
// myPrivate and peerPublic are the ECDH pair for THIS device on THIS leg — see
// the call-site table in the Transcript doc comment. They are separate from the
// role slots on purpose: which key you hold has nothing to do with which role
// slot your identity belongs in.
func (tr Transcript) Tag(myPrivate, peerPublic []byte) ([]byte, error) {
	if tr.Leg.pairSecret {
		return nil, fail(ReasonLegRequiresPairSecret, "leg "+tr.Leg.name+" is keyed from the pair secret")
	}
	transcript, err := tr.Encode()
	if err != nil {
		return nil, err
	}
	key, err := ConfirmationKey(myPrivate, peerPublic, tr.SessionID)
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(transcript)
	return mac.Sum(nil), nil
}

// VerifyTag recomputes the tag and compares it in constant time.
func (tr Transcript) VerifyTag(myPrivate, peerPublic, tag []byte) error {
	want, err := tr.Tag(myPrivate, peerPublic)
	if err != nil {
		return err
	}
	if !hmac.Equal(want, tag) {
		return fail(tr.Leg.mismatchReason(), "key confirmation tag does not match the transcript")
	}
	return nil
}

// TagWithPairSecret computes the tag of a PairSecret-keyed leg (leg 3, one-scan
// claim): HMAC-SHA256(K_conf, transcript) with K_conf = HKDF-SHA256(PairSecret,
// "dayward-v2", LP32(["dayward/kc/v2", session_id]), 32). Refused for an
// X25519-keyed leg (leg_requires_agreement_keys): a leg is keyed one way,
// never both.
func (tr Transcript) TagWithPairSecret(ps PairSecret) ([]byte, error) {
	if !tr.Leg.pairSecret {
		return nil, fail(ReasonLegRequiresAgreementKeys, "leg "+tr.Leg.name+" is keyed from X25519 agreement keys")
	}
	transcript, err := tr.Encode()
	if err != nil {
		return nil, err
	}
	key, err := ps.ConfirmationKey(tr.SessionID)
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(transcript)
	return mac.Sum(nil), nil
}

// VerifyTagWithPairSecret recomputes a PairSecret-keyed tag and compares it in
// constant time (tag_mismatch).
func (tr Transcript) VerifyTagWithPairSecret(ps PairSecret, tag []byte) error {
	want, err := tr.TagWithPairSecret(ps)
	if err != nil {
		return err
	}
	if !hmac.Equal(want, tag) {
		return fail(tr.Leg.mismatchReason(), "key confirmation tag does not match the transcript")
	}
	return nil
}
