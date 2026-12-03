package dayward

import "errors"

// Reason is the stable, machine-readable name of a failure. The strings are
// the ones the specification's conformance vectors use, so a port's diagnostics
// and the vectors' expectations line up without a translation table.
type Reason string

// Reasons reported by did:key decoding (PROTOCOL.md §3.3).
const (
	ReasonMissingPrefix          Reason = "missing_prefix"
	ReasonInvalidMultibase       Reason = "invalid_multibase"
	ReasonInvalidBase58          Reason = "invalid_base58"
	ReasonOversizedBase58Payload Reason = "oversized_base58_payload"
	ReasonInvalidMulticodec      Reason = "invalid_multicodec"
	ReasonInvalidKeyLength       Reason = "invalid_key_length"
	ReasonNonCanonicalPublicKey  Reason = "non_canonical_public_key"
	ReasonSmallOrderPublicKey    Reason = "small_order_public_key"
	ReasonInvalidDID             Reason = "invalid_did"
)

// Reasons reported by the JWS layer (PROTOCOL.md §5).
const (
	ReasonWrongPartCount            Reason = "wrong_part_count"
	ReasonUnexpectedPadding         Reason = "unexpected_padding"
	ReasonMalformedBase64           Reason = "malformed_base64"
	ReasonInvalidHeader             Reason = "invalid_header"
	ReasonInvalidSignatureLength    Reason = "invalid_signature_length"
	ReasonSignatureVerificationFail Reason = "signature_verification_failed"
)

// Reasons reported by wire decoding and validation (PROTOCOL.md §6, §7.1, §8.2).
const (
	ReasonUnknownBodyType     Reason = "unknown_body_type"
	ReasonUnknownIntent       Reason = "unknown_intent"
	ReasonInvalidSenderDID    Reason = "invalid_sender_did"
	ReasonInvalidRecipientDID Reason = "invalid_recipient_did"
	ReasonInvalidPairID       Reason = "invalid_pair_id"
	ReasonMalformedPayload    Reason = "malformed_payload"
	ReasonInvalidTimestamp    Reason = "invalid_timestamp"
	ReasonInvalidText         Reason = "invalid_text"
	// ReasonInvalidDisplayName: a display_name (connect legs 1–2, the one-scan
	// invite and deposit) is empty after the trim, carries a control or bidi
	// character, or is over 256 UTF-8 bytes (PROTOCOL.md §8.2, §8.11).
	ReasonInvalidDisplayName Reason = "invalid_display_name"
	ReasonInvalidSlot        Reason = "invalid_slot"
	ReasonInvalidNonce       Reason = "invalid_nonce"
	ReasonInvalidRound       Reason = "invalid_round"
	// ReasonUnsupportedProtocolVersion: header.protocol_version is not "0.2"
	// (MESSAGES.md §9.6).
	ReasonUnsupportedProtocolVersion Reason = "unsupported_protocol_version"
	// ReasonUnpairKindMismatch is UnpairNotice's own (unpair.go): its body's
	// kind disagrees with body_type "unpair_notice" — the two-discriminator
	// rule, MESSAGES.md §9.7. Pinned by name in
	// Spec/vectors/wire_encoding.json's reject_unpair_notice_kind_disagrees_with_body_type
	// and in MESSAGES.md §9.7. Deliberately neither ReasonUnknownBodyType
	// (body_type "unpair_notice" IS known) nor ReasonMalformedPayload (nothing
	// about the payload is malformed).
	ReasonUnpairKindMismatch Reason = "unpair_kind_mismatch"
	// ReasonInvalidReason is UnpairNotice's own reason field, unrecognised.
	// MESSAGES.md §9.7 says an unrecognised reason MUST be rejected; no vector
	// pins the string.
	ReasonInvalidReason Reason = "invalid_reason"

	// The four Ask/Tell refusals (threadmessage.go), MESSAGES.md §9.8. FOUR
	// strings for TWO bodies, not eight: which body was refused is already
	// stated by body_type, so naming it again in the reason would say it
	// twice. All four are pinned by §9.8 and by wire_encoding.json's
	// reject_ask_*/reject_tell_* cases.
	//
	// ReasonThreadTextEmpty: text was empty, or empty once the 26-scalar
	// trim set was stripped from both ends. The set is not strings.TrimSpace's:
	// it is White_Space=Yes PLUS U+200B ZERO WIDTH SPACE, enumerated in
	// MESSAGES.md §9.8 and spelled out once in trimCutset (trimset.go).
	// Deliberately NOT ReasonMalformedPayload — nothing about the document is
	// malformed, the value is simply not a question.
	ReasonThreadTextEmpty Reason = "thread_text_empty"
	// ReasonThreadTextControlCharacter: an ASCII control character (< 0x20 or
	// 0x7F) sat somewhere in the UNTRIMMED text. This must never collapse
	// into ReasonThreadTextEmpty — see validateThreadText for the order the
	// checks run in and why it is the reverse of validateIdentifier's.
	ReasonThreadTextControlCharacter Reason = "thread_text_control_character"
	// ReasonThreadTextTooLong: text was over its body's Unicode-scalar cap —
	// 2000 for ask, 4000 for tell. One string for both caps.
	ReasonThreadTextTooLong Reason = "thread_text_too_long"
	// ReasonThreadExpiresAtOutOfRange: Ask.ExpiresAt was present and fell
	// outside the protocol's fixed plausibility window. A PLAUSIBILITY
	// refusal, never a freshness one: an expires_at already in the past is
	// perfectly valid and simply means the ask is expired.
	ReasonThreadExpiresAtOutOfRange Reason = "thread_expires_at_out_of_range"
)

// Reasons reported by the envelope (PROTOCOL.md §7).
const (
	ReasonPairIDMismatch    Reason = "pair_id_mismatch"
	ReasonRecipientMismatch Reason = "recipient_mismatch"
	ReasonSenderMismatch    Reason = "sender_mismatch"
	ReasonAEADAuthFailed    Reason = "aead_authentication_failed"
)

// Reasons reported by key confirmation (PROTOCOL.md §8.5).
const (
	ReasonTagMismatch              Reason = "tag_mismatch"
	ReasonNonCanonicalAgreementKey Reason = "non_canonical_agreement_key"
	ReasonMalformedAgreementKey    Reason = "malformed_agreement_key"
	ReasonDegenerateAgreementKey   Reason = "degenerate_agreement_key"
	ReasonInvalidSessionID         Reason = "invalid_session_id"
	ReasonInvalidRequestHash       Reason = "invalid_request_hash"
	ReasonInvalidAcceptHash        Reason = "invalid_accept_hash"
)

// Reasons reported by link parsing (TRANSPORT.md §14).
const (
	ReasonWrongScheme            Reason = "wrong_scheme"
	ReasonWrongHost              Reason = "wrong_host"
	ReasonUnsupportedPath        Reason = "unsupported_path"
	ReasonMissingContextID       Reason = "missing_context_id"
	ReasonInvalidContextID       Reason = "invalid_context_id"
	ReasonMissingFragment        Reason = "missing_fragment"
	ReasonInvalidFragmentPayload Reason = "invalid_fragment_payload"
	ReasonInvalidLink            Reason = "invalid_link"
	ReasonPayloadTooLarge        Reason = "payload_too_large"
	// ReasonSessionMismatch is PROTOCOL.md §8.4's transcript-binding refusal: the
	// SIGNED session_id inside a verified connect payload disagrees with the
	// UNSIGNED path segment it arrived under.
	ReasonSessionMismatch   Reason = "session_mismatch"
	ReasonContextIDMismatch Reason = "context_id_mismatch"
	// ReasonProofOfPossessionFailed is every JWS failure of a connect LINK leg
	// (TRANSPORT.md §14.3 step 11): the pinned header, the signature and the
	// signer binding. The JWS layer below keeps its own names; carriers pass
	// them through (PROTOCOL.md §8.10.3).
	ReasonProofOfPossessionFailed Reason = "proof_of_possession_failed"
	// ReasonExpired and ReasonSentInFuture are the two freshness refusals of
	// connect legs 1–2 (PROTOCOL.md §8.7, §8.11); a one-scan invite past its
	// deadline is ReasonExpired too.
	ReasonExpired      Reason = "expired"
	ReasonSentInFuture Reason = "sent_in_future"
)

// Reasons of wire 0.2's hybrid post-quantum layer (PROTOCOL.md §3.6, §5,
// §8.9, §8.10; TRANSPORT.md §13.10–§13.12).
const (
	// ReasonLegacyProtocol: one of the five exact Dayward 0.6 JWS headers, or a
	// 0.6 one-scan QR. A refusal, never a fallback; distinct so an app can say
	// "the other phone must update".
	ReasonLegacyProtocol                 Reason = "legacy_protocol"
	ReasonInvalidPQSigningKey            Reason = "invalid_pq_signing_key"
	ReasonInvalidKEMPublicKey            Reason = "invalid_kem_public_key"
	ReasonInvalidKEMCiphertext           Reason = "invalid_kem_ciphertext"
	ReasonInvalidPQSigningKeyCommitment  Reason = "invalid_pq_signing_key_commitment"
	ReasonPQSigningKeyCommitmentMismatch Reason = "pq_signing_key_commitment_mismatch"
	ReasonPinnedPQSigningKeyMismatch     Reason = "pinned_pq_signing_key_mismatch"
	ReasonDecapsulationFailed            Reason = "decapsulation_failed"
	ReasonDegeneratePairSecret           Reason = "degenerate_pair_secret"
	ReasonInvalidPairSecretLength        Reason = "invalid_pair_secret_length"
	ReasonLegRequiresPairSecret          Reason = "leg_requires_pair_secret"
	ReasonLegRequiresAgreementKeys       Reason = "leg_requires_agreement_keys"
	ReasonInvalidPQCarrierCapability     Reason = "invalid_pq_carrier_capability"
	ReasonInvalidPQCarrierHash           Reason = "invalid_pq_carrier_hash"
	ReasonCarrierMissing                 Reason = "carrier_missing"
	ReasonCarrierTooLarge                Reason = "carrier_too_large"
	ReasonCarrierHashMismatch            Reason = "carrier_hash_mismatch"
	ReasonCarrierSignerMismatch          Reason = "carrier_signer_mismatch"
	ReasonCarrierBindingMismatch         Reason = "carrier_binding_mismatch"
	ReasonPeerMismatch                   Reason = "peer_mismatch"
	ReasonRequestHashMismatch            Reason = "request_hash_mismatch"
	ReasonAcceptHashMismatch             Reason = "accept_hash_mismatch"
	ReasonLinkTooLong                    Reason = "link_too_long"
	// ReasonNotOwnMessage: a connect-flow call was handed a "sent" leg that
	// this identity did not sign.
	ReasonNotOwnMessage Reason = "not_own_message"
	// ReasonKeyConfirmationMismatch is the tag refusal of the .oneScanReceipt
	// leg; every other leg reports tag_mismatch (PROTOCOL.md §8.11).
	ReasonKeyConfirmationMismatch Reason = "key_confirmation_mismatch"
	// The one-scan cross-checks of TRANSPORT.md §13.10.3. A wrapper's unsigned
	// sender_agreement_public_key that is not the QR's, the pinned or the
	// deposit's key is ReasonSenderAgreementKeyMismatch; a deposit whose
	// responder_did is not the envelope's signer is ReasonResponderDIDMismatch;
	// a deposit whose qr_payload_hash is not the shown QR's, or a receipt,
	// confirm or decline whose deposit hash is not the held one, is
	// ReasonQRPayloadHashMismatch / ReasonDepositHashMismatch.
	ReasonSenderAgreementKeyMismatch Reason = "sender_agreement_key_mismatch"
	ReasonResponderDIDMismatch       Reason = "responder_did_mismatch"
	ReasonQRPayloadHashMismatch      Reason = "qr_payload_hash_mismatch"
	ReasonDepositHashMismatch        Reason = "deposit_hash_mismatch"
)

// Error is the error type every failure in this package carries. Detail is for
// humans and is never part of the comparison; use errors.Is against a sentinel,
// or ReasonOf, to branch on a failure.
//
// Detail never contains a pairId, a private key, or a full relay URL —
// PROTOCOL.md §4.3 forbids putting a bearer capability in an error payload.
type Error struct {
	Reason Reason
	Detail string
	Cause  error
}

func (e *Error) Error() string {
	s := string(e.Reason)
	if e.Detail != "" {
		s += ": " + e.Detail
	}
	if e.Cause != nil {
		s += ": " + e.Cause.Error()
	}
	return s
}

// Unwrap exposes an underlying cause, if any, to errors.Is and errors.As.
func (e *Error) Unwrap() error { return e.Cause }

// Is reports whether target is one of this package's bare sentinels with the
// same Reason. It deliberately ignores Detail and Cause so that
// errors.Is(err, ErrInvalidHeader) holds for every invalid-header failure.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && t.Reason == e.Reason && t.Detail == "" && t.Cause == nil
}

// ReasonOf returns the Reason of the first *Error in err's chain, or the empty
// string when err did not come from this package.
func ReasonOf(err error) Reason {
	var e *Error
	if errors.As(err, &e) {
		return e.Reason
	}
	return ""
}

func fail(r Reason, detail string) error { return &Error{Reason: r, Detail: detail} }

func failCause(r Reason, detail string, cause error) error {
	return &Error{Reason: r, Detail: detail, Cause: cause}
}

// Sentinels. Every one of these is a bare *Error; compare with errors.Is.
var (
	ErrMissingPrefix          = &Error{Reason: ReasonMissingPrefix}
	ErrInvalidMultibase       = &Error{Reason: ReasonInvalidMultibase}
	ErrInvalidBase58          = &Error{Reason: ReasonInvalidBase58}
	ErrOversizedBase58Payload = &Error{Reason: ReasonOversizedBase58Payload}
	ErrInvalidMulticodec      = &Error{Reason: ReasonInvalidMulticodec}
	ErrInvalidKeyLength       = &Error{Reason: ReasonInvalidKeyLength}
	ErrNonCanonicalKey        = &Error{Reason: ReasonNonCanonicalPublicKey}
	ErrSmallOrderKey          = &Error{Reason: ReasonSmallOrderPublicKey}
	ErrInvalidDID             = &Error{Reason: ReasonInvalidDID}

	ErrWrongPartCount         = &Error{Reason: ReasonWrongPartCount}
	ErrUnexpectedPadding      = &Error{Reason: ReasonUnexpectedPadding}
	ErrMalformedBase64        = &Error{Reason: ReasonMalformedBase64}
	ErrInvalidHeader          = &Error{Reason: ReasonInvalidHeader}
	ErrInvalidSignatureLength = &Error{Reason: ReasonInvalidSignatureLength}
	ErrSignatureVerification  = &Error{Reason: ReasonSignatureVerificationFail}

	ErrUnknownBodyType    = &Error{Reason: ReasonUnknownBodyType}
	ErrUnknownIntent      = &Error{Reason: ReasonUnknownIntent}
	ErrInvalidSenderDID   = &Error{Reason: ReasonInvalidSenderDID}
	ErrInvalidRecipient   = &Error{Reason: ReasonInvalidRecipientDID}
	ErrInvalidPairID      = &Error{Reason: ReasonInvalidPairID}
	ErrMalformedPayload   = &Error{Reason: ReasonMalformedPayload}
	ErrInvalidTimestamp   = &Error{Reason: ReasonInvalidTimestamp}
	ErrInvalidText        = &Error{Reason: ReasonInvalidText}
	ErrInvalidDisplayName = &Error{Reason: ReasonInvalidDisplayName}
	ErrInvalidSlot        = &Error{Reason: ReasonInvalidSlot}
	ErrInvalidNonce       = &Error{Reason: ReasonInvalidNonce}
	ErrInvalidRound       = &Error{Reason: ReasonInvalidRound}
	ErrUnpairKindMismatch = &Error{Reason: ReasonUnpairKindMismatch}
	ErrInvalidReason      = &Error{Reason: ReasonInvalidReason}

	ErrUnsupportedProtocolVersion = &Error{Reason: ReasonUnsupportedProtocolVersion}

	ErrThreadTextEmpty            = &Error{Reason: ReasonThreadTextEmpty}
	ErrThreadTextControlCharacter = &Error{Reason: ReasonThreadTextControlCharacter}
	ErrThreadTextTooLong          = &Error{Reason: ReasonThreadTextTooLong}
	ErrThreadExpiresAtOutOfRange  = &Error{Reason: ReasonThreadExpiresAtOutOfRange}

	ErrPairIDMismatch    = &Error{Reason: ReasonPairIDMismatch}
	ErrRecipientMismatch = &Error{Reason: ReasonRecipientMismatch}
	ErrSenderMismatch    = &Error{Reason: ReasonSenderMismatch}
	ErrAEADAuthFailed    = &Error{Reason: ReasonAEADAuthFailed}

	ErrTagMismatch              = &Error{Reason: ReasonTagMismatch}
	ErrNonCanonicalAgreementKey = &Error{Reason: ReasonNonCanonicalAgreementKey}
	ErrMalformedAgreementKey    = &Error{Reason: ReasonMalformedAgreementKey}
	ErrDegenerateAgreementKey   = &Error{Reason: ReasonDegenerateAgreementKey}
	ErrInvalidSessionID         = &Error{Reason: ReasonInvalidSessionID}
	ErrInvalidRequestHash       = &Error{Reason: ReasonInvalidRequestHash}
	ErrInvalidAcceptHash        = &Error{Reason: ReasonInvalidAcceptHash}

	ErrWrongScheme            = &Error{Reason: ReasonWrongScheme}
	ErrWrongHost              = &Error{Reason: ReasonWrongHost}
	ErrUnsupportedPath        = &Error{Reason: ReasonUnsupportedPath}
	ErrMissingContextID       = &Error{Reason: ReasonMissingContextID}
	ErrInvalidContextID       = &Error{Reason: ReasonInvalidContextID}
	ErrMissingFragment        = &Error{Reason: ReasonMissingFragment}
	ErrInvalidFragmentPayload = &Error{Reason: ReasonInvalidFragmentPayload}
	ErrInvalidLink            = &Error{Reason: ReasonInvalidLink}
	ErrPayloadTooLarge        = &Error{Reason: ReasonPayloadTooLarge}
	ErrSessionMismatch        = &Error{Reason: ReasonSessionMismatch}
	ErrContextIDMismatch      = &Error{Reason: ReasonContextIDMismatch}
	ErrProofOfPossession      = &Error{Reason: ReasonProofOfPossessionFailed}
	ErrExpired                = &Error{Reason: ReasonExpired}
	ErrSentInFuture           = &Error{Reason: ReasonSentInFuture}

	ErrLegacyProtocol                 = &Error{Reason: ReasonLegacyProtocol}
	ErrPQSigningKeyCommitmentMismatch = &Error{Reason: ReasonPQSigningKeyCommitmentMismatch}
	ErrPinnedPQSigningKeyMismatch     = &Error{Reason: ReasonPinnedPQSigningKeyMismatch}
	ErrDecapsulationFailed            = &Error{Reason: ReasonDecapsulationFailed}
	ErrCarrierMissing                 = &Error{Reason: ReasonCarrierMissing}
	ErrCarrierTooLarge                = &Error{Reason: ReasonCarrierTooLarge}
	ErrCarrierHashMismatch            = &Error{Reason: ReasonCarrierHashMismatch}
	ErrCarrierSignerMismatch          = &Error{Reason: ReasonCarrierSignerMismatch}
	ErrCarrierBindingMismatch         = &Error{Reason: ReasonCarrierBindingMismatch}
	ErrLinkTooLong                    = &Error{Reason: ReasonLinkTooLong}
	ErrKeyConfirmationMismatch        = &Error{Reason: ReasonKeyConfirmationMismatch}
	ErrSenderAgreementKeyMismatch     = &Error{Reason: ReasonSenderAgreementKeyMismatch}
	ErrResponderDIDMismatch           = &Error{Reason: ReasonResponderDIDMismatch}
	ErrQRPayloadHashMismatch          = &Error{Reason: ReasonQRPayloadHashMismatch}
	ErrDepositHashMismatch            = &Error{Reason: ReasonDepositHashMismatch}
	ErrDegeneratePairSecret           = &Error{Reason: ReasonDegeneratePairSecret}
	ErrPeerMismatch                   = &Error{Reason: ReasonPeerMismatch}
)
