package dayward

// UnpairNoticeKind is the fixed, self-declaring discriminator every
// UnpairNotice carries on the wire. Checked AT DECODE — not deferred to a
// later verification step — so a body that declares body_type
// "unpair_notice" but a different kind is refused before anything else about
// it is trusted. The router (DecodeProtocolMessage/decodeBody) only knows
// body_type, so a kind mismatch has to be caught here or nowhere.
const UnpairNoticeKind = "rdv-unpair-v1"

// UnpairReason is the closed reason vocabulary for why a pair was unpaired,
// as the ORIGINATING device reports it to its peer. Exactly one value today —
// start small, widen later. An unrecognised wire string is a decode failure,
// never mapped onto UnpairReasonUserUnpaired.
type UnpairReason string

// UnpairReasonUserUnpaired: a human, on the sending device, took the
// explicit "unpair" action. The only reason this version of the protocol can
// express.
const UnpairReasonUserUnpaired UnpairReason = "user_unpaired"

func (r UnpairReason) valid() bool { return r == UnpairReasonUserUnpaired }

// UnpairNotice is the signal one device sends its peer when a human unpairs
// locally: "my copy of this relationship is gone; yours should stop treating
// it as live." It rides the pair mailbox inside the existing SealedEnvelope
// (envelope.go), so it inherits the signature, the duplicate-key refusal and
// the size cap — this type adds none of that itself.
type UnpairNotice struct {
	// PairID is the pair this notice is about. Structural only: required and
	// must decode as a JSON string, nothing more. It is NOT re-validated for
	// shape here (no non-empty/no-control-character check the way the
	// envelope's own pair_id gets via validatePairIDField) — matching
	// MessageHeader's context_id/message_id, which MESSAGES.md §9.2 validates
	// no further than "decodes as a JSON string". A caller deciding whether
	// this IS the pair it expected compares PairID against its own
	// independently-known context, the same posture SealedEnvelope.Open's
	// pairId parameter already takes for ReasonPairIDMismatch.
	PairID string
	SentAt Time
	Reason UnpairReason
}

// BodyType implements Body.
func (n *UnpairNotice) BodyType() BodyType { return BodyTypeUnpairNotice }

// Validate checks the fields decode alone cannot settle.
func (n *UnpairNotice) Validate() error {
	if !n.Reason.valid() {
		return fail(ReasonInvalidReason, "reason is not in the closed set")
	}
	return nil
}

func (n *UnpairNotice) canonical() (obj, error) {
	if err := n.Validate(); err != nil {
		return nil, err
	}
	return obj{
		"kind":    UnpairNoticeKind,
		"pair_id": n.PairID,
		"reason":  string(n.Reason),
		"sent_at": n.SentAt,
	}, nil
}

// CanonicalJSON implements CanonicalMarshaler.
func (n *UnpairNotice) CanonicalJSON() ([]byte, error) {
	o, err := n.canonical()
	if err != nil {
		return nil, err
	}
	return canonicalBytes(o)
}

type rawUnpairNotice struct {
	Kind   *string `json:"kind"`
	PairID *string `json:"pair_id"`
	SentAt *Time   `json:"sent_at"`
	Reason *string `json:"reason"`
}

func (r rawUnpairNotice) decode() (*UnpairNotice, error) {
	if r.Kind == nil || r.PairID == nil || r.SentAt == nil || r.Reason == nil {
		return nil, fail(ReasonMalformedPayload, "unpair notice is missing a required member")
	}
	// Settled here, not in Validate — see UnpairNoticeKind's own doc. A body
	// that is not an UnpairNotice must not become one just because
	// decodeBody routed it here on the strength of body_type alone.
	if *r.Kind != UnpairNoticeKind {
		return nil, fail(ReasonUnpairKindMismatch, "kind does not match "+UnpairNoticeKind)
	}
	n := &UnpairNotice{
		PairID: *r.PairID,
		SentAt: *r.SentAt,
		Reason: UnpairReason(*r.Reason),
	}
	return n, n.Validate()
}

// DecodeUnpairNotice parses an unpair notice from its canonical wire bytes.
func DecodeUnpairNotice(data []byte) (*UnpairNotice, error) {
	var raw rawUnpairNotice
	if err := UnmarshalStrictJSON(data, &raw); err != nil {
		return nil, failCause(ReasonMalformedPayload, "unpair notice is not valid JSON", err)
	}
	return raw.decode()
}
