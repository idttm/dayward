package dayward

import (
	"encoding/json"
	"strings"

	"github.com/idttm/dayward/ports/go/internal/exactint"
)

// ProtocolVersion is the only version this build speaks. There is no
// negotiation: SECURITY.md §17 is explicit that a mismatch is a hard stop.
const ProtocolVersion = "0.1"

// Intent identifies what a negotiation is for.
type Intent string

// The entire intent registry as implemented (MESSAGES.md §9.4). meet.group.v1
// and task.handoff.v1 are reserved names only — no implementation may emit or
// accept them today.
const IntentMeetInviteV1 Intent = "meet.invite.v1"

// IntentUnpairV1 is the intent an UnpairNotice message travels under
// (MESSAGES.md §9.4, §9.7). pair.unpair.v1 is its own registry
// entry, not meet.invite.v1, because the notice answers nothing, is not a
// step of any negotiation, and can arrive for a pair that never negotiated
// anything — routing it under the meeting intent would hand a
// trust-revocation message to the meeting negotiator.
const IntentUnpairV1 Intent = "pair.unpair.v1"

// IntentThreadMessageV1 is the intent BOTH free-form thread bodies travel
// under (MESSAGES.md §9.4, §9.8): an Ask and a Tell share it. ONE intent, TWO
// body types — and that is not a shortcut. meet.invite.v1 has always carried
// four bodies; an intent names a conversation, not a payload shape. Ask and
// tell are two halves of ONE exchange (a tell names the ask it answers in
// header.causation_id and shares its context_id), so splitting them across two
// intents would route one conversation to two places at the intent layer while
// body_type still discriminated the payloads.
//
// The consequence for this decoder, spelled out because it is the trap: intent
// and body_type are INDEPENDENT fields and neither may be inferred from the
// other. A port that keys its body decoder off intent alone cannot decode
// thread.message.v1 at all.
const IntentThreadMessageV1 Intent = "thread.message.v1"

func (i Intent) valid() bool {
	return i == IntentMeetInviteV1 || i == IntentUnpairV1 || i == IntentThreadMessageV1
}

// BodyType is the closed discriminator for a message body (MESSAGES.md §9.3).
// Note the asymmetry: there is no connect_ack body type and no body type for a
// mandate, a consent grant or a revocation. Adding one is a version event.
type BodyType string

const (
	BodyTypeProposal       BodyType = "proposal"
	BodyTypeCounter        BodyType = "counter"
	BodyTypeFinalize       BodyType = "finalize"
	BodyTypeOutcome        BodyType = "outcome"
	BodyTypeConnectRequest BodyType = "connect_request"
	BodyTypeConnectAccept  BodyType = "connect_accept"
	// BodyTypeUnpairNotice carries an UnpairNotice (unpair.go): one device
	// telling its peer that a human unpaired locally. It rides the pair
	// mailbox inside the existing SealedEnvelope, so it inherits the
	// signature, the duplicate-key refusal and the size cap — nothing here
	// re-implements any of that.
	BodyTypeUnpairNotice BodyType = "unpair_notice"
	// BodyTypeAsk and BodyTypeTell carry the two free-form thread bodies
	// (threadmessage.go, MESSAGES.md §9.8): a QUESTION and its ANSWER (or an
	// unsolicited offer of information). Both ride the single intent
	// IntentThreadMessageV1 — see that constant for why one intent carries two
	// bodies — and NEITHER body declares what it is: no kind, no ask_id, no
	// thread_id. Routing is on body_type alone, the deliberate opposite of
	// BodyTypeUnpairNotice directly above, whose self-declared kind cost a
	// decode-time refusal to make safe. The thread is header.context_id, the
	// message is header.message_id, and what a tell answers is
	// header.causation_id.
	BodyTypeAsk  BodyType = "ask"
	BodyTypeTell BodyType = "tell"
)

// Body is a message body. The set of implementations is closed.
type Body interface {
	// BodyType returns the discriminator that names this body's shape.
	BodyType() BodyType
	canonical() (obj, error)
}

// TimeSlot is a candidate meeting window.
type TimeSlot struct {
	Start Time
	End   Time
}

func (s TimeSlot) validate() error {
	// End must be strictly after Start AFTER flooring, so a sub-second slot
	// (positive duration before flooring, zero after) is rejected.
	if !s.End.Time().After(s.Start.Time()) {
		return fail(ReasonInvalidSlot, "slot end must be strictly after start once floored to whole seconds")
	}
	return nil
}

func (s TimeSlot) canonical() obj { return obj{"end": s.End, "start": s.Start} }

// CanonicalJSON implements CanonicalMarshaler.
func (s TimeSlot) CanonicalJSON() ([]byte, error) { return canonicalBytes(s.canonical()) }

type rawTimeSlot struct {
	Start *Time `json:"start"`
	End   *Time `json:"end"`
}

func (r rawTimeSlot) decode() (TimeSlot, error) {
	if r.Start == nil || r.End == nil {
		return TimeSlot{}, fail(ReasonMalformedPayload, "slot needs both start and end")
	}
	s := TimeSlot{Start: *r.Start, End: *r.End}
	return s, s.validate()
}

// Proposal opens a negotiation. CounterProposal amends one.
type Proposal struct {
	ProposalID string
	Slots      []TimeSlot
	Title      string
	Location   *string // omitted when absent, never null
	// Note is agent-visible metadata, NOT human prose. MESSAGES.md §10.2:
	// it MUST NOT be rendered to a human as something the counterpart's human
	// wrote, because it did not come from them.
	Note *string
	// Round is 1 or 2 and is present only on a counter.
	Round *int
}

// BodyType returns proposal or counter depending on whether Round is set.
func (p *Proposal) BodyType() BodyType {
	if p.Round != nil {
		return BodyTypeCounter
	}
	return BodyTypeProposal
}

func (p *Proposal) validate() error {
	// MESSAGES.md §10.2 says non-empty, with no trim at all.
	if p.ProposalID == "" {
		return fail(ReasonMalformedPayload, "proposal_id is empty")
	}
	if len(p.Slots) < 1 || len(p.Slots) > 5 {
		return fail(ReasonInvalidSlot, "a proposal carries 1 to 5 slots")
	}
	seen := make(map[[2]int64]struct{}, len(p.Slots))
	for _, s := range p.Slots {
		if err := s.validate(); err != nil {
			return err
		}
		k := [2]int64{s.Start.Unix(), s.End.Unix()}
		if _, dup := seen[k]; dup {
			return fail(ReasonInvalidSlot, "duplicate slot after canonicalization")
		}
		seen[k] = struct{}{}
	}
	if err := validateDisplayText(p.Title, "title", MaxTitleScalars); err != nil {
		return err
	}
	if err := validateOptionalText(p.Location, "location", MaxLocationScalars); err != nil {
		return err
	}
	if err := validateOptionalText(p.Note, "note", MaxNoteScalars); err != nil {
		return err
	}
	if p.Round != nil && *p.Round != 1 && *p.Round != 2 {
		return fail(ReasonInvalidRound, "counter round must be 1 or 2")
	}
	return nil
}

func (p *Proposal) canonical() (obj, error) {
	slots := make(arr, len(p.Slots))
	for i, s := range p.Slots {
		slots[i] = s.canonical()
	}
	o := obj{"proposal_id": p.ProposalID, "slots": slots, "title": p.Title}
	if p.Location != nil {
		o["location"] = *p.Location
	}
	if p.Note != nil {
		o["note"] = *p.Note
	}
	if p.Round != nil {
		o["round"] = *p.Round
	}
	return o, nil
}

// CanonicalJSON implements CanonicalMarshaler.
func (p *Proposal) CanonicalJSON() ([]byte, error) {
	o, err := p.canonical()
	if err != nil {
		return nil, err
	}
	return canonicalBytes(o)
}

// FinalizeBody names the revision being finalized and the window chosen.
type FinalizeBody struct {
	ProposalID string
	Slot       TimeSlot
	// Nonce is exactly 32 hex characters (16 bytes). It decodes
	// case-insensitively, is lowercase once decoded, and MUST encode lowercase.
	// "Single use" is a property the handler enforces; nothing about the byte
	// value can be checked.
	Nonce string
}

// BodyType implements Body.
func (f *FinalizeBody) BodyType() BodyType { return BodyTypeFinalize }

func (f *FinalizeBody) validate() error {
	if f.ProposalID == "" {
		return fail(ReasonMalformedPayload, "proposal_id is empty")
	}
	if !isASCIIHex(f.Nonce, 32) {
		return fail(ReasonInvalidNonce, "nonce must be 32 strict-ASCII hex characters")
	}
	return f.Slot.validate()
}

func (f *FinalizeBody) canonical() (obj, error) {
	return obj{
		"proposal_id": f.ProposalID,
		"slot":        f.Slot.canonical(),
		"nonce":       strings.ToLower(f.Nonce),
	}, nil
}

// CanonicalJSON implements CanonicalMarshaler.
func (f *FinalizeBody) CanonicalJSON() ([]byte, error) {
	o, err := f.canonical()
	if err != nil {
		return nil, err
	}
	return canonicalBytes(o)
}

// OutcomeKind is the NegotiationOutcome discriminator.
type OutcomeKind string

const (
	OutcomeFinalized OutcomeKind = "finalized"
	OutcomeDeclined  OutcomeKind = "declined"
	// OutcomeExpired is distinct from declined and MUST NOT be collapsed into
	// it: an expired negotiation never got a human decision at all, and telling
	// the other person they were declined would be a lie.
	OutcomeExpired   OutcomeKind = "expired"
	OutcomeCancelled OutcomeKind = "cancelled"
)

// NegotiationOutcome terminates a negotiation. declined carries no reason,
// ever — a reason would necessarily be agent-invented.
type NegotiationOutcome struct {
	Outcome OutcomeKind
	Slot    *TimeSlot // finalized only
	Nonce   *string   // finalized only
}

// BodyType implements Body.
func (o *NegotiationOutcome) BodyType() BodyType { return BodyTypeOutcome }

func (o *NegotiationOutcome) validate() error {
	switch o.Outcome {
	case OutcomeFinalized:
		if o.Slot == nil || o.Nonce == nil {
			return fail(ReasonMalformedPayload, "a finalized outcome carries slot and nonce")
		}
		if !isASCIIHex(*o.Nonce, 32) {
			return fail(ReasonInvalidNonce, "nonce must be 32 strict-ASCII hex characters")
		}
		return o.Slot.validate()
	case OutcomeDeclined, OutcomeExpired, OutcomeCancelled:
		return nil
	default:
		return fail(ReasonMalformedPayload, "unknown outcome discriminator")
	}
}

func (o *NegotiationOutcome) canonical() (obj, error) {
	out := obj{"outcome": string(o.Outcome)}
	if o.Slot != nil {
		out["slot"] = o.Slot.canonical()
	}
	if o.Nonce != nil {
		out["nonce"] = strings.ToLower(*o.Nonce)
	}
	return out, nil
}

// CanonicalJSON implements CanonicalMarshaler.
func (o *NegotiationOutcome) CanonicalJSON() ([]byte, error) {
	c, err := o.canonical()
	if err != nil {
		return nil, err
	}
	return canonicalBytes(c)
}

// MessageHeader frames every protocol message (MESSAGES.md §9.2).
type MessageHeader struct {
	ProtocolVersion string
	ContextID       string
	MessageID       string
	// CausationID is the message_id this message answers. Omitted entirely when
	// absent — never encoded as null.
	CausationID *string
	SentAt      Time
}

func (h *MessageHeader) canonical() obj {
	o := obj{
		"context_id":       h.ContextID,
		"message_id":       h.MessageID,
		"protocol_version": h.ProtocolVersion,
		"sent_at":          h.SentAt,
	}
	if h.CausationID != nil {
		o["causation_id"] = *h.CausationID
	}
	return o
}

// CanonicalJSON implements CanonicalMarshaler.
func (h *MessageHeader) CanonicalJSON() ([]byte, error) { return canonicalBytes(h.canonical()) }

type rawMessageHeader struct {
	ProtocolVersion *string `json:"protocol_version"`
	ContextID       *string `json:"context_id"`
	MessageID       *string `json:"message_id"`
	CausationID     *string `json:"causation_id"`
	SentAt          *Time   `json:"sent_at"`
}

// DecodeMessageHeader parses a header from its wire bytes. Unknown members are
// accepted and dropped; an explicit null causation_id collapses to omission.
// It does not check protocol_version; DecodeProtocolMessage does.
func DecodeMessageHeader(data []byte) (*MessageHeader, error) {
	var raw rawMessageHeader
	if err := UnmarshalStrictJSON(data, &raw); err != nil {
		return nil, failCause(ReasonMalformedPayload, "header is not valid JSON", err)
	}
	return raw.decode()
}

func (r rawMessageHeader) decode() (*MessageHeader, error) {
	if r.ProtocolVersion == nil || r.ContextID == nil || r.MessageID == nil || r.SentAt == nil {
		return nil, fail(ReasonMalformedPayload, "header is missing a required member")
	}
	// context_id, message_id and causation_id carry no length cap and no
	// charset rule, not even non-emptiness (MESSAGES.md §9.2). The relay body
	// cap and the link payload cap bound them.
	return &MessageHeader{
		ProtocolVersion: *r.ProtocolVersion,
		ContextID:       *r.ContextID,
		MessageID:       *r.MessageID,
		CausationID:     r.CausationID,
		SentAt:          *r.SentAt,
	}, nil
}

// ProtocolMessage is the plaintext inside a SealedEnvelope, and is also the
// entire payload of an /i/ link.
type ProtocolMessage struct {
	Header MessageHeader
	Intent Intent
	Body   Body
}

// CanonicalJSON implements CanonicalMarshaler. Canonical key order is body,
// body_type, header, intent — body_type is a SIBLING of body, not a member of
// it.
func (m *ProtocolMessage) CanonicalJSON() ([]byte, error) {
	body, err := m.Body.canonical()
	if err != nil {
		return nil, err
	}
	return canonicalBytes(obj{
		"body":      body,
		"body_type": string(m.Body.BodyType()),
		"header":    m.Header.canonical(),
		"intent":    string(m.Intent),
	})
}

type rawProtocolMessage struct {
	Header   *rawMessageHeader `json:"header"`
	Intent   *string           `json:"intent"`
	BodyType *string           `json:"body_type"`
	Body     json.RawMessage   `json:"body"`
}

// DecodeProtocolMessage parses a protocol message from its wire bytes.
//
// The header is read first, and protocol_version is checked before intent and
// body_type (MESSAGES.md §9.6): a message of another version may carry values
// of either that this build does not know, and its version is the reason to
// refuse it.
//
// body_type is read BEFORE body: an unrecognised discriminator is refused
// without the body ever reaching a decoder, so a hostile body cannot be
// materialised on the strength of a discriminator this build does not know.
func DecodeProtocolMessage(data []byte) (*ProtocolMessage, error) {
	var raw rawProtocolMessage
	if err := UnmarshalStrictJSON(data, &raw); err != nil {
		return nil, failCause(ReasonMalformedPayload, "message is not valid JSON", err)
	}
	if raw.Header == nil {
		return nil, fail(ReasonMalformedPayload, "message is missing a required member")
	}
	header, err := raw.Header.decode()
	if err != nil {
		return nil, err
	}
	if header.ProtocolVersion != ProtocolVersion {
		return nil, fail(ReasonUnsupportedProtocolVersion, "protocol_version is not "+ProtocolVersion)
	}
	// body_type's own presence and validity are checked before intent or body
	// are asked whether they are present (MESSAGES.md §9.3). A newer message
	// type is free to reshape or drop fields this build has never heard of, so
	// "unknown body_type" must win over "body is missing".
	if raw.BodyType == nil {
		return nil, fail(ReasonMalformedPayload, "message is missing a required member")
	}
	bt := BodyType(*raw.BodyType)
	switch bt {
	case BodyTypeProposal, BodyTypeCounter, BodyTypeFinalize, BodyTypeOutcome,
		BodyTypeConnectRequest, BodyTypeConnectAccept, BodyTypeUnpairNotice,
		BodyTypeAsk, BodyTypeTell:
	default:
		return nil, fail(ReasonUnknownBodyType, "body_type is not in the closed set")
	}
	if raw.Intent == nil || raw.Body == nil {
		return nil, fail(ReasonMalformedPayload, "message is missing a required member")
	}
	intent := Intent(*raw.Intent)
	if !intent.valid() {
		return nil, fail(ReasonUnknownIntent, "intent is not in the registry")
	}
	body, err := decodeBody(bt, raw.Body)
	if err != nil {
		return nil, err
	}
	return &ProtocolMessage{Header: *header, Intent: intent, Body: body}, nil
}

// decodeCanonicalRound parses raw — the exact bytes of the JSON value that
// sat at the "round" key, captured via json.RawMessage before any
// type-specific unmarshaling — per PROTOCOL.md §6.1 rule 10.
//
// raw is guaranteed syntactically valid JSON (json.RawMessage only ever
// captures a value the tokenizer already accepted), so a token using JSON
// number syntax RFC 8259 itself forbids — a leading '+', a leading zero on a
// multi-digit value, "Infinity"/"NaN", hex — can never reach here: it fails
// the ENCLOSING json.Unmarshal first, with ReasonMalformedPayload, exactly
// like a truncated body. What DOES reach here, and must be rejected on
// purpose: a JSON string (rule 10 requires a bare number, never a string,
// even a quoted "1"), a bool/array/object, a number with a nonzero
// fractional part (1.5), and a number that overflows int (rule 10's "field's
// integer width"). A number that carries a decimal point or exponent but
// whose value is exactly an integer (1.0, 1e0, 1E0, -0) MUST be accepted and
// denotes that integer.
func decodeCanonicalRound(raw json.RawMessage) (int, bool) {
	v, ok := exactint.Parse(string(raw))
	if !ok || int64(int(v)) != v {
		return 0, false
	}
	return int(v), true
}

func decodeBody(bt BodyType, data []byte) (Body, error) {
	switch bt {
	case BodyTypeProposal, BodyTypeCounter:
		var raw struct {
			ProposalID *string          `json:"proposal_id"`
			Slots      []rawTimeSlot    `json:"slots"`
			Title      *string          `json:"title"`
			Location   *string          `json:"location"`
			Note       *string          `json:"note"`
			Round      *json.RawMessage `json:"round"`
		}
		if err := UnmarshalStrictJSON(data, &raw); err != nil {
			return nil, failCause(ReasonMalformedPayload, "body is not valid JSON", err)
		}
		if raw.ProposalID == nil || raw.Title == nil {
			return nil, fail(ReasonMalformedPayload, "body is missing a required member")
		}
		if bt == BodyTypeCounter && raw.Round == nil {
			return nil, fail(ReasonMalformedPayload, "a counter carries round")
		}
		if bt == BodyTypeProposal && raw.Round != nil {
			return nil, fail(ReasonMalformedPayload, "a proposal has no round")
		}
		var round *int
		if raw.Round != nil {
			// A token that isn't a canonical integer at all (wrong JSON
			// type, a nonzero fractional part, or an overflow) is a
			// MALFORMED-PAYLOAD failure, not an invalid-round one: it is
			// refused before any proposal validation runs.
			// ReasonInvalidRound is reserved for a
			// token that DID decode to a genuine integer but fails the
			// business rule below (round must be 1 or 2) — see
			// Proposal.validate. Pinned by Spec/vectors/wire_encoding.json's
			// reject_round_nonzero_fractional_part and
			// reject_round_overflows_integer_width (both
			// "malformed_payload") versus reject_round_fractional_zero_out_of_range
			// (a fractional-zero 3.0 that DOES decode to 3, then fails
			// range validation as "invalid_round").
			v, ok := decodeCanonicalRound(*raw.Round)
			if !ok {
				return nil, fail(ReasonMalformedPayload, "round is not a canonical integer (PROTOCOL.md §6.1 rule 10)")
			}
			round = &v
		}
		slots := make([]TimeSlot, 0, len(raw.Slots))
		for _, rs := range raw.Slots {
			s, err := rs.decode()
			if err != nil {
				return nil, err
			}
			slots = append(slots, s)
		}
		p := &Proposal{
			ProposalID: *raw.ProposalID,
			Slots:      slots,
			Title:      *raw.Title,
			Location:   raw.Location,
			Note:       raw.Note,
			Round:      round,
		}
		return p, p.validate()

	case BodyTypeFinalize:
		var raw struct {
			ProposalID *string      `json:"proposal_id"`
			Slot       *rawTimeSlot `json:"slot"`
			Nonce      *string      `json:"nonce"`
		}
		if err := UnmarshalStrictJSON(data, &raw); err != nil {
			return nil, failCause(ReasonMalformedPayload, "body is not valid JSON", err)
		}
		if raw.ProposalID == nil || raw.Slot == nil || raw.Nonce == nil {
			return nil, fail(ReasonMalformedPayload, "body is missing a required member")
		}
		slot, err := raw.Slot.decode()
		if err != nil {
			return nil, err
		}
		f := &FinalizeBody{ProposalID: *raw.ProposalID, Slot: slot, Nonce: *raw.Nonce}
		if err := f.validate(); err != nil {
			return nil, err
		}
		// One spelling per nonce, or a seen-set keyed on it misses a replay.
		f.Nonce = strings.ToLower(f.Nonce)
		return f, nil

	case BodyTypeOutcome:
		var raw struct {
			Outcome *string      `json:"outcome"`
			Slot    *rawTimeSlot `json:"slot"`
			Nonce   *string      `json:"nonce"`
		}
		if err := UnmarshalStrictJSON(data, &raw); err != nil {
			return nil, failCause(ReasonMalformedPayload, "body is not valid JSON", err)
		}
		if raw.Outcome == nil {
			return nil, fail(ReasonMalformedPayload, "body is missing outcome")
		}
		o := &NegotiationOutcome{Outcome: OutcomeKind(*raw.Outcome), Nonce: raw.Nonce}
		if raw.Slot != nil {
			s, err := raw.Slot.decode()
			if err != nil {
				return nil, err
			}
			o.Slot = &s
		}
		if err := o.validate(); err != nil {
			return nil, err
		}
		if o.Nonce != nil {
			nonce := strings.ToLower(*o.Nonce)
			o.Nonce = &nonce
		}
		return o, nil

	case BodyTypeConnectRequest:
		var raw rawConnectRequest
		if err := UnmarshalStrictJSON(data, &raw); err != nil {
			return nil, failCause(ReasonMalformedPayload, "body is not valid JSON", err)
		}
		return raw.decode()

	case BodyTypeConnectAccept:
		var raw rawConnectAccept
		if err := UnmarshalStrictJSON(data, &raw); err != nil {
			return nil, failCause(ReasonMalformedPayload, "body is not valid JSON", err)
		}
		return raw.decode()

	case BodyTypeUnpairNotice:
		var raw rawUnpairNotice
		if err := UnmarshalStrictJSON(data, &raw); err != nil {
			return nil, failCause(ReasonMalformedPayload, "body is not valid JSON", err)
		}
		return raw.decode()

	case BodyTypeAsk:
		var raw rawAsk
		if err := UnmarshalStrictJSON(data, &raw); err != nil {
			return nil, failCause(ReasonMalformedPayload, "body is not valid JSON", err)
		}
		return raw.decode()

	case BodyTypeTell:
		var raw rawTell
		if err := UnmarshalStrictJSON(data, &raw); err != nil {
			return nil, failCause(ReasonMalformedPayload, "body is not valid JSON", err)
		}
		return raw.decode()
	}
	return nil, fail(ReasonUnknownBodyType, "body_type is not in the closed set")
}
