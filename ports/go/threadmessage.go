package dayward

import (
	"unicode/utf8"
)

// Ask and Tell are the protocol's only FREE-FORM TEXT payloads (MESSAGES.md
// §9.8): a question one paired device puts to the other, and its answer — or an
// unsolicited offer of information. Everything else on this wire is structured
// (slots, hashes, keys, closed vocabularies), which is why most of the rules in
// this file are about CONTAINING free text rather than parsing it.
//
// ONE INTENT, TWO BODIES. Both travel under IntentThreadMessageV1
// ("thread.message.v1"); see that constant in message.go for why the registry
// did not grow two entries. intent and body_type are independent fields here,
// and a decoder that infers either from the other cannot read these bodies at
// all.
//
// NEITHER BODY CARRIES AN IDENTITY CLAIM OF ITS OWN — no kind, no ask_id, no
// tell_id, no thread_id, and a conformant implementation MUST NOT add one. That
// is the deliberate opposite of UnpairNotice (unpair.go), the one body in this
// package whose payload also declares what it is, and whose own doc records
// what that cost to make safe. The identities these bodies might otherwise have
// carried already exist in the header, where every receiver already reads them:
// the THREAD is header.context_id, the MESSAGE is header.message_id, and what a
// tell ANSWERS is header.causation_id. A body-level copy of any of the three
// would be a second, independent claim about the same fact.
//
// WHAT THESE BODIES PROVE ON THEIR OWN: NOTHING. No signature, no key, no
// nonce. Everything that makes either trustworthy comes from the machinery they
// ride inside — the SealedEnvelope's AAD/pair binding and AEAD tag, the
// SignedEnvelope's JWS, §6.1 rule 16's duplicate-key refusal, the link size cap
// — and none of it is re-implemented here. Text is UNAUTHENTICATED,
// PEER-AUTHORED input until that machinery has run, and a receiver MUST NOT
// render it to a human before it has. The scalar caps below are the anti-DoS
// half of the same posture, not a UI limit.

// The inclusive absolute window Ask.ExpiresAt is checked against — the SAME one
// MESSAGES.md §9.7 gives for unpair_notice.sent_at, not a second one that
// happens to hold the same two instants. The floor is the PROTOCOL's own epoch,
// so that 1970-01-01T00:00:00Z — the value a writer emits for a timestamp field
// it never set — is refused rather than waved through to a consumer that orders
// asks by expiry.
const (
	saneTimestampFloorUnix   int64 = 1_767_225_600 // 2026-01-01T00:00:00Z
	saneTimestampCeilingUnix int64 = 4_102_444_800 // 2100-01-01T00:00:00Z
)

// SaneExpiresAtRange reports the inclusive window Ask.ExpiresAt is validated
// against, so a caller composing an ask can refuse an implausible value before
// it reaches Validate.
//
// IT IS A PLAUSIBILITY CHECK, NEVER A FRESHNESS CHECK, and that distinction is
// the whole point. Nothing in this file calls time.Now, and nothing takes a now
// parameter: an expires_at that has ALREADY PASSED is VALID, and the ask is
// simply expired. What an expired ask means — hide it, grey it out, answer it
// anyway — is the application's judgment, exactly as CheckFreshness leaves its
// numbers to the app. A port that consults a clock here rejects perfectly good
// late messages.
func SaneExpiresAtRange() (min, max Time) {
	return Time{sec: saneTimestampFloorUnix}, Time{sec: saneTimestampCeilingUnix}
}

// validateThreadText applies MESSAGES.md §9.8's three checks to an ask's or a
// tell's text, IN THE ORDER §9.8 makes normative:
//
//  1. control characters — ASCII controls AND the twelve bidi controls,
//     hasDisallowedControl — over the UNTRIMMED value
//  2. emptiness, after trimming
//  3. the Unicode-scalar cap
//
// THE ORDER IS THE POINT, and it is the reverse of validateIdentifier's
// (validate.go). "\t\n" fails checks 1 and 2 both, each failure has its own
// pinned reason string, and one input must produce ONE answer in every
// implementation — a port that checks emptiness first reports
// thread_text_empty instead of thread_text_control_character.
// Control-character-first is also the more honest report of the two: the value
// is not blank, it is malformed.
//
// THE TRIM SET IS ENUMERATED, NOT NAMED — 26 scalars, trimCutset (trimset.go),
// and check 2 strips those and no others. The set is Unicode White_Space=Yes
// PLUS U+200B ZERO WIDTH SPACE, so strings.TrimSpace is NOT usable here: it
// would accept a question made of nothing but zero-width spaces
// (reject_ask_zero_width_space_only_text,
// reject_tell_zero_width_space_only_text).
//
// It is a VALIDATION-ONLY step: the cap is measured on, and the wire carries,
// and the signature covers, the ORIGINAL UNTRIMMED string
// (accept_ask_trim_is_validation_only_untrimmed_text_is_signed).
//
// U+0085 NEXT LINE reaches check 2 rather than check 1, because check 1's ASCII
// half is "< 0x20 or == 0x7F" on the code point (U+0085 is above U+007F, and it
// is a C1 control this port deliberately does not screen) and its bidi half is
// the twelve Bidi_Control scalars (U+0085 is not one): a text of one U+0085 is
// thread_text_empty, never thread_text_control_character
// (reject_ask_next_line_only_text). U+FEFF is the mirror image — NOT in the
// trim set and not disallowed, so a text of one U+FEFF is CONTENT and is
// accepted (accept_ask_zero_width_no_break_space_is_content). U+2069 is the
// third corner: disallowed AND not in the trim set, so it is refused by check 1
// (reject_ask_directional_isolate_only_text).
//
// THE BIDI CONTROLS ARE PART OF CHECK 1, AND THE PLACEMENT IS THE POINT
// (SECURITY.md §15.4; reject_ask_right_to_left_override_in_text and
// reject_tell_arabic_letter_mark_in_text pin the refusal).
//
// It is NOT a fourth check, and that distinction is load-bearing.
// reject_ask_directional_isolate_only_text is a text of one U+2069 and nothing
// else: none of the twelve is in trimCutset's 26, so it does NOT trim to
// empty, and because the bidi scan joined check 1 — which runs BEFORE the
// emptiness check — the answer is thread_text_control_character and not
// thread_text_empty. A port that bolted the rule on as a fourth check AFTER
// emptiness reaches the same verdict with the wrong reason, and that is the
// case that catches it. §9.8's one-input-one-answer guarantee stays trivially
// intact for the same reason.
//
// A bidi refusal reports thread_text_control_character, the same string the BEL
// case gets: §9.8 pins the reason as a port-observable CLASS of rejection.
//
// U+200E/U+200F do appear in ordinary bidirectional writing, and refusing them
// in free-form prose is a real cost, which §15.4 accepts for every field.
//
// The returned Error carries the FIELD NAME and the failure, never the text
// itself — it is free-form, peer-authored, potentially human-written prose, and
// errors reach logs. (The same judgment ErrPairIDMismatch already makes.)
func validateThreadText(value, field string, maxScalars int) error {
	if hasDisallowedControl(value) {
		return fail(ReasonThreadTextControlCharacter, field+" contains a control or bidi character")
	}
	if isBlankAfterTrim(value) {
		return fail(ReasonThreadTextEmpty, field+" is empty after trimming")
	}
	if utf8.RuneCountInString(value) > maxScalars {
		return fail(ReasonThreadTextTooLong, field+" is over its Unicode-scalar cap")
	}
	return nil
}

// validateExpiresAt applies the absolute range check to a present expires_at.
// An absent one is not a failure — the field is optional.
func validateExpiresAt(t *Time) error {
	if t == nil {
		return nil
	}
	if t.sec < saneTimestampFloorUnix || t.sec > saneTimestampCeilingUnix {
		return fail(ReasonThreadExpiresAtOutOfRange,
			"expires_at is outside 2026-01-01T00:00:00Z…2100-01-01T00:00:00Z")
	}
	return nil
}

// Ask is a free-form QUESTION one paired device puts to the other, scoped to a
// thread by header.context_id. It carries no cryptographic material and no
// identifiers of its own — see this file's header comment.
type Ask struct {
	// Text is the question itself. Validated at construction time by Validate
	// and again AT DECODE, identically: no ASCII control character anywhere in
	// the untrimmed value, non-empty after trimming, at most
	// MaxAskTextScalars Unicode scalars — in that order, see
	// validateThreadText.
	Text string
	// ExpiresAt is when the question stops being worth answering, if the
	// sender said so at all.
	//
	// OPTIONAL, AND OMITTED ENTIRELY FROM THE JSON WHEN ABSENT — never encoded
	// as null, the same rule MessageHeader.CausationID follows. An explicit
	// null on the way IN is accepted and collapses to omission on the way OUT
	// (lenient read, strict write): encoding/json sets a settable pointer to
	// nil for a JSON null without ever calling Time.UnmarshalJSON, which is
	// exactly the behaviour wire_encoding.json's
	// accept_protocol_message_ask_with_explicit_null_expires_at pins — its
	// canonical bytes are byte-identical to the without-expires_at case's.
	//
	// Whole-second, floored at construction and at decode: Time does that
	// itself, so the in-memory value always equals the wire value.
	//
	// Range-checked AT DECODE, not in a later verification pass. That is a
	// different placement from UnpairNotice's sent_at check, and the
	// difference is not an inconsistency: that one needs an expectedPairId the
	// decoder does not have, and this one needs nothing but the value itself.
	// Leaving it unchecked would hand every consumer an expiry stamped
	// 1970-01-01, which is precisely the garbage the range exists to refuse.
	ExpiresAt *Time
}

// BodyType implements Body.
func (a *Ask) BodyType() BodyType { return BodyTypeAsk }

// Validate checks text and expires_at. Called at decode and before any
// canonical encoding, so a hand-built Ask cannot be signed in a shape a peer
// would refuse.
func (a *Ask) Validate() error {
	if err := validateThreadText(a.Text, "ask.text", MaxAskTextScalars); err != nil {
		return err
	}
	return validateExpiresAt(a.ExpiresAt)
}

func (a *Ask) canonical() (obj, error) {
	if err := a.Validate(); err != nil {
		return nil, err
	}
	o := obj{"text": a.Text}
	if a.ExpiresAt != nil {
		o["expires_at"] = *a.ExpiresAt
	}
	return o, nil
}

// CanonicalJSON implements CanonicalMarshaler.
func (a *Ask) CanonicalJSON() ([]byte, error) {
	o, err := a.canonical()
	if err != nil {
		return nil, err
	}
	return canonicalBytes(o)
}

// Tell is a free-form ANSWER, or an unsolicited OFFER of information, from one
// paired device to the other, scoped to a thread by header.context_id.
//
// WHETHER IT ANSWERS ANYTHING IS SAID BY THE HEADER, NOT BY THIS TYPE. A tell
// that replies to an ask sets header.causation_id to that ask's message_id; a
// tell that volunteers information nobody asked for omits causation_id
// entirely. Both are valid, and this body is BYTE-IDENTICAL in the two cases —
// which is exactly why the fact lives in the header.
type Tell struct {
	// Text is the answer, or the offered information. Validated exactly as
	// Ask.Text is, against MaxTellTextScalars — twice Ask's cap, on purpose.
	Text string
}

// BodyType implements Body.
func (t *Tell) BodyType() BodyType { return BodyTypeTell }

// Validate checks text.
func (t *Tell) Validate() error {
	return validateThreadText(t.Text, "tell.text", MaxTellTextScalars)
}

func (t *Tell) canonical() (obj, error) {
	if err := t.Validate(); err != nil {
		return nil, err
	}
	return obj{"text": t.Text}, nil
}

// CanonicalJSON implements CanonicalMarshaler.
func (t *Tell) CanonicalJSON() ([]byte, error) {
	o, err := t.canonical()
	if err != nil {
		return nil, err
	}
	return canonicalBytes(o)
}

type rawAsk struct {
	Text *string `json:"text"`
	// A *Time, not a Time: absent and explicit-null must both arrive here as
	// nil, and only a pointer can express that.
	ExpiresAt *Time `json:"expires_at"`
}

func (r rawAsk) decode() (*Ask, error) {
	if r.Text == nil {
		return nil, fail(ReasonMalformedPayload, "ask is missing a required member")
	}
	a := &Ask{Text: *r.Text, ExpiresAt: r.ExpiresAt}
	return a, a.Validate()
}

type rawTell struct {
	Text *string `json:"text"`
}

func (r rawTell) decode() (*Tell, error) {
	if r.Text == nil {
		return nil, fail(ReasonMalformedPayload, "tell is missing a required member")
	}
	t := &Tell{Text: *r.Text}
	return t, t.Validate()
}

// DecodeAsk parses an ask body from its wire bytes. Unknown members are
// accepted and dropped, as everywhere else in this package.
func DecodeAsk(data []byte) (*Ask, error) {
	var raw rawAsk
	if err := UnmarshalStrictJSON(data, &raw); err != nil {
		return nil, failCause(ReasonMalformedPayload, "ask is not valid JSON", err)
	}
	return raw.decode()
}

// DecodeTell parses a tell body from its wire bytes.
func DecodeTell(data []byte) (*Tell, error) {
	var raw rawTell
	if err := UnmarshalStrictJSON(data, &raw); err != nil {
		return nil, failCause(ReasonMalformedPayload, "tell is not valid JSON", err)
	}
	return raw.decode()
}
