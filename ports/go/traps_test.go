package dayward_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	dayward "github.com/idttm/dayward/ports/go"
)

func b64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("fixture %q: %v", s, err)
	}
	return b
}

// TestEd25519CanonicalityMasksBit255 pins the direction of the Ed25519 rule.
//
// In RFC 8032 point encoding, bit 255 is NOT part of y — it carries the low bit
// of x so the verifier can pick a square root — and it is set for very close to
// half of all honestly generated keys. Comparing the raw 32 bytes against p
// WITHOUT clearing that bit rejects roughly half of all legitimate identities.
// That is a total outage, and it presents as "the other person's link is broken
// sometimes", which is the hardest possible bug to report.
//
// This test would fail against a port that forgot the mask, because the key
// below is a real, honest key whose raw little-endian value exceeds p.
func TestEd25519CanonicalityMasksBit255(t *testing.T) {
	const did = "did:key:z6MkwW6aqMnjgrhJXFUko3NnZPGzVpkNzhYK7yEhnsibmLwL"
	pub, err := dayward.DecodeDIDKey(did)
	if err != nil {
		t.Fatalf("an honest key with bit 255 set was rejected: %v — this is the masking bug", err)
	}
	if pub[31]&0x80 == 0 {
		t.Fatal("fixture no longer has bit 255 set; it no longer tests anything")
	}
	// Prove the key really would trip an unmasked comparison: with bit 255 set,
	// the little-endian value is at least 2^255, which is greater than p.
	if got, err := dayward.EncodeDIDKey(pub); err != nil || got != did {
		t.Fatalf("round trip failed: %q %v", got, err)
	}
}

// TestX25519CanonicalityDoesNotMask pins the OPPOSITE rule for the other curve,
// and demonstrates why the two must not share a helper.
//
// An X25519 public key is a bare Montgomery u-coordinate: there is no sign bit
// to carry. X25519 masks bit 255 away internally before scalar multiplication,
// so a genuine key and the same key with bit 255 set produce a BYTE-IDENTICAL
// shared secret — asserted below. Without the no-mask canonicality rule, a
// key-confirmation tag would prove possession of the private half of an
// equivalence class of byte strings rather than of the exact bytes the peer
// advertised, which is precisely the property the tag exists to establish.
func TestX25519CanonicalityDoesNotMask(t *testing.T) {
	honest := b64(t, "6PmgKosYhC_nlggXZLJm_jmm9fhwCNb6uhIkoLHoN1Y")
	private := b64(t, "sgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAALI")

	if err := dayward.ValidateAgreementPublicKey(honest); err != nil {
		t.Fatalf("an honest X25519 key was rejected: %v", err)
	}

	twin := bytes.Clone(honest)
	twin[31] |= 0x80
	err := dayward.ValidateAgreementPublicKey(twin)
	if !errors.Is(err, dayward.ErrNonCanonicalAgreementKey) {
		t.Fatalf("the bit-255 twin must be rejected without masking, got %v", err)
	}

	// And here is why it matters: both spellings agree to the same secret.
	const pairID = "05db6f1bd5f48a8a624c3bb734788a6e19541d1df7f36b938c2986e8f8777e60"
	a, err := dayward.BootstrapMessageKey(private, honest, pairID)
	if err != nil {
		t.Fatal(err)
	}
	b, err := dayward.BootstrapMessageKey(private, twin, pairID)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("the premise of the rule is gone: X25519 no longer masks bit 255 internally")
	}
}

// TestCanonicalJSONEscapesTheSolidus pins the escaping trap.
//
// Escaping "/" as "\/" is legal but optional JSON, and almost no writer does
// it. The canonical encoding does, and the signature is over those bytes.
// Roughly one in 64 base64 characters is a "/", so a port that emits a bare
// slash produces a different signature for a large fraction of all real
// messages — and only for some of them, which is far worse than failing always.
func TestCanonicalJSONEscapesTheSolidus(t *testing.T) {
	const input = `{"pair_id":"05db6f1bd5f48a8a624c3bb734788a6e19541d1df7f36b938c2986e8f8777e60",` +
		`"recipient_did":"did:key:z6MktX5zTGistx2v3jN3U9Uvfe6nvSTNjF8tGYzBhpA8oHBN",` +
		`"sealed":"AAH7\/\/5\/Pj8=",` +
		`"sender_did":"did:key:z6MkvFXy4X9Xbt6fgoxETm6siJbhYjDNkraGyReiqiFuv4G7"}`
	e, err := dayward.DecodeSealedEnvelope([]byte(input))
	if err != nil {
		t.Fatal(err)
	}
	out, err := e.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `\/`) {
		t.Fatalf("the canonical encoder must escape '/': %s", out)
	}
	if string(out) != input {
		t.Fatalf("canonical bytes differ\n got: %s\nwant: %s", out, input)
	}
	// And Go's own default, for contrast: encoding/json HTML-escapes < > & and
	// leaves '/' alone. Neither behaviour is what this protocol signs, which is
	// why this package does not use encoding/json to write protocol bytes.
}

// TestFreshnessBoundariesAreInclusive pins that exactly at either bound is not
// a failure, and that the two directions stay distinguishable.
func TestFreshnessBoundariesAreInclusive(t *testing.T) {
	now := time.Date(2026, 8, 2, 12, 0, 0, 0, time.UTC)
	at := func(d time.Duration) dayward.Time { return dayward.NewTime(now.Add(d)) }

	if err := dayward.CheckFreshness(at(-dayward.DefaultMaxAge), now, dayward.DefaultMaxAge, dayward.DefaultFutureTolerance); err != nil {
		t.Fatalf("exactly at max age must pass: %v", err)
	}
	if err := dayward.CheckFreshness(at(dayward.DefaultFutureTolerance), now, dayward.DefaultMaxAge, dayward.DefaultFutureTolerance); err != nil {
		t.Fatalf("exactly at the future tolerance must pass: %v", err)
	}
	err := dayward.CheckFreshness(at(-dayward.DefaultMaxAge-time.Second), now, dayward.DefaultMaxAge, dayward.DefaultFutureTolerance)
	if !errors.Is(err, dayward.ErrLinkExpired) {
		t.Fatalf("want expired, got %v", err)
	}
	err = dayward.CheckFreshness(at(dayward.DefaultFutureTolerance+time.Second), now, dayward.DefaultMaxAge, dayward.DefaultFutureTolerance)
	if !errors.Is(err, dayward.ErrLinkFromFuture) {
		t.Fatalf("want from-future, got %v", err)
	}
}

// TestErrorsAreInspectable pins the package's error contract: every failure
// wraps to a comparable sentinel, and nothing in this package panics.
func TestErrorsAreInspectable(t *testing.T) {
	_, err := dayward.DecodeDIDKey("did:key:z6MkeXATEjyXENzBXBxgC5EHk2JE5aqd7qMGGtDpLUH1e2Sj")
	if !errors.Is(err, dayward.ErrSmallOrderKey) {
		t.Fatalf("want ErrSmallOrderKey, got %v", err)
	}
	if dayward.ReasonOf(err) != "small_order_public_key" {
		t.Fatalf("want the stable machine name, got %q", dayward.ReasonOf(err))
	}
	// A wrapped cause stays reachable without changing the reported reason.
	_, err = dayward.DerivePairIDChecked("did:key:zA", "did:key:zB")
	if !errors.Is(err, dayward.ErrInvalidDID) {
		t.Fatalf("want ErrInvalidDID, got %v", err)
	}
}

// TestPairIDRedactionNeverLeaksTheCapability pins §4.3's logging rule.
func TestPairIDRedactionNeverLeaksTheCapability(t *testing.T) {
	const pairID = "05db6f1bd5f48a8a624c3bb734788a6e19541d1df7f36b938c2986e8f8777e60"
	r := dayward.RedactPairID(pairID)
	if len(r) > 12 || !strings.HasPrefix(pairID, strings.TrimSuffix(r, "…")) {
		t.Fatalf("redaction %q is wrong", r)
	}
	// Every error this package produces for a mismatching pair carries no
	// pairId at all — not a truncated one.
	e := &dayward.SealedEnvelope{}
	_, err := e.Open(dayward.OpenOptions{PairID: pairID})
	if err != nil && strings.Contains(err.Error(), pairID[:16]) {
		t.Fatalf("an error leaked a bearer capability: %v", err)
	}
}

func TestStrictJSONRejectsDuplicateMembersRecursively(t *testing.T) {
	for _, input := range []string{
		`{"a":1,"a":2}`,
		`{"a":1,"\u0061":2}`,
		`{"outer":{"x":1,"\u0078":2}}`,
	} {
		var decoded map[string]any
		if err := dayward.UnmarshalStrictJSON([]byte(input), &decoded); !errors.Is(err, dayward.ErrDuplicateJSONKey) {
			t.Fatalf("duplicate JSON members must be rejected for %s, got %v", input, err)
		}
	}
}

func TestStrictJSONIsAppliedAtProtocolDecodeBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name   string
		decode func([]byte) error
	}{
		{"message header", func(data []byte) error { _, err := dayward.DecodeMessageHeader(data); return err }},
		{"protocol message", func(data []byte) error { _, err := dayward.DecodeProtocolMessage(data); return err }},
		{"connect request", func(data []byte) error { _, err := dayward.DecodeConnectRequest(data); return err }},
		{"sealed envelope", func(data []byte) error { _, err := dayward.DecodeSealedEnvelope(data); return err }},
		{"ask", func(data []byte) error { _, err := dayward.DecodeAsk(data); return err }},
		{"unpair notice", func(data []byte) error { _, err := dayward.DecodeUnpairNotice(data); return err }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.decode([]byte(`{"a":1,"\u0061":2}`)); err == nil {
				t.Fatal("duplicate member unexpectedly decoded")
			}
		})
	}
}

func TestStrictJSONIsAppliedAtLinkBoundaries(t *testing.T) {
	cfg := dayward.LinkConfig{}
	for _, payload := range []string{
		`{"a":1,"a":2}`,
		`{"a":1,"\u0061":2}`,
		`{"outer":{"x":1,"\u0078":2}}`,
	} {
		encoded := base64.RawURLEncoding.EncodeToString([]byte(payload))
		invite := "https://" + dayward.DefaultLinkHost + "/i/ctx-1#p=" + encoded
		if _, _, err := cfg.ParseInviteLink(invite); err == nil {
			t.Fatalf("duplicate invite payload unexpectedly decoded: %s", payload)
		}

		wrapper := `{"jws":"x","extra":` + payload + `}`
		encoded = base64.RawURLEncoding.EncodeToString([]byte(wrapper))
		connect := "https://" + dayward.DefaultLinkHost + "/connect/123e4567-e89b-12d3-a456-426614174000#p=" + encoded
		if _, _, err := cfg.ParseConnectLink(dayward.ConnectLegRequest, connect); err == nil {
			t.Fatalf("duplicate connect wrapper unexpectedly decoded: %s", payload)
		}
	}
}

// TestNonASCIIIsWrittenAsRawUTF8 pins that a Cyrillic title is written as raw
// UTF-8 bytes and never as \uXXXX escapes (PROTOCOL.md §6.1 rule 14). The
// signature is over these bytes.
func TestNonASCIIIsWrittenAsRawUTF8(t *testing.T) {
	m := &dayward.ProtocolMessage{
		Header: dayward.MessageHeader{
			ProtocolVersion: dayward.ProtocolVersion,
			ContextID:       "ctx-1",
			MessageID:       "m-1",
			SentAt:          dayward.NewTime(time.Date(2026, 8, 2, 12, 34, 56, 0, time.UTC)),
		},
		Intent: dayward.IntentMeetInviteV1,
		Body: &dayward.Proposal{
			ProposalID: "p-1",
			Title:      "Кава ☕",
			Slots: []dayward.TimeSlot{{
				Start: dayward.NewTime(time.Date(2026, 8, 3, 12, 0, 0, 0, time.UTC)),
				End:   dayward.NewTime(time.Date(2026, 8, 3, 13, 0, 0, 0, time.UTC)),
			}},
		},
	}
	out, err := m.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `"title":"Кава ☕"`) {
		t.Fatalf("non-ASCII must be raw UTF-8, not escaped: %s", out)
	}
	if strings.Contains(string(out), `\u04`) {
		t.Fatalf("this port must not \\u-escape non-ASCII: %s", out)
	}
	back, err := dayward.DecodeProtocolMessage(out)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := back.CanonicalJSON()
	if !bytes.Equal(out, again) {
		t.Fatal("non-ASCII does not survive a canonical round trip")
	}
}

// TestThreadTextCheckOrderIsControlCharacterFirst pins the one ordering rule
// MESSAGES.md §9.8 makes normative, on the input no vector covers.
//
// "\t\n" fails TWO of the three text checks. Control characters come BEFORE
// emptiness, so the reason is thread_text_control_character; a port that tests
// emptiness first reports thread_text_empty for the same bytes, and two conformant-looking
// ports then disagree about a one-line input. The vectors pin each reason
// separately (reject_ask_whitespace_only_text is three spaces, which is empty
// and control-character-free; reject_ask_control_character_in_text is a BEL
// between two words, which is not empty) — neither of them exercises the
// overlap, so this test does.
//
// Note this order is the REVERSE of validateIdentifier's, deliberately: see
// validateThreadText.
func TestThreadTextCheckOrderIsControlCharacterFirst(t *testing.T) {
	for _, tc := range []struct {
		name string
		text string
		want error
	}{
		{"tab and newline fail both checks, control character wins", "\t\n", dayward.ErrThreadTextControlCharacter},
		{"three spaces are empty and control-character-free", "   ", dayward.ErrThreadTextEmpty},
		{"a bel between two words cannot be trimmed away", "before\aafter", dayward.ErrThreadTextControlCharacter},
		{"the empty string is empty", "", dayward.ErrThreadTextEmpty},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ask := &dayward.Ask{Text: tc.text}
			if err := ask.Validate(); !errors.Is(err, tc.want) {
				t.Fatalf("ask.text %q: want %v, got %v", tc.text, tc.want, err)
			}
			tell := &dayward.Tell{Text: tc.text}
			// The reason strings are SHARED between the two bodies — which
			// body was refused is already stated by body_type.
			if err := tell.Validate(); !errors.Is(err, tc.want) {
				t.Fatalf("tell.text %q: want %v, got %v", tc.text, tc.want, err)
			}
		})
	}
}

// TestThreadTextCapsAreAsymmetricAndCountedInScalars pins both halves of the
// 2000/4000 split and the unit it is counted in.
//
// The caps are deliberately not the same number, and wire_encoding.json ships
// reject_ask_text_over_cap AND reject_tell_text_over_cap precisely so that a
// port collapsing them to one shared cap passes exactly one. Both vectors are
// all-ASCII, so neither can tell a scalar count from a UTF-16 code-unit count;
// the non-BMP case below can, and would fail against a port counting UTF-16
// units (each emoji is two) or grapheme clusters.
func TestThreadTextCapsAreAsymmetricAndCountedInScalars(t *testing.T) {
	a := func(n int) string { return strings.Repeat("a", n) }

	if err := (&dayward.Ask{Text: a(2000)}).Validate(); err != nil {
		t.Fatalf("exactly at the ask cap must pass: %v", err)
	}
	if err := (&dayward.Ask{Text: a(2001)}).Validate(); !errors.Is(err, dayward.ErrThreadTextTooLong) {
		t.Fatalf("2001 scalars must fail the ask cap, got %v", err)
	}
	// The same text a tell carries happily — this is the asymmetry itself.
	if err := (&dayward.Tell{Text: a(2001)}).Validate(); err != nil {
		t.Fatalf("2001 scalars are well inside the tell cap: %v", err)
	}
	if err := (&dayward.Tell{Text: a(4000)}).Validate(); err != nil {
		t.Fatalf("exactly at the tell cap must pass: %v", err)
	}
	if err := (&dayward.Tell{Text: a(4001)}).Validate(); !errors.Is(err, dayward.ErrThreadTextTooLong) {
		t.Fatalf("4001 scalars must fail the tell cap, got %v", err)
	}

	// 2000 non-BMP scalars: 2000 code points, 4000 UTF-16 code units, 8000
	// bytes. Scalars is the only count under which this passes.
	emoji := strings.Repeat("😀", 2000)
	if err := (&dayward.Ask{Text: emoji}).Validate(); err != nil {
		t.Fatalf("2000 non-BMP scalars are exactly at the cap, not over it: %v", err)
	}
	if err := (&dayward.Ask{Text: emoji + "😀"}).Validate(); !errors.Is(err, dayward.ErrThreadTextTooLong) {
		t.Fatalf("2001 non-BMP scalars must fail, got %v", err)
	}
}

// TestAskExpiresAtIsPlausibilityNotFreshness pins the distinction §9.8 calls
// the whole point of the check.
//
// An expires_at that has already passed is VALID — the ask is expired, which is
// a fact about the conversation, not a defect in the bytes. A port that
// consults a clock here rejects perfectly good late messages, and no vector can
// catch it because a vector's timestamps are fixed while the clock is not.
func TestAskExpiresAtIsPlausibilityNotFreshness(t *testing.T) {
	at := func(s string) *dayward.Time {
		t.Helper()
		v, err := dayward.ParseTime(s)
		if err != nil {
			t.Fatalf("fixture %q: %v", s, err)
		}
		return &v
	}
	// Long past, and long inside the range: accepted.
	if err := (&dayward.Ask{Text: "Still on for 7?", ExpiresAt: at("2026-01-02T00:00:00Z")}).Validate(); err != nil {
		t.Fatalf("an expired ask is valid, merely expired: %v", err)
	}
	min, max := dayward.SaneExpiresAtRange()
	// Both bounds are INCLUSIVE.
	for _, bound := range []dayward.Time{min, max} {
		b := bound
		if err := (&dayward.Ask{Text: "Still on for 7?", ExpiresAt: &b}).Validate(); err != nil {
			t.Fatalf("exactly at %s must pass: %v", b, err)
		}
	}
	for _, bad := range []string{"1970-01-01T00:00:00Z", "2025-12-31T23:59:59Z", "2100-01-01T00:00:01Z"} {
		err := (&dayward.Ask{Text: "Still on for 7?", ExpiresAt: at(bad)}).Validate()
		if !errors.Is(err, dayward.ErrThreadExpiresAtOutOfRange) {
			t.Fatalf("%s is outside the window, got %v", bad, err)
		}
	}
	// Absent is not a failure: the field is optional.
	if err := (&dayward.Ask{Text: "Still on for 7?"}).Validate(); err != nil {
		t.Fatalf("an ask with no expiry is valid: %v", err)
	}
}

// TestOneIntentCarriesBothThreadBodies pins the property a port keying its body
// decoder off intent alone cannot have.
//
// thread.message.v1 carries ask AND tell. This also pins that neither body
// gains a discriminator of its own: the canonical bodies below are exactly
// {"text":…} and {"expires_at":…,"text":…} — no kind, no ask_id, no thread_id.
func TestOneIntentCarriesBothThreadBodies(t *testing.T) {
	header := dayward.MessageHeader{
		ProtocolVersion: dayward.ProtocolVersion,
		ContextID:       "ctx-vector-0001",
		MessageID:       "m-ask-1",
		SentAt:          dayward.NewTime(time.Date(2026, 8, 2, 12, 34, 56, 0, time.UTC)),
	}
	ask := &dayward.ProtocolMessage{Header: header, Intent: dayward.IntentThreadMessageV1, Body: &dayward.Ask{Text: "Still on for 7?"}}
	causation := "m-ask-1"
	tellHeader := header
	tellHeader.MessageID = "m-tell-1"
	tellHeader.CausationID = &causation
	tell := &dayward.ProtocolMessage{Header: tellHeader, Intent: dayward.IntentThreadMessageV1, Body: &dayward.Tell{Text: "Yes, table for two at seven."}}

	for _, m := range []*dayward.ProtocolMessage{ask, tell} {
		out, err := m.CanonicalJSON()
		if err != nil {
			t.Fatalf("encoding %s: %v", m.Body.BodyType(), err)
		}
		if !strings.Contains(string(out), `"intent":"thread.message.v1"`) {
			t.Fatalf("both bodies ride one intent: %s", out)
		}
		if strings.Contains(string(out), `"kind"`) || strings.Contains(string(out), `_id":"`+string(m.Body.BodyType())) {
			t.Fatalf("neither body carries a discriminator of its own: %s", out)
		}
		back, err := dayward.DecodeProtocolMessage(out)
		if err != nil {
			t.Fatalf("decoding %s: %v", m.Body.BodyType(), err)
		}
		if back.Body.BodyType() != m.Body.BodyType() {
			t.Fatalf("body_type round trip: want %s, got %s", m.Body.BodyType(), back.Body.BodyType())
		}
		again, _ := back.CanonicalJSON()
		if !bytes.Equal(out, again) {
			t.Fatalf("thread message does not survive a canonical round trip:\n%s\n%s", out, again)
		}
	}

	// An unsolicited tell — no causation_id — is BYTE-IDENTICAL in the body to
	// the answering one. Whether a tell answers anything is said by the header
	// and nowhere else.
	answering, _ := (&dayward.Tell{Text: "Yes, table for two at seven."}).CanonicalJSON()
	unsolicited, _ := (&dayward.Tell{Text: "Yes, table for two at seven."}).CanonicalJSON()
	if !bytes.Equal(answering, unsolicited) {
		t.Fatal("a tell's body must not record whether it answers anything")
	}
}

// TestAskTextLineSeparatorIsWrittenRaw pins PROTOCOL.md §6.1 rule 14's
// Go-specific trap on the first field where it will realistically be hit.
//
// encoding/json UNCONDITIONALLY rewrites U+2028 and U+2029 as the six-character
// escapes \u2028 and \u2029,
// and no option turns it off — a port that reaches for it to write a body
// produces different bytes, and therefore a different signature, for any
// message whose free text carries one. Ask and Tell are the protocol's only
// free-form text payloads, so they are where prose containing a LINE SEPARATOR
// actually arrives. This port's canonical writer emits it raw.
func TestAskTextLineSeparatorIsWrittenRaw(t *testing.T) {
	const sep = "\u2028"
	out, err := (&dayward.Ask{Text: "before" + sep + "after"}).CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), `\u2028`) {
		t.Fatalf("U+2028 must be written raw, not escaped: %s", out)
	}
	if !strings.Contains(string(out), sep) {
		t.Fatalf("U+2028 did not survive encoding: %q", out)
	}
	// And it is not a control character. §9.8's scan is the ASCII controls plus
	// SECURITY.md §15.4's twelve Bidi_Control scalars, and U+2028 is in
	// NEITHER: it is Zl, which §15.4 explicitly does not screen because
	// accept_title_line_separator_not_escaped pins it as accepted. This
	// assertion is the ask/tell half of that vector.
	back, err := dayward.DecodeAsk(out)
	if err != nil {
		t.Fatalf("a line separator in free text is not a refusal: %v", err)
	}
	if back.Text != "before"+sep+"after" {
		t.Fatalf("text did not round trip: %q", back.Text)
	}
}

// TestTrimSetIsExactlyTheTwentySixScalars enumerates EVERY Unicode scalar,
// U+0000 through U+10FFFF, through this port's emptiness check, and diffs the
// set it actually trims against the 26 MESSAGES.md §9.8 enumerates.
//
// WHY A SWEEP AND NOT A HANDFUL OF CASES. The set is one scalar away from
// Unicode White_Space=Yes — it is that property PLUS U+200B ZERO WIDTH SPACE,
// which Unicode 4.0.1 REMOVED from White_Space — and every plausible spelling
// of "trim whitespace" in this language (strings.TrimSpace, unicode.IsSpace,
// strings.TrimFunc(s, unicode.IsSpace)) gives the OTHER 25.
// wire_encoding.json pins five inputs; only a sweep pins the SET, and the set
// is what a second implementation has to agree with.
//
// BOTH DIRECTIONS OF THE DIFF ARE FAILURES. A MISSING scalar admits text other
// implementations call empty. An EXTRA scalar — U+FEFF is the tempting one, and
// the one String.prototype.trim hands a JavaScript port for free — makes this
// port REFUSE a message others ACCEPT, which silently drops real peer traffic.
//
// The expectation below is transcribed from §9.8 by hand and deliberately does
// NOT read trimCutset: a test that imports the value under test only proves
// that value equals itself.
func TestTrimSetIsExactlyTheTwentySixScalars(t *testing.T) {
	want := map[rune]bool{}
	for _, r := range []rune{
		0x0009, 0x000A, 0x000B, 0x000C, 0x000D, 0x0020, 0x0085, 0x00A0, 0x1680,
		0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008,
		0x2009, 0x200A, 0x200B, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000,
	} {
		want[r] = true
	}
	if len(want) != 26 {
		t.Fatalf("the expectation itself is wrong: %d scalars, want 26", len(want))
	}

	var extra, missing, derived []rune
	swept := 0
	for cp := rune(0); cp <= 0x10FFFF; cp++ {
		// Surrogates are not Unicode scalar values: no string can hold one,
		// here or in any implementation.
		if cp >= 0xD800 && cp <= 0xDFFF {
			continue
		}
		swept++
		s := string(cp)
		askErr := (&dayward.Ask{Text: s}).Validate()

		var trimmed bool
		if isScreenedByCheckOne(cp) {
			// Check 1 owns the ASCII controls AND the twelve
			// Bidi_Control scalars (SECURITY.md §15.4), and it runs
			// FIRST here — so the five trim-set scalars U+0009, U+000A,
			// U+000B, U+000C and U+000D never reach check 2 in these two
			// bodies and their membership is invisible from this side.
			// Observe them through validateIdentifier instead, where the
			// emptiness check runs first — same helper, same set, opposite
			// order. Leaving these 5 unswept would mean the sweep only ever
			// pinned 21 of the 26.
			//
			// The twelve bidi scalars are in this branch for a DIFFERENT
			// reason and the difference is the whole §15.4 boundary: none of
			// them is in the trim set, so identifierTrims below returns false
			// for all twelve and the diff at the end of this sweep still
			// reports exactly 26. If check 1 caught a trim-set member, this
			// sweep would fail with it listed as "missing".
			if !errors.Is(askErr, dayward.ErrThreadTextControlCharacter) {
				t.Fatalf("U+%04X is screened by check 1: want %v, got %v",
					cp, dayward.ErrThreadTextControlCharacter, askErr)
			}
			trimmed = identifierTrims(t, cp)
		} else {
			trimmed = errors.Is(askErr, dayward.ErrThreadTextEmpty)
			if !trimmed && askErr != nil {
				t.Fatalf("U+%04X: a one-scalar text is either content or empty, got %v", cp, askErr)
			}
			// The set belongs to the SHARED text check, not to either body: a
			// port that patched ask.text and left tell.text on its language's
			// built-in trim passes exactly one of wire_encoding.json's two
			// zero-width-space cases.
			if got := errors.Is((&dayward.Tell{Text: s}).Validate(), dayward.ErrThreadTextEmpty); got != trimmed {
				t.Fatalf("U+%04X: ask says empty=%v, tell says empty=%v", cp, trimmed, got)
			}
		}

		if trimmed {
			derived = append(derived, cp)
		}
		switch {
		case trimmed && !want[cp]:
			extra = append(extra, cp)
		case !trimmed && want[cp]:
			missing = append(missing, cp)
		}
	}

	t.Logf("swept %d scalars (U+0000 to U+10FFFF, less the surrogates); "+
		"the port trims %d:\n  %s", swept, len(derived), formatScalars(derived))
	if len(extra) != 0 || len(missing) != 0 {
		t.Fatalf("the trim set diverges from MESSAGES.md §9.8:\n"+
			"  trimmed but NOT in the set (this port REFUSES text other implementations accept): %s\n"+
			"  in the set but NOT trimmed (this port ACCEPTS text other implementations call empty): %s",
			formatScalars(extra), formatScalars(missing))
	}

	// The scalars a reader expects to be in the set and which are NOT. Named
	// individually because each is a live temptation: U+FEFF is what
	// String.prototype.trim strips, U+180E was White_Space until Unicode 6.3,
	// and the rest render as nothing in most fonts. A text of one of these is
	// CONTENT — neither trimmed nor screened by check 1.
	//
	// U+200C and U+200D carry the second half of the §15.4 boundary and are the
	// reason check 1 screens Bidi_Control=Yes and NOT the whole Cf category:
	// U+200D ZERO WIDTH JOINER holds every multi-person and skin-tone emoji
	// sequence together and U+200C ZERO WIDTH NON-JOINER spells an ordinary
	// Persian/Arabic/Indic word boundary. Both are Cf, exactly like the twelve.
	// wire_encoding.json pins them as ACCEPTED in a display_name
	// (accept_display_name_zero_width_joiner_emoji_sequence,
	// accept_display_name_zero_width_non_joiner_persian); this line is the
	// ask/tell half of the same guarantee.
	for _, cp := range []rune{0xFEFF, 0x180E, 0x200C, 0x200D, 0x2060, 0x2800, 0x3164} {
		if err := (&dayward.Ask{Text: string(cp)}).Validate(); err != nil {
			t.Fatalf("U+%04X is content, not emptiness: %v", cp, err)
		}
	}

	// The twelve Bidi_Control=Yes scalars, transcribed from the Unicode
	// property by hand rather than read out of the port, are refused by check 1
	// — in ask AND in tell — and are refused with the CONTROL reason, not the
	// emptiness one, because none of them trims. reject_ask_directional_isolate
	// _only_text pins that distinction for U+2069 alone; this pins it for all
	// twelve, in both bodies.
	for _, cp := range []rune{
		0x061C,
		0x200E, 0x200F,
		0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
		0x2066, 0x2067, 0x2068, 0x2069,
	} {
		if err := (&dayward.Ask{Text: string(cp)}).Validate(); !errors.Is(err, dayward.ErrThreadTextControlCharacter) {
			t.Fatalf("U+%04X is a bidi control: want %v, got %v",
				cp, dayward.ErrThreadTextControlCharacter, err)
		}
		if err := (&dayward.Tell{Text: string(cp)}).Validate(); !errors.Is(err, dayward.ErrThreadTextControlCharacter) {
			t.Fatalf("U+%04X in a tell: want %v, got %v",
				cp, dayward.ErrThreadTextControlCharacter, err)
		}
		// And surrounded by content, so the refusal is the scan and not the
		// one-scalar shape.
		if err := (&dayward.Ask{Text: "before" + string(cp) + "after"}).Validate(); !errors.Is(err, dayward.ErrThreadTextControlCharacter) {
			t.Fatalf("U+%04X mid-string: want %v, got %v",
				cp, dayward.ErrThreadTextControlCharacter, err)
		}
	}

	// THE TRIM IS VALIDATION-ONLY, at both ends, for every scalar in the set:
	// the value is still non-empty once stripped, so it is accepted — and the
	// canonical bytes carry it back verbatim. A port that "fixes" a trim-set
	// disagreement by normalising text to its trimmed form produces different
	// signed bytes for the identical logical input.
	for cp := range want {
		if isScreenedByCheckOne(cp) {
			continue // never reaches check 2 here; see above
		}
		text := string(cp) + "q" + string(cp)
		ask := &dayward.Ask{Text: text}
		if err := ask.Validate(); err != nil {
			t.Fatalf("U+%04X wrapped around content must be accepted: %v", cp, err)
		}
		out, err := ask.CanonicalJSON()
		if err != nil {
			t.Fatalf("U+%04X: %v", cp, err)
		}
		back, err := dayward.DecodeAsk(out)
		if err != nil {
			t.Fatalf("U+%04X: %v", cp, err)
		}
		if back.Text != text {
			t.Fatalf("U+%04X: the trim is validation-only, but text changed: %q -> %q",
				cp, text, back.Text)
		}
	}
}

// isScreenedByCheckOne reports whether MESSAGES.md §9.8 check 1 — as widened by
// SECURITY.md §15.4 — refuses a text consisting of cp, which is the same thing
// as saying the sweep above cannot observe cp's trim-set membership through
// ask/tell and must go through validateIdentifier instead.
//
// TRANSCRIBED BY HAND from the two definitions (ASCII controls; Unicode
// Bidi_Control=Yes) and deliberately NOT calling the port's own predicate: a
// test that imports the value under test only proves that value equals itself.
// If the port ever widens check 1 further — to C1, to Cf, to Zl/Zp — this
// function does not follow, and the sweep fails on the first scalar that
// diverges. That is the alarm, not a maintenance burden.
func isScreenedByCheckOne(cp rune) bool {
	if cp < 0x20 || cp == 0x7F {
		return true
	}
	switch {
	case cp == 0x061C,
		cp == 0x200E, cp == 0x200F,
		cp >= 0x202A && cp <= 0x202E,
		cp >= 0x2066 && cp <= 0x2069:
		return true
	}
	return false
}

// identifierTrims reports whether validateIdentifier's emptiness check claimed
// cp — the only way to observe trim-set membership for a scalar the ask/tell
// control-character check refuses first.
//
// It reads Error.Detail, which is the one place the two refusals differ:
// session_id reports ReasonInvalidSessionID for BOTH "empty after trimming" and
// "contains a control character", so the reason string cannot tell them apart
// and the sweep would be blind to exactly the five scalars (U+0009, U+000A,
// U+000B, U+000C, U+000D) that sit in the trim set AND in the ASCII control
// range. Detail is documented as being for humans and never part of a
// comparison — this is a test reaching past that on purpose, and it is the only
// such reach in this file.
func identifierTrims(t *testing.T, cp rune) bool {
	t.Helper()
	// A raw control character is not legal inside a JSON string, so the scalar
	// goes in as a \u escape.
	_, err := dayward.DecodeConnectRequest(connectRequestJSON(fmt.Sprintf(`\u%04x`, cp)))
	var e *dayward.Error
	if !errors.As(err, &e) || e.Reason != dayward.ReasonInvalidSessionID {
		t.Fatalf("session_id U+%04X: want %s, got %v", cp, dayward.ReasonInvalidSessionID, err)
	}
	return strings.HasSuffix(e.Detail, "is empty after trimming")
}

// connectRequestJSON is a valid leg-1 payload around a session_id, given as the
// text between the JSON quotes.
func connectRequestJSON(sessionID string) []byte {
	return []byte(`{"agreement_public_key":"6PmgKosYhC/nlggXZLJm/jmm9fhwCNb6uhIkoLHoN1Y=",` +
		`"display_name":"Alex","initiator_pq_signing_key_commitment":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",` +
		`"sent_at":"2026-08-02T12:34:56Z","session_id":"` + sessionID + `",` +
		`"signing_did":"did:key:z6MkwW6aqMnjgrhJXFUko3NnZPGzVpkNzhYK7yEhnsibmLwL"}`)
}

func formatScalars(rs []rune) string {
	if len(rs) == 0 {
		return "(none)"
	}
	parts := make([]string, 0, len(rs))
	for _, r := range rs {
		parts = append(parts, fmt.Sprintf("U+%04X", r))
	}
	return strings.Join(parts, " ")
}

// TestTrimSetIsSharedWithTheIdentifierValidator pins that this port has ONE
// trim set and not two.
//
// validateIdentifier (validate.go) backs session_id, display_name and title;
// validateThreadText (threadmessage.go) backs ask.text and tell.text. The two
// run their checks in OPPOSITE orders, on purpose, but PROTOCOL.md §8.2 and
// MESSAGES.md §9.8 point both at the same 26 scalars.
//
// The scalars are written as rune constants, never as literal characters: a
// literal U+200B in this file is invisible in every editor and indistinguish-
// able from a typo that deletes it.
func TestTrimSetIsSharedWithTheIdentifierValidator(t *testing.T) {
	for _, tc := range []struct {
		name    string
		session rune
		empty   bool
	}{
		{"a zero width space is emptiness here too", 0x200B, true},
		{"a next line is emptiness here too", 0x0085, true},
		{"a no-break space is emptiness here too", 0x00A0, true},
		{"an ideographic space is emptiness here too", 0x3000, true},
		{"a zero width no-break space is content here too", 0xFEFF, false},
		{"a word joiner is content here too", 0x2060, false},
		{"a mongolian vowel separator is content here too", 0x180E, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := dayward.DecodeConnectRequest(connectRequestJSON(string(tc.session)))
			if tc.empty {
				if err == nil {
					t.Fatalf("session_id U+%04X is empty after trimming and must be refused", tc.session)
				}
				if got := dayward.ReasonOf(err); got != dayward.ReasonInvalidSessionID {
					t.Fatalf("session_id U+%04X: want %s, got %s", tc.session, dayward.ReasonInvalidSessionID, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("session_id U+%04X is content, not emptiness: %v", tc.session, err)
			}
		})
	}
}
