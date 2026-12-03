package dayward_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	dayward "github.com/idttm/dayward/ports/go"
)

// messageJSON is a protocol message with the given header fields and body. The
// values are the text between the JSON quotes.
func messageJSON(version, contextID, bodyType, body string) []byte {
	return []byte(`{"body":` + body + `,"body_type":"` + bodyType + `","header":{"context_id":"` + contextID +
		`","message_id":"m-1","protocol_version":"` + version + `","sent_at":"2026-08-02T12:34:56Z"},"intent":"meet.invite.v1"}`)
}

const (
	slotJSON     = `{"end":"2026-08-03T13:00:00Z","start":"2026-08-03T12:00:00Z"}`
	proposalJSON = `{"proposal_id":"p-1","slots":[` + slotJSON + `],"title":"Coffee"}`
)

// TestStrictJSONBoundsDepth: the duplicate scan recurses, and a Go stack
// overflow cannot be recovered, so nesting has to be refused before it.
func TestStrictJSONBoundsDepth(t *testing.T) {
	var v any
	if err := dayward.UnmarshalStrictJSON([]byte(strings.Repeat("[", 128)+strings.Repeat("]", 128)), &v); err != nil {
		t.Fatalf("128 levels are inside the bound: %v", err)
	}
	for name, input := range map[string]string{
		"129 arrays":               strings.Repeat("[", 129) + strings.Repeat("]", 129),
		"200000 unclosed arrays":   strings.Repeat("[", 200000),
		"200000 closed arrays":     strings.Repeat("[", 200000) + strings.Repeat("]", 200000),
		"200000 unclosed objects":  strings.Repeat(`{"a":`, 200000),
		"200000 mixed, in a value": `{"x":` + strings.Repeat(`[{"a":`, 100000),
	} {
		t.Run(name, func(t *testing.T) {
			if err := dayward.UnmarshalStrictJSON([]byte(input), &v); err == nil {
				t.Fatal("deep nesting was accepted")
			}
			if _, err := dayward.DecodeProtocolMessage([]byte(input)); !errors.Is(err, dayward.ErrMalformedPayload) {
				t.Fatalf("want malformed_payload, got %v", err)
			}
		})
	}
}

// TestMemberNamesMatchExactly: encoding/json matches a struct tag under Unicode
// case folding. An unknown key must stay unknown (PROTOCOL.md §6.1 rule 13).
func TestMemberNamesMatchExactly(t *testing.T) {
	request := string(connectRequestJSON("s-1"))

	extra := strings.Replace(request, `"sent_at"`, `"Display_Name":"Mallory","DISPLAY_NAME":7,"sent_at"`, 1)
	got, err := dayward.DecodeConnectRequest([]byte(extra))
	if err != nil {
		t.Fatalf("a folded name is an unknown key: %v", err)
	}
	if got.DisplayName != "Alex" {
		t.Fatalf("a folded name replaced display_name: %q", got.DisplayName)
	}

	for _, only := range []string{"SESSION_ID", "Session_Id", "seſſion_id"} {
		missing := strings.Replace(request, `"session_id"`, `"`+only+`"`, 1)
		if _, err := dayward.DecodeConnectRequest([]byte(missing)); !errors.Is(err, dayward.ErrMalformedPayload) {
			t.Fatalf("%q must not stand in for session_id, got %v", only, err)
		}
	}

	var signed dayward.SignedEnvelope
	if err := signed.UnmarshalJSON([]byte(`{"jws":"a.b.c","JWS":"evil","jwſ":"evil"}`)); err != nil || signed.JWS != "a.b.c" {
		t.Fatalf("got %q, %v", signed.JWS, err)
	}

	// Nested structs and slices of structs, as well as the top level.
	body := strings.Replace(proposalJSON, `"start"`, `"START":"1999-01-01T00:00:00Z","start"`, 1)
	message := strings.Replace(string(messageJSON("0.2", "ctx-1", "proposal", body)), `"message_id"`, `"Context_Id":"other","message_id"`, 1)
	decoded, err := dayward.DecodeProtocolMessage([]byte(message))
	if err != nil {
		t.Fatal(err)
	}
	want, err := dayward.DecodeProtocolMessage(messageJSON("0.2", "ctx-1", "proposal", proposalJSON))
	if err != nil {
		t.Fatal(err)
	}
	a, _ := decoded.CanonicalJSON()
	b, _ := want.CanonicalJSON()
	if !bytes.Equal(a, b) {
		t.Fatalf("folded names changed the message\n got: %s\nwant: %s", a, b)
	}
}

func TestProtocolVersionIsEnforced(t *testing.T) {
	// "0.1" is a Dayward 0.6 message (MESSAGES.md §5): refused, not upgraded.
	for _, version := range []string{"0.1", "0.3", "0.2.0", "", "1"} {
		_, err := dayward.DecodeProtocolMessage(messageJSON(version, "ctx-1", "proposal", proposalJSON))
		if !errors.Is(err, dayward.ErrUnsupportedProtocolVersion) {
			t.Fatalf("version %q: got %v", version, err)
		}
	}
	// Before the body is interpreted at all.
	_, err := dayward.DecodeProtocolMessage(messageJSON("0.1", "ctx-1", "proposal", `{"unknown":1}`))
	if dayward.ReasonOf(err) != "unsupported_protocol_version" {
		t.Fatalf("got %v", err)
	}
	// Before body_type and intent: a later version may carry values of either
	// that this build does not know.
	for version, want := range map[string]dayward.Reason{
		"0.1": dayward.ReasonUnsupportedProtocolVersion,
		"0.3": dayward.ReasonUnsupportedProtocolVersion,
		"0.2": dayward.ReasonUnknownBodyType,
	} {
		later := messageJSON(version, "ctx-1", "poll", `{}`)
		for name, input := range map[string][]byte{
			"unknown body_type":            later,
			"unknown intent and body_type": bytes.Replace(later, []byte("meet.invite.v1"), []byte("meet.poll.v2"), 1),
			"no intent":                    bytes.Replace(later, []byte(`,"intent":"meet.invite.v1"`), nil, 1),
		} {
			if _, err := dayward.DecodeProtocolMessage(input); dayward.ReasonOf(err) != want {
				t.Fatalf("version %s, %s: got %v", version, name, err)
			}
		}
	}
	intent := bytes.Replace(messageJSON("0.3", "ctx-1", "proposal", proposalJSON), []byte("meet.invite.v1"), []byte("meet.poll.v2"), 1)
	if _, err := dayward.DecodeProtocolMessage(intent); !errors.Is(err, dayward.ErrUnsupportedProtocolVersion) {
		t.Fatalf("unknown intent: got %v", err)
	}
	if _, err := dayward.DecodeProtocolMessage(messageJSON("0.2", "ctx-1", "proposal", proposalJSON)); err != nil {
		t.Fatal(err)
	}
	// A bare header carries no version rule.
	header, err := dayward.DecodeMessageHeader([]byte(`{"context_id":"c","message_id":"m","protocol_version":"0.2","sent_at":"2026-08-02T12:34:56Z"}`))
	if err != nil || header.ProtocolVersion != "0.2" {
		t.Fatalf("bare header: got %+v, %v", header, err)
	}
}

// TestHeaderIDsAndProposalIDAreUnrestricted: MESSAGES.md §9.2 and §10.2.
func TestHeaderIDsAndProposalIDAreUnrestricted(t *testing.T) {
	for _, id := range []string{"", " ", strings.Repeat("c", 129), strings.Repeat("c", 5000), "Кава"} {
		m, err := dayward.DecodeProtocolMessage(messageJSON("0.2", id, "proposal", proposalJSON))
		if err != nil || m.Header.ContextID != id {
			t.Fatalf("context_id of %d bytes: %v", len(id), err)
		}
	}
	withID := func(id string) []byte {
		return messageJSON("0.2", "ctx-1", "proposal", strings.Replace(proposalJSON, `"p-1"`, `"`+id+`"`, 1))
	}
	if _, err := dayward.DecodeProtocolMessage(withID(" ")); err != nil {
		t.Fatalf("proposal_id is checked for emptiness only, with no trim: %v", err)
	}
	if _, err := dayward.DecodeProtocolMessage(withID("")); !errors.Is(err, dayward.ErrMalformedPayload) {
		t.Fatalf("an empty proposal_id must be refused, got %v", err)
	}
}

// TestNonceIsLowercaseOnceDecoded: the same 16 bytes must be one string, or a
// seen-set keyed on the decoded nonce misses a replay.
func TestNonceIsLowercaseOnceDecoded(t *testing.T) {
	const upper, lower = "ABCDEF0123456789ABCDEF0123456789", "abcdef0123456789abcdef0123456789"
	m, err := dayward.DecodeProtocolMessage(messageJSON("0.2", "ctx-1", "finalize",
		`{"nonce":"`+upper+`","proposal_id":"p-1","slot":`+slotJSON+`}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := m.Body.(*dayward.FinalizeBody).Nonce; got != lower {
		t.Fatalf("finalize nonce %q", got)
	}
	m, err = dayward.DecodeProtocolMessage(messageJSON("0.2", "ctx-1", "outcome",
		`{"nonce":"`+upper+`","outcome":"finalized","slot":`+slotJSON+`}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := m.Body.(*dayward.NegotiationOutcome).Nonce; got == nil || *got != lower {
		t.Fatalf("outcome nonce %v", got)
	}
}

func TestRoundIsAnExactInteger(t *testing.T) {
	counter := func(round string) []byte {
		return messageJSON("0.2", "ctx-1", "counter", strings.Replace(proposalJSON, `"slots"`, `"round":`+round+`,"slots"`, 1))
	}
	for _, round := range []string{"1", "1.0", "1e0", "10e-1"} {
		if _, err := dayward.DecodeProtocolMessage(counter(round)); err != nil {
			t.Fatalf("round %s: %v", round, err)
		}
	}
	for _, round := range []string{"1." + strings.Repeat("0", 100) + "1", "1e600000000", "1e-600000000", `"1"`, "true"} {
		if _, err := dayward.DecodeProtocolMessage(counter(round)); !errors.Is(err, dayward.ErrMalformedPayload) {
			t.Fatalf("round %.20s: got %v", round, err)
		}
	}
}

// TestBase64RefusesLineBreaks: encoding/base64 skips CR and LF even when Strict.
func TestBase64RefusesLineBreaks(t *testing.T) {
	for _, lineBreak := range []string{`\n`, `\r`, `\r\n`} {
		input := strings.Replace(string(connectRequestJSON("s-1")), "6PmgKosY", "6Pmg"+lineBreak+"KosY", 1)
		if _, err := dayward.DecodeConnectRequest([]byte(input)); !errors.Is(err, dayward.ErrMalformedAgreementKey) {
			t.Fatalf("agreement_public_key with %s: got %v", lineBreak, err)
		}
	}
	link := inviteLink("https://"+dayward.DefaultLinkHost, "/i/ctx-1")
	if _, _, err := (dayward.LinkConfig{}).ParseInviteLink(link); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{link + "\n", link + "\r\n", strings.Replace(link, "#p=", "#p=\n", 1)} {
		if _, _, err := (dayward.LinkConfig{}).ParseInviteLink(bad); !errors.Is(err, dayward.ErrInvalidLink) {
			t.Fatalf("a line break in the link: got %v", err)
		}
	}
}

// TestStrictJSONRefusesMalformedText: encoding/json would replace each of these
// with U+FFFD and read a string the sender never wrote.
func TestStrictJSONRefusesMalformedText(t *testing.T) {
	withName := func(name string) []byte {
		return []byte(strings.Replace(string(connectRequestJSON("s-1")), `"Alex"`, `"`+name+`"`, 1))
	}
	for _, name := range []string{
		"\xff", "a\xc3", "\xed\xa0\x80",
		`@ud800`, `@uDBFF`, `@udc00`, `@ud800x`, `@ud800@u0041`, `@ud800@ud800@udc00`, `@udc00@ud800`,
	} {
		_, err := dayward.DecodeConnectRequest(withName(strings.ReplaceAll(name, "@", `\`)))
		if !errors.Is(err, dayward.ErrMalformedPayload) {
			t.Fatalf("display_name %q: got %v", name, err)
		}
	}
	for name, want := range map[string]string{
		`@ud83d@ude00`: "😀", // a proper pair
		`@@ud800`:      `@ud800`,
	} {
		got, err := dayward.DecodeConnectRequest(withName(strings.ReplaceAll(name, "@", `\`)))
		if err != nil || got.DisplayName != strings.ReplaceAll(want, "@", `\`) {
			t.Fatalf("display_name %q: got %+v, %v", name, got, err)
		}
	}
}

func inviteLink(origin, path string) string {
	return origin + path + "#p=" + base64.RawURLEncoding.EncodeToString(messageJSON("0.2", "ctx-1", "proposal", proposalJSON))
}

// TestLinkGrammarIsCheckedOnTheRawString: no URL normalisation may turn a link
// outside TRANSPORT.md §14.2 into one inside it.
func TestLinkGrammarIsCheckedOnTheRawString(t *testing.T) {
	const host = "share.example.com"
	cfg := dayward.LinkConfig{Host: host}
	if _, _, err := cfg.ParseInviteLink(inviteLink("https://"+host, "/i/ctx-1")); err != nil {
		t.Fatal(err)
	}
	for name, link := range map[string]string{
		"userinfo":            inviteLink("https://evil@"+host, "/i/ctx-1"),
		"port":                inviteLink("https://"+host+":443", "/i/ctx-1"),
		"bad port":            inviteLink("https://"+host+":99999", "/i/ctx-1"),
		"leading space":       inviteLink(" https://"+host, "/i/ctx-1"),
		"uppercase scheme":    inviteLink("HTTPS://"+host, "/i/ctx-1"),
		"uppercase host":      inviteLink("https://Share.example.com", "/i/ctx-1"),
		"percent-encoding":    inviteLink("https://"+host, "/i/ctx%2D1"),
		"query":               inviteLink("https://"+host, "/i/ctx-1?x=1"),
		"dot segments":        inviteLink("https://"+host, "/x/../i/ctx-1"),
		"control character":   inviteLink("https://"+host, "/i/ctx\t-1"),
		"no path":             inviteLink("https://"+host, ""),
		"backslash authority": inviteLink(`https://evil.example\@`+host, "/i/ctx-1"),
	} {
		if _, _, err := cfg.ParseInviteLink(link); err == nil {
			t.Errorf("%s: accepted %q", name, link)
		}
	}
}
