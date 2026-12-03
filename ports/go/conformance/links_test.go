package conformance

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	dayward "github.com/idttm/dayward/ports/go"
)

func init() { runners["links"] = runLinks }

// caseURL resolves the case's URL, expanding the url_repeat form the two
// fragment size-boundary cases use so their 32 KB literals need not be inlined.
func caseURL(t *testing.T, c *Case) string {
	t.Helper()
	if u, ok := c.OptStr("url"); ok {
		return u
	}
	raw, ok := c.raw["url_repeat"]
	if !ok {
		t.Fatalf("case %q has neither url nor url_repeat", c.Name)
	}
	var r struct {
		Prefix string `json:"prefix"`
		Unit   string `json:"unit"`
		Count  int    `json:"count"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatalf("case %q: bad url_repeat: %v", c.Name, err)
	}
	return r.Prefix + strings.Repeat(r.Unit, r.Count)
}

func legForURL(u string) (dayward.ConnectLeg, bool) {
	// Longest prefix first: "/connect/" is a prefix of nothing else, but
	// "/connect-accept/" and "/connect-ack/" must not be mistaken for it.
	for _, leg := range []dayward.ConnectLeg{dayward.ConnectLegAccept, dayward.ConnectLegAck, dayward.ConnectLegRequest} {
		if strings.Contains(u, leg.PathPrefix()) {
			return leg, true
		}
	}
	return dayward.ConnectLeg{}, false
}

func runLinks(t *testing.T, s *Set, c *Case) {
	// The set publishes the grammar constants; check this port pins the same
	// ones before running a single case through them.
	if want, ok := topString(s, "host"); ok && want != dayward.DefaultLinkHost {
		t.Fatalf("this port pins host %q, the set says %q", dayward.DefaultLinkHost, want)
	}
	if want, ok := topInt(s, "max_fragment_utf8_bytes"); ok && int(want) != dayward.MaxFragmentUTF8Bytes {
		t.Fatalf("fragment cap %d, set says %d", dayward.MaxFragmentUTF8Bytes, want)
	}
	if want, ok := topInt(s, "max_decoded_payload_bytes"); ok && int(want) != dayward.MaxDecodedPayloadBytes {
		t.Fatalf("decoded cap %d, set says %d", dayward.MaxDecodedPayloadBytes, want)
	}

	cfg := dayward.LinkConfig{}
	raw := caseURL(t, c)

	if leg, isConnect := legForURL(raw); isConnect {
		runConnectLink(t, c, cfg, leg, raw)
		return
	}
	runInviteLink(t, c, cfg, raw)
}

func runInviteLink(t *testing.T, c *Case, cfg dayward.LinkConfig, raw string) {
	contextID, msg, err := cfg.ParseInviteLink(raw)
	if c.Expected(t) == "reject" {
		checkReject(t, c, err, reason)
		return
	}
	checkAccept(t, c, err)

	// An /i/ link is fully reproducible — there is no signature at this layer —
	// so a port that agrees about canonical bytes rebuilds this exact URL.
	rebuilt, err := cfg.BuildInviteLink(contextID, msg)
	if err != nil {
		t.Fatalf("rebuilding the link failed: %v", err)
	}
	if rebuilt != raw {
		t.Fatalf("rebuilt link differs\n got: %s\nwant: %s", rebuilt, raw)
	}
	if want, ok := c.OptStr("payload_json_b64"); ok {
		_ = want
		got, err := msg.CanonicalJSON()
		if err != nil {
			t.Fatalf("re-encoding the message failed: %v", err)
		}
		if wantBytes := c.B64(t, "payload_json_b64"); string(got) != string(wantBytes) {
			t.Fatalf("payload bytes differ\n got: %s\nwant: %s", got, wantBytes)
		}
	}
}

// runConnectLink drives the leg-specific, session-bound verifier
// (link.go's Verify*ConnectLink methods) for every /connect* case. That single
// call covers all four rejected_at stages the vectors name: link_parse and
// payload_decode surface from the grammar/shape decode inside it; jws_purpose_check
// surfaces from the pinned-header check inside Verify*JWS; session_id_binding_check
// surfaces from the session comparison the wrapper performs before returning —
// there is no separate "check the grammar, then maybe check the signature" branch
// to get out of step with which stage a given case actually needs.
func runConnectLink(t *testing.T, c *Case, cfg dayward.LinkConfig, leg dayward.ConnectLeg, raw string) {
	sessionID, err := verifyConnectLink(cfg, leg, raw)

	if c.Expected(t) == "reject" {
		checkReject(t, c, err, reason)
		return
	}
	checkAccept(t, c, err)

	_, compact, parseErr := cfg.ParseConnectLink(leg, raw)
	if parseErr != nil {
		t.Fatalf("case %q: re-parsing an accepted link failed: %v", c.Name, parseErr)
	}
	if want, ok := c.OptStr("payload_jws"); ok && compact != want {
		t.Fatalf("fragment JWS differs from payload_jws")
	}
	if want, ok := c.OptInt("url_utf8_bytes"); ok && int64(len(raw)) != want {
		t.Fatalf("link is %d UTF-8 bytes, vector says %d", len(raw), want)
	}
	if len(raw) > dayward.MaxConnectLinkUTF8Bytes {
		t.Fatalf("link is %d bytes, over the 1536-byte cap", len(raw))
	}
	rebuilt, err := cfg.BuildConnectLink(leg, sessionID, compact)
	if err != nil {
		t.Fatalf("rebuilding the connect link failed: %v", err)
	}
	if rebuilt != raw {
		t.Fatalf("rebuilt link differs\n got: %s\nwant: %s", rebuilt, raw)
	}
	if c.Has("carrier_b64u") {
		checkLinkCarrier(t, c, leg, compact)
	}
}

// checkLinkCarrier checks a leg-2 or leg-3 link's real, signed PQ carrier:
// size, hash (= the link's pq_carrier_hash and the relay messageId), mailbox,
// selection by hash, and the full carrier verification against the link.
func checkLinkCarrier(t *testing.T, c *Case, leg dayward.ConnectLeg, compact string) {
	carrier := c.B64(t, "carrier_b64u")
	if want := c.Int(t, "carrier_bytes"); int64(len(carrier)) != want {
		t.Fatalf("carrier is %d bytes, vector says %d", len(carrier), want)
	}
	hash := dayward.PQCarrierHash(carrier)
	if hex.EncodeToString(hash) != c.Str(t, "carrier_hash_hex") || hex.EncodeToString(hash) != c.Str(t, "carrier_message_id") {
		t.Fatalf("carrier hash / messageId differ")
	}
	if _, _, err := dayward.SelectPQCarrier([][]byte{[]byte("junk"), carrier}, hash); err != nil {
		t.Fatalf("selecting the carrier failed: %v", err)
	}
	var capability, linkHash []byte
	switch leg {
	case dayward.ConnectLegAccept:
		acc, err := dayward.VerifyConnectAcceptJWS(compact)
		if err != nil {
			t.Fatal(err)
		}
		capability, linkHash = acc.PQCarrierCapability, acc.PQCarrierHash
		if _, err := dayward.VerifyAcceptCarrier(carrier, acc); err != nil {
			t.Fatalf("leg-2 carrier does not verify: %v", err)
		}
	case dayward.ConnectLegAck:
		ack, err := dayward.VerifyConnectAckJWS(compact)
		if err != nil {
			t.Fatal(err)
		}
		capability, linkHash = ack.PQCarrierCapability, ack.PQCarrierHash
		// links.json's leg-3 case does not carry leg 1's commitment; use the
		// carrier's own key in its place (shared resolution 17).
		payload, err := dayward.PeekJWSPayload(string(carrier), dayward.PurposeConnectAckCarrier)
		if err != nil {
			t.Fatal(err)
		}
		ackCarrier, err := dayward.DecodeConnectAckCarrier(payload)
		if err != nil {
			t.Fatal(err)
		}
		commitment := dayward.PQSigningKeyCommitment(ackCarrier.PQSigningPublicKey)
		if _, err := dayward.VerifyAckCarrier(carrier, ack, commitment); err != nil {
			t.Fatalf("leg-3 carrier does not verify: %v", err)
		}
	default:
		t.Fatalf("leg %s has no carrier", leg)
	}
	if !bytes.Equal(linkHash, hash) {
		t.Fatalf("the link's pq_carrier_hash is not the carrier's SHA-256")
	}
	mailbox, err := dayward.PQCarrierMailbox(capability)
	if err != nil || mailbox != c.Str(t, "carrier_mailbox") {
		t.Fatalf("carrier mailbox %s (%v), vector says %s", mailbox, err, c.Str(t, "carrier_mailbox"))
	}
}

func verifyConnectLink(cfg dayward.LinkConfig, leg dayward.ConnectLeg, raw string) (sessionID string, err error) {
	switch leg {
	case dayward.ConnectLegRequest:
		sessionID, _, err = cfg.VerifyConnectRequestLink(raw)
	case dayward.ConnectLegAccept:
		sessionID, _, err = cfg.VerifyConnectAcceptLink(raw)
	default:
		sessionID, _, err = cfg.VerifyConnectAckLink(raw)
	}
	return sessionID, err
}

func topString(s *Set, key string) (string, bool) {
	raw, ok := s.Top[key]
	if !ok {
		return "", false
	}
	var v string
	if json.Unmarshal(raw, &v) != nil || v == "" {
		return "", false
	}
	return v, true
}

func topInt(s *Set, key string) (int64, bool) {
	raw, ok := s.Top[key]
	if !ok {
		return 0, false
	}
	var v int64
	if json.Unmarshal(raw, &v) != nil {
		return 0, false
	}
	return v, true
}
