package dayward

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Link carriage (TRANSPORT.md §14). The connect handshake, and optionally a
// negotiation, travel as URLs a HUMAN forwards.
//
// The payload rides in the FRAGMENT for a specific reason: fragments are never
// transmitted to the origin server, so opening one of these links performs no
// network request and the payload never touches the host named in it.

// DefaultLinkHost is the host the shared vectors use, a reserved name that serves
// nothing: set LinkConfig.Host to your own. The host is configuration,
// not protocol — but a client MUST pin one and reject links from any other host.
const DefaultLinkHost = "share.example.com"

// Link grammar constants.
const (
	InvitePathPrefix = "/i/"
	FragmentPrefix   = "p="
	// ConnectFragmentPrefix: since wire 0.2 a connect link's fragment is "j="
	// followed by the leg's compact JWS verbatim — no {"jws":…} wrapper and no
	// second base64 layer (TRANSPORT.md §14.2).
	ConnectFragmentPrefix = "j="
	// MaxConnectLinkUTF8Bytes: every connect link MUST stay at or under this
	// (pasted into chats, rendered as a QR). Enforced when BUILDING a link
	// (link_too_long); receivers do not refuse longer links yet (shared
	// resolution 8).
	MaxConnectLinkUTF8Bytes = 1536

	// MaxFragmentUTF8Bytes bounds the fragment text BEFORE base64 decoding, and
	// is measured in UTF-8 BYTES, not characters. Measuring in characters is a
	// real bug: the fragment is untrusted text that has not yet been proven to
	// be base64url at all, and a fragment of 4-byte emoji passes a
	// 32768-character check while occupying four times that in memory.
	MaxFragmentUTF8Bytes = 32768

	// MaxDecodedPayloadBytes bounds the decoded bytes BEFORE JSON decoding. A
	// JSON decoder materialises the entire value tree in memory before any
	// field-level validation runs, so field caps are real guards that run too
	// late to bound the expensive step.
	MaxDecodedPayloadBytes = 24576

	// MaxContextIDLinkScalars is the /i/ path segment's cap.
	MaxContextIDLinkScalars = 128
)

// A ConnectLeg is one of the three connect link families. Each has its OWN path
// prefix and its own pinned JWS purpose. Three prefixes rather than one
// disambiguated by payload content is deliberate: a link built for one leg can
// never be fed to the function that expects another.
//
// The prefix is NOT a security boundary. SignedConnectRequest and
// SignedConnectAccept have the identical JSON shape {"jws":"…"}, so a leg-2
// payload delivered under the leg-1 prefix parses cleanly — only the pinned
// purpose header catches it, one layer later. Nothing may be trusted until then.
type ConnectLeg struct {
	name    string
	prefix  string
	purpose Purpose
}

// The three connect legs.
var (
	ConnectLegRequest = ConnectLeg{"connect_request", "/connect/", PurposeConnectRequest}
	ConnectLegAccept  = ConnectLeg{"connect_accept", "/connect-accept/", PurposeConnectAccept}
	ConnectLegAck     = ConnectLeg{"connect_ack", "/connect-ack/", PurposeConnectAck}
)

// String returns the leg's machine name.
func (l ConnectLeg) String() string { return l.name }

// PathPrefix returns the leg's path prefix, including both slashes.
func (l ConnectLeg) PathPrefix() string { return l.prefix }

// Purpose returns the JWS purpose this leg's payload must be signed under.
func (l ConnectLeg) Purpose() Purpose { return l.purpose }

// LinkConfig pins the host a client will accept and mint links for.
type LinkConfig struct {
	// Host must equal the whole authority of the URL, letter case included, so
	// a link with userinfo or a port is refused. Empty means DefaultLinkHost; a
	// client should always set its own.
	Host string
}

func (cfg LinkConfig) host() string {
	if cfg.Host == "" {
		return DefaultLinkHost
	}
	return cfg.Host
}

// parsedLink is the grammar-level result: the path segment and the raw,
// still-undecoded fragment payload text.
type parsedLink struct {
	segment string
	payload string
}

// parseCommon applies TRANSPORT.md §14.2 up to but not including base64
// decoding. The order is normative: scheme is checked FIRST, before host or
// path, so a link this application would never mint is refused before any of
// its other components is trusted.
//
// The raw string is checked as it arrived, with no URL normalisation: nothing
// may turn a link outside the grammar into one inside it. Percent-encoding, a
// query or a second segment fails the segment's own charset check, in the caller.
func (cfg LinkConfig) parseCommon(raw, prefix, fragmentPrefix string, segmentEmpty Reason) (*parsedLink, error) {
	// The fragment's size cap must be measured on the bytes that actually
	// arrived.
	head, fragment, hasFragment := strings.Cut(raw, "#")
	rest, ok := strings.CutPrefix(head, "https://")
	if !ok {
		return nil, fail(ReasonWrongScheme, "the scheme must be exactly https")
	}
	if strings.ContainsRune(raw, ' ') || hasASCIIControl(raw) {
		return nil, fail(ReasonInvalidLink, "the link contains a space or a control character")
	}
	authority, path := rest, ""
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		authority, path = rest[:i], rest[i:]
	}
	if authority != cfg.host() {
		return nil, fail(ReasonWrongHost, "link host is not the pinned host")
	}
	segment, ok := strings.CutPrefix(path, prefix)
	if !ok {
		return nil, fail(ReasonUnsupportedPath, "path does not carry the expected prefix")
	}
	if segment == "" {
		return nil, fail(segmentEmpty, "path segment is empty")
	}
	if !hasFragment || fragment == "" {
		return nil, fail(ReasonMissingFragment, "the payload rides in the fragment and there is none")
	}
	if fragmentPrefix == ConnectFragmentPrefix && strings.HasPrefix(fragment, FragmentPrefix) {
		// The 0.6 connect grammar (shared resolution 7: invalid_link for now).
		return nil, fail(ReasonInvalidLink, `a connect link carries "j=", not the 0.6 "p=" fragment`)
	}
	payload, ok := strings.CutPrefix(fragment, fragmentPrefix)
	if !ok || payload == "" {
		return nil, fail(ReasonInvalidFragmentPayload, "the fragment must begin with the literal "+fragmentPrefix)
	}
	// Byte-counted, and before any decode.
	if len(payload) > MaxFragmentUTF8Bytes {
		return nil, fail(ReasonPayloadTooLarge, "fragment exceeds its UTF-8 byte cap")
	}
	return &parsedLink{segment: segment, payload: payload}, nil
}

// decodeFragment turns the fragment text into payload bytes, enforcing the
// second cap before the JSON decoder sees anything.
func decodeFragment(payload string) ([]byte, error) {
	// encoding/base64 skips CR and LF even in Strict mode.
	if strings.ContainsAny(payload, "\r\n") {
		return nil, fail(ReasonInvalidFragmentPayload, "fragment contains a line break")
	}
	data, err := b64url.DecodeString(payload)
	if err != nil {
		return nil, failCause(ReasonInvalidFragmentPayload, "fragment is not unpadded base64url", err)
	}
	if len(data) > MaxDecodedPayloadBytes {
		return nil, fail(ReasonPayloadTooLarge, "decoded payload exceeds its byte cap")
	}
	return data, nil
}

// validContextID applies the /i/ segment charset: [A-Za-z0-9._-], at most 128
// scalars. A "/" would make the remainder multi-segment.
func validContextID(s string) bool {
	if utf8.RuneCountInString(s) > MaxContextIDLinkScalars {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9',
			c == '.', c == '_', c == '-':
		default:
			return false
		}
	}
	return true
}

// BuildInviteLink renders an /i/ link carrying a whole protocol message.
//
// The payload is NEITHER SIGNED NOR ENCRYPTED. Anyone who can modify the link
// text can rewrite the message freely, and anyone who sees the link reads the
// whole proposal. See ParseInviteLink for what that obliges a receiver to do.
func (cfg LinkConfig) BuildInviteLink(contextID string, m *ProtocolMessage) (string, error) {
	if contextID == "" {
		return "", fail(ReasonMissingContextID, "context id is empty")
	}
	if !validContextID(contextID) {
		return "", fail(ReasonInvalidContextID, "context id is outside [A-Za-z0-9._-] or over its cap")
	}
	if m.Header.ContextID != contextID {
		return "", fail(ReasonContextIDMismatch, "the path segment and the header's context_id disagree")
	}
	payload, err := m.CanonicalJSON()
	if err != nil {
		return "", err
	}
	encoded := b64url.EncodeToString(payload)
	if len(encoded) > MaxFragmentUTF8Bytes {
		return "", fail(ReasonPayloadTooLarge, "fragment would exceed its byte cap")
	}
	return "https://" + cfg.host() + InvitePathPrefix + contextID + "#" + FragmentPrefix + encoded, nil
}

// ParseInviteLink parses an /i/ link.
//
// WHAT THE RETURNED MESSAGE IS NOT. It is unsigned and unauthenticated. It
// tells you nothing about who sent it: do not attribute it, do not display it
// as from a known contact, and do not let it modify any state associated with a
// pair. A finalize arriving this way is attacker-choosable in full, so the
// recorded-proposal binding check is mandatory; a counter can claim any round,
// so the per-context round record is mandatory; and a human must confirm before
// any calendar write or other irreversible effect. Every string in it is
// attacker-controlled text that your UI will render.
func (cfg LinkConfig) ParseInviteLink(raw string) (contextID string, m *ProtocolMessage, err error) {
	link, err := cfg.parseCommon(raw, InvitePathPrefix, FragmentPrefix, ReasonMissingContextID)
	if err != nil {
		return "", nil, err
	}
	if !validContextID(link.segment) {
		return "", nil, fail(ReasonInvalidContextID, "context id is outside [A-Za-z0-9._-] or over its cap")
	}
	data, err := decodeFragment(link.payload)
	if err != nil {
		return "", nil, err
	}
	msg, err := DecodeProtocolMessage(data)
	if err != nil {
		return "", nil, err
	}
	// The path segment is display-only, but the two MUST NOT be allowed to
	// disagree: a tampered segment would otherwise silently relabel which
	// negotiation thread the invite belongs to.
	if msg.Header.ContextID != link.segment {
		return "", nil, fail(ReasonContextIDMismatch, "the path segment and the header's context_id disagree")
	}
	return link.segment, msg, nil
}

// BuildConnectLink renders one of the three /connect* links around a compact
// JWS: https://<host>/<prefix>/<session_id>#j=<compact JWS>. A link over 1536
// UTF-8 bytes is refused (link_too_long).
func (cfg LinkConfig) BuildConnectLink(leg ConnectLeg, sessionID, compactJWS string) (string, error) {
	if !isUUID(sessionID) {
		return "", fail(ReasonInvalidLink, "a connect link's path segment must be a UUID")
	}
	if compactJWS == "" {
		return "", fail(ReasonInvalidLink, "no jws to carry")
	}
	if _, err := splitCompactShape(compactJWS); err != nil {
		return "", err
	}
	link := "https://" + cfg.host() + leg.prefix + sessionID + "#" + ConnectFragmentPrefix + compactJWS
	if len(link) > MaxConnectLinkUTF8Bytes {
		return "", fail(ReasonLinkTooLong, "a connect link must stay at or under 1536 UTF-8 bytes")
	}
	return link, nil
}

// ParseConnectLink parses one of the three /connect* links and returns the
// session id from the path together with the compact JWS the fragment carried.
//
// It runs steps 1–10 of TRANSPORT.md §14.3, in that order, each with its own
// reason: wrong_scheme; invalid_link for a space, control character, user
// information, port, query, percent-escape or dot segment; wrong_host;
// unsupported_path when the path is not the expected leg's prefix (a parser
// MUST be told which leg it expects — hence the leg argument); link_too_long
// over 1536 UTF-8 bytes (§14.4); invalid_link for a path segment that is not a
// UUID; missing_fragment; legacy_protocol for the 0.6 "p=" fragment;
// invalid_fragment_payload for a fragment that is not "j=" + a compact JWS;
// payload_too_large for the §14.4 caps. Steps 11–12 (proof of possession and
// the session binding) are the Verify*Link methods'.
func (cfg LinkConfig) ParseConnectLink(leg ConnectLeg, raw string) (sessionID, compactJWS string, err error) {
	// 1. The scheme.
	rest, ok := strings.CutPrefix(raw, "https://")
	if !ok {
		return "", "", fail(ReasonWrongScheme, "the scheme must be exactly https")
	}
	// 2. The raw text, before the host is trusted for anything.
	for _, r := range raw {
		if r == ' ' || unicode.IsControl(r) {
			return "", "", fail(ReasonInvalidLink, "the link contains a space or a control character")
		}
	}
	head, fragment, hasFragment := strings.Cut(rest, "#")
	authority, path := head, ""
	if i := strings.IndexByte(head, '/'); i >= 0 {
		authority, path = head[:i], head[i:]
	}
	if strings.ContainsAny(authority, "@:") {
		return "", "", fail(ReasonInvalidLink, "a connect link carries no user information and no port")
	}
	if strings.ContainsRune(head, '?') || strings.ContainsRune(raw, '%') {
		return "", "", fail(ReasonInvalidLink, "a connect link carries no query and no percent-escape")
	}
	for _, part := range strings.Split(path, "/") {
		if part == "." || part == ".." {
			return "", "", fail(ReasonInvalidLink, "a connect link carries no dot segment")
		}
	}
	// 3. The host.
	if authority != cfg.host() {
		return "", "", fail(ReasonWrongHost, "link host is not the pinned host")
	}
	// 4. The expected leg's prefix.
	segment, ok := strings.CutPrefix(path, leg.prefix)
	if !ok {
		return "", "", fail(ReasonUnsupportedPath, "path does not carry the expected leg's prefix")
	}
	// 5. The connect-link cap, before anything is decoded (§14.4: SHOULD).
	if len(raw) > MaxConnectLinkUTF8Bytes {
		return "", "", fail(ReasonLinkTooLong, "a connect link is at most 1536 UTF-8 bytes")
	}
	// 6. The path segment is a UUID.
	if !isUUID(segment) {
		return "", "", fail(ReasonInvalidLink, "a connect link's path segment must be a UUID")
	}
	// 7. A fragment, non-empty.
	if !hasFragment || fragment == "" {
		return "", "", fail(ReasonMissingFragment, "the payload rides in the fragment and there is none")
	}
	// 8. "p=" is the 0.6 grammar: the other device must update (§14.2).
	if strings.HasPrefix(fragment, FragmentPrefix) {
		return "", "", fail(ReasonLegacyProtocol, `a Dayward 0.6 "p=" connect link; the other device must update`)
	}
	// 9. "j=", non-empty after it, three base64url segments and two dots.
	compact, ok := strings.CutPrefix(fragment, ConnectFragmentPrefix)
	if !ok || compact == "" {
		return "", "", fail(ReasonInvalidFragmentPayload, `the fragment must be "j=" followed by a compact JWS`)
	}
	parts, err := splitCompactShape(compact)
	if err != nil {
		return "", "", failCause(ReasonInvalidFragmentPayload, "the fragment is not a compact JWS", err)
	}
	// 10. The size caps (§14.4).
	if len(compact) > MaxFragmentUTF8Bytes {
		return "", "", fail(ReasonPayloadTooLarge, "fragment exceeds its UTF-8 byte cap")
	}
	if b64url.DecodedLen(len(parts[1])) > MaxDecodedPayloadBytes {
		return "", "", fail(ReasonPayloadTooLarge, "decoded JWS payload exceeds its byte cap")
	}
	return segment, compact, nil
}

// splitCompactShape checks only that s is three non-empty dot-separated
// base64url segments; the JWS layer does the full §5 checks later.
func splitCompactShape(s string) ([]string, error) {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return nil, fail(ReasonWrongPartCount, "a compact JWS is exactly three dot-separated segments")
	}
	for _, p := range parts {
		if p == "" {
			return nil, fail(ReasonWrongPartCount, "a compact JWS segment may not be empty")
		}
		for i := 0; i < len(p); i++ {
			c := p[i]
			switch {
			case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
			default:
				return nil, fail(ReasonMalformedBase64, "segment contains a character outside the base64url alphabet")
			}
		}
	}
	return parts, nil
}

// The session-id binding check (PROTOCOL.md §8.4, transcript binding) is
// deliberately NOT folded into ParseConnectLink: that function's whole job is
// the grammar layer, before any signature has been checked, and the SIGNED
// session_id it must be compared against does not exist until proof of
// possession has run. It is instead exposed here, bundled with the leg's own
// Verify*JWS call, precisely so a caller cannot do one without the other —
// PLAIN ParseConnectLink + Verify*JWS, called separately, is exactly the
// sequence that reopens the hole this closes if the caller forgets the
// comparison in between: a validly-signed leg minted for one handshake session
// could then be relabelled under a different session's path and still verify.

// proofOfPossessionFailed is TRANSPORT.md §14.3 step 11: a link parser
// reports every JWS failure of a link leg — the pinned purpose header, the
// signature, the signer binding — as proof_of_possession_failed, including
// another leg's valid JWS under this leg's prefix. The JWS layer's own name
// stays in the cause chain for diagnostics. The one exception is a 0.6 header
// (legacy_protocol), passed through so the person learns that the other device
// must update.
func proofOfPossessionFailed(err error) error {
	if ReasonOf(err) == ReasonLegacyProtocol {
		return err
	}
	return failCause(ReasonProofOfPossessionFailed, "the link's JWS failed proof of possession", err)
}

// VerifyConnectRequestLink parses and verifies a leg-1 link in one call,
// refusing with ReasonSessionMismatch if the path segment and the SIGNED
// session_id inside the verified request disagree.
func (cfg LinkConfig) VerifyConnectRequestLink(raw string) (sessionID string, req *ConnectRequest, err error) {
	sessionID, compact, err := cfg.ParseConnectLink(ConnectLegRequest, raw)
	if err != nil {
		return "", nil, err
	}
	req, err = verifyLeg(compact, PurposeConnectRequest, DecodeConnectRequest, func(v *ConnectRequest) string { return v.SigningDID }, proofOfPossessionFailed)
	if err != nil {
		return "", nil, err
	}
	if req.SessionID != sessionID {
		return "", nil, fail(ReasonSessionMismatch, "the signed session_id does not equal the link's path segment")
	}
	return sessionID, req, nil
}

// VerifyConnectAcceptLink parses and verifies a leg-2 link in one call,
// refusing with ReasonSessionMismatch if the path segment and the SIGNED
// session_id inside the verified accept disagree.
func (cfg LinkConfig) VerifyConnectAcceptLink(raw string) (sessionID string, acc *ConnectAccept, err error) {
	sessionID, compact, err := cfg.ParseConnectLink(ConnectLegAccept, raw)
	if err != nil {
		return "", nil, err
	}
	acc, err = verifyLeg(compact, PurposeConnectAccept, DecodeConnectAccept, func(v *ConnectAccept) string { return v.SigningDID }, proofOfPossessionFailed)
	if err != nil {
		return "", nil, err
	}
	if acc.SessionID != sessionID {
		return "", nil, fail(ReasonSessionMismatch, "the signed session_id does not equal the link's path segment")
	}
	return sessionID, acc, nil
}

// VerifyConnectAckLink parses and verifies a leg-3 link in one call, refusing
// with ReasonSessionMismatch if the path segment and the SIGNED session_id
// inside the verified ack disagree.
func (cfg LinkConfig) VerifyConnectAckLink(raw string) (sessionID string, ack *ConnectAck, err error) {
	sessionID, compact, err := cfg.ParseConnectLink(ConnectLegAck, raw)
	if err != nil {
		return "", nil, err
	}
	ack, err = verifyLeg(compact, PurposeConnectAck, DecodeConnectAck, func(v *ConnectAck) string { return v.SigningDID }, proofOfPossessionFailed)
	if err != nil {
		return "", nil, err
	}
	if ack.SessionID != sessionID {
		return "", nil, fail(ReasonSessionMismatch, "the signed session_id does not equal the link's path segment")
	}
	return sessionID, ack, nil
}

// isUUID reports the 8-4-4-4-12 hex shape TRANSPORT.md §14.3 gives for the
// connect path. The protocol layer only requires the general identifier shape,
// so this package applies the rule to the link grammar alone.
func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		c := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f', c >= 'A' && c <= 'F':
		default:
			return false
		}
	}
	return true
}
