// Package relay is a client for the Dayward HTTPS mailbox binding
// (TRANSPORT.md §13).
//
// The relay is a dumb, append-only mailbox keyed by a 64-hex-character mailbox
// id. It stores opaque strings and hands them back in arrival order; it performs
// no authentication, holds no keys and never decrypts anything.
//
// # The mailbox id is a bearer capability
//
// Possession of the mailbox id is the ENTIRE access control: anyone holding one
// can read and write that mailbox. For an active pair the id is
// dayward.MailboxAddress, never the bare pairId (TRANSPORT.md §13.11); the
// identifiers here that say PairID take that mailbox id. This package therefore
// refuses any base URL that is not https (loopback excepted), refuses HTTP
// redirects — a 3xx would re-send the capability-bearing URL wherever Location
// points — disables cookies and on-disk caching, and never puts a mailbox id in
// an error value. Note that this last one is not free in Go: net/http's own
// errors carry the full failing URL. Every transport error is replaced here with
// a value-free one for exactly that reason.
//
// # This is NOT the Dayward protocol wire format
//
// The mailbox API is camelCase with integer Unix-second timestamps and nothing
// signed or hashed. Do not reuse the protocol encoder here and do not reuse this
// one for protocol types: the two must be able to version independently.
package relay

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/idttm/dayward/ports/go/internal/exactint"
	"github.com/idttm/dayward/ports/go/internal/strictjson"
)

// Limits the server enforces and this client preflights, so a request that
// cannot succeed never leaves the device (TRANSPORT.md §13.5).
const (
	// PairIDLength is exact: ^[a-f0-9]{64}$. Uppercase hex is valid hex and is
	// still refused, because the server's pattern is lowercase-only. Being more
	// lenient than the server is a bug here, not a kindness.
	PairIDLength = 64

	// MaxMessageIDBytes is inclusive. A messageId MUST also be unpredictable:
	// dedupe is first-writer-wins, so anyone who can guess your next id and
	// holds the mailbox id can squat it with a garbage body and your real message
	// is then accepted-and-discarded as a duplicate. Use a CSPRNG (a UUID).
	MaxMessageIDBytes = 256

	// MaxBodyBytes is inclusive and counts UTF-8 BYTES.
	MaxBodyBytes = 65536

	// DefaultListLimit and MaxListLimit bound a list page. A client should clamp
	// rather than let an over-limit request round-trip into a bad_request.
	DefaultListLimit = 100
	MaxListLimit     = 500

	// DefaultRetryAfterSeconds is the fallback when a 429 carries no usable
	// Retry-After — the same default the server uses.
	DefaultRetryAfterSeconds = 60

	// MaxRetryAfterSeconds clamps an absurd Retry-After.
	MaxRetryAfterSeconds = 3600

	// MaxListResponseBytes is the most a client buffers for one list response,
	// whatever page size was asked for. Client.List asks for fewer rows when a
	// page is larger.
	MaxListResponseBytes = 8 << 20

	// MaxInteroperableSeq is the exact IEEE-754 safe-integer ceiling used by
	// the JavaScript relay implementation (2^53 - 1).
	MaxInteroperableSeq int64 = 9_007_199_254_740_991
	// MaxCursorAdvance bounds one unauthenticated relay page's forward jump.
	MaxCursorAdvance int64 = 1_000_000
)

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

// Code is a relay error classification.
type Code string

// The nine codes the relay pins, plus the local classification for a response
// this build cannot make sense of.
const (
	CodeNotFound         Code = "not_found"
	CodeMethodNotAllowed Code = "method_not_allowed"
	CodeBadRequest       Code = "bad_request"
	CodeBadMessageID     Code = "bad_message_id"
	CodeBadCursor        Code = "bad_cursor"
	CodeBodyTooLarge     Code = "body_too_large"
	CodeMailboxFull      Code = "mailbox_full"
	CodeRateLimited      Code = "rate_limited"
	CodeInternalError    Code = "internal_error"

	// CodeUndecodable is not a server code. It means the response carried no
	// error code this build recognises, and the status is kept for diagnosis.
	CodeUndecodable Code = "undecodable"

	// CodeBadPairID is client-side only: the preflight refused a mailbox id
	// before any request was made.
	CodeBadPairID Code = "bad_pair_id"

	// CodeTransport is client-side only: the request never produced an HTTP
	// response. It is deliberately value-free.
	CodeTransport Code = "transport"

	// CodeResponseTooLarge is client-side only: a success response was larger
	// than this client buffers, even for a page of one message.
	CodeResponseTooLarge Code = "response_too_large"
)

// Error is every failure this package reports. It never carries a mailbox id,
// a URL, or any other capability-bearing value.
type Error struct {
	Code Code
	// Status is the HTTP status, meaningful for CodeUndecodable.
	Status int
	// RetryAfter is the backoff in seconds, set for CodeRateLimited.
	RetryAfter int
	// Detail is human text authored by this package, never by the server.
	// Server-authored `message` text is deliberately not propagated here: it
	// must never be shown to a user as authoritative.
	Detail string
}

func (e *Error) Error() string {
	s := "relay: " + string(e.Code)
	if e.Code == CodeUndecodable {
		s += " (status " + strconv.Itoa(e.Status) + ")"
	}
	if e.Code == CodeRateLimited {
		s += " (retry after " + strconv.Itoa(e.RetryAfter) + "s)"
	}
	if e.Detail != "" {
		s += ": " + e.Detail
	}
	return s
}

// Is matches a bare sentinel with the same Code, so errors.Is(err,
// relay.ErrRateLimited) holds whatever the retry delay was.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && t.Code == e.Code && t.Status == 0 && t.RetryAfter == 0 && t.Detail == ""
}

// Sentinels for errors.Is.
var (
	ErrNotFound         = &Error{Code: CodeNotFound}
	ErrMethodNotAllowed = &Error{Code: CodeMethodNotAllowed}
	ErrBadRequest       = &Error{Code: CodeBadRequest}
	ErrBadMessageID     = &Error{Code: CodeBadMessageID}
	ErrBadCursor        = &Error{Code: CodeBadCursor}
	ErrBodyTooLarge     = &Error{Code: CodeBodyTooLarge}
	ErrMailboxFull      = &Error{Code: CodeMailboxFull}
	ErrRateLimited      = &Error{Code: CodeRateLimited}
	ErrInternalError    = &Error{Code: CodeInternalError}
	ErrUndecodable      = &Error{Code: CodeUndecodable}
	ErrBadPairID        = &Error{Code: CodeBadPairID}
	ErrTransport        = &Error{Code: CodeTransport}
	ErrResponseTooLarge = &Error{Code: CodeResponseTooLarge}
)

// CodeOf returns the Code of the first *Error in err's chain, or the empty
// string when err did not come from this package.
func CodeOf(err error) Code {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// Retryable reports whether a caller should try again later.
//
// mailbox_full is NOT retryable. There is no drain operation: the list endpoint
// is read-only, there is no acknowledge and no delete, and the only thing that
// removes a row is the 30-day retention timer. A mailbox that reaches its row
// cap refuses sends for up to 30 days. Surface it to a human; do not retry it
// silently.
func (e *Error) Retryable() bool {
	switch e.Code {
	case CodeRateLimited:
		return true
	case CodeInternalError, CodeTransport:
		return true
	default:
		return false
	}
}

var codesByName = map[string]Code{
	string(CodeNotFound):         CodeNotFound,
	string(CodeMethodNotAllowed): CodeMethodNotAllowed,
	string(CodeBadRequest):       CodeBadRequest,
	string(CodeBadMessageID):     CodeBadMessageID,
	string(CodeBadCursor):        CodeBadCursor,
	string(CodeBodyTooLarge):     CodeBodyTooLarge,
	string(CodeMailboxFull):      CodeMailboxFull,
	string(CodeRateLimited):      CodeRateLimited,
	string(CodeInternalError):    CodeInternalError,
}

// Classify maps an HTTP status, a response body and a Retry-After header value
// to a typed error (TRANSPORT.md §13.4).
//
// Three rules, and the second one is the fail-safe that matters:
//
//  1. The `error` code STRING is the source of truth for classification, not the
//     HTTP status — and that holds even on a 429. A port that switches on the
//     status gets error_code_disagrees_with_status backwards, AND lets a
//     recognised code riding a 429 — say `429 {"error":"not_found"}` — get
//     silently reclassified as rate-limited, turning a terminal failure into a
//     retryable one.
//  2. A 429 classifies as rate-limited only as a FALLBACK, when there is no
//     recognised code to read: the body is absent, undecodable, or names a
//     code this build does not recognise. Retry-After is a header-level signal
//     independent of the JSON, and an edge proxy in front of the relay can emit
//     a differently-shaped 429 — this rule is what stops that backoff signal
//     being thrown away. It must NOT fire when the body legitimately names one
//     of the other eight codes: that would discard a specific, actionable
//     answer the server just gave.
//  3. Any other status with an unrecognised or undecodable code is opaque. Do
//     not guess.
//
// The status and the header are read HERE, before any caller applies a
// response-size ceiling — reading them after would defeat rule 2 exactly when
// it is needed, because an oversized non-JSON block page is precisely the case.
func Classify(status int, body []byte, retryAfterHeader string) *Error {
	retryAfter, haveRetryAfter := parseRetryAfter(retryAfterHeader)

	var payload struct {
		Error *string `json:"error"`
	}
	code := ""
	if len(body) > 0 && strictjson.UnmarshalRelay(body, &payload) == nil && payload.Error != nil {
		code = *payload.Error
	}

	if k, ok := codesByName[code]; ok {
		// A recognised code always wins, whatever the HTTP status — including a
		// 429 naming something other than "rate_limited" (rule 1).
		e := &Error{Code: k, Status: status}
		if k == CodeRateLimited {
			if !haveRetryAfter {
				retryAfter = DefaultRetryAfterSeconds
			}
			e.RetryAfter = retryAfter
		}
		return e
	}
	if status == 429 {
		// No usable code — absent body, undecodable body, or an unrecognised
		// `error` string — so the 429 fallback preserves the backoff signal
		// rather than discarding it as undecodable (rule 2).
		if !haveRetryAfter {
			retryAfter = DefaultRetryAfterSeconds
		}
		return &Error{Code: CodeRateLimited, Status: status, RetryAfter: retryAfter}
	}
	return &Error{Code: CodeUndecodable, Status: status}
}

// parseRetryAfter reads the integer-seconds form. A non-positive value is
// refused rather than trusted, and an absurd one is clamped.
//
// Zero is refused for the same reason a negative value is: a Retry-After of 0
// seconds on a 429 is not a usable backoff instruction. Honouring it literally
// tells the caller to retry instantly against the very limiter that just
// refused it, which is indistinguishable in effect from having no
// Retry-After at all — so it falls back to the same default (60s) rather
// than being trusted as a literal zero-second wait. (An intermediary in
// front of the relay, e.g. an edge proxy's block page, has been observed
// answering `Retry-After: 0`; the header parses fine, so a bound of `< 0`
// alone lets it straight through.)
func parseRetryAfter(header string) (int, bool) {
	s := strings.TrimSpace(header)
	if s == "" {
		return 0, false
	}
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 {
		return 0, false
	}
	if n > MaxRetryAfterSeconds {
		n = MaxRetryAfterSeconds
	}
	return n, true
}

// ---------------------------------------------------------------------------
// Preflight
// ---------------------------------------------------------------------------

// PreflightPairID applies the server's own pattern for a mailbox id, exactly.
// Every mailbox id has the pairId's shape, whichever rule derived it.
func PreflightPairID(pairID string) error {
	if len(pairID) != PairIDLength {
		return &Error{Code: CodeBadPairID, Detail: "a mailbox id is exactly 64 characters"}
	}
	for i := 0; i < len(pairID); i++ {
		c := pairID[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return &Error{Code: CodeBadPairID, Detail: "a mailbox id is lowercase hex only"}
		}
	}
	return nil
}

// PreflightMessageID applies the 1…256 UTF-8 byte range.
func PreflightMessageID(messageID string) error {
	if n := len(messageID); n < 1 || n > MaxMessageIDBytes {
		return &Error{Code: CodeBadMessageID, Detail: "a messageId is 1 to 256 UTF-8 bytes"}
	}
	if !utf8.ValidString(messageID) {
		return &Error{Code: CodeBadMessageID, Detail: "a messageId must be valid UTF-8"}
	}
	return nil
}

// PreflightBody applies the body cap, counted in UTF-8 BYTES.
//
// Counting characters — or UTF-16 units — lets a body of four-byte characters
// through at four times the cap.
func PreflightBody(body string) error {
	if len(body) > MaxBodyBytes {
		return &Error{Code: CodeBodyTooLarge, Detail: "a body is at most 65536 UTF-8 bytes"}
	}
	return nil
}

// ClampListLimit brings a caller-supplied page size into 1…500.
func ClampListLimit(limit int) int {
	switch {
	case limit <= 0:
		return DefaultListLimit
	case limit > MaxListLimit:
		return MaxListLimit
	default:
		return limit
	}
}

// ---------------------------------------------------------------------------
// Wire types
// ---------------------------------------------------------------------------

// AppendRequest is the POST body.
//
// FIELD ORDER IS DELIBERATE. encoding/json sorts map keys but emits struct
// fields in DECLARATION order, so a struct is the only way to control the bytes
// — and the relay_http vector writes body before messageId. Nothing here is
// signed, so this is tidiness rather than correctness; it is called out because
// the same reflex applied to a protocol type would be a real bug.
type AppendRequest struct {
	Body      string `json:"body"`
	MessageID string `json:"messageId"`
}

// AppendResponse is the 201/200 body. duplicate=true is a SUCCESS, not an
// error: it means an at-least-once retry landed on an already-stored messageId.
// A client that treats it as a failure retries forever.
type AppendResponse struct {
	Duplicate bool  `json:"duplicate"`
	Seq       int64 `json:"seq"`
}

// UnmarshalJSON refuses duplicate members, matches member names exactly and
// accepts every integer token PROTOCOL.md §6.1 rule 10 requires a reader to.
func (r *AppendResponse) UnmarshalJSON(data []byte) error {
	var raw struct {
		Duplicate bool     `json:"duplicate"`
		Seq       exactInt `json:"seq"`
	}
	if err := strictjson.UnmarshalRelay(data, &raw); err != nil {
		return err
	}
	*r = AppendResponse{Duplicate: raw.Duplicate, Seq: int64(raw.Seq)}
	return nil
}

// Message is one stored row.
type Message struct {
	Body      string `json:"body"`
	MessageID string `json:"messageId"`
	// ReceivedAt is stamped by the relay on receipt. It is NOT the sender's
	// sent_at, which lives inside the encrypted body and is invisible here.
	ReceivedAt int64 `json:"receivedAt"`
	Seq        int64 `json:"seq"`
}

type rawMessage struct {
	Body       string   `json:"body"`
	MessageID  string   `json:"messageId"`
	ReceivedAt exactInt `json:"receivedAt"`
	Seq        exactInt `json:"seq"`
}

func (r rawMessage) message() Message {
	return Message{Body: r.Body, MessageID: r.MessageID, ReceivedAt: int64(r.ReceivedAt), Seq: int64(r.Seq)}
}

// UnmarshalJSON decodes as AppendResponse.UnmarshalJSON does.
func (m *Message) UnmarshalJSON(data []byte) error {
	var raw rawMessage
	if err := strictjson.UnmarshalRelay(data, &raw); err != nil {
		return err
	}
	*m = raw.message()
	return nil
}

// ListResponse is the GET body.
type ListResponse struct {
	// Latest is a HIGH-WATER MARK, not a target. It can exceed the highest
	// returned seq in two entirely normal situations: the page was truncated by
	// limit, or rows were deleted by the 30-day retention timer.
	Latest int64 `json:"latest"`
	// Messages is ascending by seq per the contract. Do not depend on it: see
	// NextCursor.
	Messages []Message `json:"messages"`
}

// UnmarshalJSON decodes as AppendResponse.UnmarshalJSON does.
func (r *ListResponse) UnmarshalJSON(data []byte) error {
	var raw struct {
		Latest   exactInt     `json:"latest"`
		Messages []rawMessage `json:"messages"`
	}
	if err := strictjson.UnmarshalRelay(data, &raw); err != nil {
		return err
	}
	out := ListResponse{Latest: int64(raw.Latest)}
	if raw.Messages != nil {
		out.Messages = make([]Message, len(raw.Messages))
		for i, m := range raw.Messages {
			out.Messages[i] = m.message()
		}
	}
	*r = out
	return nil
}

// exactInt is an integer member. 1, 1.0 and 1e0 are all 1; a nonzero fraction,
// a string or a value outside int64 is refused. null leaves it unset.
type exactInt int64

func (n *exactInt) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		return nil
	}
	v, ok := exactint.Parse(string(data))
	if !ok {
		return errors.New("not an exact integer")
	}
	*n = exactInt(v)
	return nil
}

func validAppendResponse(value AppendResponse) bool {
	return value.Seq >= 1 && value.Seq <= MaxInteroperableSeq
}

// MarshalAppendRequest encodes the POST body without Go's default HTML
// escaping, which would rewrite <, > and & in an opaque payload.
func MarshalAppendRequest(req AppendRequest) ([]byte, error) {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(req); err != nil {
		return nil, err
	}
	return []byte(strings.TrimSuffix(b.String(), "\n")), nil
}

// ---------------------------------------------------------------------------
// Cursor
// ---------------------------------------------------------------------------

// NextCursor computes the cursor to use for the next list call, given the page
// just received. It returns ok == false when the page was empty, which means
// "caught up — hold the cursor you already had".
//
// A client MUST advance to the seq of a message actually returned and MUST NOT
// jump to Latest. Setting since = latest silently skips everything in between,
// and because cursor advancement is monotonic that loss is unrecoverable.
//
// This takes the MAXIMUM seq over the page rather than the last element. The
// contract says the page is ascending, but the relay is not trusted: a page
// ending on a spuriously high seq would advance the cursor past undelivered
// messages, permanently.
// `current` is the since value that produced this page. It returns ok == false for an empty
// page or any page whose relay-supplied numbering is not self-consistent; in
// both cases the caller must keep the current cursor.
func NextCursor(page ListResponse, current int64) (int64, bool) {
	if len(page.Messages) == 0 {
		return 0, false
	}
	if current < 0 || current > MaxInteroperableSeq || page.Latest < 0 || page.Latest > MaxInteroperableSeq {
		return 0, false
	}
	highest := page.Messages[0].Seq
	for _, m := range page.Messages {
		if m.Seq < 1 || m.Seq > MaxInteroperableSeq || m.Seq > page.Latest || m.Seq-current > MaxCursorAdvance {
			return 0, false
		}
		if m.Seq > highest {
			highest = m.Seq
		}
	}
	if highest <= current {
		return 0, false
	}
	return highest, true
}

// GapAhead reports whether Latest sits ahead of the cursor once a page came back
// empty — i.e. messages were lost to the retention timer. It is worth
// surfacing, and it is NOT a reason to fast-forward the cursor.
func GapAhead(page ListResponse, cursor int64) bool {
	return len(page.Messages) == 0 && page.Latest > cursor
}
