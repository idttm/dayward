package relay

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/idttm/dayward/ports/go/internal/strictjson"
)

// Client speaks the mailbox binding against one origin.
//
// The mailboxID argument of Append and List is the mailbox id of TRANSPORT.md
// §13.11. For an active pair's long-term mailbox pass dayward.MailboxAddress,
// never the bare pairId, which anyone who saw both DIDs can compute; during
// one-scan pairing pass dayward.OneScanMailbox. All three share the
// 64-lowercase-hex shape PreflightPairID enforces.
//
// The zero value is not usable; construct one with NewClient.
type Client struct {
	baseURL *url.URL
	http    *http.Client
	// maxBytesPerMessage bounds the response this client will buffer for a
	// list, derived from what it asked for and capped at MaxListResponseBytes.
	maxBytesPerMessage int64
	appendResponseCap  int64
	// timeout is one deadline for the whole exchange: connect, request,
	// headers and the body. It is enforced with a context deadline, so it
	// bounds a caller-supplied *http.Client too, whatever its own Timeout.
	timeout time.Duration
}

// DefaultTimeout is the deadline of one HTTP exchange a Client uses unless
// WithTimeout says otherwise. It matches the other ports.
const DefaultTimeout = 30 * time.Second

// Option configures a Client.
type Option func(*Client)

// WithHTTPClient supplies the transport. The client is copied, never modified.
// In the copy the redirect policy and cookie jar are overridden regardless: a 3xx
// would re-send the capability-bearing URL wherever Location points, and a cookie
// jar would persist state keyed by a mailbox. A Timeout set on h still applies.
func WithHTTPClient(h *http.Client) Option {
	return func(c *Client) { c.http = h }
}

// WithTimeout sets the deadline for one whole HTTP exchange (connect, request,
// headers and body). A response that finishes reading at or after it is a
// timeout. A List call that asks again with fewer rows makes several exchanges,
// each with its own deadline; a deadline on the context passed to List bounds
// the whole call. A non-positive value keeps DefaultTimeout.
func WithTimeout(d time.Duration) Option {
	return func(c *Client) {
		if d > 0 {
			c.timeout = d
		}
	}
}

// WithMaxBytesPerMessage sets the per-message allowance used to size the list
// response ceiling, which never exceeds MaxListResponseBytes. The default holds
// one message whose every body byte is a six-character JSON escape. A
// non-positive value keeps the default.
func WithMaxBytesPerMessage(n int64) Option {
	return func(c *Client) {
		if n > 0 {
			c.maxBytesPerMessage = n
		}
	}
}

// NewClient builds a client for baseURL.
//
// The scheme MUST be https. Loopback is the single exception, for development.
// Nothing else is accepted, because a mailbox id is a bearer capability and must
// not cross a plaintext hop.
func NewClient(baseURL string, opts ...Option) (*Client, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil, &Error{Code: CodeBadRequest, Detail: "base URL is not a URL"}
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && isLoopback(u.Hostname())) {
		return nil, &Error{Code: CodeBadRequest, Detail: "the relay base URL must be https (loopback excepted)"}
	}
	c := &Client{
		baseURL:            u,
		maxBytesPerMessage: 6*MaxBodyBytes + 2048,
		appendResponseCap:  8 << 10,
		timeout:            DefaultTimeout,
	}
	for _, o := range opts {
		o(c)
	}
	// A private copy: the caller may share its client (http.DefaultClient, say)
	// with unrelated code. No Timeout is added, so the deadline set in do is the
	// only one and WithTimeout can lengthen it as well as shorten it.
	private := http.Client{}
	if c.http != nil {
		private = *c.http
	}
	private.Jar = nil
	private.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	c.http = &private
	return c, nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// AppendResult is what a successful append reports.
type AppendResult struct {
	Seq int64
	// Duplicate means an at-least-once retry landed on a messageId already
	// stored. It is a SUCCESS. Reuse the same messageId across retries of one
	// logical send — minting a fresh id per attempt defeats the guarantee and
	// double-delivers.
	Duplicate bool
}

// Append writes one message to a mailbox.
func (c *Client) Append(ctx context.Context, mailboxID, messageID, body string) (*AppendResult, error) {
	if err := PreflightPairID(mailboxID); err != nil {
		return nil, err
	}
	if err := PreflightMessageID(messageID); err != nil {
		return nil, err
	}
	if err := PreflightBody(body); err != nil {
		return nil, err
	}
	payload, err := MarshalAppendRequest(AppendRequest{Body: body, MessageID: messageID})
	if err != nil {
		return nil, &Error{Code: CodeBadRequest, Detail: "could not encode the append body"}
	}
	req, err := c.newRequest(ctx, http.MethodPost, c.messagesPath(mailboxID), nil, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	status, header, respBody, err := c.do(req, c.appendResponseCap)
	if err != nil {
		return nil, err
	}
	if status != http.StatusCreated && status != http.StatusOK {
		return nil, Classify(status, respBody, header.Get("Retry-After"))
	}
	var out AppendResponse
	if err := strictjson.UnmarshalRelay(respBody, &out); err != nil {
		return nil, &Error{Code: CodeUndecodable, Status: status, Detail: "append response did not decode"}
	}
	if !validAppendResponse(out) {
		return nil, &Error{Code: CodeUndecodable, Status: status, Detail: "append response carried an unsafe sequence"}
	}
	return &AppendResult{Seq: out.Seq, Duplicate: out.Duplicate}, nil
}

// List reads a page of messages after the exclusive cursor `since`. since = 0
// reads from the beginning.
//
// Page until an empty page comes back: a caller cannot infer truncation from a
// count, because at-least-once duplicates appear in no tally.
//
// A page over the byte ceiling is asked for again with half as many rows, down
// to one. The cursor only advances over rows actually returned, so a smaller
// page loses nothing. Each of those requests has its own deadline, so one call
// may take several times the timeout; a deadline on ctx bounds all of them.
func (c *Client) List(ctx context.Context, mailboxID string, since int64, limit int) (*ListResponse, error) {
	if err := PreflightPairID(mailboxID); err != nil {
		return nil, err
	}
	if since < 0 || since > MaxInteroperableSeq {
		return nil, &Error{Code: CodeBadCursor, Detail: "a cursor is outside the safe integer range"}
	}
	limit = ClampListLimit(limit)
	for {
		page, err := c.listOnce(ctx, mailboxID, since, limit)
		if CodeOf(err) == CodeResponseTooLarge && limit > 1 {
			limit /= 2
			continue
		}
		return page, err
	}
}

// listCeiling is the most bytes a page of limit rows may take.
func (c *Client) listCeiling(limit int) int64 {
	if c.maxBytesPerMessage >= MaxListResponseBytes {
		return MaxListResponseBytes
	}
	return min(int64(limit)*c.maxBytesPerMessage+4096, MaxListResponseBytes)
}

func (c *Client) listOnce(ctx context.Context, mailboxID string, since int64, limit int) (*ListResponse, error) {
	q := url.Values{}
	q.Set("since", strconv.FormatInt(since, 10))
	q.Set("limit", strconv.Itoa(limit))

	req, err := c.newRequest(ctx, http.MethodGet, c.messagesPath(mailboxID), q, nil)
	if err != nil {
		return nil, err
	}
	status, header, respBody, err := c.do(req, c.listCeiling(limit))
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, Classify(status, respBody, header.Get("Retry-After"))
	}
	var out ListResponse
	if err := strictjson.UnmarshalRelay(respBody, &out); err != nil {
		return nil, &Error{Code: CodeUndecodable, Status: status, Detail: "list response did not decode"}
	}
	return &out, nil
}

func (c *Client) messagesPath(mailboxID string) string {
	return "/pair/" + mailboxID + "/messages"
}

func (c *Client) newRequest(ctx context.Context, method, path string, query url.Values, body io.Reader) (*http.Request, error) {
	u := *c.baseURL
	u.Path = path
	if query != nil {
		u.RawQuery = query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		// The URL carries the mailbox id, so the underlying error is dropped.
		return nil, &Error{Code: CodeBadRequest, Detail: "could not build the request"}
	}
	// A mailbox id in a GET path lands in any cache that sees it, and a client
	// must not rely on the server for cache avoidance.
	req.Header.Set("Cache-Control", "no-store")
	req.Header.Set("Accept", "application/json")
	return req, nil
}

// do performs the request and reads at most ceiling bytes of the body.
//
// One deadline (c.timeout, or the caller's context deadline if that is
// earlier) covers the whole exchange. It is set on the request's context
// before anything is sent and stays alive until the body has been read, so
// net/http aborts a slow drip at the deadline even on a caller-supplied client
// without a Timeout.
//
// A body is returned only when it was read to its end, within the ceiling, and
// the reading finished before the deadline. Otherwise: for a 2xx the exchange
// is an error, never a short body (CodeResponseTooLarge over the ceiling,
// CodeTransport for the rest); for any other status the status and headers are
// kept and the body is emptied, so a 429 and its Retry-After still classify
// even when an intermediary's block page came with them.
func (c *Client) do(req *http.Request, ceiling int64) (int, http.Header, []byte, error) {
	ctx, cancel := context.WithTimeout(req.Context(), c.timeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	req = req.WithContext(ctx)

	resp, err := c.http.Do(req)
	if err != nil {
		// net/http's error carries the full failing URL, mailbox id and all. It is
		// classified into a value-free error here and never propagated.
		return 0, nil, nil, &Error{Code: CodeTransport, Detail: transportDetail(err)}
	}
	defer resp.Body.Close()
	status, header := resp.StatusCode, resp.Header
	// One byte past the ceiling tells a body that fits from one cut short by it.
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, ceiling+1))
	// Lateness is decided by the clock when reading ENDED, however it ended:
	// data, end of stream or an error at or after the deadline is a timeout.
	late := !time.Now().Before(deadline)
	tooLarge := int64(len(body)) > ceiling
	if readErr == nil && !late && !tooLarge {
		return status, header, body, nil
	}
	if status < 200 || status > 299 {
		return status, header, nil, nil
	}
	if readErr == nil && !late {
		return 0, nil, nil, &Error{Code: CodeResponseTooLarge, Status: status, Detail: "the response is larger than this client buffers"}
	}
	detail := "the response body could not be read to the end"
	switch {
	case readErr != nil && errors.Is(readErr, context.Canceled) && !late:
		detail = "cancelled"
	case late || errors.Is(readErr, context.DeadlineExceeded):
		detail = "timed out"
	}
	return 0, nil, nil, &Error{Code: CodeTransport, Detail: detail}
}

// transportDetail reduces a net/http error to value-free text.
func transportDetail(err error) string {
	var netErr net.Error
	switch {
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timed out"
	case errors.As(err, &netErr) && netErr.Timeout():
		return "timed out"
	default:
		return "the request did not produce a response"
	}
}
