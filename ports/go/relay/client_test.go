package relay_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/idttm/dayward/ports/go/relay"
)

const pairID = "05db6f1bd5f48a8a624c3bb734788a6e19541d1df7f36b938c2986e8f8777e60"

func TestClientRefusesPlaintextOrigins(t *testing.T) {
	if _, err := relay.NewClient("http://relay.example.com"); err == nil {
		t.Fatal("a plaintext origin must be refused: a mailbox id is a bearer capability")
	}
	// Loopback is the single development exception.
	if _, err := relay.NewClient("http://127.0.0.1:8080"); err != nil {
		t.Fatalf("loopback must be allowed for development: %v", err)
	}
}

func TestAppendAndList(t *testing.T) {
	var lastPath, lastQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastPath, lastQuery = r.URL.Path, r.URL.RawQuery
		switch r.Method {
		case http.MethodPost:
			body := make([]byte, r.ContentLength)
			_, _ = r.Body.Read(body)
			if !strings.Contains(string(body), `"messageId"`) {
				t.Errorf("the relay wire is camelCase; got %s", body)
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"duplicate":false,"seq":1}`))
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"latest":9,"messages":[{"body":"a","messageId":"m1","receivedAt":1,"seq":1},{"body":"g","messageId":"m7","receivedAt":2,"seq":7}]}`))
		}
	}))
	defer srv.Close()

	c, err := relay.NewClient(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.Append(context.Background(), pairID, "7a0f8f10-2b3c-4d5e-8f90-a1b2c3d4e5f6", "opaque")
	if err != nil {
		t.Fatal(err)
	}
	if res.Seq != 1 || res.Duplicate {
		t.Fatalf("append result %+v", res)
	}
	if lastPath != "/pair/"+pairID+"/messages" {
		t.Fatalf("path %q", lastPath)
	}

	page, err := c.List(context.Background(), pairID, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(lastQuery, "since=0") || !strings.Contains(lastQuery, "limit=100") {
		t.Fatalf("query %q (limit must be clamped to the default)", lastQuery)
	}
	next, ok := relay.NextCursor(*page, 0)
	if !ok || next != 7 {
		t.Fatalf("next cursor %d %v — must be the highest seq DELIVERED, never latest", next, ok)
	}
}

func TestErrorsCarryNoCapability(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":"rate_limited","message":"slow down"}`))
	}))
	defer srv.Close()

	c, _ := relay.NewClient(srv.URL)
	_, err := c.List(context.Background(), pairID, 0, 10)
	if !errors.Is(err, relay.ErrRateLimited) {
		t.Fatalf("want rate limited, got %v", err)
	}
	var e *relay.Error
	if errors.As(err, &e) && e.RetryAfter != 30 {
		t.Fatalf("Retry-After comes from the header: got %d", e.RetryAfter)
	}
	if strings.Contains(err.Error(), pairID) || strings.Contains(err.Error(), srv.URL) {
		t.Fatalf("the error leaked a capability-bearing URL: %v", err)
	}
	// Server-authored `message` text must never reach the caller as
	// authoritative, so it is not propagated at all.
	if strings.Contains(err.Error(), "slow down") {
		t.Fatalf("server-authored text must not be surfaced: %v", err)
	}
}

func TestRelayErrorBodyRejectsDuplicateMembers(t *testing.T) {
	err := relay.Classify(http.StatusNotFound, []byte(`{"error":"not_found","\u0065rror":"rate_limited"}`), "")
	if err.Code != relay.CodeUndecodable {
		t.Fatalf("duplicate relay error member must not select either value, got %s", err.Code)
	}
}

func TestNextCursorHoldsOnUnsafeOrInconsistentRelayNumbers(t *testing.T) {
	good := relay.ListResponse{
		Latest:   7,
		Messages: []relay.Message{{Seq: 1}, {Seq: 7}},
	}
	if next, ok := relay.NextCursor(good, 0); !ok || next != 7 {
		t.Fatalf("valid page must advance to its maximum seq, got %d, %v", next, ok)
	}
	for _, tc := range []struct {
		name    string
		page    relay.ListResponse
		current int64
	}{
		{"seq above latest", relay.ListResponse{Latest: 3, Messages: []relay.Message{{Seq: 4}}}, 0},
		{"unsafe seq", relay.ListResponse{Latest: relay.MaxInteroperableSeq + 1, Messages: []relay.Message{{Seq: relay.MaxInteroperableSeq + 1}}}, 0},
		{"jump too large", relay.ListResponse{Latest: relay.MaxCursorAdvance + 1, Messages: []relay.Message{{Seq: relay.MaxCursorAdvance + 1}}}, 0},
		{"invalid current", relay.ListResponse{Latest: 1, Messages: []relay.Message{{Seq: 1}}}, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if next, ok := relay.NextCursor(tc.page, tc.current); ok {
				t.Fatalf("inconsistent page advanced to %d", next)
			}
		})
	}
	if next, ok := relay.NextCursor(relay.ListResponse{
		Latest:   1,
		Messages: []relay.Message{{Seq: 1}},
	}, 1); ok {
		t.Fatalf("stale page moved cursor backwards or held as an advance: %d", next)
	}
}

func TestClientDeliversRowsWhileHoldingUnsafeRelayCursor(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"latest":9007199254740992,"messages":[{"body":"opaque","messageId":"m1","receivedAt":1,"seq":9007199254740992}]}`))
	}))
	defer srv.Close()

	c, _ := relay.NewClient(srv.URL)
	page, err := c.List(context.Background(), pairID, 0, 10)
	if err != nil {
		t.Fatalf("an exact but unsafe relay page must remain deliverable, got %v", err)
	}
	if len(page.Messages) != 1 || page.Messages[0].Body != "opaque" {
		t.Fatalf("unsafe page body was not delivered: %+v", page.Messages)
	}
	if next, ok := relay.NextCursor(*page, 0); ok {
		t.Fatalf("unsafe relay numbering advanced cursor to %d", next)
	}
	if _, err := c.List(context.Background(), pairID, relay.MaxInteroperableSeq+1, 10); err == nil || relay.CodeOf(err) != relay.CodeBadCursor {
		t.Fatalf("unsafe current cursor must be refused before the request, got %v", err)
	}
}

func TestRedirectsAreRefused(t *testing.T) {
	var hops int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hops++
		http.Redirect(w, r, "http://elsewhere.example/steal", http.StatusFound)
	}))
	defer srv.Close()

	c, _ := relay.NewClient(srv.URL)
	_, err := c.List(context.Background(), pairID, 0, 10)
	if err == nil {
		t.Fatal("a 3xx must not be followed: it would re-send the mailbox id wherever Location points")
	}
	if hops != 1 {
		t.Fatalf("the client followed a redirect (%d hops)", hops)
	}
}

func TestRetryAfterZeroIsTreatedAsAbsent(t *testing.T) {
	// A header that IS present and reads exactly "0" passes an `n < 0` check,
	// because zero is not negative. It is refused just like a negative value,
	// not trusted as a literal instant-retry instruction.
	zero := relay.Classify(429, []byte(`{"error":"rate_limited"}`), "0")
	if zero.Code != relay.CodeRateLimited {
		t.Fatalf("code %q, want rate_limited", zero.Code)
	}
	if zero.RetryAfter != relay.DefaultRetryAfterSeconds {
		t.Fatalf("Retry-After: 0 must fall back to the default (%d), got %d — retrying instantly against the limiter that just refused the request", relay.DefaultRetryAfterSeconds, zero.RetryAfter)
	}

	// For contrast: the header-absent case.
	absent := relay.Classify(429, []byte(`{"error":"rate_limited"}`), "")
	if absent.RetryAfter != relay.DefaultRetryAfterSeconds {
		t.Fatalf("absent Retry-After must fall back to the default (%d), got %d", relay.DefaultRetryAfterSeconds, absent.RetryAfter)
	}
}

func TestRecognizedCodeOnA429TakesPrecedenceOverRateLimited(t *testing.T) {
	// TRANSPORT.md §13.4 rule 1/2: the `error` STRING is the source of truth,
	// even riding a 429. Branching on status == 429 first would turn
	// `429 {"error":"not_found"}` (a terminal, non-retryable failure) into
	// CodeRateLimited (a retryable one).
	e := relay.Classify(429, []byte(`{"error":"not_found"}`), "30")
	if e.Code != relay.CodeNotFound {
		t.Fatalf("code %q, want %q — a recognized code must win over the 429 fallback", e.Code, relay.CodeNotFound)
	}
	if e.Status != 429 {
		t.Fatalf("status %d, want 429", e.Status)
	}
	// not_found carries no retry-after component — it is terminal, not a backoff.
	if e.RetryAfter != 0 {
		t.Fatalf("RetryAfter %d, want 0 (not_found is not a backoff signal)", e.RetryAfter)
	}

	// The ordinary, expected shape.
	rl := relay.Classify(429, []byte(`{"error":"rate_limited"}`), "30")
	if rl.Code != relay.CodeRateLimited || rl.RetryAfter != 30 {
		t.Fatalf("got %+v, want rate_limited with RetryAfter=30", rl)
	}

	// The fallback: an intermediary's block page (undecodable body, or no
	// recognised code) on a 429 must still classify as rate-limited —
	// TRANSPORT.md §13.4 rule 2 sub-rule 1.
	blockPage := relay.Classify(429, []byte("<html>blocked</html>"), "15")
	if blockPage.Code != relay.CodeRateLimited || blockPage.RetryAfter != 15 {
		t.Fatalf("got %+v, want rate_limited with RetryAfter=15 for an undecodable 429 body", blockPage)
	}
	unrecognized := relay.Classify(429, []byte(`{"error":"some_future_code"}`), "")
	if unrecognized.Code != relay.CodeRateLimited || unrecognized.RetryAfter != relay.DefaultRetryAfterSeconds {
		t.Fatalf("got %+v, want rate_limited with the default RetryAfter for an unrecognized 429 code", unrecognized)
	}
}

func TestMailboxFullIsNotRetryable(t *testing.T) {
	e := relay.Classify(507, []byte(`{"error":"mailbox_full"}`), "")
	if e.Code != relay.CodeMailboxFull {
		t.Fatalf("code %q", e.Code)
	}
	// There is no drain operation on this relay: no acknowledge endpoint, no
	// delete endpoint, and the only thing that removes a row is the 30-day
	// retention timer. Treating this as retryable turns a wedged mailbox into a
	// silent, permanent send failure.
	if e.Retryable() {
		t.Fatal("mailbox_full has no drain path and must be surfaced to a human")
	}
}
