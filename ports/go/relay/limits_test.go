package relay_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/idttm/dayward/ports/go/relay"
)

const onePage = `{"latest":1,"messages":[{"body":"a","messageId":"m1","receivedAt":1,"seq":1}]}`

// listServer answers every list request with body(limit) and records the limits
// it was asked for. The handler runs one request at a time here.
func listServer(t *testing.T, status int, body func(limit int) string) (*relay.Client, *[]int) {
	t.Helper()
	limits := &[]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
		if err != nil {
			t.Errorf("limit: %v", err)
		}
		*limits = append(*limits, limit)
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body(limit)))
	}))
	t.Cleanup(srv.Close)
	c, err := relay.NewClient(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return c, limits
}

func TestOversizedPageIsAskedForAgainWithFewerRows(t *testing.T) {
	c, limits := listServer(t, http.StatusOK, func(limit int) string {
		if limit > 25 {
			return strings.Repeat(" ", relay.MaxListResponseBytes+1)
		}
		return onePage
	})
	page, err := c.List(context.Background(), pairID, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Messages) != 1 || page.Messages[0].Body != "a" {
		t.Fatalf("page %+v", page)
	}
	if len(*limits) != 3 || (*limits)[0] != 100 || (*limits)[1] != 50 || (*limits)[2] != 25 {
		t.Fatalf("asked for %v, want 100, 50, 25", *limits)
	}
}

func TestPageTooLargeForOneRowIsADistinctError(t *testing.T) {
	c, limits := listServer(t, http.StatusOK, func(int) string {
		return onePage + strings.Repeat(" ", relay.MaxListResponseBytes)
	})
	// The prefix that fits is a complete document. It must not be parsed.
	_, err := c.List(context.Background(), pairID, 0, 3)
	if !errors.Is(err, relay.ErrResponseTooLarge) {
		t.Fatalf("got %v", err)
	}
	if len(*limits) != 2 {
		t.Fatalf("asked for %v, want 3, 1", *limits)
	}
}

func TestOversizedErrorPageKeepsTheBackoffSignal(t *testing.T) {
	c, limits := listServer(t, http.StatusTooManyRequests, func(int) string {
		return `{"error":"not_found"}` + strings.Repeat(" ", relay.MaxListResponseBytes)
	})
	_, err := c.List(context.Background(), pairID, 0, 100)
	var e *relay.Error
	if !errors.As(err, &e) || e.Code != relay.CodeRateLimited || e.RetryAfter != 30 {
		t.Fatalf("got %v", err)
	}
	if len(*limits) != 1 {
		t.Fatalf("an error status is not paged: %v", *limits)
	}
}

// A full-ceiling body of '[' must be an ordinary error: the JSON scan recurses,
// and a Go stack overflow would end the process.
func TestDeeplyNestedResponseIsAnError(t *testing.T) {
	c, _ := listServer(t, http.StatusOK, func(int) string {
		return strings.Repeat("[", relay.MaxListResponseBytes)
	})
	if _, err := c.List(context.Background(), pairID, 0, 100); relay.CodeOf(err) != relay.CodeUndecodable {
		t.Fatalf("got %v", err)
	}
}

func TestRelayIntegersFollowRule10(t *testing.T) {
	var page relay.ListResponse
	err := json.Unmarshal([]byte(`{"latest":1e0,"messages":[{"body":"a","messageId":"m1","receivedAt":10e-1,"seq":1.0}]}`), &page)
	if err != nil || page.Latest != 1 || len(page.Messages) != 1 || page.Messages[0].Seq != 1 || page.Messages[0].ReceivedAt != 1 {
		t.Fatalf("got %+v, %v", page, err)
	}
	var row relay.Message
	if err := json.Unmarshal([]byte(`{"body":"a","messageId":"m1","receivedAt":2.0,"seq":3}`), &row); err != nil || row.Seq != 3 || row.ReceivedAt != 2 {
		t.Fatalf("got %+v, %v", row, err)
	}
	for _, seq := range []string{"1.5", "1.00000000000000000000000000000000000000000000000000000000000000000001", "1e600000000", `"1"`, "true"} {
		var out relay.AppendResponse
		if err := json.Unmarshal([]byte(`{"duplicate":false,"seq":`+seq+`}`), &out); err == nil {
			t.Fatalf("seq %s was accepted as %d", seq, out.Seq)
		}
	}
}

// One row anyone could have stored must not make the rest of the page unreadable.
func TestUnpairedSurrogateInABodyDoesNotBlockThePage(t *testing.T) {
	c, _ := listServer(t, http.StatusOK, func(int) string {
		return `{"latest":2,"messages":[{"body":"\ud800","messageId":"m1","receivedAt":1,"seq":1},{"body":"b","messageId":"m2","receivedAt":1,"seq":2}]}`
	})
	page, err := c.List(context.Background(), pairID, 0, 100)
	if err != nil || len(page.Messages) != 2 || page.Messages[1].Body != "b" {
		t.Fatalf("got %+v, %v", page, err)
	}
}

func TestRelayMemberNamesMatchExactly(t *testing.T) {
	var out relay.AppendResponse
	if err := json.Unmarshal([]byte(`{"duplicate":false,"seq":1,"SEQ":9,"Duplicate":true}`), &out); err != nil || out.Seq != 1 || out.Duplicate {
		t.Fatalf("got %+v, %v", out, err)
	}
	if e := relay.Classify(http.StatusInternalServerError, []byte(`{"ERROR":"not_found"}`), ""); e.Code != relay.CodeUndecodable {
		t.Fatalf("got %v", e)
	}
}

func TestNewClientDoesNotModifyTheCallersClient(t *testing.T) {
	mine := &http.Client{Timeout: 7 * time.Second}
	if _, err := relay.NewClient("https://relay.example.com", relay.WithHTTPClient(mine)); err != nil {
		t.Fatal(err)
	}
	if mine.CheckRedirect != nil || mine.Jar != nil || mine.Timeout != 7*time.Second {
		t.Fatalf("NewClient modified the client it was given: %+v", mine)
	}
	if _, err := relay.NewClient("https://relay.example.com", relay.WithHTTPClient(nil)); err != nil {
		t.Fatal(err)
	}
}

func TestNewClientRefusesOtherSchemesOnLoopback(t *testing.T) {
	if _, err := relay.NewClient("ftp://127.0.0.1:8080"); err == nil {
		t.Fatal("only http and https are relay schemes")
	}
}
