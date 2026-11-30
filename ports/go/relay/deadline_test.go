package relay_test

// TRANSPORT.md §13: one deadline covers the whole exchange, a response that
// finishes reading at or after it is a timeout, and a body that could not be
// read to its end is never returned as complete (a non-2xx keeps its status
// and Retry-After with an emptied body). Each case is a real loopback socket
// speaking scripted HTTP/1.1, with margins of hundreds of milliseconds.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/idttm/dayward/ports/go/relay"
)

const (
	appendOK          = `{"duplicate":false,"seq":1}`
	deadlineMessageID = "7a0f8f10-2b3c-4d5e-8f90-a1b2c3d4e5f6"
)

type step struct {
	after time.Duration
	data  string
}

// scriptedServer serves ONE connection: it reads the whole request (head and
// body, so closing never resets the connection), writes each step's data after
// its own pause, then closes. It returns the loopback base URL.
func scriptedServer(t *testing.T, script []step) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, req.Body)
		for _, s := range script {
			time.Sleep(s.after)
			if s.data == "" {
				continue
			}
			if _, err := conn.Write([]byte(s.data)); err != nil {
				return // the client gave up first
			}
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
	})
	return "http://" + ln.Addr().String()
}

// drip sends each byte of data after its own pause.
func drip(data string, every time.Duration) []step {
	steps := make([]step, 0, len(data))
	for i := 0; i < len(data); i++ {
		steps = append(steps, step{after: every, data: data[i : i+1]})
	}
	return steps
}

func appendTo(t *testing.T, baseURL string, opts ...relay.Option) (*relay.AppendResult, error) {
	t.Helper()
	c, err := relay.NewClient(baseURL, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return c.Append(context.Background(), pairID, deadlineMessageID, "opaque")
}

func wantTransport(t *testing.T, res *relay.AppendResult, err error, detail string) {
	t.Helper()
	if err == nil {
		t.Fatalf("got success %+v, want a transport error", res)
	}
	var e *relay.Error
	if !errors.As(err, &e) {
		t.Fatalf("got %T %v, want *relay.Error", err, err)
	}
	if e.Code != relay.CodeTransport || e.Detail != detail {
		t.Fatalf("got %q / %q, want %q / %q", e.Code, e.Detail, relay.CodeTransport, detail)
	}
}

func wantRateLimited30(t *testing.T, res *relay.AppendResult, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("got success %+v, want rate_limited", res)
	}
	var e *relay.Error
	if !errors.As(err, &e) {
		t.Fatalf("got %T %v, want *relay.Error", err, err)
	}
	if e.Code != relay.CodeRateLimited || e.RetryAfter != 30 {
		t.Fatalf("got %+v, want rate_limited with RetryAfter 30 from the header", e)
	}
}

func TestSlowDripBodyIsCutOffAtTheDeadline(t *testing.T) {
	// 27 body bytes, one every 60 ms: about 1.6 s of body against 500 ms.
	head := fmt.Sprintf("HTTP/1.1 201 Created\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(appendOK))
	script := append([]step{{data: head}}, drip(appendOK, 60*time.Millisecond)...)
	url := scriptedServer(t, script)
	started := time.Now()
	res, err := appendTo(t, url, relay.WithTimeout(500*time.Millisecond))
	elapsed := time.Since(started)
	wantTransport(t, res, err, "timed out")
	if elapsed > 1200*time.Millisecond {
		t.Fatalf("took %v against a 500ms deadline", elapsed)
	}
}

func TestCallerSuppliedClientWithoutTimeoutIsStillBounded(t *testing.T) {
	// The caller's client has no Timeout at all and the headers never come
	// inside the deadline: the context deadline alone must end the exchange.
	url := scriptedServer(t, []step{{after: 2 * time.Second, data: "HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n"}})
	started := time.Now()
	res, err := appendTo(t, url, relay.WithHTTPClient(&http.Client{}), relay.WithTimeout(500*time.Millisecond))
	elapsed := time.Since(started)
	wantTransport(t, res, err, "timed out")
	if elapsed > 1200*time.Millisecond {
		t.Fatalf("took %v against a 500ms deadline", elapsed)
	}
}

func TestEndOfStreamAfterTheDeadlineIsATimeout(t *testing.T) {
	// A complete, valid chunked body arrives at once; only the terminating
	// chunk trickles in, one byte every 300 ms, so the END lands after the
	// 500 ms deadline. The data was on time; the exchange was not.
	head := "HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
	first := fmt.Sprintf("%x\r\n%s\r\n", len(appendOK), appendOK)
	script := append([]step{{data: head + first}}, drip("0\r\n\r\n", 300*time.Millisecond)...)
	url := scriptedServer(t, script)
	res, err := appendTo(t, url, relay.WithTimeout(500*time.Millisecond))
	wantTransport(t, res, err, "timed out")
}

func TestBodyCutOffOnA2xxIsAnErrorNotAShortBody(t *testing.T) {
	// What arrived is a complete, valid append response, but the server
	// promised 80 bytes and closed: a short body never passes as the whole one.
	head := "HTTP/1.1 201 Created\r\nContent-Length: 80\r\nConnection: close\r\n\r\n"
	url := scriptedServer(t, []step{{data: head + appendOK}})
	res, err := appendTo(t, url, relay.WithTimeout(5*time.Second))
	wantTransport(t, res, err, "the response body could not be read to the end")
}

func TestBodyCutOffOnA429KeepsStatusAndRetryAfter(t *testing.T) {
	// Read as complete, the partial body's not_found would win over the 429
	// (the code string classifies). Cut off, it is emptied, and the 429 plus
	// its Retry-After decide.
	head := "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 30\r\nContent-Length: 80\r\nConnection: close\r\n\r\n"
	url := scriptedServer(t, []step{{data: head + `{"error":"not_found"}`}})
	res, err := appendTo(t, url, relay.WithTimeout(5*time.Second))
	wantRateLimited30(t, res, err)
}

func TestA429ThatFinishesAfterTheDeadlineKeepsStatusAndRetryAfter(t *testing.T) {
	head := "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 30\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
	partial := `{"error":"not_found"}`
	first := fmt.Sprintf("%x\r\n%s\r\n", len(partial), partial)
	script := append([]step{{data: head + first}}, drip("0\r\n\r\n", 300*time.Millisecond)...)
	url := scriptedServer(t, script)
	res, err := appendTo(t, url, relay.WithTimeout(500*time.Millisecond))
	wantRateLimited30(t, res, err)
}

func TestResponseInsideTheDeadlineIsUnchanged(t *testing.T) {
	head := fmt.Sprintf("HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(appendOK))
	url := scriptedServer(t, []step{
		{data: head + appendOK[:10]},
		{after: 100 * time.Millisecond, data: appendOK[10:]},
	})
	res, err := appendTo(t, url, relay.WithTimeout(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if res.Seq != 1 || res.Duplicate {
		t.Fatalf("append result %+v", res)
	}
}
