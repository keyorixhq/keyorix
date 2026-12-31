package vaultsource

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// TestWalk_TotalRequestsCapped answers one LIST with more leaf keys than maxWalkRequests. The
// folder cap does not apply (one folder), so only the total-requests ceiling can stop Walk. The
// server starts failing after 2x the ceiling, so a Walk without the ceiling ends without the
// expected error (and fails the assertion) instead of reading every key. The ceiling is lowered
// to 200 requests (the walkLimits pattern of healthscan): at maxWalkRequests the test made
// 200,000 loopback requests, about 7 s without -race and far more with it;
// TestWalkLimitsDefaultToTheConstants pins that a real Client uses the constants.
func TestWalk_TotalRequestsCapped(t *testing.T) {
	const limit = 200
	const keys = limit + 1000
	var body strings.Builder
	body.WriteString(`{"data":{"keys":[`)
	for i := range keys {
		if i > 0 {
			body.WriteByte(',')
		}
		fmt.Fprintf(&body, `"k%d"`, i)
	}
	body.WriteString(`]}}`)
	listBody := body.String()

	var reads atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/v1/sys/internal/ui/mounts"):
			_, _ = w.Write([]byte(`{"data":{"path":"secret/","options":{"version":"2"}}}`))
		case strings.HasPrefix(r.URL.Path, "/v1/secret/metadata"):
			_, _ = w.Write([]byte(listBody))
		case strings.HasPrefix(r.URL.Path, "/v1/secret/data"):
			if reads.Add(1) > 2*limit {
				http.Error(w, "safety stop", http.StatusInternalServerError)
				return
			}
			_, _ = w.Write([]byte(`{"data":{"data":{"value":"v"},"metadata":{"version":1}}}`))
		default:
			http.Error(w, "unexpected path "+r.URL.Path, http.StatusTeapot)
		}
	}))
	defer srv.Close()

	c, err := New(context.Background(), Config{Addr: srv.URL, Mount: "secret", Token: "t"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	c.limits = walkLimits{requests: limit}
	_, _, err = c.Walk(context.Background(), "", false)
	if err == nil {
		t.Fatalf("Walk read %d leaves without error; want a total-requests error at %d", reads.Load(), limit)
	}
	if want := fmt.Sprintf("more than %d requests", limit); !strings.Contains(err.Error(), want) {
		t.Fatalf("Walk error = %q, want it to name the request limit (%q)", err.Error(), want)
	}
	// One request is the LIST, so at most limit-1 leaf reads fit under the ceiling.
	if got := reads.Load(); got > limit {
		t.Fatalf("Walk read %d leaves, want at most %d", got, limit)
	}
}
