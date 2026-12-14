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
// expected error (and fails the assertion) instead of reading every key.
func TestWalk_TotalRequestsCapped(t *testing.T) {
	const keys = maxWalkRequests + 1000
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
			if reads.Add(1) > 2*maxWalkRequests {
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
	_, _, err = c.Walk(context.Background(), "", false)
	if err == nil {
		t.Fatalf("Walk read %d leaves without error; want a total-requests error at %d", reads.Load(), maxWalkRequests)
	}
	if want := fmt.Sprintf("more than %d requests", maxWalkRequests); !strings.Contains(err.Error(), want) {
		t.Fatalf("Walk error = %q, want it to name the request limit (%q)", err.Error(), want)
	}
	// One request is the LIST, so at most maxWalkRequests-1 leaf reads fit under the ceiling.
	if got := reads.Load(); got > maxWalkRequests {
		t.Fatalf("Walk read %d leaves, want at most %d", got, maxWalkRequests)
	}
}
