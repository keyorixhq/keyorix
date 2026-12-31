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

// TestWalk_BreadthCapped serves two sub-folders at each of the first 20 levels (about a million
// folders, every path well under maxWalkDepth), so the depth cap alone allows far more requests
// than any run could make. Walk must stop with
// an error that names the folder limit. The server starts failing after 3x the limit, so a Walk
// without the cap ends in a different error (and fails the assertion) instead of running for
// hours. The limit is lowered to 50 folders (the walkLimits pattern of healthscan): at
// maxWalkLists the test made 100,000 loopback requests, about 6 s without -race and far more with
// it; TestWalkLimitsDefaultToTheConstants pins that a real Client uses the constants.
func TestWalk_BreadthCapped(t *testing.T) {
	const limit = 50
	var lists atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/v1/sys/internal/ui/mounts"):
			_, _ = w.Write([]byte(`{"data":{"path":"secret/","options":{"version":"2"}}}`))
		case strings.HasPrefix(r.URL.Path, "/v1/secret/metadata"):
			if lists.Add(1) > 3*limit {
				http.Error(w, "safety stop", http.StatusInternalServerError)
				return
			}
			sub := strings.Trim(strings.TrimPrefix(r.URL.Path, "/v1/secret/metadata"), "/")
			if sub != "" && strings.Count(sub, "/")+1 >= 20 {
				_, _ = w.Write([]byte(`{"data":{"keys":[]}}`)) // a leaf
				return
			}
			_, _ = w.Write([]byte(`{"data":{"keys":["a/","b/"]}}`))
		case strings.HasPrefix(r.URL.Path, "/v1/secret/data"):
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
	c.limits = walkLimits{lists: limit}
	_, _, err = c.Walk(context.Background(), "", false)
	if err == nil {
		t.Fatal("Walk succeeded on a tree that branches at every level")
	}
	if want := fmt.Sprintf("more than %d folders", limit); !strings.Contains(err.Error(), want) {
		t.Fatalf("Walk error = %q, want it to name the folder limit (%q)", err.Error(), want)
	}
	if got := lists.Load(); got > limit {
		t.Fatalf("Walk listed %d folders, want at most %d", got, limit)
	}
}
