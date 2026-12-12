//go:build e2e

package mp1

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/scripts/e2e/harness"
)

// A worker that accepts the request and never answers (killed or wedged mid-request
// under -fuzz) must turn into a transport error, not a hung run. Needs no Postgres.
func TestRestTokErr_DeadWorkerTimesOut(t *testing.T) {
	release := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer ts.Close()
	defer close(release)

	if restClient.Timeout <= 0 {
		t.Fatalf("restClient has no timeout: a dead worker would hang the run")
	}
	// shorten the production bound for the test only
	orig := restClient.Timeout
	restClient.Timeout = 200 * time.Millisecond
	t.Cleanup(func() { restClient.Timeout = orig })

	done := make(chan error, 1)
	go func() {
		_, err := (&Cluster{}).restTokErr(&harness.Server{BaseURL: ts.URL}, "", http.MethodGet, "/x", nil)
		done <- err
	}()
	select {
	case err := <-done:
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			t.Fatalf("want a timeout error from a worker that never answers, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("restTokErr still blocked 5s after a 200ms client timeout")
	}
}
