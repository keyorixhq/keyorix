package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/k8ssync"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A server that always answers 429 with Retry-After: 30 must not keep a one-shot pass
// alive for minutes: pass_timeout from the config file reaches the engine through
// runAgent, the pass ends at it, and the run exits non-zero without touching a Secret.
func TestRunAgent_PassTimeoutBoundsRateLimitedPass(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	// http is accepted for "localhost" only, so the config names the server that way.
	url := "http://localhost:" + srv.Listener.Addr().String()[len("127.0.0.1:"):]
	body := "keyorix_url: " + url + "\nproject_id: 7\npass_timeout: 500ms\nmappings:\n"
	for i := range 12 {
		body += fmt.Sprintf("  - {ref: production/s%d, namespace: app, name: creds-%d, key: K}\n", i, i)
	}
	p := filepath.Join(t.TempDir(), "k8s-sync.yaml")
	require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
	cfg, err := k8ssync.LoadConfig(p)
	require.NoError(t, err)

	sink := newFakeSink()
	fetcher := k8ssync.NewKeyorixFetcher(cfg.KeyorixURL, "tok", cfg.ProjectID)

	start := time.Now()
	code := runAgent(cfg, fetcher, sink, true, false, false, "")
	elapsed := time.Since(start)

	assert.Equal(t, 1, code, "an unfinished pass is a failed pass")
	assert.Less(t, elapsed, 5*time.Second, "pass_timeout: 500ms must end the pass; without it the 12 mappings wait out Retry-After: 30")
	assert.Zero(t, sink.applyCount(), "no Secret written")
	assert.Empty(t, sink.deleted, "no Secret removed")
}
