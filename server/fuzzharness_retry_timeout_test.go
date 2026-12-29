//go:build !windows

package main

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// TestSoakAPIDoRetryTimeout pins the boundary of the harness's one retry: the
// client-timeout class gets a second attempt, nothing else does, and a server
// that stays slow still fails.
func TestSoakAPIDoRetryTimeout(t *testing.T) {
	const clientTimeout = 150 * time.Millisecond
	newAPI := func(h http.HandlerFunc) (*soakAPI, *httptest.Server) {
		srv := httptest.NewServer(h)
		t.Cleanup(srv.Close)
		api := newSoakAPI(srv.URL)
		api.http.Timeout = clientTimeout
		return api, srv
	}

	t.Run("one slow answer then a good one succeeds", func(t *testing.T) {
		var calls atomic.Int32
		api, _ := newAPI(func(w http.ResponseWriter, r *http.Request) {
			if calls.Add(1) == 1 {
				time.Sleep(3 * clientTimeout)
			}
			_, _ = w.Write([]byte(`{"data":{"token":"x"}}`))
		})
		code, _, err := api.doRetryTimeout(http.MethodPost, "/auth/login", nil)
		if err != nil || code != http.StatusOK || calls.Load() != 2 {
			t.Fatalf("code=%d err=%v calls=%d, want 200, nil, 2", code, err, calls.Load())
		}
	})

	t.Run("a server that stays slow still fails after exactly two attempts", func(t *testing.T) {
		var calls atomic.Int32
		api, _ := newAPI(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			time.Sleep(3 * clientTimeout)
		})
		if _, _, err := api.doRetryTimeout(http.MethodPost, "/auth/login", nil); err == nil || calls.Load() != 2 {
			t.Fatalf("err=%v calls=%d, want a timeout error after 2 calls", err, calls.Load())
		}
	})

	t.Run("a wrong verdict is returned at once, never retried", func(t *testing.T) {
		var calls atomic.Int32
		api, _ := newAPI(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
		})
		code, _, err := api.doRetryTimeout(http.MethodPost, "/auth/login", nil)
		if err != nil || code != http.StatusUnauthorized || calls.Load() != 1 {
			t.Fatalf("code=%d err=%v calls=%d, want 401, nil, 1", code, err, calls.Load())
		}
	})

	t.Run("a refused connection is not a timeout and is not retried", func(t *testing.T) {
		api, srv := newAPI(func(http.ResponseWriter, *http.Request) {})
		srv.Close()
		start := time.Now()
		if _, _, err := api.doRetryTimeout(http.MethodGet, "/health", nil); err == nil {
			t.Fatal("want a connection error")
		}
		if time.Since(start) >= clientTimeout {
			t.Fatalf("a refused connection took %s: it was retried or waited out", time.Since(start))
		}
	})
}
