package vaultsource

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// echoKeyCanary stands for a key name the Vault server chose: a LIST response names it, and Walk
// builds the next request's URL path from it.
const echoKeyCanary = "kx-vault-echo-canary-3c7e"

// TestWalk_FailedRequestDoesNotEchoServerKeyName pins the error text Walk returns when a request
// built from a server-supplied key name fails (fuzz-corpus#218, FuzzVaultSourceHostileWalk
// e32bde65ab723361; same family as KFZ-2026-191). The HTTP client's *url.Error prints the whole
// request URL, whose path carries the key name, so the failure text put server-chosen bytes into
// the error keyorix-migrate prints. The assertion is on the returned error text (the effect), with
// positive checks that the operation and the cause are still reported.
func TestWalk_FailedRequestDoesNotEchoServerKeyName(t *testing.T) {
	for _, tc := range []struct {
		name string
		keys string // the root LIST response's keys
		// fail makes the request for the canary-named key fail
		fail      func(w http.ResponseWriter, r *http.Request)
		wantCause func(error) bool
		wantText  string
	}{
		{
			name: "leaf read hits the deadline",
			keys: `["` + echoKeyCanary + `"]`,
			fail: func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() },
			wantCause: func(err error) bool {
				return errors.Is(err, context.DeadlineExceeded)
			},
			wantText: "vault request failed",
		},
		{
			name: "folder list is reset by the server",
			keys: `["` + echoKeyCanary + `/"]`,
			fail: func(w http.ResponseWriter, r *http.Request) {
				conn, _, err := w.(http.Hijacker).Hijack()
				if err == nil {
					_ = conn.Close()
				}
			},
			wantCause: func(err error) bool { return err != nil },
			wantText:  "vault request failed",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch {
				case strings.HasPrefix(r.URL.Path, "/v1/sys/internal/ui/mounts"):
					_, _ = w.Write([]byte(`{"data":{"path":"secret/","options":{"version":"2"}}}`))
				case strings.Contains(r.URL.Path, echoKeyCanary):
					tc.fail(w, r)
				case strings.HasPrefix(r.URL.Path, "/v1/secret/metadata"):
					_, _ = w.Write([]byte(`{"data":{"keys":` + tc.keys + `}}`))
				default:
					http.Error(w, "unexpected path "+r.URL.Path, http.StatusTeapot)
				}
			}))
			defer srv.Close()

			c, err := New(t.Context(), Config{Addr: srv.URL, Mount: "secret", Token: "t"})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
			defer cancel()
			_, _, err = c.Walk(ctx, "", false)
			if err == nil {
				t.Fatal("Walk succeeded although the request for the server's key failed")
			}
			if strings.Contains(err.Error(), echoKeyCanary) {
				t.Fatalf("the server's key name was echoed into the returned error: %v", err)
			}
			if !strings.Contains(err.Error(), tc.wantText) {
				t.Fatalf("the operation is no longer reported (want %q): %v", tc.wantText, err)
			}
			if !tc.wantCause(err) {
				t.Fatalf("the cause was lost: %v", err)
			}
		})
	}
}
