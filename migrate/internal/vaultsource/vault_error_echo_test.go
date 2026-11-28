package vaultsource

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"syscall"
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
			wantCause: func(err error) bool {
				return errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET)
			},
			wantText: "vault request failed",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reached atomic.Bool
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch {
				case strings.HasPrefix(r.URL.Path, "/v1/sys/internal/ui/mounts"):
					_, _ = w.Write([]byte(`{"data":{"path":"secret/","options":{"version":"2"}}}`))
				case strings.Contains(r.URL.Path, echoKeyCanary):
					reached.Store(true)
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
			if !reached.Load() && errors.Is(err, context.DeadlineExceeded) {
				t.Skip("the request for the canary key never reached the server before the deadline (slow runner)")
			}
			if !reached.Load() {
				t.Fatal("Walk never requested the canary key")
			}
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

// TestWalk_ProtocolErrorsDoNotEchoServerKeyName covers the errors that are not request failures:
// a body that fails to decode and the depth cap. Both used to print a path built from key names
// the server chose (fuzz-corpus#218 family, KFZ-2026-191).
func TestWalk_ProtocolErrorsDoNotEchoServerKeyName(t *testing.T) {
	for _, tc := range []struct {
		name string
		want string
		data string // body served for the leaf read
	}{
		{"leaf body is not JSON", "decode vault", `{"data":`},
		{"custom_metadata key with a wrong value type", "decode vault", `{"data":{"data":{"x":"y"},"metadata":{"version":1,"custom_metadata":{"` + echoKeyCanary + `\u001b[31m":5}}}}`},
		{"folder at every level", "maximum walk depth", `{"data":`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deep := tc.want == "maximum walk depth"
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch {
				case strings.HasPrefix(r.URL.Path, "/v1/sys/internal/ui/mounts"):
					_, _ = w.Write([]byte(`{"data":{"path":"secret/","options":{"version":"2"}}}`))
				case strings.HasPrefix(r.URL.Path, "/v1/secret/metadata"):
					if deep {
						_, _ = w.Write([]byte(`{"data":{"keys":["` + echoKeyCanary + `/"]}}`))
					} else {
						_, _ = w.Write([]byte(`{"data":{"keys":["` + echoKeyCanary + `"]}}`))
					}
				case strings.HasPrefix(r.URL.Path, "/v1/secret/data"):
					_, _ = w.Write([]byte(tc.data))
				default:
					http.Error(w, "unexpected path "+r.URL.Path, http.StatusTeapot)
				}
			}))
			defer srv.Close()
			c, err := New(t.Context(), Config{Addr: srv.URL, Mount: "secret", Token: "t"})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			_, skipped, err := c.Walk(t.Context(), "", false)
			text := ""
			if err != nil {
				text = err.Error()
			}
			for _, sk := range skipped {
				text += " " + sk.Reason
			}
			if !strings.Contains(text, tc.want) {
				t.Fatalf("expected the %q failure to be reported, got err=%v skipped=%v", tc.want, err, skipped)
			}
			if strings.Contains(text, echoKeyCanary) || strings.Contains(text, "\x1b") {
				t.Fatalf("the server's key name was echoed: %q", text)
			}
		})
	}
}
