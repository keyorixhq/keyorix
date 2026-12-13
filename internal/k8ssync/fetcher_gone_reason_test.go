package k8ssync

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// INV-KSYNC-gone-only-on-server-reason: an HTTP 404 is ErrUpstreamGone only when the
// body carries details.reason == "secret_not_found". Every other 404 (the router's
// generic one, a proxy's, an HTML page, another reason, an oversized body) is a plain
// error that is NOT gone, so an older server or a wrong base URL can never prune a live
// secret. These tests do not verify the SERVER side of the marker (see
// server/http/handlers TestSecretNotFound404CarriesReason) and a proxy that forges the
// reason is out of scope.

// notFoundCase is one shape of 404 body. gone is the only verdict that may prune.
type notFoundCase struct {
	name string
	ct   string
	body string
	gone bool
}

func notFoundCases() []notFoundCase {
	return []notFoundCase{
		{"router generic 404", "application/json", routerNotFoundBody, false},
		{"old by-id 404 text without details", "application/json", `{"error":"NotFound","message":"Secret not found","code":404}`, false},
		{"html body", "text/html", `<html><body>404 not found</body></html>`, false},
		{"empty body", "", ``, false},
		{"json array", "application/json", `[]`, false},
		{"details is a string", "application/json", `{"error":"NotFound","details":"secret_not_found"}`, false},
		{"reason at top level only", "application/json", `{"error":"NotFound","reason":"secret_not_found"}`, false},
		{"reason of another value", "application/json", `{"error":"NotFound","details":{"reason":"project_not_found"}}`, false},
		{"reason of another case", "application/json", `{"error":"NotFound","details":{"reason":"Secret_Not_Found"}}`, false},
		{"reason is not a string", "application/json", `{"error":"NotFound","details":{"reason":true}}`, false},
		{"reason with trailing space", "application/json", `{"error":"NotFound","details":{"reason":"secret_not_found "}}`, false},
		{"huge body", "application/json", `{"error":"NotFound","pad":"` + strings.Repeat("x", 12<<20) + `","details":{"reason":"secret_not_found"}}`, false},
		{"server reason", "application/json", goneNotFoundBody, true},
		{"reason, other error label", "application/json", `{"error":"Whatever","details":{"reason":"secret_not_found"}}`, true},
	}
}

// notFoundServer answers the environment list normally and serves the given 404 on
// by-name (route "byname") or on the value read (route "value", after a valid by-name).
func notFoundServer(t *testing.T, route string, c notFoundCase) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serve404 := func() {
			if c.ct != "" {
				w.Header().Set("Content-Type", c.ct)
			}
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(c.body))
		}
		switch {
		case r.URL.Path == "/api/v1/projects/7/environments":
			_, _ = w.Write([]byte(`{"data":{"environments":[{"ID":3,"Name":"production"}]}}`))
		case isByName(r):
			if route == "byname" {
				serve404()
				return
			}
			_, _ = w.Write([]byte(`{"data":{"id":9,"name":"db","project_id":7,"environment_id":3}}`))
		default:
			serve404()
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestFetcher_404IsGoneOnlyWithServerReason(t *testing.T) {
	version := regexp.MustCompile(`v?\d+\.\d+`)
	for _, route := range []string{"byname", "value"} {
		for _, c := range notFoundCases() {
			t.Run(route+"/"+c.name, func(t *testing.T) {
				srv := notFoundServer(t, route, c)
				_, err := NewKeyorixFetcher(srv.URL, "tok", 7).Fetch(context.Background(), "production/db")
				require.Error(t, err)
				if c.gone {
					assert.ErrorIs(t, err, ErrUpstreamGone)
					return
				}
				assert.False(t, errors.Is(err, ErrUpstreamGone), "a 404 without the server's reason must not be gone: %v", err)
				for _, s := range []error{ErrUnauthorized, ErrServerError, ErrUnreachable, ErrTimeout} {
					assert.False(t, errors.Is(err, s), "must be a plain error, not %v", s)
				}
				msg := err.Error()
				assert.Contains(t, msg, "did not recognise the request")
				assert.Contains(t, msg, "secret_not_found")
				assert.Contains(t, msg, "same release")
				assert.False(t, version.MatchString(msg), "no version numbers in the error text: %q", msg)
				assert.NotContains(t, msg, "xxxx", "the body must not be echoed")
				assert.Less(t, len(msg), 1000)
			})
		}
	}
}

// The engine, one target (no mass-revocation breaker protection), prune_on_revoke at its
// default (true): a live target Secret survives a pass where the server answers the
// router's 404, and is pruned when the answer carries the reason.
func TestReconcile_RouterNotFoundDoesNotPrune_ReasonDoes(t *testing.T) {
	maps := []SecretMapping{{Ref: "production/db", Namespace: "app", Name: "creds", Key: "DB_PASSWORD"}}
	for _, tc := range []struct {
		name      string
		serve     func(w http.ResponseWriter)
		wantPrune bool
	}{
		{"router 404", func(w http.ResponseWriter) {
			w.WriteHeader(404)
			_, _ = w.Write([]byte(routerNotFoundBody))
		}, false},
		{"server reason", writeSecretGone404, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/v1/projects/7/environments" {
					_, _ = w.Write([]byte(`{"data":{"environments":[{"ID":3,"Name":"production"}]}}`))
					return
				}
				tc.serve(w)
			}))
			defer srv.Close()
			s := newFakeSink()
			s.existing["app/creds"] = map[string][]byte{"DB_PASSWORD": []byte("live")}
			s.owned["app/creds"] = true
			e := NewEngine(NewKeyorixFetcher(srv.URL, "tok", 7), s)
			res, err := e.Reconcile(context.Background(), maps)
			require.NoError(t, err)
			if tc.wantPrune {
				assert.Equal(t, 1, res.Revoked)
				assert.Contains(t, s.deleted, "app/creds")
				return
			}
			assert.Zero(t, res.Revoked)
			assert.Zero(t, res.Deleted)
			assert.Empty(t, s.deleted, "a 404 without the reason must not remove the target Secret")
			assert.Equal(t, []byte("live"), s.existing["app/creds"]["DB_PASSWORD"])
			assert.Equal(t, 1, res.Failed)
		})
	}
}

// The hostile oracle's duplicate-key escape (goneJustified) accepts a 404 only when some
// reading of the body yields the server's reason; a 404 that merely has duplicate member
// names does not justify "gone".
func TestSomeReadingHasGoneReason(t *testing.T) {
	for _, tc := range []struct {
		body string
		want bool
	}{
		{`{"details":{"reason":"other"},"details":{"reason":"secret_not_found"}}`, true},
		{`{"details":{"reason":"secret_not_found","reason":"other"}}`, true},
		{`{"Details":{"REASON":"secret_not_found"},"x":1,"x":2}`, true},
		{`{"error":"NotFound","error":"NotFound"}`, false},
		{`{"details":{"reason":"other","reason":"other"}}`, false},
		{`{"details":{"reason":1,"reason":"x"}}`, false},
		{`{"x":{"details":{"reason":"secret_not_found"}},"x":1}`, false},
		{`not json`, false},
	} {
		if got := someReadingHasGoneReason([]byte(tc.body)); got != tc.want {
			t.Errorf("someReadingHasGoneReason(%s) = %v, want %v", tc.body, got, tc.want)
		}
	}
}
