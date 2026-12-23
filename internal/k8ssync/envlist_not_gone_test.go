package k8ssync

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// INV-KSYNC-gone-only-on-server-reason (#5592, #5596): the environment list never makes a
// fetch ErrUpstreamGone. A 404 on the list (whatever its body), a 2xx list that does not
// contain the configured environment (empty, filtered, renamed) and a 2xx answer that is
// not a strictly shaped list (an HTML page, another JSON shape, a missing or null
// environments member) are plain errors: the target Secret is left byte for byte, and the
// pass reports what is wrong and what to check, on every pass. Each case runs the real
// engine with ONE target (the mass-revocation breaker never protects it) and
// prune_on_revoke at its default (true). Not covered: a server that forges a by-name 404
// with the secret_not_found reason (that is still gone by design).

const (
	liveTargetKey = "app/creds"
	liveValue     = "live-value-\x00\xff-bytes"
)

// liveTargetMappings is the one mapping every case reconciles.
var liveTargetMappings = []SecretMapping{{Ref: "production/db", Namespace: "app", Name: "creds", Key: "DB_PASSWORD"}}

// goneSignalServer serves a healthy project 7 / environment "production" (id 3) /
// secret "db" (id 42), except that override, when it returns true, answers the request
// itself.
func goneSignalServer(t *testing.T, override func(w http.ResponseWriter, r *http.Request) bool) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if override != nil && override(w, r) {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/projects/7/environments":
			_, _ = w.Write([]byte(`{"data":{"environments":[{"ID":3,"Name":"production"}]}}`))
		case "/api/v1/secrets/by-name":
			_, _ = w.Write([]byte(`{"data":{"id":42,"name":"db","project_id":7,"environment_id":3}}`))
		case "/api/v1/secrets/42":
			_, _ = w.Write([]byte(`{"data":{"value":"fresh","secret":{"id":42,"project_id":7,"environment_id":3}}}`))
		default:
			w.WriteHeader(http.StatusTeapot)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// liveTargetSink holds one live, agent-owned target Secret.
func liveTargetSink() *fakeSink {
	s := newFakeSink()
	s.existing[liveTargetKey] = map[string][]byte{"DB_PASSWORD": []byte(liveValue)}
	s.owned[liveTargetKey] = true
	return s
}

// assertLiveTargetUntouched runs passes Reconcile passes and checks that the one live
// target survived byte for byte, nothing was applied, pruned or deleted, and every pass
// reported the failure with wantText.
func assertLiveTargetUntouched(t *testing.T, srv *httptest.Server, passes int, wantText ...string) {
	t.Helper()
	s := liveTargetSink()
	e := NewEngine(NewKeyorixFetcher(srv.URL, "tok", 7), s)
	for pass := 1; pass <= passes; pass++ {
		res, err := e.Reconcile(context.Background(), liveTargetMappings)
		require.NoError(t, err)
		assert.Zero(t, res.Revoked, "pass %d: nothing may be counted revoked", pass)
		assert.Zero(t, res.Deleted, "pass %d", pass)
		assert.Equal(t, 1, res.Failed, "pass %d: the target is reported failed", pass)
		require.Len(t, res.Errors, 1, "pass %d", pass)
		for _, w := range wantText {
			assert.Contains(t, res.Errors[0], w, "pass %d", pass)
		}
	}
	assert.Empty(t, s.deleted, "the target Secret must not be deleted")
	assert.Empty(t, s.applied, "the target Secret must not be rewritten")
	require.Contains(t, s.existing, liveTargetKey)
	got := s.existing[liveTargetKey]
	require.Len(t, got, 1)
	assert.True(t, bytes.Equal([]byte(liveValue), got["DB_PASSWORD"]), "the live value must survive byte for byte, got %q", got["DB_PASSWORD"])
}

func TestReconcile_EnvironmentListNeverPrunes(t *testing.T) {
	answer := func(status int, ct, body string) func(w http.ResponseWriter, r *http.Request) bool {
		return func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path != "/api/v1/projects/7/environments" {
				return false
			}
			if ct != "" {
				w.Header().Set("Content-Type", ct)
			}
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
			return true
		}
	}
	for _, tc := range []struct {
		name     string
		override func(w http.ResponseWriter, r *http.Request) bool
		want     []string
	}{
		{"empty 2xx list", answer(200, "application/json", `{"data":{"environments":[]}}`),
			[]string{`environment "production" is not among the 0 environments`, "nothing was removed", "environment name in the mapping"}},
		{"empty list at 202", answer(202, "application/json", `{"data":{"environments":[]}}`),
			[]string{"is not among the 0 environments", "nothing was removed"}},
		{"list without the environment", answer(200, "application/json", `{"data":{"environments":[{"ID":4,"Name":"staging"}]}}`),
			[]string{"is not among the 1 environments", "nothing was removed"}},
		{"environments member missing", answer(200, "application/json", `{"data":{}}`),
			[]string{"no environments member", "nothing was removed", "keyorix_url"}},
		{"environments member null", answer(200, "application/json", `{"data":{"environments":null}}`),
			[]string{"no environments member", "nothing was removed"}},
		{"other JSON shape", answer(200, "application/json", `{"data":{"items":[{"id":3,"name":"production"}]}}`),
			[]string{"no environments member", "nothing was removed"}},
		{"data is an array", answer(200, "application/json", `{"data":[{"ID":3,"Name":"production"}]}`),
			[]string{"expected shape", "nothing was removed"}},
		{"no data envelope", answer(200, "application/json", `{"environments":[]}`),
			[]string{"empty data", "nothing was removed"}},
		{"HTML login page at 200", answer(200, "text/html", `<!doctype html><html><body>Sign in</body></html>`),
			[]string{"malformed JSON", "nothing was removed", "not a proxy, a login page"}},
		{"entry without an id", answer(200, "application/json", `{"data":{"environments":[{"Name":"production"}]}}`),
			[]string{"no id or no name", "nothing was removed"}},
		{"404 router body", answer(404, "application/json", routerNotFoundBody),
			[]string{"HTTP 404", "nothing was removed", "project"}},
		{"404 HTML", answer(404, "text/html", `<html>404</html>`),
			[]string{"HTTP 404", "nothing was removed"}},
		{"404 carrying the secret reason", answer(404, "application/json", goneNotFoundBody),
			[]string{"HTTP 404", "nothing was removed"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertLiveTargetUntouched(t, goneSignalServer(t, tc.override), 2, tc.want...)
		})
	}
}

// The fetcher-level verdict for the same cases: a plain error, never ErrUpstreamGone,
// and the server's bytes never in the text.
func TestFetcher_EnvironmentListIsNeverGone(t *testing.T) {
	const canary = "CANARY-env-list"
	for _, body := range []string{
		`{"data":{"environments":[]}}`,
		`{"data":{"environments":[{"ID":4,"Name":"` + canary + `"}]}}`,
		`{"data":{"` + canary + `":[]}}`,
		`<html>` + canary + `</html>`,
	} {
		srv := goneSignalServer(t, func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path != "/api/v1/projects/7/environments" {
				return false
			}
			_, _ = w.Write([]byte(body))
			return true
		})
		_, err := NewKeyorixFetcher(srv.URL, "tok", 7).Fetch(context.Background(), "production/db")
		require.Error(t, err, body)
		assert.False(t, errors.Is(err, ErrUpstreamGone), "%s: %v", body, err)
		assert.NotContains(t, err.Error(), canary, body)
		assert.True(t, strings.Contains(err.Error(), "nothing was removed"), "%s: %v", body, err)
	}
}

// Positive controls on the same server: a delivered value is applied, and an explicit
// secret_not_found on the by-name lookup still prunes the one target.
func TestReconcile_GoneSignalControls(t *testing.T) {
	t.Run("healthy server delivers", func(t *testing.T) {
		s := liveTargetSink()
		res, err := NewEngine(NewKeyorixFetcher(goneSignalServer(t, nil).URL, "tok", 7), s).Reconcile(context.Background(), liveTargetMappings)
		require.NoError(t, err)
		assert.Zero(t, res.Failed)
		assert.Equal(t, []byte("fresh"), s.existing[liveTargetKey]["DB_PASSWORD"])
	})
	t.Run("secret_not_found on by-name prunes", func(t *testing.T) {
		srv := goneSignalServer(t, func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path != "/api/v1/secrets/by-name" {
				return false
			}
			writeSecretGone404(w)
			return true
		})
		s := liveTargetSink()
		res, err := NewEngine(NewKeyorixFetcher(srv.URL, "tok", 7), s).Reconcile(context.Background(), liveTargetMappings)
		require.NoError(t, err)
		assert.Equal(t, 1, res.Revoked)
		assert.Equal(t, []string{liveTargetKey}, s.deleted)
	})
}

// INV-KSYNC-gone-only-on-server-reason (#5593): a 403 on any route the agent calls is a
// plain error, whatever its body (a proxy's HTML page, an empty body, the server's own
// Forbidden, a forged access_revoked or secret_not_found reason). No server path proves
// a revocation with a 403, so the one live target survives byte for byte.
func TestReconcile_ForbiddenNeverPrunes(t *testing.T) {
	forbid := func(path, ct, body string) func(w http.ResponseWriter, r *http.Request) bool {
		return func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path != path {
				return false
			}
			if ct != "" {
				w.Header().Set("Content-Type", ct)
			}
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(body))
			return true
		}
	}
	const (
		envs   = "/api/v1/projects/7/environments"
		byName = "/api/v1/secrets/by-name"
		value  = "/api/v1/secrets/42"
	)
	for _, tc := range []struct {
		name     string
		override func(w http.ResponseWriter, r *http.Request) bool
	}{
		{"proxy HTML 403 on by-name", forbid(byName, "text/html", `<html><body><h1>403 Forbidden</h1>nginx</body></html>`)},
		{"empty 403 on by-name", forbid(byName, "", "")},
		{"server Forbidden on by-name", forbid(byName, "application/json", `{"success":false,"error":"Forbidden","message":"Access denied","code":403}`)},
		{"forged access_revoked on by-name", forbid(byName, "application/json", `{"success":false,"error":"Forbidden","code":403,"details":{"reason":"access_revoked"}}`)},
		{"forged secret_not_found on by-name", forbid(byName, "application/json", `{"success":false,"error":"Forbidden","code":403,"details":{"reason":"secret_not_found"}}`)},
		{"proxy HTML 403 on the value read", forbid(value, "text/html", `<html>403</html>`)},
		{"server Forbidden on the value read", forbid(value, "application/json", `{"success":false,"error":"Forbidden","message":"Access denied","code":403}`)},
		{"proxy HTML 403 on the environment list", forbid(envs, "text/html", `<html>403</html>`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertLiveTargetUntouched(t, goneSignalServer(t, tc.override), 2, "HTTP 403", "nothing was removed", "secrets.read")
		})
	}
}
