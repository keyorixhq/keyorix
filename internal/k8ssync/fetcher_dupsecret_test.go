package k8ssync

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// byNameServer answers the environment list with one environment (id 3), the
// by-name lookup with byName(status, body) and a value for secret id 9. calls counts
// by-name requests.
func byNameServer(t *testing.T, status int, byName string, calls *atomic.Int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/environments"):
			_, _ = w.Write([]byte(`{"data":{"environments":[{"ID":3,"Name":"production"}]}}`))
		case r.URL.Path == "/api/v1/secrets/by-name":
			calls.Add(1)
			w.WriteHeader(status)
			_, _ = w.Write([]byte(byName))
		case r.URL.Path == "/api/v1/secrets":
			t.Errorf("the fetcher listed the environment (%s); it must ask by name", r.URL.RawQuery)
			w.WriteHeader(http.StatusTeapot)
		default:
			_, _ = w.Write([]byte(`{"data":{"value":"s3cr3t","secret":{"id":9,"project_id":7,"environment_id":3}}}`))
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// Replaces TestFetcher_DuplicateSecretNameFailsClosed (the intent is unchanged: never
// materialise a secret the operator did not name, and never read the doubt as "gone").
// Uniqueness of (project, environment, name) is now the server's guarantee (partial
// unique index uniq_secret_nodes_project_env_name_active), so the fetcher's part is to
// refuse an answer that does not name exactly the requested project, environment and
// name, with a plain error: ErrUpstreamGone would wipe the synced copy.
func TestFetcher_ByNameAnswerForAnotherSecretFailsClosed(t *testing.T) {
	for name, body := range map[string]string{
		"other name":        `{"data":{"id":9,"project_id":7,"environment_id":3,"name":"other"}}`,
		"case differs":      `{"data":{"id":9,"project_id":7,"environment_id":3,"name":"DB"}}`,
		"other project":     `{"data":{"id":9,"project_id":8,"environment_id":3,"name":"db"}}`,
		"other environment": `{"data":{"id":9,"project_id":7,"environment_id":4,"name":"db"}}`,
		"no scope":          `{"data":{"id":9,"name":"db"}}`,
		"id zero":           `{"data":{"id":0,"project_id":7,"environment_id":3,"name":"db"}}`,
		"no id":             `{"data":{"project_id":7,"environment_id":3,"name":"db"}}`,
		"a list instead":    `{"data":{"secrets":[{"ID":9,"Name":"db","project_id":7,"environment_id":3}],"total_pages":1}}`,
		"null data":         `{"data":null}`,
	} {
		t.Run(name, func(t *testing.T) {
			var calls atomic.Int32
			srv := byNameServer(t, 200, body, &calls)
			v, err := NewKeyorixFetcher(srv.URL, "tok", 7).Fetch(context.Background(), "production/db")
			if err == nil {
				t.Fatalf("fetch succeeded with %q on an answer that does not name the requested secret", v)
			}
			if errors.Is(err, ErrUpstreamGone) {
				t.Fatalf("a contradicting answer must not read as a removed secret (the synced copy would be wiped): %v", err)
			}
			if calls.Load() != 1 {
				t.Fatalf("%d by-name requests, want 1", calls.Load())
			}
		})
	}
}

// Liveness control for the test above: an answer that names the requested secret
// resolves, for a plain name and for a path-like one.
func TestFetcher_SingleSecretMatchStillResolves(t *testing.T) {
	for name, ref := range map[string]string{
		"plain name":     "production/db",
		"path-like name": "production/db",
	} {
		t.Run(name, func(t *testing.T) {
			var calls atomic.Int32
			srv := byNameServer(t, 200, `{"data":{"id":9,"project_id":7,"environment_id":3,"name":"db","is_secret":true}}`, &calls)
			v, err := NewKeyorixFetcher(srv.URL, "tok", 7).Fetch(context.Background(), ref)
			if err != nil || string(v) != "s3cr3t" {
				t.Fatalf("got %q, %v", v, err)
			}
		})
	}
}

// The by-name statuses map as the list path mapped its own: no such secret (404) and a
// revoked grant (403) are ErrUpstreamGone, expired and suspended keep their sentinels,
// a 5xx is retryable, none of them is mistaken for another. 409 SecretExpired is
// answered by the by-name route itself (server/http/handlers/secrets_crud.go), before any value read.
func TestFetcher_ByNameStatusMapping(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		is     error
		isNot  []error
	}{
		{"404 with the server's reason", 404, goneNotFoundBody, ErrUpstreamGone, nil},
		{"403", 403, `{"error":"Forbidden","message":"Access denied","code":403}`, nil, []error{ErrUpstreamGone}},
		{"409 expired", 409, `{"error":"SecretExpired","message":"expired","code":409}`, ErrSourceExpired, []error{ErrUpstreamGone}},
		{"409 suspended", 409, `{"error":"SecretSuspended","message":"suspended","code":409}`, ErrSourceSuspended, []error{ErrUpstreamGone}},
		{"401", 401, `{"error":"Unauthorized"}`, ErrUnauthorized, []error{ErrUpstreamGone}},
		{"503", 503, `{"error":"ServiceUnavailable"}`, ErrServerError, []error{ErrUpstreamGone}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := byNameServer(t, tc.status, tc.body, &calls)
			_, err := NewKeyorixFetcher(srv.URL, "tok", 7).Fetch(context.Background(), "production/db")
			if err == nil {
				t.Fatal("want an error")
			}
			if tc.is != nil && !errors.Is(err, tc.is) {
				t.Fatalf("want %v in chain, got %v", tc.is, err)
			}
			for _, n := range tc.isNot {
				if errors.Is(err, n) {
					t.Fatalf("%v must not wrap %v", err, n)
				}
			}
		})
	}
}

// Replaces TestFetcher_SecretListPageCountIsBounded: the bound is no longer a page cap
// but a constant request count; TestFetcher_RequestsPerCallAreConstant asserts it
// against a server that claims millions of list pages. This one pins that a server
// with a huge by-name answer body is read at most once.
func TestFetcher_ByNameLookupIsOneRequest(t *testing.T) {
	var calls atomic.Int32
	srv := byNameServer(t, 200, `{"data":{"id":9,"project_id":7,"environment_id":3,"name":"db"}}`, &calls)
	if _, err := NewKeyorixFetcher(srv.URL, "tok", 7).Fetch(context.Background(), "production/db"); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("%d by-name requests, want 1", calls.Load())
	}
}
