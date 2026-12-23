package keyorix

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// INV-KOP-gone-only-on-server-reason: an HTTP 404 from GET /api/v1/secrets/value?ref= is
// ErrSecretGone only when the body carries details.reason == "secret_not_found". Every
// other 404 (the router's generic one, a proxy's, an HTML page, another reason, an
// oversized body) is a plain error that is neither ErrSecretGone nor ErrUnauthorized, so
// an older server or a wrong base URL can never make the controller wipe a target Secret.
// Not verified here: the SERVER side of the marker (server/middleware
// TestScopedSecretRefNotFoundCarriesReason) and a proxy that forges the reason.

type notFoundCase struct {
	name string
	ct   string
	body string
	gone bool
}

func notFoundCases() []notFoundCase {
	return []notFoundCase{
		{"router generic 404", "application/json", `{"error":"NotFound","message":"not found"}`, false},
		{"scope gate 404 without details", "application/json", `{"error":"NotFound","message":"Resource not found","code":404}`, false},
		{"html body", "text/html", `<html><body>404 not found</body></html>`, false},
		{"empty body", "", ``, false},
		{"json array", "application/json", `[]`, false},
		{"details is a string", "application/json", `{"error":"NotFound","details":"secret_not_found"}`, false},
		{"reason at top level only", "application/json", `{"error":"NotFound","reason":"secret_not_found"}`, false},
		{"reason one level too deep", "application/json", `{"error":"NotFound","details":{"x":{"reason":"secret_not_found"}}}`, false},
		{"reason of another value", "application/json", `{"error":"NotFound","details":{"reason":"project_not_found"}}`, false},
		{"reason of another case", "application/json", `{"error":"NotFound","details":{"reason":"Secret_Not_Found"}}`, false},
		{"reason is not a string", "application/json", `{"error":"NotFound","details":{"reason":true}}`, false},
		{"reason is an array", "application/json", `{"error":"NotFound","details":{"reason":["secret_not_found"]}}`, false},
		{"reason with trailing space", "application/json", `{"error":"NotFound","details":{"reason":"secret_not_found "}}`, false},
		{"body past the read cap", "application/json", `{"error":"NotFound","pad":"` + strings.Repeat("x", maxResponseBodyBytes+1) + `","details":{"reason":"secret_not_found"}}`, false},
		{"server reason", "application/json", `{"error":"NotFound","message":"Resource not found","code":404,"details":{"reason":"secret_not_found"}}`, true},
		{"server reason, other error label", "application/json", `{"error":"Whatever","details":{"reason":"secret_not_found"}}`, true},
	}
}

func TestClient_404IsGoneOnlyWithServerReason(t *testing.T) {
	for _, c := range notFoundCases() {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if c.ct != "" {
					w.Header().Set("Content-Type", c.ct)
				}
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(c.body))
			}))
			defer srv.Close()

			_, err := New(srv.URL, "tok").FetchValue(context.Background(), "app/production/db")
			require.Error(t, err)
			assert.Equal(t, c.gone, errors.Is(err, ErrSecretGone), "gone verdict: %v", err)
			assert.False(t, errors.Is(err, ErrUnauthorized), "a 404 is never unauthorized")
			for _, s := range []error{ErrUnreachable, ErrTimeout, ErrServerError} {
				assert.False(t, errors.Is(err, s), "a 404 is not %v", s)
			}
			if !c.gone {
				assert.Contains(t, err.Error(), "the server did not recognise the request")
				assert.Contains(t, err.Error(), "must come from the same release")
			}
			// The body is never echoed into the error (and so into status and logs).
			if c.body != "" {
				assert.NotContains(t, err.Error(), c.body, "the error repeats the response body")
			}
		})
	}
}

// A bare 403 with no body is not gone either (OPERATOR-403-1): it is ErrAccessDenied.
func TestClient_403WithoutReasonIsAccessDenied(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()
	_, err := New(srv.URL, "tok").FetchValue(context.Background(), "app/production/db")
	require.Error(t, err)
	assert.False(t, errors.Is(err, ErrSecretGone))
	assert.True(t, errors.Is(err, ErrAccessDenied))
}
