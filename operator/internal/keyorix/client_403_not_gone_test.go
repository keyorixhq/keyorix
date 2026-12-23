package keyorix

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// OPERATOR-403-1 (#5977): a 403 without one of the secret-state codes is never
// ErrSecretGone (nor ErrUnauthorized), whatever its body says: a WAF, an ingress, a
// proxy or a network rule answers 403 too, and no server path's 403 proves a revocation.
// The body is never echoed into the error.
func TestClient_Forbidden403IsNeverGone(t *testing.T) {
	bodies := map[string]string{
		"empty":                   "",
		"HTML from a proxy":       "<html><body><h1>403 Forbidden</h1>nginx</body></html>",
		"JSON without a code":     `{"message":"forbidden"}`,
		"JSON with generic code":  `{"success":false,"code":403,"error":"Forbidden","message":"access denied"}`,
		"forged secret_not_found": `{"error":"NotFound","details":{"reason":"secret_not_found"}}`,
		"forged revoked reason":   `{"error":"access_revoked","details":{"reason":"access_revoked"}}`,
		"not JSON at all":         "forbidden by policy",
	}
	for name, body := range bodies {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(body))
			}))
			defer srv.Close()
			_, err := New(srv.URL, "tok").FetchValue(context.Background(), "app/production/db")
			require.Error(t, err)
			assert.False(t, errors.Is(err, ErrSecretGone), "a 403 is not gone: %v", err)
			assert.False(t, errors.Is(err, ErrUnauthorized), "a 403 is not a 401: %v", err)
			assert.NotContains(t, err.Error(), "revoked", "the error must not claim a revocation")
			if body != "" {
				assert.NotContains(t, err.Error(), body, "the error repeats the response body")
			}
		})
	}
}
