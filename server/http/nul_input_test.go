package http

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// The body exemption covers exactly the secret create, update and rotate routes; a path
// that only shares the "/api/v1/secrets" prefix without a separator is not one of them.
func TestSecretValueBodyRoute(t *testing.T) {
	cases := []struct {
		method, path string
		want         bool
	}{
		{http.MethodPost, "/api/v1/secrets", true},
		{http.MethodPost, "/api/v1/secrets/", true},
		{http.MethodPut, "/api/v1/secrets/7", true},
		{http.MethodPost, "/api/v1/secrets/7/rotate", true},
		{http.MethodGet, "/api/v1/secrets/7", false},
		{http.MethodPut, "/api/v1/secrets/7/tags", false},
		{http.MethodPost, "/api/v1/secrets/7/share", false},
		{http.MethodPost, "/api/v1/secret-templates", false},
		{http.MethodPost, "/api/v1/secretsX", false},
		{http.MethodPut, "/api/v1/secretsX", false},
		{http.MethodPost, "/api/v1/secretsX/rotate", false},
	}
	for _, tc := range cases {
		if got := secretValueBodyRoute(httptest.NewRequest(tc.method, tc.path, nil)); got != tc.want {
			t.Errorf("%s %s: got %v, want %v", tc.method, tc.path, got, tc.want)
		}
	}
}
