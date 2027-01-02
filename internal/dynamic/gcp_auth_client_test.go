//go:build !nogcp

package dynamic

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"cloud.google.com/go/auth/credentials"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The Google auth library fetches OAuth tokens (and reads the metadata server) with its own HTTP
// client, not the hardened one handed to the REST services. From v0.24.6 that client refuses
// redirects; before it followed them with the credentialed request. These tests pin that, so a
// dependency bump that loses it (or a downgrade) turns red here instead of silently going back.
//
// Not covered: the metadata-server client (compute/metadata, a separate module), a real Google
// token endpoint.

// gcpAuthRedirectFixture serves a token endpoint that answers every request with a 307 to a second
// server, which counts its hits and answers with a valid OAuth token reply.
func gcpAuthRedirectFixture(t *testing.T) (tokenURL string, targetHits func() int) {
	t.Helper()
	var mu sync.Mutex
	n := 0
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		n++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"ya29.from-redirect-target","token_type":"Bearer","expires_in":3600}`))
	}))
	t.Cleanup(target.Close)
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", target.URL+"/token")
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	t.Cleanup(front.Close)
	return front.URL + "/token", func() int { mu.Lock(); defer mu.Unlock(); return n }
}

// gcpAuthServiceAccountJSON returns a service-account key file whose token_uri is tokenURL, with a
// throwaway RSA key generated here.
func gcpAuthServiceAccountJSON(t *testing.T, tokenURL string) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	js, err := json.Marshal(map[string]string{
		"type":           "service_account",
		"project_id":     "proj",
		"private_key_id": "kid",
		"private_key":    string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"client_email":   gcpDynTestSA,
		"client_id":      "1",
		"token_uri":      tokenURL,
	})
	require.NoError(t, err)
	return js
}

// The token fetch of a service-account credential built with the library's own client (no Client
// option, as google.golang.org/api builds it when the caller passes none) does not follow a
// redirect from the token endpoint: the signed JWT assertion is not bounced to another host.
func TestGCPAuthLibrary_TokenFetchRefusesRedirects(t *testing.T) {
	tokenURL, hits := gcpAuthRedirectFixture(t)
	creds, err := credentials.NewCredentialsFromJSON(credentials.ServiceAccount, gcpAuthServiceAccountJSON(t, tokenURL), &credentials.DetectOptions{
		Scopes: []string{"https://www.googleapis.com/auth/cloud-platform"},
	})
	require.NoError(t, err)

	_, err = creds.Token(context.Background())
	require.Error(t, err, "the 307 is the reply: no token may come out of it")
	assert.Zero(t, hits(), "the redirect target must never be contacted")
}

// Control for the test above: the same fixture and credential with a client that follows
// redirects reaches the target and gets its token, so the test above is green because of the
// library's client and not because the fixture or the JWT flow refuses anyway.
func TestGCPAuthLibrary_Control_FollowingClientReachesRedirectTarget(t *testing.T) {
	tokenURL, hits := gcpAuthRedirectFixture(t)
	creds, err := credentials.NewCredentialsFromJSON(credentials.ServiceAccount, gcpAuthServiceAccountJSON(t, tokenURL), &credentials.DetectOptions{
		Scopes: []string{"https://www.googleapis.com/auth/cloud-platform"},
		Client: &http.Client{},
	})
	require.NoError(t, err)

	tok, err := creds.Token(context.Background())
	require.NoError(t, err, "a redirect-following client must get the target's token")
	assert.Equal(t, "ya29.from-redirect-target", tok.Value)
	assert.Equal(t, 1, hits())
}
