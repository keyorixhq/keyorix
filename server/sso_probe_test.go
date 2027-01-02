package main

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
)

// idpServer serves an OIDC discovery document for itself. jwksStatus is the
// status of its /jwks endpoint; a 200 returns one key.
func idpServer(t *testing.T, tls bool, jwksStatus int) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 srv.URL,
			"authorization_endpoint": srv.URL + "/auth",
			"token_endpoint":         srv.URL + "/token",
			"jwks_uri":               srv.URL + "/jwks",
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		if jwksStatus != http.StatusOK {
			w.WriteHeader(jwksStatus)
			return
		}
		_, _ = w.Write([]byte(`{"keys":[{"kty":"oct","kid":"k1"}]}`))
	})
	srv = httptest.NewUnstartedServer(mux)
	// With ErrorLog nil, net/http writes a refused TLS handshake ("http: TLS
	// handshake error ... bad certificate") to the process-wide logger from the
	// connection's own goroutine, after the client has already returned. A test
	// that captures that logger would read it while this goroutine writes it.
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	if tls {
		srv.StartTLS()
	} else {
		srv.Start()
	}
	t.Cleanup(srv.Close)
	return srv
}

func ssoWith(name, issuer string) config.SSOConfig {
	return config.SSOConfig{Enabled: true, Providers: []config.SSOProviderConfig{{
		Name: name, Issuer: issuer, ClientID: "id", RedirectURL: "https://keyorix.example/auth/sso/callback",
	}}}
}

func TestProbeSSOProviders_ReachableProviderHasNoFinding(t *testing.T) {
	srv := idpServer(t, false, http.StatusOK)
	assert.Empty(t, probeSSOProviders(ssoWith("corp", srv.URL)))
}

func TestProbeSSOProviders_PrivateCAIssuerNamesProviderAndTrustStore(t *testing.T) {
	srv := idpServer(t, true, http.StatusOK) // its certificate is signed by a CA the OS pool does not hold
	findings := probeSSOProviders(ssoWith("corp", srv.URL))
	require.Len(t, findings, 1, "%v", findings)
	assert.Contains(t, findings[0], `SSO provider "corp" discovery failed`)
	assert.Contains(t, findings[0], "not in the server's OS trust store")
	assert.Contains(t, findings[0], "docs/operator/sso-private-ca.md")
}

func TestProbeSSOProviders_JWKSFailureIsReported(t *testing.T) {
	srv := idpServer(t, false, http.StatusInternalServerError)
	findings := probeSSOProviders(ssoWith("corp", srv.URL))
	require.Len(t, findings, 1, "%v", findings)
	assert.Contains(t, findings[0], `SSO provider "corp" jwks check failed`)
	assert.Contains(t, findings[0], "500")
}

func TestProbeSSOProviders_UnreachableAndMisconfiguredAreNamed(t *testing.T) {
	sso := ssoWith("down", "http://127.0.0.1:1")
	sso.Providers = append(sso.Providers,
		config.SSOProviderConfig{Name: "half"},
		config.SSOProviderConfig{Name: "okta-saml", Type: "saml"})
	findings := probeSSOProviders(sso)
	require.Len(t, findings, 2, "%v", findings)
	assert.Contains(t, findings[0], `SSO provider "down" discovery failed`)
	assert.Contains(t, findings[1], `SSO provider "half" is misconfigured`)
}

// A provider that fails discovery stays out of the list (what is accepted is
// unchanged) but the server log now names it and the reason, and says why
// /auth/sso/providers is empty.
func TestWireHumanSSO_FailedDiscoveryIsLoggedWithProviderAndReason(t *testing.T) {
	srv := idpServer(t, true, http.StatusOK)
	buf := &syncLogBuffer{}
	prev := log.Writer()
	log.SetOutput(buf)
	t.Cleanup(func() { log.SetOutput(prev) })

	providers, _, n := buildSSOProviders(ssoWith("corp", srv.URL))
	assert.Zero(t, n)
	assert.Nil(t, providers)
	logUnusableSSOProviders(n, 1)
	out := buf.String()
	assert.Contains(t, out, `SSO provider "corp" discovery failed`)
	assert.Contains(t, out, "not in the server's OS trust store")
	assert.Contains(t, out, "only 0 of 1 configured provider(s) are usable")
	assert.Contains(t, out, "returns [] when there are none")
}

func TestLogUnusableSSOProviders_QuietWhenAllUsable(t *testing.T) {
	buf := &syncLogBuffer{}
	prev := log.Writer()
	log.SetOutput(buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	logUnusableSSOProviders(2, 2)
	assert.Empty(t, buf.String())
}

func TestDescribeSSOFailure_OtherErrorsAreUnchanged(t *testing.T) {
	assert.Equal(t, "boom", describeSSOFailure(errors.New("boom")))
}
