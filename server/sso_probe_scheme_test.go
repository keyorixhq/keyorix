package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Issue #5849: probeJWKS fetched whatever jwks_uri discovery advertised, while
// the real resolver (oidcverify.NewHTTPJWKSResolver) refuses plaintext http for
// a non-loopback host. `admin validate` therefore reported a provider healthy
// that could not log anyone in. The issuer here is https on a non-loopback name
// (example.com, in the test certificate's SANs), reached by redirecting the
// dial to the local test servers.
func TestProbeSSOProviders_PlaintextNonLoopbackJWKSURIIsReported(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"keys":[{"kty":"oct","kid":"k1"}]}`))
	}))
	t.Cleanup(plain.Close)
	_, plainPort, err := net.SplitHostPort(plain.Listener.Addr().String())
	require.NoError(t, err)

	for _, tc := range []struct {
		name        string
		jwksScheme  string
		jwksOnPlain bool
		wantFinding bool
	}{
		{"https jwks_uri on the issuer host is healthy", "https", false, false},
		{"plaintext non-loopback jwks_uri is reported", "http", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mux := http.NewServeMux()
			idp := httptest.NewTLSServer(mux)
			t.Cleanup(idp.Close)
			_, idpPort, err := net.SplitHostPort(idp.Listener.Addr().String())
			require.NoError(t, err)

			issuer := "https://example.com:" + idpPort
			jwksURI := issuer + "/jwks"
			if tc.jwksOnPlain {
				jwksURI = tc.jwksScheme + "://example.com:" + plainPort + "/jwks"
			}
			mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]string{
					"issuer":                 issuer,
					"authorization_endpoint": issuer + "/auth",
					"token_endpoint":         issuer + "/token",
					"jwks_uri":               jwksURI,
				})
			})
			mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`{"keys":[{"kty":"oct","kid":"k1"}]}`))
			})

			// Trust the test server's certificate and send every dial to loopback
			// on the requested port; restore the shared transport afterwards.
			tr := oidcDiscoveryTransport
			oldDial, oldTLS, oldProxy := tr.DialContext, tr.TLSClientConfig, tr.Proxy
			tr.TLSClientConfig = idp.Client().Transport.(*http.Transport).TLSClientConfig
			tr.Proxy = nil
			tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				_, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
			}
			tr.CloseIdleConnections()
			t.Cleanup(func() {
				tr.DialContext, tr.TLSClientConfig, tr.Proxy = oldDial, oldTLS, oldProxy
				tr.CloseIdleConnections()
			})

			findings := probeSSOProviders(ssoWith("corp", issuer))
			if !tc.wantFinding {
				assert.Empty(t, findings)
				return
			}
			require.Len(t, findings, 1, "%v", findings)
			assert.Contains(t, findings[0], `SSO provider "corp" jwks fetch failed`)
			assert.Contains(t, findings[0], "must use https")
		})
	}
}
