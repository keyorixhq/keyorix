package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/cabundle/cabundletest"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
)

// The boot path end to end: a config file naming the IdP's private CA in
// identity_providers.ca_bundle_file is loaded with config.Load (strict keys)
// and wired through DefaultIntegrations; the SSO provider behind that CA is
// then usable. Without the setting the same provider is skipped. Written
// against entry points that predate the setting, so it runs at the base commit
// too (red there: the key is unknown).
func TestBoot_IdPBehindPrivateCA_UsableOnlyWithBundle(t *testing.T) {
	srv := privateCAIdP(t)
	provider := fmt.Sprintf(`sso:
  enabled: true
  providers:
    - name: corp
      issuer: %s
      client_id: id
      redirect_url: https://keyorix.example/auth/sso/corp/callback
`, srv.URL)

	boot := func(yamlText string) []string {
		t.Helper()
		p := filepath.Join(t.TempDir(), "keyorix.yaml")
		require.NoError(t, os.WriteFile(p, []byte(yamlText), 0o600))
		cfg, err := config.Load(p)
		require.NoError(t, err, "config.Load must accept identity_providers.ca_bundle_file")
		c := core.NewKeyorixCore(nil)
		require.NoError(t, DefaultIntegrations(cfg, c))
		return c.SSOProviderNames()
	}

	assert.Empty(t, boot(provider), "without a bundle the private-CA provider is skipped")
	withBundle := provider + fmt.Sprintf("identity_providers:\n  ca_bundle_file: %s\n", srv.CAFile)
	assert.Equal(t, []string{"corp"}, boot(withBundle))
}

// privateCAServer is a cabundletest server plus its CA written to a file, the
// form ca_bundle_file takes.
type privateCAServer struct {
	*cabundletest.PrivateCAServer
	CAFile string
}

// privateCAIdP is an OIDC identity provider behind TLS signed by a throwaway
// CA: discovery for itself and a JWKS with one key.
func privateCAIdP(t *testing.T) privateCAServer {
	t.Helper()
	var srv *cabundletest.PrivateCAServer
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
		_, _ = w.Write([]byte(`{"keys":[{"kty":"oct","kid":"k1"}]}`))
	})
	srv = cabundletest.NewPrivateCAServer(t, mux)
	return privateCAServer{srv, writeTemp(t, "private-ca.pem", string(srv.CAPEM))}
}

func writeTemp(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
	return p
}
