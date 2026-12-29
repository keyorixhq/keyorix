package main

import (
	"bytes"
	"log"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A provider whose name contains ':' collides with another provider on the SSO
// owner key ("sso:<provider>:<subject>"); buildSSOProviders skips it even when
// the config never went through config.Validate, and logs why. The provider
// without ':' on the same IdP is still built. Before the fix both were built.
func TestBuildSSOProviders_ColonInNameSkipped(t *testing.T) {
	srv := idpServer(t, false, http.StatusOK)
	sso := ssoWith("a", srv.URL)
	sso.Providers = append(sso.Providers, ssoWith("a:b", srv.URL).Providers[0])
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })

	providers, _, n := buildSSOProviders(sso)
	assert.Equal(t, 1, n)
	require.Contains(t, providers, "a")
	assert.NotContains(t, providers, "a:b", "a provider name with ':' must not be registered")
	assert.Contains(t, buf.String(), `SSO provider "a:b": the name contains ":"`)
}
