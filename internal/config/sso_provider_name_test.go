package config

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// writeSSOProvidersConfig writes an otherwise-valid config with one OIDC SSO
// provider per name.
func writeSSOProvidersConfig(t *testing.T, names ...string) string {
	t.Helper()
	path := writeAuditDurabilityConfig(t, "local")
	data, err := os.ReadFile(path) // #nosec G304 -- test temp file
	require.NoError(t, err)
	data = append(data, "sso:\n  enabled: true\n  providers:\n"...)
	for _, n := range names {
		data = append(data, "    - name: \""+n+"\"\n      issuer: https://idp.example\n      client_id: c-"+n+"\n      redirect_url: https://keyorix.example/auth/sso/callback\n"...)
	}
	require.NoError(t, os.WriteFile(path, data, 0o600))
	return path
}

// Providers "a" and "a:b" write the same owner key ("sso:a:b:x" for subject
// "b:x" of "a" and subject "x" of "a:b"): the config is refused at load and
// the error names the offending provider. Before the fix it was accepted.
func TestValidate_SSOProviderNameWithColonRefused(t *testing.T) {
	_, err := loadAndValidate(t, writeSSOProvidersConfig(t, "a", "a:b"))
	require.Error(t, err, "a provider name containing ':' collides on the SSO owner key and must be refused")
	assert.Contains(t, err.Error(), `"a:b"`)
	assert.Contains(t, err.Error(), "owner key")
	assert.NotContains(t, err.Error(), `"a",`, "only the offending name is listed")
}

// Known-good side: names without ':' (including '-', '_' and dots) still load.
func TestValidate_SSOProviderNamesWithoutColonAccepted(t *testing.T) {
	_, err := loadAndValidate(t, writeSSOProvidersConfig(t, "a", "a-b", "corp_okta", "idp.example"))
	require.NoError(t, err)
}
