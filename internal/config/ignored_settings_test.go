package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// SUBTRACT-202612: the old CLI's client.* settings (except api_key, which is
// read) and the notary type selector load but warn. (The three v0.97.0 ignored keys,
// secrets.chunking, secrets.limits.max_secrets_per_user and server.http.keepalive, are
// refused since 0.98.0: see removed_settings_test.go.)
func TestLoad_IgnoredClientAndNotaryTypeKeysWarnButLoad(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.yaml")
	require.NoError(t, os.WriteFile(p, []byte(
		"client:\n  endpoint: https://kx.example\n  timeout: 30s\n  auth:\n    type: api_key\n    api_key: k\n"+
			"audit:\n  checkpoint_notary:\n    type: rfc3161\n",
	), 0600))

	cfg, err := Load(p)
	require.NoError(t, err)
	joined := strings.Join(cfg.DeprecatedSettingWarnings, "\n")
	for _, k := range []string{"client.endpoint", "client.timeout", "client.auth.type", "audit.checkpoint_notary.type"} {
		require.Contains(t, joined, `"`+k+`" is deprecated and ignored`)
	}
	require.NotContains(t, joined, "client.auth.api_key")
}

func TestLoad_NoIgnoredKeysNoWarning(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.yaml")
	require.NoError(t, os.WriteFile(p, []byte("secrets:\n  limits:\n    max_secret_size: 65536\n"), 0600))

	cfg, err := Load(p)
	require.NoError(t, err)
	for _, w := range cfg.DeprecatedSettingWarnings {
		require.NotContains(t, w, "deprecated and ignored")
	}
}
