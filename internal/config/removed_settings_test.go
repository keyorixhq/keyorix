package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writeRemovedSettingsConfig(t *testing.T, yamlText string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(p, []byte(yamlText), 0600))
	return p
}

// secrets.chunking, secrets.limits.max_secrets_per_user and server.http.keepalive were
// announced in v0.97.0 as "rejected after the next minor release" and are deleted in 0.98.0
// (SUBTRACT-REMOVE-1). A file that still sets one must fail Load, naming the full key and
// the migration line, never load with the key silently ignored.
//
// There is no environment-variable form to test: Load reads only the YAML file, and no
// KEYORIX_* variable maps onto these paths.
func TestLoad_RemovedKeysAreRefusedByName(t *testing.T) {
	for _, tc := range []struct {
		name    string
		yaml    string
		key     string
		wantFix string
	}{
		{"chunking block", "secrets:\n  chunking:\n    enabled: true\n    max_chunk_size_kb: 64\n", "secrets.chunking", `"chunking:" block`},
		{"chunking empty", "secrets:\n  chunking:\n", "secrets.chunking", `"chunking:" block`},
		{"max_secrets_per_user", "secrets:\n  limits:\n    max_secrets_per_user: 1000\n", "secrets.limits.max_secrets_per_user", "secrets.limits.max_secret_size"},
		{"max_secrets_per_user next to max_secret_size", "secrets:\n  limits:\n    max_secret_size: 65536\n    max_secrets_per_user: 0\n", "secrets.limits.max_secrets_per_user", "max_secrets_per_user:"},
		{"http keepalive", "server:\n  http:\n    keepalive:\n      time: 1m\n", "server.http.keepalive", "server.grpc.keepalive"},
		{"minimum_cli_version", "minimum_cli_version: \"1.2.0\"\n", "minimum_cli_version", "revoking its tokens"},
		{"minimum_cli_version empty", "minimum_cli_version: \"\"\n", "minimum_cli_version", `"minimum_cli_version:" line`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Load(writeRemovedSettingsConfig(t, tc.yaml))
			require.Error(t, err, "a removed key must fail Load, not be ignored")
			assert.Nil(t, cfg)
			assert.Contains(t, err.Error(), `"`+tc.key+`"`, "the error names the full key path")
			assert.Contains(t, err.Error(), "removed in 0.98.0")
			assert.Contains(t, err.Error(), "remove ")
			assert.Contains(t, err.Error(), tc.wantFix)
		})
	}
}

func TestLoad_RemovedKeysAreAllNamedInOneError(t *testing.T) {
	_, err := Load(writeRemovedSettingsConfig(t,
		"secrets:\n  chunking:\n    enabled: false\n  limits:\n    max_secrets_per_user: 5\nserver:\n  http:\n    keepalive:\n      time: 1m\n"))
	require.Error(t, err)
	for _, k := range []string{"secrets.chunking", "secrets.limits.max_secrets_per_user", "server.http.keepalive"} {
		assert.Contains(t, err.Error(), `"`+k+`"`)
	}
}

// The refusal never echoes a value (only key names and the migration line).
func TestLoad_RemovedKeyErrorDoesNotEchoValues(t *testing.T) {
	_, err := Load(writeRemovedSettingsConfig(t, "secrets:\n  limits:\n    max_secrets_per_user: 31337\n"))
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "31337")
}

// What stays valid keeps loading with no removal text: the live neighbours of the removed
// keys (secrets.limits.max_secret_size, server.grpc.keepalive).
func TestLoad_LiveNeighboursOfRemovedKeysStillLoad(t *testing.T) {
	cfg, err := Load(writeRemovedSettingsConfig(t,
		"secrets:\n  limits:\n    max_secret_size: 65536\nserver:\n  grpc:\n    keepalive:\n      time: 1m\n"))
	require.NoError(t, err)
	assert.Equal(t, 65536, cfg.Secrets.Limits.MaxSecretSize)
	assert.Equal(t, "1m", cfg.Server.GRPC.Keepalive.Time)
}
