package admin

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/i18n"
)

// PILOT-RUN-TAILS-1 item 1 (#5356) made restore tolerate a missing
// metrics_token_file; PILOT-STARTUP-OPS-1 item 3 moved that decision into
// loadConfig itself, so every offline admin command (none of them serves
// /metrics) shares it. These are the metrics_token_file states loadConfig
// tolerates; the server start path keeps refusing (config.Validate, tested in
// internal/config and server/encryption_at_rest_refusal_integration_test.go).
func TestLoadConfig_MetricsTokenFile(t *testing.T) {
	require.NoError(t, i18n.InitializeForTesting())
	orig := configPathFlag
	t.Cleanup(func() { configPathFlag = orig })

	t.Run("absent token file is tolerated", func(t *testing.T) {
		dir := t.TempDir()
		tokenPath := filepath.Join(dir, "metrics_token")
		configPathFlag = writeMetricsTokenRestoreConfig(t, dir, filepath.Join(dir, "s.db"), tokenPath)

		cfg, err := loadConfig()
		require.NoError(t, err)
		require.Equal(t, tokenPath, cfg.Server.HTTP.MetricsTokenFile, "the configured path must be left as written")
		require.Equal(t, tokenPath, cfg.Server.GRPC.MetricsTokenFile, "the configured path must be left as written")
	})
	t.Run("present token file with open permissions is still refused", func(t *testing.T) {
		dir := t.TempDir()
		tokenPath := filepath.Join(dir, "metrics_token")
		require.NoError(t, os.WriteFile(tokenPath, []byte("tok\n"), 0o600))
		require.NoError(t, os.Chmod(tokenPath, 0o644))
		configPathFlag = writeMetricsTokenRestoreConfig(t, dir, filepath.Join(dir, "s.db"), tokenPath)

		_, err := loadConfig()
		require.Error(t, err)
		require.Contains(t, err.Error(), "0644")
	})
	t.Run("present 0600 token file is accepted", func(t *testing.T) {
		dir := t.TempDir()
		tokenPath := filepath.Join(dir, "metrics_token")
		require.NoError(t, os.WriteFile(tokenPath, []byte("tok\n"), 0o600))
		configPathFlag = writeMetricsTokenRestoreConfig(t, dir, filepath.Join(dir, "s.db"), tokenPath)

		_, err := loadConfig()
		require.NoError(t, err)
	})
}

// migrate validates the config like the server does (#2854); that one check
// shares loadConfig's decision, so a missing token file does not stop it either,
// while the config.Validate the server runs at boot still does.
func TestValidateConfigOffline_MetricsTokenFile(t *testing.T) {
	require.NoError(t, i18n.InitializeForTesting())
	orig := configPathFlag
	t.Cleanup(func() { configPathFlag = orig })

	dir := t.TempDir()
	tokenPath := filepath.Join(dir, "metrics_token")
	configPathFlag = writeMetricsTokenRestoreConfig(t, dir, filepath.Join(dir, "s.db"), tokenPath)
	raw, err := os.ReadFile(configPathFlag)
	require.NoError(t, err)
	// Both listeners off: the rest of the fixture then validates, so the token file
	// is the only thing under test.
	require.NoError(t, os.WriteFile(configPathFlag, []byte(strings.Replace(string(raw), "enabled: true", "enabled: false", 1)), 0o600))
	cfg, err := loadConfig()
	require.NoError(t, err)

	require.Error(t, cfg.Validate(), "the server's own validation keeps refusing a missing token file")
	require.Contains(t, cfg.Validate().Error(), tokenPath)
	require.NoError(t, validateConfigOffline(cfg))
	require.Equal(t, tokenPath, cfg.Server.HTTP.MetricsTokenFile, "the configured path must be restored after the check")
	require.Equal(t, tokenPath, cfg.Server.GRPC.MetricsTokenFile)
}
