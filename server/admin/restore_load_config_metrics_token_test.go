package admin

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/i18n"
)

// PILOT-RUN-TAILS-1 item 1 (#5356): which metrics_token_file states
// loadConfigForRestore tolerates (see restore_missing_metrics_token_test.go for
// the whole restore on a wiped host).
func TestLoadConfigForRestore_MetricsTokenFile(t *testing.T) {
	require.NoError(t, i18n.InitializeForTesting())
	orig := configPathFlag
	t.Cleanup(func() { configPathFlag = orig })

	t.Run("absent token file is tolerated by restore only", func(t *testing.T) {
		dir := t.TempDir()
		tokenPath := filepath.Join(dir, "metrics_token")
		configPathFlag = writeMetricsTokenRestoreConfig(t, dir, filepath.Join(dir, "s.db"), tokenPath)

		cfg, err := loadConfigForRestore()
		require.NoError(t, err)
		require.Equal(t, tokenPath, cfg.Server.HTTP.MetricsTokenFile, "the configured path must be left as written")
		require.Equal(t, tokenPath, cfg.Server.GRPC.MetricsTokenFile, "the configured path must be left as written")

		_, err = loadConfig()
		require.Error(t, err, "every other admin command keeps refusing a missing token file")
		require.Contains(t, err.Error(), tokenPath)
	})
	t.Run("present token file with open permissions is still refused", func(t *testing.T) {
		dir := t.TempDir()
		tokenPath := filepath.Join(dir, "metrics_token")
		require.NoError(t, os.WriteFile(tokenPath, []byte("tok\n"), 0o600))
		require.NoError(t, os.Chmod(tokenPath, 0o644))
		configPathFlag = writeMetricsTokenRestoreConfig(t, dir, filepath.Join(dir, "s.db"), tokenPath)

		_, err := loadConfigForRestore()
		require.Error(t, err)
		require.Contains(t, err.Error(), "0644")
	})
	t.Run("present 0600 token file is accepted", func(t *testing.T) {
		dir := t.TempDir()
		tokenPath := filepath.Join(dir, "metrics_token")
		require.NoError(t, os.WriteFile(tokenPath, []byte("tok\n"), 0o600))
		configPathFlag = writeMetricsTokenRestoreConfig(t, dir, filepath.Join(dir, "s.db"), tokenPath)

		_, err := loadConfigForRestore()
		require.NoError(t, err)
	})
}
