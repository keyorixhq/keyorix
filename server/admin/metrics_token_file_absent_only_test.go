package admin

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/i18n"
)

// The #6325 claim, pinned: offline admin commands tolerate a metrics_token_file
// only when it does not exist. A path that exists, or that cannot be statted
// for another reason, is still judged by the normal secret-file rule, and
// `admin validate`, `admin diagnose` and the server's own config.Validate still
// refuse an absent one.

func TestOfflineMetricsTokenFile_OnlyAbsenceIsTolerated(t *testing.T) {
	require.NoError(t, i18n.InitializeForTesting())
	orig := configPathFlag
	t.Cleanup(func() { configPathFlag = orig })

	t.Run("absent path is blanked only while the check runs", func(t *testing.T) {
		dir := t.TempDir()
		tokenPath := filepath.Join(dir, "metrics_token")
		cfg := &config.Config{}
		cfg.Server.HTTP.MetricsTokenFile = tokenPath
		cfg.Server.GRPC.MetricsTokenFile = tokenPath
		restore := withoutAbsentMetricsTokenFiles(cfg)
		require.Empty(t, cfg.Server.HTTP.MetricsTokenFile)
		require.Empty(t, cfg.Server.GRPC.MetricsTokenFile)
		restore()
		require.Equal(t, tokenPath, cfg.Server.HTTP.MetricsTokenFile)
		require.Equal(t, tokenPath, cfg.Server.GRPC.MetricsTokenFile)
	})

	// The owner half of the rule cannot be staged without root (chown); the mode
	// half shows the same EnforceSecretFilePermissions check still sees the file.
	t.Run("existing file is kept and judged by the secret-file rule", func(t *testing.T) {
		dir := t.TempDir()
		tokenPath := filepath.Join(dir, "metrics_token")
		require.NoError(t, os.WriteFile(tokenPath, []byte("tok\n"), 0o600))
		require.NoError(t, os.Chmod(tokenPath, 0o640))
		cfg := &config.Config{}
		cfg.Server.HTTP.MetricsTokenFile = tokenPath
		defer withoutAbsentMetricsTokenFiles(cfg)()
		require.Equal(t, tokenPath, cfg.Server.HTTP.MetricsTokenFile, "a file that exists is never blanked")

		configPathFlag = writeMetricsTokenRestoreConfig(t, dir, filepath.Join(dir, "s.db"), tokenPath)
		_, err := loadConfig()
		require.Error(t, err, "a group-readable token file is refused like at server start")
		require.Contains(t, err.Error(), tokenPath)
	})

	t.Run("path that cannot be statted is not treated as absent", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root stats through a mode-000 directory; the premise needs an unprivileged user")
		}
		dir := t.TempDir()
		locked := filepath.Join(dir, "locked")
		require.NoError(t, os.Mkdir(locked, 0o700))
		tokenPath := filepath.Join(locked, "metrics_token")
		require.NoError(t, os.WriteFile(tokenPath, []byte("tok\n"), 0o600))
		require.NoError(t, os.Chmod(locked, 0o000))
		t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
		_, statErr := os.Stat(tokenPath)
		require.Error(t, statErr, "premise: the token file cannot be statted")
		require.NotErrorIs(t, statErr, os.ErrNotExist, "premise: the error is not absence")

		cfg := &config.Config{}
		cfg.Server.HTTP.MetricsTokenFile = tokenPath
		defer withoutAbsentMetricsTokenFiles(cfg)()
		require.Equal(t, tokenPath, cfg.Server.HTTP.MetricsTokenFile, "only absence is tolerated")

		configPathFlag = writeMetricsTokenRestoreConfig(t, dir, filepath.Join(dir, "s.db"), tokenPath)
		_, err := loadConfig()
		require.Error(t, err, "an unreadable token file is refused, not skipped")
	})
}

func TestOfflineMetricsTokenFile_ValidateDiagnoseAndServerRefuseAbsent(t *testing.T) {
	require.NoError(t, i18n.InitializeForTesting())
	orig := configPathFlag
	t.Cleanup(func() { configPathFlag = orig })

	dir := t.TempDir()
	chdirTest(t, dir)
	tokenPath := filepath.Join(dir, "metrics_token")
	configPathFlag = writeMetricsTokenRestoreConfig(t, dir, filepath.Join(dir, "s.db"), tokenPath)

	cfg, err := loadConfig()
	require.NoError(t, err, "premise: the offline loader tolerates the absent file")
	require.Error(t, cfg.Validate(), "the server start's config.Validate refuses it")
	require.Contains(t, cfg.Validate().Error(), tokenPath)

	_, err = diagnoseConfigParse()
	require.Error(t, err, "admin diagnose refuses it")
	require.Contains(t, err.Error(), tokenPath)

	out, err := captureStdout(t, func() error { return runAdminValidate(validateCmd, nil) })
	require.Error(t, err, "admin validate refuses it; output:\n%s", out)
	require.Contains(t, out+err.Error(), tokenPath)
}
