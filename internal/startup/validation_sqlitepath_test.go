package startup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/stretchr/testify/require"
)

func localDBCfg(dbPath string) *config.Config {
	cfg := &config.Config{}
	cfg.Storage.Type = "local"
	cfg.Storage.Database.Path = dbPath
	return cfg
}

// TestValidateDatabase_ChecksTheFileTheServerOpens: a DSN suffix must not make
// an existing database look "does not exist (will be created on first use)".
func TestValidateDatabase_ChecksTheFileTheServerOpens(t *testing.T) {
	abs := filepath.Join(t.TempDir(), "k.db")
	require.NoError(t, os.WriteFile(abs, []byte("x"), 0o600))
	for _, spelling := range []string{abs, "file:" + abs, "file:" + abs + "?_pragma=busy_timeout(5000)", abs + "?_pragma=busy_timeout(5000)"} {
		result := &ValidationResult{}
		require.NoError(t, validateDatabase(localDBCfg(spelling), result), spelling)
		for _, w := range result.Warnings {
			require.False(t, strings.Contains(w, "does not exist"), "%q: %s", spelling, w)
		}
	}
}

// TestValidateFilePermissions_JudgesTheFileTheServerOpens: a world-readable
// database stays refused under a DSN suffix; the raw string stat as absent and
// was waved through as "first boot".
func TestValidateFilePermissions_JudgesTheFileTheServerOpens(t *testing.T) {
	abs := filepath.Join(t.TempDir(), "k.db")
	require.NoError(t, os.WriteFile(abs, []byte("x"), 0o644))
	require.NoError(t, os.Chmod(abs, 0o644))
	for _, spelling := range []string{abs, "file:" + abs + "?_pragma=busy_timeout(5000)", abs + "?_pragma=busy_timeout(5000)"} {
		err := validateFilePermissions(localDBCfg(spelling), "", false, true, &ValidationResult{})
		require.Error(t, err, "a 0644 database must be refused: %s", spelling)
	}
	require.NoError(t, os.Chmod(abs, 0o600))
	for _, spelling := range []string{abs, "file:" + abs + "?_pragma=busy_timeout(5000)", abs + "?_pragma=busy_timeout(5000)"} {
		require.NoError(t, validateFilePermissions(localDBCfg(spelling), "", false, true, &ValidationResult{}), spelling)
	}
}
