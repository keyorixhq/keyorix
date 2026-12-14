package admin

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/stretchr/testify/require"
)

// sparseSourceDatabase is a database file whose size no filesystem can hold
// (a sparse file takes no blocks), standing in for a source database larger
// than the free space at --output.
func sparseSourceDatabase(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "k.db")
	f, err := os.Create(path)
	require.NoError(t, err)
	require.NoError(t, f.Truncate(1<<43)) // 8 TiB
	require.NoError(t, f.Close())
	return path
}

func preflightCfg(dbPath string) *config.Config {
	return &config.Config{Storage: config.StorageConfig{Type: "local", Database: config.DatabaseConfig{Path: dbPath}}}
}

// TestPreflightBackupFreeSpace_RefusesUnderAnyPathSpelling: the precheck sizes
// the file the server opens, so a DSN suffix or "file:" URI must not skip it
// (the raw stat failed and the precheck silently returned nil).
func TestPreflightBackupFreeSpace_RefusesUnderAnyPathSpelling(t *testing.T) {
	abs := sparseSourceDatabase(t)
	old := backupOutput
	t.Cleanup(func() { backupOutput = old })
	backupOutput = filepath.Join(t.TempDir(), "out.tar.gz")

	for name, spelling := range map[string]string{
		"plain":            abs,
		"file URI":         "file:" + abs,
		"file URI + query": "file:" + abs + "?_pragma=busy_timeout(5000)",
		"plain + query":    abs + "?_pragma=busy_timeout(5000)",
	} {
		t.Run(name, func(t *testing.T) {
			err := preflightBackupFreeSpace(preflightCfg(spelling))
			require.Error(t, err, "a source database larger than the free space must be refused up front")
		})
	}
}

// TestPreflightBackupFreeSpace_NoSourceFileStaysQuiet: a suffixed path to a
// database that does not exist yet, and an in-memory one, have nothing to
// size and keep returning nil as before.
func TestPreflightBackupFreeSpace_NoSourceFileStaysQuiet(t *testing.T) {
	old := backupOutput
	t.Cleanup(func() { backupOutput = old })
	backupOutput = filepath.Join(t.TempDir(), "out.tar.gz")
	missing := filepath.Join(t.TempDir(), "absent.db")
	for _, spelling := range []string{missing, "file:" + missing + "?_pragma=busy_timeout(5000)", ":memory:"} {
		require.NoError(t, preflightBackupFreeSpace(preflightCfg(spelling)), spelling)
	}
}
