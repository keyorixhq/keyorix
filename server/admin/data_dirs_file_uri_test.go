// data_dirs_file_uri_test.go: the data directories derived from a SQLite
// storage.database.path must come from the file the server opens, not from
// filepath.Dir of the raw string; for "file:/data/k.db" that is the junk
// directory "file:/data" and the real data directory went unprotected
// (SQLITE-PATH-FAMILY-2).
package admin

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
)

func fileURISpellings(abs string) []string {
	return []string{"file:" + abs, "file://" + abs, "file:" + abs + "#frag", abs + "?_pragma=busy_timeout(5000)"}
}

func TestRecoverySheetDataDirs_FileURIDatabasePathProtectsTheRealDirectory(t *testing.T) {
	dataDir := t.TempDir()
	for _, spelling := range fileURISpellings(filepath.Join(dataDir, "k.db")) {
		cfg := &config.Config{}
		cfg.Storage.Database.Path = spelling
		dirs := recoverySheetDataDirs(cfg)
		_, err := writeRecoverySheet(filepath.Join(dataDir, "sheet.txt"), dirs, []byte("key"))
		require.Error(t, err, "a recovery sheet written beside the database must be refused: %s", spelling)
	}
}

func TestRecoverySheetDataDirs_InMemoryDatabasePathAddsNoDirectory(t *testing.T) {
	base := recoverySheetDataDirs(&config.Config{})
	for _, spelling := range []string{":memory:", "file::memory:", "file:x.db?mode=memory"} {
		cfg := &config.Config{}
		cfg.Storage.Database.Path = spelling
		require.Equal(t, base, recoverySheetDataDirs(cfg), spelling)
	}
}

func TestTLSDataDirs_FileURIDatabasePathNamesTheRealDirectory(t *testing.T) {
	dataDir := t.TempDir()
	for _, spelling := range fileURISpellings(filepath.Join(dataDir, "k.db")) {
		cfg := &config.Config{}
		cfg.Storage.Database.Path = spelling
		require.Contains(t, tlsDataDirs(cfg), dataDir, spelling)
	}
}
