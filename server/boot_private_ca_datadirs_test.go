package main

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
)

// TestServerDataDirs_FileURIDatabasePathNamesTheRealDirectory: the root-key
// export is refused inside the database's directory, and for a "file:" URI
// that is the directory of the file the server opens, not "file:/<dir>"
// (SQLITE-PATH-FAMILY-2).
func TestServerDataDirs_FileURIDatabasePathNamesTheRealDirectory(t *testing.T) {
	dataDir := t.TempDir()
	abs := filepath.Join(dataDir, "k.db")
	for _, spelling := range []string{"file:" + abs, "file://" + abs, "file:" + abs + "#frag", abs + "?_pragma=busy_timeout(5000)"} {
		cfg := &config.Config{}
		cfg.Storage.Database.Path = spelling
		require.Contains(t, serverDataDirs(cfg), dataDir, spelling)
	}
}
