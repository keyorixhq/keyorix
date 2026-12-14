// database_path_file_uri_test.go: a "file:" URI with an absolute path in
// storage.database.path names its file already; Load must not anchor it to the
// config directory as it does a relative plain path (SQLITE-PATH-FAMILY-2).
package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestLoad_FileURIWithAbsolutePathIsNotAnchoredToTheConfigDir: filepath.IsAbs
// is false for "file:/abs/k.db", so Load joined it with the config directory
// ("<configdir>/file:/abs/k.db") and the server opened a different database
// than the one the operator named.
func TestLoad_FileURIWithAbsolutePathIsNotAnchoredToTheConfigDir(t *testing.T) {
	configDir := t.TempDir()
	dataDir := t.TempDir()
	abs := filepath.Join(dataDir, "k.db")
	for _, spelling := range []string{
		"file:" + abs,
		"file://" + abs,
		"file:" + abs + "?_pragma=busy_timeout(5000)",
		"file:" + abs + "#frag",
		"file::memory:",
	} {
		t.Run(spelling, func(t *testing.T) {
			configPath := filepath.Join(configDir, "keyorix.yaml")
			require.NoError(t, os.WriteFile(configPath, []byte("storage:\n  type: sqlite\n  database:\n    path: \""+spelling+"\"\n"), 0600))
			cfg, err := Load(configPath)
			require.NoError(t, err)
			require.Equal(t, spelling, cfg.Storage.Database.Path)
		})
	}
}

// TestResolveConfigRelativePath_RelativeFileURIKeepsItsAnchoring pins what this
// change leaves alone: a relative "file:" URI is still anchored as before.
func TestResolveConfigRelativePath_RelativeFileURIKeepsItsAnchoring(t *testing.T) {
	got, err := resolveConfigRelativePath("/base", "file:k.db")
	require.NoError(t, err)
	require.Equal(t, "/base/file:k.db", got)
}
