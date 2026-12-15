// database_path_file_uri_legacy_test.go: earlier releases read an absolute
// "file:" URI database path as "<config dir>/file:/abs/k.db" and kept the
// deployment's data there. Load now names the URI's own file, so it must refuse
// while a database still sits at the old place instead of letting the server
// start on an empty one (REVFIX-5577-1, F3).
package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/sqlitepath"
)

func TestLoad_FileURIRefusedWhileTheDatabaseIsAtTheOldConfigDirPlace(t *testing.T) {
	dataDir := t.TempDir()
	abs := filepath.Join(dataDir, "k.db")
	for _, spelling := range sqlitepath.URISpellings(abs) {
		if file, ok := sqlitepath.DatabaseFile(spelling); !ok || !strings.HasPrefix(spelling, "file:") || file != abs {
			continue
		}
		if strings.Contains(spelling, "mode=memory") {
			continue // never anchored by earlier releases either (resolveConfigRelativePath's first check): no old place
		}
		t.Run(spelling, func(t *testing.T) {
			configDir := t.TempDir()
			configPath := filepath.Join(configDir, "keyorix.yaml")
			require.NoError(t, os.WriteFile(configPath, []byte("storage:\n  type: sqlite\n  database:\n    path: \""+spelling+"\"\n"), 0600))
			base, _, _ := strings.Cut(spelling, "?")
			legacy := filepath.Join(configDir, base)

			// The old directory alone (never opened) holds no data: Load proceeds.
			require.NoError(t, os.MkdirAll(filepath.Dir(legacy), 0700))
			_, err := Load(configPath)
			require.NoError(t, err)

			require.NoError(t, os.WriteFile(legacy, []byte("old data"), 0600))
			_, err = Load(configPath)
			require.Error(t, err, "a database at the old place must not be silently replaced by an empty one")
			require.Contains(t, err.Error(), legacy)
			require.Contains(t, err.Error(), abs)
		})
	}
}
