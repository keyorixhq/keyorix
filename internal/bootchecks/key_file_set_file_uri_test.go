// key_file_set_file_uri_test.go: with storage.database.path written as an
// absolute "file:" URI, the interrupted-restore journal the boot check looks
// for must be the one `admin restore` writes, beside the file the server opens
// (REVFIX-5577-1, F1). Before, Load kept the URI as written and the journal
// directory was filepath.Dir of the raw string ("<cwd>/file:<dir>"), so a
// journal left by an interrupted restore did not stop the server.
package bootchecks

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/restorejournal"
	"github.com/keyorixhq/keyorix/internal/sqlitepath"
)

// absoluteFileURISpellings are the sqlitepath.URISpellings forms of canonical
// that are "file:" URIs naming canonical itself, the ones Load keeps as written.
func absoluteFileURISpellings(t *testing.T, canonical string) []string {
	t.Helper()
	var out []string
	for _, s := range sqlitepath.URISpellings(canonical) {
		if file, ok := sqlitepath.DatabaseFile(s); ok && strings.HasPrefix(s, "file:") && file == canonical {
			out = append(out, s)
		}
	}
	require.GreaterOrEqual(t, len(out), 4, "test premise: the shared spelling table has absolute file: URI forms")
	return out
}

func TestKeyFileSetConsistency_LoadedFileURIFindsTheRestoreJournal(t *testing.T) {
	dataDir := t.TempDir()
	abs := filepath.Join(dataDir, "k.db")
	for _, spelling := range absoluteFileURISpellings(t, abs) {
		t.Run(spelling, func(t *testing.T) {
			t.Chdir(t.TempDir()) // the server's working directory is not the data directory
			configPath := filepath.Join(t.TempDir(), "keyorix.yaml")
			require.NoError(t, os.WriteFile(configPath, []byte("storage:\n  type: sqlite\n  database:\n    path: \""+spelling+"\"\n"), 0600))
			cfg, err := config.Load(configPath)
			require.NoError(t, err)
			require.Equal(t, spelling, cfg.Storage.Database.Path, "test premise: Load keeps the URI as written")

			want := filepath.Join(dataDir, restorejournal.FileName)
			got, err := restorejournal.Path(cfg)
			require.NoError(t, err)
			assert.Equal(t, want, got, "the journal must sit beside the file the server opens, where restore writes it")

			require.NoError(t, KeyFileSetConsistency(cfg), "no journal yet: boot proceeds")
			require.NoError(t, os.WriteFile(want, []byte("{}"), 0600))
			t.Cleanup(func() { _ = os.Remove(want) })
			err = KeyFileSetConsistency(cfg)
			require.Error(t, err, "a journal left by an interrupted restore must stop the server")
			require.Contains(t, err.Error(), "interrupted `admin restore`")
		})
	}
}
