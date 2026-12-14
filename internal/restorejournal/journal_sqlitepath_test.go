package restorejournal

import (
	"path/filepath"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/stretchr/testify/require"
)

// TestDir_FollowsTheFileTheServerOpens: the journal sits beside the real
// database whatever the spelling of storage.database.path; "file:<dir>/k.db"
// used to put it under a directory called "file:<dir>" in the working directory,
// where the interrupted-restore check never looked.
func TestDir_FollowsTheFileTheServerOpens(t *testing.T) {
	dir := t.TempDir()
	abs := filepath.Join(dir, "k.db")
	want, err := filepath.Abs(dir)
	require.NoError(t, err)
	for _, spelling := range []string{abs, "file:" + abs, "file://" + abs, "file:" + abs + "?_pragma=busy_timeout(5000)", abs + "?_pragma=busy_timeout(5000)"} {
		cfg := &config.Config{Storage: config.StorageConfig{Type: "local", Database: config.DatabaseConfig{Path: spelling}}}
		got, err := Dir(cfg)
		require.NoError(t, err)
		require.Equal(t, want, got, spelling)
	}
}
