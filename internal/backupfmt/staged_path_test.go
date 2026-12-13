package backupfmt

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// unsafeTarNames are the entry names #5333 names: a parent escape, an
// absolute path, an escape through a subdirectory, and Windows-style names.
var unsafeTarNames = []string{"../x", "/abs/x", "a/../../x", `..\x`, `a\..\..\x`, `C:\x`}

func TestStagedPath_RefusesUnsafeNames(t *testing.T) {
	dir := t.TempDir()
	for _, name := range unsafeTarNames {
		_, err := StagedPath(dir, name)
		require.Error(t, err, "StagedPath accepted %q", name)
	}
	for _, name := range []string{"tables/users.ndjson", "keyfiles/0", "MANIFEST.json"} {
		p, err := StagedPath(dir, name)
		require.NoError(t, err, name)
		require.Equal(t, filepath.Join(dir, filepath.FromSlash(name)), p)
	}
}
