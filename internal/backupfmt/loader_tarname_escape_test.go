package backupfmt

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestLoadArchive_RefusesManifestTarNameOutsideStagingDir is the loader's own
// check (defence in depth behind ExtractArchive): a manifest whose table entry
// names a file outside stagingDir is refused, and the rows that file holds are
// not loaded, even though the file exists and parses.
func TestLoadArchive_RefusesManifestTarNameOutsideStagingDir(t *testing.T) {
	src := openTestDB(t)
	require.NoError(t, src.Create(&models.Project{Name: "planted"}).Error)
	var archive bytes.Buffer
	_, err := writeBackupModels(src, []any{&models.Project{}}, 5, "", testManifestKey(), nil, nil, &archive)
	require.NoError(t, err)
	root := t.TempDir()
	stagingDir := filepath.Join(root, "s", "staging")
	require.NoError(t, os.MkdirAll(stagingDir, 0o700))
	clean, err := ExtractArchive(bytes.NewReader(archive.Bytes()), stagingDir, 0, 0)
	require.NoError(t, err)
	require.Len(t, clean.Tables, 1)
	staged, err := os.ReadFile(filepath.Join(stagingDir, clean.Tables[0].TarName))
	require.NoError(t, err)

	for _, name := range []string{"../x", "a/../../x", filepath.Join(root, "abs-x")} {
		t.Run(name, func(t *testing.T) {
			// Plant the table file where the unsafe name resolves to.
			target := name
			if !filepath.IsAbs(name) {
				target = filepath.Join(stagingDir, name)
			}
			require.NoError(t, os.WriteFile(target, staged, 0o600))
			m := clean
			m.Tables = []TableEntry{clean.Tables[0]}
			m.Tables[0].TarName = name

			dst := openTestDB(t)
			err := dst.Transaction(func(tx *gorm.DB) error { return LoadArchive(tx, m, stagingDir) })
			require.ErrorContains(t, err, "not a safe relative path")
			var n int64
			require.NoError(t, dst.Model(&models.Project{}).Where("name = ?", "planted").Count(&n).Error)
			require.Zero(t, n, "rows from a file outside stagingDir were loaded")
		})
	}
}
