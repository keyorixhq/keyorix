package backupfmt

// retired_tables_test.go -- an archive made before #2541 (ADR-113) carries the
// retired api_clients/api_tokens tables. LoadArchive skips exactly those and
// still refuses any other table this binary has no model for.

import (
	"bytes"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

var errRollbackRetiredTest = errors.New("roll back")

// TestLoadArchive_SkipsRetiredServiceAccountTables loads the real v0.96.3
// archive (one api_tokens row) into current main: the load succeeds, the
// retired table is reported with its row count and is not created, and the
// live tables load.
func TestLoadArchive_SkipsRetiredServiceAccountTables(t *testing.T) {
	db := i6MigratedDB(t)
	manifest, stagingDir := extractI6Seed(t)

	// Read from the manifest, not RetiredTablesIn, so this test compiles (and
	// fails on behaviour) against a tree before #2541.
	var tokens int64 = -1
	for _, te := range manifest.Tables {
		if te.Name == "api_tokens" {
			tokens = te.RowCount
		}
	}
	require.Equal(t, int64(1), tokens, "the v0.96.3 fixture archives one api_tokens row")

	err := db.Transaction(func(tx *gorm.DB) error {
		if err := LoadArchive(tx, manifest, stagingDir); err != nil {
			return err
		}
		require.False(t, tx.Migrator().HasTable("api_tokens"), "a skipped retired table must not be created")
		require.False(t, tx.Migrator().HasTable("api_clients"))
		var users int64
		require.NoError(t, tx.Table("users").Count(&users).Error)
		require.Positive(t, users, "the live tables still load")
		return errRollbackRetiredTest
	})
	require.ErrorIs(t, err, errRollbackRetiredTest, "the old archive must load")
}

// TestLoadArchive_StillRefusesUnknownTable: the skip is by name. The same
// archive with its api_tokens entry renamed to a table no release had is
// refused, and nothing is left behind.
func TestLoadArchive_StillRefusesUnknownTable(t *testing.T) {
	db := i6MigratedDB(t)
	manifest, stagingDir := extractI6Seed(t)
	renamed := false
	for i := range manifest.Tables {
		if manifest.Tables[i].Name == "api_tokens" {
			manifest.Tables[i].Name = "api_tokens_unknown"
			renamed = true
		}
	}
	require.True(t, renamed)

	err := db.Transaction(func(tx *gorm.DB) error { return LoadArchive(tx, manifest, stagingDir) })
	require.ErrorContains(t, err, `archive contains table "api_tokens_unknown"`)
	i6RequireEmpty(t, db)
}

func extractI6Seed(t *testing.T) (Manifest, string) {
	t.Helper()
	stagingDir := t.TempDir()
	manifest, err := ExtractArchive(bytes.NewReader(i6ReadSeedArchive(t)), stagingDir, 0, 0)
	require.NoError(t, err)
	return manifest, stagingDir
}
