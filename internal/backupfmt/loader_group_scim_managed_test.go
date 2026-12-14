package backupfmt

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// restoreGroups loads a one-table archive of groups rows (NDJSON lines keyed by
// field name, as an archive stores them; columns is the manifest's column list)
// into a fresh database and returns each group's scim_managed by name.
func restoreGroups(t *testing.T, columns []string, rows ...string) map[string]bool {
	t.Helper()
	const tar = "tables/groups.ndjson"
	manifest := Manifest{
		FormatVersion: FormatVersion,
		Backend:       Backend,
		Tables:        []TableEntry{{Name: "groups", TarName: tar, RowCount: int64(len(rows)), Columns: columns}},
	}
	stagingDir := t.TempDir()
	require.NoError(t, stageFile(stagingDir, tar, []byte(strings.Join(rows, "\n")+"\n")))
	dst := openTestDB(t)
	require.NoError(t, dst.AutoMigrate(&models.Group{}))
	require.NoError(t, dst.Transaction(func(tx *gorm.DB) error { return LoadArchive(tx, manifest, stagingDir) }))

	var got []models.Group
	require.NoError(t, dst.Unscoped().Find(&got).Error)
	out := map[string]bool{}
	for _, g := range got {
		out[g.Name] = g.SCIMManaged
	}
	require.Len(t, out, len(rows), "every archived group must be restored")
	return out
}

// TestLoadArchive_GroupsWithoutSCIMManagedRestoreNative (#5370, #5363): an archive
// written before groups.scim_managed existed has no such column, and every group it
// holds is restored native (false), live or soft-deleted. SCIM then cannot touch any
// of them, the same state an in-place upgrade leaves.
func TestLoadArchive_GroupsWithoutSCIMManagedRestoreNative(t *testing.T) {
	got := restoreGroups(t, []string{"id", "name", "name_folded", "description", "created_at", "updated_at", "deleted_at"},
		`{"ID":1,"Name":"native","NameFolded":"native"}`,
		`{"ID":2,"Name":"idp-made","NameFolded":"idp-made"}`,
		`{"ID":3,"Name":"gone","NameFolded":"gone","DeletedAt":"2026-12-01T00:00:00Z"}`,
	)
	assert.Equal(t, map[string]bool{"native": false, "idp-made": false, "gone": false}, got)
}

// TestLoadArchive_GroupsSCIMManagedRoundTrips: an archive written with the column
// restores each group's marker as it was, true and false alike, in one batch.
func TestLoadArchive_GroupsSCIMManagedRoundTrips(t *testing.T) {
	got := restoreGroups(t, []string{"id", "name", "name_folded", "scim_managed"},
		`{"ID":1,"Name":"native","NameFolded":"native","SCIMManaged":false}`,
		`{"ID":2,"Name":"scim","NameFolded":"scim","SCIMManaged":true}`,
		`{"ID":3,"Name":"native-2","NameFolded":"native-2","SCIMManaged":false}`,
	)
	assert.Equal(t, map[string]bool{"native": false, "scim": true, "native-2": false}, got)
}
