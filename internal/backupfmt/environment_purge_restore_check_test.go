package backupfmt

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"

	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// TestEnvironmentPurge_LeavesNoDanglingReference (ENV-PURGE-REFS-1 item 1) drives
// the flow restore depends on for an environment deleted on its own, its project
// kept: one row in EVERY table that references an environment (derived from the
// reference edges, not from the purge's own lists; with the project set where the
// table has one, and the legacy project-less shape for grants), one child row of
// each of those rows, the environment and its secret past the retention window,
// the purge steps in core.PurgeExpiredSoftDeletes' order, then restore's mandatory
// CheckDanglingReferences over the whole schema. Before the fix the environment
// purge deleted only the environments row and restore refused the archive over
// role grants, dynamic-secret configs and leases and rotation policies.
func TestEnvironmentPurge_LeavesNoDanglingReference(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "envpurge.db")), &gorm.Config{Logger: gormlogger.Discard})
	require.NoError(t, err)
	all := storage.AllModels()
	require.NoError(t, db.AutoMigrate(all...))
	byTable := map[string]any{}
	for _, m := range all {
		s, err := parseSchema(m)
		require.NoError(t, err)
		byTable[s.Table] = m
	}

	kept := &models.Project{Name: "kept"}
	require.NoError(t, db.Create(kept).Error)
	gone := &models.Environment{Name: "gone", ProjectID: kept.ID}
	require.NoError(t, db.Create(gone).Error)

	edges, err := referenceEdges()
	require.NoError(t, err)
	seeded := map[string]uint{}
	legacySeeded := map[string]bool{}
	for _, e := range edges {
		if e.ParentTable != "environments" || e.ChildTable == "environments" {
			continue
		}
		id, err := tryInsertRowReferencing(t, db, byTable[e.ChildTable], e.ChildColumn, gone.ID)
		require.NoError(t, err, "child %s.%s", e.ChildTable, e.ChildColumn)
		if id != 0 {
			seeded[e.ChildTable] = id
		}
		cs, err := parseSchema(byTable[e.ChildTable])
		require.NoError(t, err)
		if cs.LookUpField("project_id") == nil {
			continue
		}
		require.NoError(t, db.Table(e.ChildTable).Where(e.ChildColumn+" = ?", gone.ID).
			Update("project_id", kept.ID).Error)
		if envOnlyGrantTables[e.ChildTable] {
			_, err := tryInsertRowReferencing(t, db, byTable[e.ChildTable], e.ChildColumn, gone.ID)
			require.NoError(t, err, "legacy project_id=0 row of %s.%s", e.ChildTable, e.ChildColumn)
			legacySeeded[e.ChildTable] = true
		}
	}
	require.Len(t, legacySeeded, len(envOnlyGrantTables), "every envOnlyGrantTables table must be seeded without a project")
	require.Contains(t, seeded, "secret_nodes", "a secret of the environment is seeded (it holds the environment until purged)")
	for _, e := range edges {
		// Children of secrets belong to the secret purge's own guard and test
		// (TestSecretReferencesAreClassified, TestAdminBackupRestore_AfterSecretPurge_*).
		if id, ok := seeded[e.ParentTable]; ok && e.ParentTable != e.ChildTable && e.ParentTable != "secret_nodes" &&
			e.ParentTable != "environments" {
			if _, err := tryInsertRowReferencing(t, db, byTable[e.ChildTable], e.ChildColumn, id); err != nil {
				require.Contains(t, err.Error(), "UNIQUE", "child %s.%s", e.ChildTable, e.ChildColumn)
				require.Contains(t, seeded, e.ChildTable, "child %s.%s skipped but not seeded directly", e.ChildTable, e.ChildColumn)
			}
		}
	}

	// core.DeleteEnvironment refuses while an active secret is in it: the secret
	// is soft-deleted first and reaches its purge date with the environment.
	past := time.Now().UTC().AddDate(0, 0, -40)
	require.NoError(t, db.Model(&models.SecretNode{}).Where("environment_id = ?", gone.ID).Update("deleted_at", past).Error)
	require.NoError(t, db.Model(&models.Environment{}).Where("id = ?", gone.ID).Update("deleted_at", past).Error)
	ls := store.NewLocalStorage(db)
	ctx := context.Background()
	cutoff := time.Now().UTC().AddDate(0, 0, -30)
	ns, err := ls.PurgeDeletedSecretsBefore(ctx, cutoff)
	require.NoError(t, err)
	require.Positive(t, ns)
	ne, err := ls.PurgeDeletedEnvironmentsBefore(ctx, cutoff)
	require.NoError(t, err)
	require.EqualValues(t, 1, ne, "the environment is purged once its secret is gone")

	var projects int64
	require.NoError(t, db.Model(&models.Project{}).Where("id = ?", kept.ID).Count(&projects).Error)
	require.EqualValues(t, 1, projects, "the project stays")
	dangling, err := CheckDanglingReferences(db, all)
	require.NoError(t, err)
	require.Empty(t, dangling, "after an environment purge, restore's mandatory check must find nothing dangling")
}
