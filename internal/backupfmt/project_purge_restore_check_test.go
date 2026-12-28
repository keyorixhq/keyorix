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

// TestProjectPurge_LeavesNoDanglingReference (PURGE-LIFECYCLE-2 item 1) drives the
// real flow restore depends on: one row in EVERY table that references a project
// (derived from the reference edges, not from the purge's own lists), plus one
// child row of each of those rows, the project purged past its retention window,
// then restore's mandatory CheckDanglingReferences over the whole schema. Before
// the fix the purge left access requests, review campaigns, notifications,
// rotation policies, connector bindings, machine identities, secret dependencies
// and group rows naming the project, so `admin restore` refused the archive.
func TestProjectPurge_LeavesNoDanglingReference(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "projectpurge.db")), &gorm.Config{Logger: gormlogger.Discard})
	require.NoError(t, err)
	all := storage.AllModels()
	require.NoError(t, db.AutoMigrate(all...))
	byTable := map[string]any{}
	for _, m := range all {
		s, err := parseSchema(m)
		require.NoError(t, err)
		byTable[s.Table] = m
	}

	gone := &models.Project{Name: "gone"}
	require.NoError(t, db.Create(gone).Error)

	edges, err := referenceEdges()
	require.NoError(t, err)
	seeded := map[string]uint{}
	for _, e := range edges {
		if e.ParentTable != "projects" {
			continue
		}
		if id := insertRowReferencing(t, db, byTable[e.ChildTable], e.ChildColumn, gone.ID); id != 0 {
			seeded[e.ChildTable] = id
		}
	}
	require.NotEmpty(t, seeded)
	for _, e := range edges {
		// Children of secrets belong to the secret purge's own guard and test
		// (TestSecretReferencesAreClassified, TestAdminBackupRestore_AfterSecretPurge_*).
		// Children of the purged project's environments are seeded below.
		if id, ok := seeded[e.ParentTable]; ok && e.ParentTable != e.ChildTable && e.ParentTable != "projects" &&
			e.ParentTable != "environments" && e.ParentTable != "secret_nodes" {
			// A child table whose unique index spans several reference columns
			// (secret_dependencies' endpoint pair) cannot take a second zero-valued
			// row; it is already covered through its own project_id edge above.
			if _, err := tryInsertRowReferencing(t, db, byTable[e.ChildTable], e.ChildColumn, id); err != nil {
				require.Contains(t, err.Error(), "UNIQUE", "child %s.%s", e.ChildTable, e.ChildColumn)
				require.Contains(t, seeded, e.ChildTable, "child %s.%s skipped but not seeded directly", e.ChildTable, e.ChildColumn)
			}
		}
	}
	// One row naming the purged project's environment in every table that
	// references environments (REVFIX-6076-2 item 2). A row of a table that also
	// has a project_id carries the project too, as every environment-scoped row
	// written by the product does; a row without one (access_review_items) is
	// reached by nothing but the environment.
	require.Contains(t, seeded, "environments")
	legacySeeded := map[string]bool{}
	for _, e := range edges {
		if e.ParentTable != "environments" || e.ChildTable == "environments" {
			continue
		}
		_, err := tryInsertRowReferencing(t, db, byTable[e.ChildTable], e.ChildColumn, seeded["environments"])
		require.NoError(t, err, "child %s.%s", e.ChildTable, e.ChildColumn)
		cs, err := parseSchema(byTable[e.ChildTable])
		require.NoError(t, err)
		if cs.LookUpField("project_id") != nil {
			require.NoError(t, db.Table(e.ChildTable).Where(e.ChildColumn+" = ?", seeded["environments"]).
				Update("project_id", gone.ID).Error)
			// ...and the legacy shape {project_id: 0, environment_id: X} (ROLE-SHAPE-1,
			// never migrated): the row names the environment alone, so the
			// project-id deletes cannot reach it.
			if envOnlyGrantTables[e.ChildTable] {
				_, err := tryInsertRowReferencing(t, db, byTable[e.ChildTable], e.ChildColumn, seeded["environments"])
				require.NoError(t, err, "legacy project_id=0 row of %s.%s", e.ChildTable, e.ChildColumn)
				legacySeeded[e.ChildTable] = true
			}
		}
	}
	require.Len(t, legacySeeded, len(envOnlyGrantTables), "every envOnlyGrantTables table must be seeded without a project")
	// A review campaign of the project snapshots an environment-scoped grant: its
	// item names the campaign (kept as history) and an environment of the project
	// (purged in the same run). The table has no project_id, so the project purge
	// cannot reach the item (REVFIX-6076-2 F-1).
	require.Contains(t, seeded, "access_review_campaigns")
	require.NoError(t, db.Create(&models.AccessReviewItem{
		CampaignID: seeded["access_review_campaigns"], PrincipalType: "user", Source: "role",
		AccessLevel: "read", EnvironmentID: seeded["environments"], Decision: "pending",
	}).Error)

	// A project's soft-delete cascades its deleted_at onto its environments and
	// secrets; each is removed by its own step of the same retention run, in the
	// order core.PurgeExpiredSoftDeletes runs them.
	past := time.Now().UTC().AddDate(0, 0, -40)
	for _, m := range []any{&models.Project{}, &models.Environment{}, &models.SecretNode{}} {
		require.NoError(t, db.Model(m).Where("1 = 1").Update("deleted_at", past).Error)
	}
	ls := store.NewLocalStorage(db)
	ctx := context.Background()
	cutoff := time.Now().UTC().AddDate(0, 0, -30)
	n, err := ls.PurgeDeletedProjectsBefore(ctx, cutoff)
	require.NoError(t, err)
	require.EqualValues(t, 1, n)
	_, err = ls.PurgeDeletedSecretsBefore(ctx, cutoff) // core.PurgeExpiredSoftDeletes order: secrets, then environments
	require.NoError(t, err)
	_, err = ls.PurgeDeletedEnvironmentsBefore(ctx, cutoff)
	require.NoError(t, err)

	dangling, err := CheckDanglingReferences(db, all)
	require.NoError(t, err)
	require.Empty(t, dangling, "after a project purge, restore's mandatory check must find nothing dangling")
}
