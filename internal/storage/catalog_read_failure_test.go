// catalog_read_failure_test.go — #5111: a catalog query that fails must never
// read as "the table or column is absent". tableExists and columnExists swallow
// the query error by design (the add-if-missing migration steps end in a
// statement that fails loudly), but two decisions were made from their answer:
// the schema-epoch downgrade refusal (an unreadable catalog skipped it) and the
// role-grant primary-key rebuild (an unreadable catalog rebuilt the table
// without expires_at and with every project_id / environment_id as 0).
package storage

import (
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// failCatalogReadsForTest makes every catalog query on db fail while every other
// statement still runs: the failure a transient catalog error produces, not a
// closed database. The counter says how many it failed.
func failCatalogReadsForTest(t *testing.T, db *gorm.DB) *atomic.Int64 {
	t.Helper()
	failed := &atomic.Int64{}
	fail := func(tx *gorm.DB) {
		q := strings.ToLower(tx.Statement.SQL.String())
		for _, marker := range []string{"sqlite_master", "information_schema", "pragma_table_info"} {
			if strings.Contains(q, marker) {
				failed.Add(1)
				_ = tx.AddError(errors.New("injected catalog read failure"))
				return
			}
		}
	}
	require.NoError(t, db.Callback().Raw().Before("gorm:raw").Register("test:fail_catalog_raw", fail))
	require.NoError(t, db.Callback().Row().Before("gorm:row").Register("test:fail_catalog_row", fail))
	require.NoError(t, db.Callback().Query().Before("gorm:query").Register("test:fail_catalog_query", fail))
	return failed
}

// TestSchemaEpochCheck_UnreadableCatalogIsNotAbsentTable: a database stamped
// with a schema epoch newer than this binary is refused; when the catalog cannot
// be read the answer is an error too, never "no epoch table, nothing to check".
// Red before #5111: the check returned nil and the binary started on a schema it
// is not allowed to touch.
func TestSchemaEpochCheck_UnreadableCatalogIsNotAbsentTable(t *testing.T) {
	db := newEpochFloorTestDB(t)
	newer := strconv.Itoa(currentSchemaEpoch + 5)
	stampEpochRows(t, db, newer, newer)
	require.Error(t, checkSchemaEpochFor(db, currentSchemaEpoch), "premise: the stamped database is refused while the catalog is readable")

	failed := failCatalogReadsForTest(t, db)

	err := checkSchemaEpochFor(db, currentSchemaEpoch)
	require.Positive(t, failed.Load(), "the injected failure was never reached")
	require.Error(t, err, "an unreadable catalog let the schema-epoch check pass")
	require.Contains(t, err.Error(), "injected catalog read failure")

	_, _, err = InspectMigrationState(db)
	require.Error(t, err, "InspectMigrationState reported a state from an unreadable catalog")
	require.Contains(t, err.Error(), "injected catalog read failure")

	current, err := SchemaEpochIsCurrent(db)
	require.Error(t, err, "SchemaEpochIsCurrent answered from an unreadable catalog")
	require.False(t, current)
	require.Contains(t, err.Error(), "injected catalog read failure")
}

// TestRebuildRolePKSQLite_UnreadableCatalogRewritesNothing: the rebuild copies
// the grants into a new table; it must not do so on a guess. When the column
// probes fail it returns the error and leaves the table as it was. Red before
// #5111: the probes read "absent", the copy substituted 0 for project_id and
// environment_id (a project-scoped grant became global) and dropped expires_at
// (an expiring grant became permanent).
func TestRebuildRolePKSQLite_UnreadableCatalogRewritesNothing(t *testing.T) {
	db, err := gormOpenForTest(t, filepath.Join(t.TempDir(), "pk-rebuild-unreadable.db"))
	require.NoError(t, err)
	require.NoError(t, db.Exec(`CREATE TABLE user_roles (
		user_id        INTEGER NOT NULL,
		role_id        INTEGER NOT NULL,
		project_id     INTEGER NOT NULL DEFAULT 0,
		environment_id INTEGER NOT NULL DEFAULT 0,
		expires_at     DATETIME,
		PRIMARY KEY (user_id, role_id)
	)`).Error)
	require.NoError(t, db.Exec(`INSERT INTO user_roles (user_id, role_id, project_id, environment_id, expires_at) VALUES (1, 10, 7, 3, '2030-01-01 00:00:00')`).Error)

	failed := failCatalogReadsForTest(t, db)

	err = rebuildRolePKSQLite(db, "user_roles", "user_id", "user_id, role_id, project_id, environment_id")
	require.Positive(t, failed.Load(), "the injected failure was never reached")
	require.Error(t, err, "the rebuild went ahead on an unreadable catalog")
	require.Contains(t, err.Error(), "injected catalog read failure")

	// The effect, not the return value: the grant is exactly as it was.
	var row struct {
		ProjectID, EnvironmentID int
		ExpiresAt                *string
	}
	require.NoError(t, db.Raw(`SELECT project_id, environment_id, expires_at FROM user_roles WHERE user_id = 1`).Scan(&row).Error)
	require.Equal(t, 7, row.ProjectID, "the grant's project scope was rewritten")
	require.Equal(t, 3, row.EnvironmentID, "the grant's environment scope was rewritten")
	require.NotNil(t, row.ExpiresAt, "the grant's expiry was dropped")
}
