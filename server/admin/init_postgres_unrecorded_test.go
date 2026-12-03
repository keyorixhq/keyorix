package admin

// The one `admin init` run that is not recorded in the audit chain
// (recordInitAction): PostgreSQL before `admin migrate` has created the schema.

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestAdminInit_PostgresWithoutSchema_UnrecordedByDesign pins the one
// exception to the strict record: init on a PostgreSQL database without the
// schema exits 0 with initUnrecordedNote and leaves the database alone, since
// the write would migrate it (#3523). The following `admin migrate` creates the
// schema and records itself.
func TestAdminInit_PostgresWithoutSchema_UnrecordedByDesign(t *testing.T) {
	dsn := pgAdminIsolatedDatabaseDSN(t, pgAdminTestDSN(t))
	dir := t.TempDir()
	writePostgresBackupRestoreTestConfig(t, dir, dsn)
	t.Setenv("KEYORIX_MASTER_PASSWORD", "test-passphrase-1234")

	code, out := runInitIn(t, dir)
	require.Zero(t, code, "output:\n%s", out)
	require.Contains(t, out, initUnrecordedNote)
	var tables int64
	require.NoError(t, pgAdminRawOpen(t, dsn).Raw(
		"SELECT count(*) FROM information_schema.tables WHERE table_schema = current_schema()").Scan(&tables).Error)
	require.Zero(t, tables, "init must leave the PostgreSQL database alone; output:\n%s", out)

	code, out = runMigrateIn(t, dir)
	require.Zero(t, code, "output:\n%s", out)
	var migrateEvents, initEvents int64
	db := pgAdminRawOpen(t, dsn)
	require.NoError(t, db.Raw("SELECT count(*) FROM audit_events WHERE event_type = 'admin.migrate'").Scan(&migrateEvents).Error)
	require.NoError(t, db.Raw("SELECT count(*) FROM audit_events WHERE event_type = 'admin.init'").Scan(&initEvents).Error)
	require.EqualValues(t, 1, migrateEvents)
	require.Zero(t, initEvents)
}
