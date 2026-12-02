package admin

// `admin init` and `admin migrate` record themselves in the audit chain
// strictly (auditAdminAction, after the action): an audit outage makes them
// exit non-zero instead of printing a note, and a re-run records them. Neither
// can be audit-first: init runs before the chain exists, and migrate's audit
// write opens storage through the factory whose open is the migration. The one
// unrecorded case is init on PostgreSQL before the schema exists.

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
)

// runMigrateIn runs `admin migrate` against dir's keyorix.yaml (init's) and
// returns its exit code and stdout.
func runMigrateIn(t *testing.T, dir string) (int, string) {
	t.Helper()
	chdirTest(t, dir)
	prevConfig := configPathFlag
	t.Cleanup(func() { configPathFlag = prevConfig })
	var code int
	out, _ := captureStdout(t, func() error {
		code = Execute([]string{"migrate", "--config", "keyorix.yaml"})
		return nil
	})
	return code, out
}

// initializedSQLiteDir is a directory where `admin init` and `admin migrate`
// have run, so its SQLite database has an audit chain.
func initializedSQLiteDir(t *testing.T) (dir, dbPath string) {
	t.Helper()
	dir = t.TempDir()
	code, out := runInitIn(t, dir)
	require.Zero(t, code, "init:\n%s", out)
	code, out = runMigrateIn(t, dir)
	require.Zero(t, code, "migrate:\n%s", out)
	cfg, err := config.Load(filepath.Join(dir, "keyorix.yaml"))
	require.NoError(t, err)
	dbPath = cfg.Storage.Database.Path
	if !filepath.IsAbs(dbPath) {
		dbPath = filepath.Join(dir, dbPath)
	}
	return dir, dbPath
}

func TestAdminInitAndMigrate_AuditOutage_ExitNonZero(t *testing.T) {
	cases := []struct {
		name      string
		eventType string
		run       func(t *testing.T, dir string) (int, string)
	}{
		{"init", "admin.init", func(t *testing.T, dir string) (int, string) { return runInitIn(t, dir) }},
		{"migrate", "admin.migrate", runMigrateIn},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir, dbPath := initializedSQLiteDir(t)
			var before int64
			withProbeDB(t, dbPath, func(db *gorm.DB) {
				before = countEventsOfType(t, db, tc.eventType)
				setAuditOutage(t, db, tc.eventType)
			})

			code, out := tc.run(t, dir)
			require.NotZero(t, code, "%s must exit non-zero when its audit event cannot be written; output:\n%s", tc.name, out)
			require.NotContains(t, out, "note: could not record this action", "the outage must not be a printed note")
			require.NotContains(t, out, "completed successfully")

			withProbeDB(t, dbPath, func(db *gorm.DB) {
				require.Equal(t, before, countEventsOfType(t, db, tc.eventType))
				clearAuditOutage(t, db)
			})
			code, out = tc.run(t, dir)
			require.Zero(t, code, "the re-run records it; output:\n%s", out)
			withProbeDB(t, dbPath, func(db *gorm.DB) {
				require.Equal(t, before+1, countEventsOfType(t, db, tc.eventType))
			})
		})
	}
}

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
