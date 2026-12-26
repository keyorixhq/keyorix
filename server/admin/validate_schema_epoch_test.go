// validate_schema_epoch_test.go -- UPGRADE-TOOLS-1 (F5), the rest of the tests
// (validate_schema_epoch_refusal_test.go holds the helpers and the refusal test):
// the schema check writes nothing, passes where the server starts, and says NOT
// CHECKED (never OK) when it cannot reach the database.
//
// SQLite always; PostgreSQL when KEYORIX_TEST_PG_DSN is set (kpg dsn <name>).
// Not t.Parallel(): package convention (chdirTest, configPathFlag, os.Stdout).
package admin

import (
	"crypto/sha256"
	"os"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/storage"
)

// tableNames lists the tables of cfg's database, to show validate created none.
func tableNames(t *testing.T, cfg *config.Config) []string {
	t.Helper()
	db, err := storage.OpenGormDB(cfg)
	require.NoError(t, err)
	defer closeGormDB(db)
	return listTables(t, db)
}

func listTables(t *testing.T, db *gorm.DB) []string {
	t.Helper()
	tables, err := db.Migrator().GetTables()
	require.NoError(t, err)
	return tables
}

// validate must not migrate or write: the database file is byte-identical and no
// table appeared.
func TestValidate_SchemaCheckWritesNothing_SQLite(t *testing.T) {
	for _, c := range append(schemaRefusalCases(), schemaCase{"current epoch", strconv.Itoa(storage.CurrentSchemaEpoch()), ""}) {
		t.Run(c.name, func(t *testing.T) {
			cfg := writeTransportDiagnoseConfig(t, loopbackHTTP, "")
			stampSchema(t, cfg, c.epoch, c.floor)
			tablesBefore := tableNames(t, cfg)
			before, err := os.ReadFile(cfg.Storage.Database.Path)
			require.NoError(t, err)

			_, _ = runValidateForTest(t)

			after, err := os.ReadFile(cfg.Storage.Database.Path)
			require.NoError(t, err)
			require.Equal(t, sha256.Sum256(before), sha256.Sum256(after), "the database file changed")
			require.Equal(t, tablesBefore, tableNames(t, cfg), "validate created or dropped a table")
		})
	}
}

func TestValidate_PassesWhereTheServerStarts_SQLite(t *testing.T) {
	current := strconv.Itoa(storage.CurrentSchemaEpoch())
	newerWithFloorCoveringThisBinary := strconv.Itoa(storage.CurrentSchemaEpoch() + 1)
	for _, c := range []schemaCase{
		{"current epoch, no floor", current, ""},
		{"current epoch and floor", current, strconv.Itoa(storage.CurrentSchemaEpoch())},
		{"newer epoch with a floor this binary meets", newerWithFloorCoveringThisBinary, strconv.Itoa(storage.CurrentSchemaEpoch())},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg := writeTransportDiagnoseConfig(t, loopbackHTTP, "")
			stampSchema(t, cfg, c.epoch, c.floor)
			_, err := createStorageClosedAtCleanup(t, cfg)
			require.NoError(t, err, "premise: the server starts on this database")

			out, err := runValidateForTest(t)
			require.NoError(t, err, "output:\n%s", out)
			require.Contains(t, out, validateOKLine)
		})
	}
}

// A database file that does not exist is not reachable: the check says so and does
// not create the file. (Whether the rest of validate accepts a missing file is the
// startup validation's call, not this check's.)
func TestReportSchemaEpochCheck_AbsentDatabaseIsNotChecked_SQLite(t *testing.T) {
	cfg := writeTransportDiagnoseConfig(t, loopbackHTTP, "")
	require.NoFileExists(t, cfg.Storage.Database.Path)

	out, err := captureStdout(t, func() error { return reportSchemaEpochCheck(cfg) })
	require.NoError(t, err, "output:\n%s", out)
	require.Contains(t, out, validateNotCheckedLine)
	require.NotContains(t, out, validateOKLine, "an unchecked database must never read as passed")
	require.NoFileExists(t, cfg.Storage.Database.Path, "validate must not create the database")
}

// A configured PostgreSQL server that cannot be reached is NOT CHECKED, not OK and
// not an error of this check (the lock and reachability errors are other checks').
func TestReportSchemaEpochCheck_UnreachablePostgresIsNotChecked(t *testing.T) {
	cfg := &config.Config{}
	cfg.Storage.Type = "postgres"
	cfg.Storage.Database.DSN = "host=127.0.0.1 port=1 user=keyorix dbname=keyorix sslmode=disable connect_timeout=2"

	out, err := captureStdout(t, func() error { return reportSchemaEpochCheck(cfg) })
	require.NoError(t, err)
	require.Contains(t, out, validateNotCheckedLine)
	require.NotContains(t, out, validateOKLine)
}

func TestReportSchemaEpochCheck_RemoteStorageIsNotChecked(t *testing.T) {
	cfg := &config.Config{}
	cfg.Storage.Type = "remote"

	out, err := captureStdout(t, func() error { return reportSchemaEpochCheck(cfg) })
	require.NoError(t, err)
	require.Contains(t, out, validateNotCheckedLine)
	require.NotContains(t, out, validateOKLine)
}

func TestValidate_RefusesWhereTheServerRefuses_Postgres(t *testing.T) {
	base := pgAdminTestDSN(t)
	for _, c := range schemaRefusalCases() {
		t.Run(c.name, func(t *testing.T) {
			dsn := pgAdminIsolatedDatabaseDSN(t, base)
			cfg := postgresTargetConfig(t, dsn)
			stampSchema(t, cfg, c.epoch, c.floor)
			want := serverRefusal(t, cfg)

			tablesBefore := tableNames(t, cfg)
			out, err := captureStdout(t, func() error { return reportSchemaEpochCheck(cfg) })
			require.Error(t, err, "output:\n%s", out)
			require.Equal(t, refusalClock.ReplaceAllString(want, "(T)"), refusalClock.ReplaceAllString(err.Error(), "(T)"))
			require.Contains(t, out, validateFailedLine)
			require.Equal(t, tablesBefore, tableNames(t, cfg), "the check created or dropped a table")
		})
	}
}

func TestValidate_PassesWhereTheServerStarts_Postgres(t *testing.T) {
	dsn := pgAdminIsolatedDatabaseDSN(t, pgAdminTestDSN(t))
	cfg := postgresTargetConfig(t, dsn)
	stampSchema(t, cfg, strconv.Itoa(storage.CurrentSchemaEpoch()), "")
	_, err := createStorageClosedAtCleanup(t, cfg)
	require.NoError(t, err, "premise: the server starts on this database")

	out, err := captureStdout(t, func() error { return reportSchemaEpochCheck(cfg) })
	require.NoError(t, err, "output:\n%s", out)
	require.Contains(t, out, validateOKLine)
}
