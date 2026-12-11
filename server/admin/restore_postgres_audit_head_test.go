// restore_postgres_audit_head_test.go covers NOV-3 P02: the Postgres reads
// the restore's rollback check takes from the TARGET database.
//   - postgresAuditEventCount is the audit head id (MAX(id)), the same kind of
//     value as the archive's MAX(id) and the signed HeadIDs it is compared
//     with, so it must not drop to the row count across an id gap (a purge).
//   - A target it cannot open is an error, not "0, nothing to compare": the
//     restore is about to write into that database.
//
// Gated on KEYORIX_TEST_PG_DSN. Not t.Parallel(): chdir and configPathFlag.
package admin

import (
	"fmt"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/testutil/pgdsn"
)

func postgresTargetConfig(t *testing.T, dsn string) *config.Config {
	t.Helper()
	resetBackupRestoreFlags(t)
	dir := t.TempDir()
	chdirTest(t, dir)
	configPathFlag = writePostgresBackupRestoreTestConfig(t, dir, dsn)
	cfg, err := loadConfig()
	require.NoError(t, err)
	return cfg
}

func TestPostgresAuditEventCount_IsTheHeadIDAcrossAnIDGap(t *testing.T) {
	dsn := pgAdminIsolatedDatabaseDSN(t, pgAdminTestDSN(t))
	db := pgAdminRawOpen(t, dsn)
	require.NoError(t, db.Exec("CREATE TABLE audit_events (id BIGINT PRIMARY KEY, event_type TEXT NOT NULL)").Error)
	// Ids 1-6 purged: two rows survive, the head is #10.
	require.NoError(t, db.Exec("INSERT INTO audit_events (id, event_type) VALUES (7, 'secret.read'), (10, 'secret.updated')").Error)
	cfg := postgresTargetConfig(t, dsn)

	head, err := postgresAuditEventCount(cfg)
	require.NoError(t, err)
	require.EqualValues(t, 10, head, "the rollback floor is the head id (#10), not the 2 rows a COUNT(*) would give")

	newer, err := postgresAuditEventsNewerThan(cfg, 7)
	require.NoError(t, err)
	require.EqualValues(t, 1, newer)
}

func TestPostgresAuditEventCount_EmptyAndPreMigrationTarget(t *testing.T) {
	dsn := pgAdminIsolatedDatabaseDSN(t, pgAdminTestDSN(t))
	cfg := postgresTargetConfig(t, dsn)
	head, err := postgresAuditEventCount(cfg)
	require.NoError(t, err, "no audit_events table yet is the fresh-database case")
	require.Zero(t, head)

	require.NoError(t, pgAdminRawOpen(t, dsn).Exec("CREATE TABLE audit_events (id BIGINT PRIMARY KEY, event_type TEXT NOT NULL)").Error)
	head, err = postgresAuditEventCount(cfg)
	require.NoError(t, err)
	require.Zero(t, head)
}

func TestPostgresAuditReads_UnreachableTarget_AreErrors(t *testing.T) {
	missing := pgdsn.PGReplaceDBName(pgAdminTestDSN(t), fmt.Sprintf("keyorix_missing_target_%d", os.Getpid()))
	cfg := postgresTargetConfig(t, missing)

	_, err := postgresAuditEventCount(cfg)
	require.Error(t, err, "a target the restore cannot open must not read as an empty audit trail")
	_, err = postgresAuditEventsNewerThan(cfg, 0)
	require.Error(t, err, "a target the restore cannot open must not read as having nothing newer")
}
