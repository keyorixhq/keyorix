// keydir_lock_emergency_sql_test.go: the emergency SQL the --force refusals
// print lists only the backends holding the server-presence lock on this
// database (#5328). Matching objid alone also listed a two-int advisory key
// (x, 872342) and the same key taken in another database of the cluster.
package admin

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// emergencyHoldersQuery is the SELECT an operator pastes from the refusal:
// the text before "; then".
func emergencyHoldersQuery(t *testing.T) string {
	t.Helper()
	query, _, ok := strings.Cut(keyDirLockEmergencySQL, "; then")
	require.True(t, ok, "the emergency SQL must start with the holders query: %q", keyDirLockEmergencySQL)
	return query
}

// The text is what an operator pastes; pin every filter it needs.
func TestKeyDirLockEmergencySQL_FiltersKeyFormAndDatabase(t *testing.T) {
	query := emergencyHoldersQuery(t)
	for _, want := range []string{
		"locktype = 'advisory'",
		"database = (SELECT oid FROM pg_database WHERE datname = current_database())",
		"classid = 0", "objid = 872342", "objsubid = 1",
	} {
		require.Contains(t, query, want)
	}
	require.Equal(t, 872342, serverPresenceLockKeyForTest, "the SQL's literal key must be serverguard's presence key")
}

// On a real server: the presence lock in this database is listed, a two-int
// key (0, 872342) here and the presence key in another database are not.
func TestKeyDirLockEmergencySQL_Postgres_ListsOnlyThisDatabasesPresenceLock(t *testing.T) {
	base := pgAdminTestDSN(t)
	here := pgAdminIsolatedDatabaseDSN(t, base)
	other := pgAdminIsolatedDatabaseDSN(t, base)
	ctx := context.Background()

	hold := func(dsn, lockSQL string) int {
		t.Helper()
		db, err := sql.Open("pgx", dsn)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.Close() })
		conn, err := db.Conn(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn.Close() })
		_, err = conn.ExecContext(ctx, lockSQL)
		require.NoError(t, err)
		var pid int
		require.NoError(t, conn.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&pid))
		return pid
	}
	presence := hold(here, "SELECT pg_advisory_lock_shared(872342)")
	hold(here, "SELECT pg_advisory_lock(0, 872342)")
	hold(other, "SELECT pg_advisory_lock_shared(872342)")

	db, err := sql.Open("pgx", here)
	require.NoError(t, err)
	defer func() { _ = db.Close() }()
	rows, err := db.QueryContext(ctx, emergencyHoldersQuery(t))
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()
	var pids []int
	for rows.Next() {
		var pid int
		var granted bool
		var mode string
		require.NoError(t, rows.Scan(&pid, &granted, &mode))
		pids = append(pids, pid)
	}
	require.NoError(t, rows.Err())
	require.Equal(t, []int{presence}, pids, "the emergency SQL must list only this database's server-presence lock holder")
}
