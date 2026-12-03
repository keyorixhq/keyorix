package auditverify_test

import (
	"database/sql"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	_ "github.com/jackc/pgx/v5/stdlib"
)

// TestPGFixture_ClosesConnections pins that newPGFixture and its
// openIndependent pools leave no Postgres backends behind once the test that
// used them ends. TestStaleCheckpointKey_Postgres runs ~20 parallel subtests
// on this fixture; leaked pools exhausted max_connections in CI shards
// ("FATAL: sorry, too many clients already", SQLSTATE 53300).
// Not parallel: parallel tests have not started yet, so the count is ours.
func TestPGFixture_ClosesConnections(t *testing.T) {
	dsn := requirePGDSN(t)
	probe, err := sql.Open("pgx", dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = probe.Close() })
	probe.SetMaxOpenConns(1)
	backends := func() int {
		var n int
		require.NoError(t, probe.QueryRow(
			"SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid()").Scan(&n))
		return n
	}
	before := backends()

	for range 3 {
		t.Run("fixture", func(t *testing.T) {
			r := pgStaleKeyRig(t)
			r.certify()
			r.verify(fixedCheckpointKey)
			r.verify(fixedCheckpointKey)
		})
	}

	var after int
	deadline := time.Now().Add(5 * time.Second)
	for after = backends(); after > before && time.Now().Before(deadline); after = backends() {
		time.Sleep(50 * time.Millisecond)
	}
	require.LessOrEqual(t, after, before, "Postgres backends left open by newPGFixture")
}
