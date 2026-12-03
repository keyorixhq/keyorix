package auditverify_test

import (
	"database/sql"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/keyorixhq/keyorix/internal/testutil/pgdsn"
)

// TestPGFixture_ClosesConnections pins that newPGFixture and its
// openIndependent pools leave no Postgres backends behind once the test that
// used them ends. TestStaleCheckpointKey_Postgres runs ~20 parallel subtests
// on this fixture; leaked pools exhausted max_connections in CI shards
// ("FATAL: sorry, too many clients already", SQLSTATE 53300).
// Every fixture connection carries a unique application_name (through the
// DSN the fixture reads), so the count is ours alone on a shared database.
// Not parallel: t.Setenv requires it.
func TestPGFixture_ClosesConnections(t *testing.T) {
	dsn := requirePGDSN(t)
	appName := pgdsn.UniqueApplicationName("auditverify_fixture_leak")
	t.Setenv("KEYORIX_TEST_PG_DSN", pgdsn.WithApplicationName(dsn, appName))

	probe, err := sql.Open("pgx", dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = probe.Close() })
	probe.SetMaxOpenConns(1)
	backends := func() int {
		var n int
		require.NoError(t, probe.QueryRow(
			"SELECT count(*) FROM pg_stat_activity WHERE application_name = $1", appName).Scan(&n))
		return n
	}

	for range 3 {
		t.Run("fixture", func(t *testing.T) {
			r := pgStaleKeyRig(t)
			r.certify()
			r.verify(fixedCheckpointKey)
			r.verify(fixedCheckpointKey)
			require.Positive(t, backends(), "fixture connections do not carry the application_name; the count below would be vacuous")
		})
	}

	var after int
	deadline := time.Now().Add(5 * time.Second)
	for after = backends(); after > 0 && time.Now().Before(deadline); after = backends() {
		time.Sleep(50 * time.Millisecond)
	}
	require.Zero(t, after, "Postgres backends left open by newPGFixture")
}
