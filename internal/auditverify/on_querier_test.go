package auditverify

// OnQuerier walks through the caller's querier: inside a transaction it
// reads that transaction's uncommitted rows (what `admin restore` relies on
// to verify an archive before it commits the load), and Close leaves the
// caller's handle open.

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestOnQuerier_ReadsTheTransactionsUncommittedRows(t *testing.T) {
	path := seedChainWithTimes(t, []time.Time{
		time.Date(2027, 6, 1, 10, 0, 0, 0, time.UTC),
		time.Date(2027, 6, 1, 10, 1, 0, 0, time.UTC),
		time.Date(2027, 6, 1, 10, 2, 0, 0, time.UTC),
	})
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()

	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback() })
	_, err = tx.Exec("UPDATE audit_events SET description = ? WHERE id = 2", "forged inside the transaction")
	require.NoError(t, err)

	h := OnQuerier(tx, BackendSQLite)
	res, err := Verify(ctx, h, Options{})
	require.NoError(t, err)
	require.Equal(t, VerdictBroken, res.Verdict, "the walk must see the transaction's own uncommitted edit")
	require.NoError(t, h.Close(), "Close of an OnQuerier handle is a no-op")

	// The transaction is still usable, and rolling it back restores VALID.
	var n int
	require.NoError(t, tx.QueryRow("SELECT COUNT(*) FROM audit_events").Scan(&n))
	require.Equal(t, 3, n)
	require.NoError(t, tx.Rollback())
	require.Equal(t, VerdictValid, verifyPath(t, path).Verdict, "the edit was never committed")
}
