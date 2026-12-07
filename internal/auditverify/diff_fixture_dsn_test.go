package auditverify_test

// The differential fixtures must wait for each other the way production does. Root-4
// failed TestRollbackProof_WholeSnapshotRestored_UndetectedOnBox_AnchorCatches with
// SQLITE_BUSY / SQLITE_IOERR because the fixture file was a rollback-journal file with
// only a busy timeout (#5110). These tests read the settings back from the live
// connection, so dropping one from productionShapedSQLiteQuery goes red.

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	sqlitedialect "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
)

// productionSQLiteBusyTimeoutMillis mirrors storage.sqliteBusyTimeoutMillis (unexported;
// pinned there by storage_s27_test.go), the busy timeout every production handle carries.
const productionSQLiteBusyTimeoutMillis = 10000

func TestDiffFixture_ConnectionIsProductionShaped(t *testing.T) {
	f := newDiffFixture(t)

	var mode string
	require.NoError(t, f.db.Raw("PRAGMA journal_mode").Scan(&mode).Error)
	require.Equal(t, "wal", strings.ToLower(mode),
		"the fixture file must be WAL like production (storage.sqliteDSN), or a status poll can block the job's result save")

	var busy int
	require.NoError(t, f.db.Raw("PRAGMA busy_timeout").Scan(&busy).Error)
	require.Equal(t, productionSQLiteBusyTimeoutMillis, busy,
		"the fixture must carry the production busy timeout")
}

// _txlock=immediate is not visible in a PRAGMA, so check its effect: a transaction opened
// on the fixture holds the write lock from BEGIN, which a second writer with no busy
// timeout must be refused at once. Under the default deferred BEGIN the first transaction
// holds nothing until its first write and the second Begin would succeed.
func TestDiffFixture_TransactionsTakeTheWriteLockAtBegin(t *testing.T) {
	f := newDiffFixture(t)

	first := f.db.Begin()
	require.NoError(t, first.Error)
	t.Cleanup(func() { first.Rollback() })

	other, err := gorm.Open(sqlitedialect.Open(f.path+"?_busy_timeout=0&_txlock=immediate"), &gorm.Config{})
	require.NoError(t, err)
	t.Cleanup(func() {
		if sqlDB, err := other.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})

	second := other.Begin()
	if second.Error == nil {
		second.Rollback()
	}
	require.Error(t, second.Error,
		"a transaction on the fixture must hold the write lock from BEGIN (_txlock=immediate), so a second writer is refused")
}
