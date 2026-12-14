package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// TestSQLiteDirectAppend_SecondAppenderCannotInterleave pins the SQLite half of
// INV-STORE-audit-direct-append-no-mutex-wait (AUDIT-LOCK-TAILS-1 item 3). On
// SQLite the direct append keeps auditChainMu, which is safe only if no
// transaction holds SQLite's writer lock while another waits on the mutex: every
// transaction-scoped store must be the one open writer from its BEGIN to its
// COMMIT, so a second transaction-scoped appender cannot enter its transaction
// between the first one's appends. The store is opened by createLocalStorage, the
// production path (_txlock=immediate and the in-process write gate).
//
// The writer lock is observed with a probe connection whose BEGIN IMMEDIATE has
// busy_timeout=0: it fails at once while another connection holds the lock and
// succeeds at once otherwise, so no step of this test depends on timing. The
// deferred subtest is the control: without _txlock=immediate the same probe gets
// the lock inside an open transaction, so the check can go red.
func TestSQLiteDirectAppend_SecondAppenderCannotInterleave(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keyorix.db")
	cfg := &config.Config{Storage: config.StorageConfig{Database: config.DatabaseConfig{Path: path}}}
	s, err := (&DefaultStorageFactory{}).createLocalStorage(cfg)
	require.NoError(t, err)
	if closer, ok := s.(interface{ Close() error }); ok {
		t.Cleanup(func() { _ = closer.Close() })
	}
	ctx := context.Background()
	probe := sqliteWriterProbe(t, path)

	ev := func(tx string, n int) *models.AuditEvent {
		return &models.AuditEvent{EventType: "role.assigned", Description: fmt.Sprintf("tx %s append %d", tx, n), EventTime: time.Now()}
	}
	twoAppends := func(tx string, between func()) func(corestorage.Storage) error {
		return func(ts corestorage.Storage) error {
			if err := ts.LogAuditEvent(ctx, ev(tx, 1)); err != nil {
				return err
			}
			between()
			return ts.LogAuditEvent(ctx, ev(tx, 2))
		}
	}

	t.Run("production", func(t *testing.T) {
		before, err := s.VerifyAuditChain(ctx, nil)
		require.NoError(t, err)
		require.True(t, probe(), "premise: the probe takes the writer lock when nobody holds it")

		bEntered := false
		var bErr error
		require.NoError(t, s.WithTransaction(ctx, func(ts corestorage.Storage) error {
			require.False(t, probe(), "a transaction-scoped store holds the writer lock from its BEGIN, before its first append")
			return twoAppends("A", func() {
				// B is a second transaction-scoped appender in the same process,
				// started between A's appends. It must not enter its transaction
				// while A is open; A waits for B's answer before its second append.
				restore := SetWriteGateMaxWaitForTest(100 * time.Millisecond)
				defer restore()
				bErr = s.WithTransaction(ctx, func(corestorage.Storage) error {
					bEntered = true
					return nil
				})
			})(ts)
		}))
		require.False(t, bEntered, "a second transaction-scoped appender entered its transaction while the first was open")
		require.ErrorIs(t, bErr, ErrSQLiteWriteContention, "the second appender waited for the open writer")

		require.True(t, probe(), "the writer lock is free after A commits")
		require.NoError(t, s.WithTransaction(ctx, twoAppends("B", func() {})))
		after, err := s.VerifyAuditChain(ctx, nil)
		require.NoError(t, err)
		require.True(t, after.Valid, "the chain verifies: %s", after.Reason)
		require.Equal(t, before.ChainedEvents+4, after.ChainedEvents, "both transactions' appends are chained")
	})

	t.Run("deferred-control", func(t *testing.T) {
		dsn := sqliteDSN(path)
		require.Contains(t, dsn, "&_txlock=immediate")
		db, err := openSQLiteGorm(strings.Replace(dsn, "&_txlock=immediate", "", 1))
		require.NoError(t, err)
		sqlDB, err := db.DB()
		require.NoError(t, err)
		t.Cleanup(func() { _ = sqlDB.Close() })

		rolledBack := errors.New("control rolls back")
		err = store.NewLocalStorage(db).WithTransaction(ctx, func(corestorage.Storage) error {
			require.True(t, probe(), "control: a DEFERRED transaction does not hold the writer lock before its first write")
			return rolledBack
		})
		require.ErrorIs(t, err, rolledBack)
	})
}

// sqliteWriterProbe returns a check that reports whether a separate connection can
// take SQLite's writer lock on path right now, without waiting for it.
func sqliteWriterProbe(t *testing.T, path string) func() bool {
	t.Helper()
	db, err := sql.Open(sqlite.DriverName, path+"?_busy_timeout=0")
	require.NoError(t, err)
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	return func() bool {
		ctx := context.Background()
		conn, err := db.Conn(ctx)
		require.NoError(t, err)
		defer func() { _ = conn.Close() }()
		if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
			require.Contains(t, err.Error(), "SQLITE_BUSY", "the probe fails only on a held writer lock")
			return false
		}
		_, err = conn.ExecContext(ctx, "ROLLBACK")
		require.NoError(t, err)
		return true
	}
}
