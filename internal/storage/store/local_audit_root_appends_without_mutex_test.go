package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
)

// TestSQLiteRootAppend_NeverTakesAuditChainMu pins the other half of the SQLite
// argument in INV-STORE-audit-direct-append-no-mutex-wait (AUDIT-LOCK-TAILS-1
// item 3): the root store appends through the flusher, which never takes
// auditChainMu, so the only holders of the mutex are transaction-scoped stores,
// each the single open writer (internal/storage
// TestSQLiteDirectAppend_SecondAppenderCannotInterleave). With the mutex held by
// the test, a root append must still complete; a root store that appended
// directly would wait for the mutex. The deadline only detects that hang.
func TestSQLiteRootAppend_NeverTakesAuditChainMu(t *testing.T) {
	dsn := "file:" + filepath.Join(t.TempDir(), "audit.db") + "?_busy_timeout=10000&_journal_mode=WAL&_txlock=immediate"
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&models.AuditEvent{}, &models.SecretAccessLog{}))
	ls := NewLocalStorage(db)
	ctx := context.Background()

	require.NoError(t, ls.WithTransaction(ctx, func(s storage.Storage) error {
		clone, ok := s.(*LocalStorage)
		require.True(t, ok, "premise: the transaction-scoped store is a *LocalStorage")
		require.Nil(t, clone.auditFlusher, "premise: a transaction-scoped store appends directly (the mutex holder)")
		require.Same(t, ls.auditChainMu, clone.auditChainMu, "premise: it shares the root's mutex")
		return nil
	}))
	require.NotNil(t, ls.auditFlusher, "the root store appends through the flusher")

	ls.auditChainMu.Lock()
	done := make(chan error, 1)
	go func() {
		done <- ls.LogAuditEvent(ctx, &models.AuditEvent{EventType: "role.assigned", Description: "root append", EventTime: time.Now()})
	}()
	select {
	case err := <-done:
		ls.auditChainMu.Unlock()
		require.NoError(t, err)
	case <-time.After(30 * time.Second):
		ls.auditChainMu.Unlock()
		t.Fatal("the root store's append waited for auditChainMu")
	}
	v, err := ls.VerifyAuditChain(ctx, nil)
	require.NoError(t, err)
	require.True(t, v.Valid, v.Reason)
	require.EqualValues(t, 1, v.ChainedEvents)
}
