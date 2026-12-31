package store

// advisory_lock_terminate_ctx_postgres_test.go — the test helper that kills a
// lock holder's backend must not depend on the caller's context: the holder's
// context is cancelled by the loss the helper causes (REVIEW-6357-DEEP-1).
// pg-gated (KEYORIX_TEST_PG_DSN).

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestTerminateLockBackend_SurvivesCancelledCallerContext: the caller's ctx is
// already cancelled when the terminate runs, as the holder's ctx can be once
// the watcher has reported the loss. The helper still ends exactly the one
// backend holding the lock.
func TestTerminateLockBackend_SurvivesCancelledCallerContext(t *testing.T) {
	base := pgTestDSN(t)
	shortPinnedLockPing(t)
	ls := NewLocalStorage(pgOpen(t, pgIsolatedSchemaDSN(t, base)))
	ls.SetTransactionPooling(true)
	const lockKey = "liveness-terminate-ctx-test"

	_ = ls.WithNamedLock(context.Background(), lockKey, func(context.Context) error {
		cancelled, cancel := context.WithCancel(context.Background())
		cancel()
		require.Equal(t, 1, terminateLockBackend(t, cancelled, base, namedLockKey(lockKey)))
		return nil
	})
}
