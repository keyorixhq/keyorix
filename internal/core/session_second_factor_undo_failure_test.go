package core

// session_second_factor_undo_failure_test.go — the undo of a refused confirm's
// stamp: a clear that fails or panics is logged and audited as unresolved, and
// the storage clear only ever matches a stamped session of the caller.
// File-backed SQLite and Postgres (KEYORIX_TEST_PG_DSN).

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
)

func TestConfirmSecondFactor_FailedStampUndoIsAuditedUnresolved(t *testing.T) {
	forMFAParityBackends(t, func(t *testing.T, mk mfaCoreFactory) {
		for name, clear := range map[string]func(corestorage.Storage, context.Context, uint, uint) (bool, error){
			"error": func(corestorage.Storage, context.Context, uint, uint) (bool, error) {
				return false, errors.New("injected: ClearSessionSecondFactor")
			},
			"panic": func(corestorage.Storage, context.Context, uint, uint) (bool, error) {
				panic("injected panic: ClearSessionSecondFactor")
			},
		} {
			t.Run(name, func(t *testing.T) {
				w := newConfirmWorld(t, mk)
				a := w.session(t, nil)
				base := w.c.storage
				hooks := &storeHooks{WrapTx: true, ClearSessionSecondFactor: clear}
				w.c.storage = (&grantFaultStorage{inner: hooked(base, hooks), mode: grantErrorAfterCommit}).store()
				_, err := w.c.VerifyMFAStepUpForSession(context.Background(), 1, &a.ID, totpAt(t, w.secret, w.fixed))
				w.c.storage = base

				require.ErrorIs(t, err, ErrLoginPostVerdict)
				assert.True(t, w.stamped(t, a.ID), "the clear failed: the stamp is still there")
				rows := auditDescriptions(t, w.db, EventUndeliveredSessionStampUnresolved)
				require.Len(t, rows, 1, "a failed undo is audited as unresolved")
				assert.Contains(t, rows[0], "factor=totp")
			})
		}
	})
}

func TestClearSessionSecondFactor_OnlyAStampedSessionOfTheCaller(t *testing.T) {
	forMFAParityBackends(t, func(t *testing.T, mk mfaCoreFactory) {
		w := newConfirmWorld(t, mk)
		ctx := context.Background()
		s := w.session(t, map[string]any{"second_factor": true})
		cleared, err := w.c.storage.ClearSessionSecondFactor(ctx, s.ID, 2)
		require.NoError(t, err)
		assert.False(t, cleared, "another user's session id")
		assert.True(t, w.stamped(t, s.ID))
		cleared, err = w.c.storage.ClearSessionSecondFactor(ctx, s.ID, 1)
		require.NoError(t, err)
		assert.True(t, cleared)
		assert.False(t, w.stamped(t, s.ID))
		cleared, err = w.c.storage.ClearSessionSecondFactor(ctx, s.ID, 1)
		require.NoError(t, err)
		assert.False(t, cleared, "already clear: nothing matched")
	})
}
