package core

// stepup_undo_client_gone_test.go — the client goes away between the commit of
// a step-up's grant-and-stamp write and its acknowledgement: the request
// context is cancelled and the write reports the cancellation. The refusal's
// undo (the grant's consume, the stamp's clear, and the unresolved rows when
// those fail) must still run; on the request context it cannot, and the
// refused step-up keeps its grant and its stamp (a failed undo:
// stepup_undo_client_gone_failure_test.go). TOTP step-up and passkey
// re-authentication, on file-backed SQLite and Postgres (KEYORIX_TEST_PG_DSN).

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// clientGoneAfterCommit commits the first transaction that writes a step-up
// grant, then cancels the caller's context and reports the cancellation, the
// way a driver does when the context ends while it waits for the COMMIT reply.
type clientGoneAfterCommit struct {
	cancel        context.CancelFunc
	landed, fired bool
}

func (s *clientGoneAfterCommit) store(inner corestorage.Storage) corestorage.Storage {
	txHooks := &storeHooks{CreateMFAStepUpGrant: func(next corestorage.Storage, ctx context.Context, g *models.MFAStepUpGrant) error {
		err := next.CreateMFAStepUpGrant(ctx, g)
		s.landed = s.landed || (err == nil && !s.fired)
		return err
	}}
	return hooked(inner, &storeHooks{
		WithTransaction: func(next corestorage.Storage, ctx context.Context, fn func(corestorage.Storage) error) error {
			err := next.WithTransaction(ctx, func(tx corestorage.Storage) error { return fn(hooked(tx, txHooks)) })
			if err != nil || !s.landed || s.fired {
				return err
			}
			s.fired = true
			s.cancel()
			return ctx.Err()
		},
	})
}

// clientGone returns a cancellable context and inner wrapped to cancel it right
// after the grant's commit.
func clientGone(inner corestorage.Storage) (context.Context, corestorage.Storage, *clientGoneAfterCommit) {
	ctx, cancel := context.WithCancel(context.Background())
	g := &clientGoneAfterCommit{cancel: cancel}
	return ctx, g.store(inner), g
}

func TestStepUpUndo_ClientGoneAfterCommitLeavesNoGrantOrStamp(t *testing.T) {
	forMFAParityBackends(t, func(t *testing.T, mk mfaCoreFactory) {
		t.Run("totp", func(t *testing.T) {
			w := newConfirmWorld(t, mk)
			require.NoError(t, w.db.AutoMigrate(&models.PendingAuditEvent{}))
			a := w.session(t, nil)
			evicted := evictions(w.c)
			base := w.c.storage
			ctx, st, g := clientGone(base)
			w.c.storage = st
			stamped, err := w.c.VerifyMFAStepUpForSession(ctx, 1, &a.ID, totpAt(t, w.secret, w.fixed))
			w.c.storage = base

			require.True(t, g.fired, "the grant must have committed before the client went away")
			require.Error(t, err)
			assert.False(t, stamped)
			assert.False(t, w.liveGrant(t), "the grant of a step-up whose client went away after the commit is consumed")
			assert.False(t, w.stamped(t, a.ID), "and its stamp is cleared")
			assert.Len(t, auditDescriptions(t, w.db, EventUndeliveredStepUpGrantRevoked), 1)
			assert.Equal(t, stampClearedEvent, lastStampEvent(t, w.db))
			assert.Contains(t, *evicted, storedTokenHash(t, w.db, a.ID))
			assert.Zero(t, auditCount(t, w.db, EventUndeliveredStepUpGrantUnresolved))
			assert.Zero(t, auditCount(t, w.db, EventUndeliveredSessionStampUnresolved))
		})
		t.Run("passkey", func(t *testing.T) {
			w := newReauthWorld(t, mk)
			a := w.session(t, nil)
			evicted := evictions(w.c)
			base := w.c.storage
			ctx, st, g := clientGone(base)
			w.c.storage = st
			stamped, err := w.reauth(t, ctx, &a.ID)
			w.c.storage = base

			require.True(t, g.fired, "the grant must have committed before the client went away")
			require.Error(t, err)
			assert.False(t, stamped)
			assert.Empty(t, w.liveReauthGrants(t), "the reauth grant of a re-authentication whose client went away after the commit is consumed")
			assert.False(t, w.stamped(t, a.ID), "and its stamp is cleared")
			assert.Equal(t, grantRevokedEvent, lastGrantEvent(t, w.db))
			assert.Equal(t, stampClearedEvent, lastStampEvent(t, w.db))
			assert.Contains(t, *evicted, storedTokenHash(t, w.db, a.ID))
			assert.Zero(t, auditCount(t, w.db, EventUndeliveredStepUpGrantUnresolved))
			assert.Zero(t, auditCount(t, w.db, EventUndeliveredSessionStampUnresolved))
		})
	})
}
