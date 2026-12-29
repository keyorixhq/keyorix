package core

// stepup_undo_client_gone_failure_test.go — the undo of a refused step-up whose
// client went away after the commit fails: the grant and the stamp stay, and
// both are audited unresolved although the request context is cancelled. TOTP
// step-up and passkey re-authentication, on file-backed SQLite and Postgres
// (KEYORIX_TEST_PG_DSN).

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestStepUpUndo_ClientGoneAfterCommitFailedUndoIsAuditedUnresolved(t *testing.T) {
	failClear := func(corestorage.Storage, context.Context, uint, uint) (bool, error) {
		return false, errors.New("injected: ClearSessionSecondFactor")
	}
	forMFAParityBackends(t, func(t *testing.T, mk mfaCoreFactory) {
		t.Run("totp", func(t *testing.T) {
			w := newConfirmWorld(t, mk)
			a := w.session(t, nil)
			base := w.c.storage
			hooks := &storeHooks{
				WrapTx:                   true,
				ClearSessionSecondFactor: failClear,
				GetActiveMFAStepUpGrant: func(corestorage.Storage, context.Context, uint, models.MFAStepUpPurpose, time.Time) (*models.MFAStepUpGrant, error) {
					return nil, errors.New("injected: GetActiveMFAStepUpGrant")
				},
			}
			ctx, st, g := clientGone(hooked(base, hooks))
			w.c.storage = st
			_, err := w.c.VerifyMFAStepUpForSession(ctx, 1, &a.ID, totpAt(t, w.secret, w.fixed))
			w.c.storage = base

			require.True(t, g.fired)
			require.Error(t, err)
			assert.True(t, w.liveGrant(t), "the undo failed: the grant is still live")
			assert.True(t, w.stamped(t, a.ID), "and so is the stamp")
			assert.Len(t, auditDescriptions(t, w.db, EventUndeliveredStepUpGrantUnresolved), 1,
				"a failed undo is audited as unresolved although the client is gone")
			assert.Len(t, auditDescriptions(t, w.db, EventUndeliveredSessionStampUnresolved), 1)
		})
		t.Run("passkey", func(t *testing.T) {
			w := newReauthWorld(t, mk)
			a := w.session(t, nil)
			base := w.c.storage
			hooks := &storeHooks{
				WrapTx:                   true,
				ClearSessionSecondFactor: failClear,
				ConsumeUndeliveredMFAStepUpGrants: func(corestorage.Storage, context.Context, uint, models.MFAStepUpPurpose, uint, time.Time, time.Time) ([]uint, error) {
					return nil, errors.New("injected: ConsumeUndeliveredMFAStepUpGrants")
				},
			}
			ctx, st, g := clientGone(hooked(base, hooks))
			w.c.storage = st
			_, err := w.reauth(t, ctx, &a.ID)
			w.c.storage = base

			require.True(t, g.fired)
			require.Error(t, err)
			assert.Len(t, w.liveReauthGrants(t), 1, "the undo failed: the grant is still live")
			assert.True(t, w.stamped(t, a.ID), "and so is the stamp")
			rows := auditDescriptions(t, w.db, EventUndeliveredStepUpGrantUnresolved)
			require.Len(t, rows, 1, "a failed undo is audited as unresolved although the client is gone")
			assert.Contains(t, rows[0], "purpose=reauth")
			assert.Len(t, auditDescriptions(t, w.db, EventUndeliveredSessionStampUnresolved), 1)
		})
	})
}
