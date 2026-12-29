package core

// webauthn_reauth_undo_failure_test.go — the undo of a refused passkey
// re-authentication's grant: a consume that fails or panics is logged and
// audited as unresolved (the stamp is still cleared), and the storage consume
// only ever takes the grant(s) of the refused write. File-backed SQLite and
// Postgres (KEYORIX_TEST_PG_DSN).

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

type consumeUndeliveredFn = func(corestorage.Storage, context.Context, uint, models.MFAStepUpPurpose, uint, time.Time, time.Time) ([]uint, error)

func TestFinishWebAuthnReauth_FailedGrantUndoIsAuditedUnresolved(t *testing.T) {
	forMFAParityBackends(t, func(t *testing.T, mk mfaCoreFactory) {
		for name, consume := range map[string]consumeUndeliveredFn{
			"error": func(corestorage.Storage, context.Context, uint, models.MFAStepUpPurpose, uint, time.Time, time.Time) ([]uint, error) {
				return nil, errors.New("injected: ConsumeUndeliveredMFAStepUpGrants")
			},
			"panic": func(corestorage.Storage, context.Context, uint, models.MFAStepUpPurpose, uint, time.Time, time.Time) ([]uint, error) {
				panic("injected panic: ConsumeUndeliveredMFAStepUpGrants")
			},
		} {
			t.Run(name, func(t *testing.T) {
				w := newReauthWorld(t, mk)
				a := w.session(t, nil)
				base := w.c.storage
				hooks := &storeHooks{WrapTx: true, ConsumeUndeliveredMFAStepUpGrants: consume}
				w.c.storage = (&grantFaultStorage{inner: hooked(base, hooks), mode: grantErrorAfterCommit}).store()

				_, err := w.reauth(t, context.Background(), &a.ID)
				w.c.storage = base

				require.ErrorIs(t, err, ErrLoginPostVerdict)
				assert.Len(t, w.liveReauthGrants(t), 1, "the consume failed: the grant is still there")
				rows := auditDescriptions(t, w.db, "mfa.undelivered_stepup_grant_unresolved")
				require.Len(t, rows, 1, "a failed undo is audited as unresolved")
				assert.Contains(t, rows[0], "purpose=reauth")
				assert.Empty(t, auditDescriptions(t, w.db, grantRevokedEvent))
				assert.False(t, w.stamped(t, a.ID), "the stamp undo runs even when the grant undo failed")
			})
		}
	})
}

func TestFinishWebAuthnReauth_RefusedWithoutSessionLeavesNoGrant(t *testing.T) {
	forMFAParityBackends(t, func(t *testing.T, mk mfaCoreFactory) {
		w := newReauthWorld(t, mk)
		base := w.c.storage
		w.c.storage = (&grantFaultStorage{inner: base, mode: grantErrorAfterCommit}).store()

		stamped, err := w.reauth(t, context.Background(), nil)
		w.c.storage = base

		require.ErrorIs(t, err, ErrLoginPostVerdict)
		assert.False(t, stamped)
		assert.Empty(t, w.liveReauthGrants(t), "a PAT caller has no stamp, but the grant is still undone")
		assert.Len(t, auditDescriptions(t, w.db, grantRevokedEvent), 1)
		assert.Empty(t, auditDescriptions(t, w.db, stampClearedEvent))
	})
}

func TestConsumeUndeliveredMFAStepUpGrants_OnlyTheRefusedWritesGrants(t *testing.T) {
	forMFAParityBackends(t, func(t *testing.T, mk mfaCoreFactory) {
		w := newReauthWorld(t, mk)
		ctx := context.Background()
		now := w.c.authEffectiveNow()
		started := time.Now().Add(-time.Second)
		mkGrant := func(user uint, purpose models.MFAStepUpPurpose, created time.Time) uint {
			g := &models.MFAStepUpGrant{UserID: user, Purpose: purpose, ExpiresAt: w.fixed.Add(time.Hour), CreatedAt: created}
			require.NoError(t, w.db.Create(g).Error)
			return g.ID
		}
		require.NoError(t, w.db.Create(&models.User{ID: 2, Username: "bob", UsernameFolded: "bob", Email: "b@b.com", EmailFolded: "b@b.com",
			AccountState: "active", IsActive: true}).Error)
		earlier := mkGrant(1, models.MFAStepUpPurposeReauth, started.Add(-time.Minute))
		ours := mkGrant(1, models.MFAStepUpPurposeReauth, time.Now())
		read := mkGrant(1, models.MFAStepUpPurposeRestrictedSecretRead, time.Now())
		bobs := mkGrant(2, models.MFAStepUpPurposeReauth, time.Now())

		got, err := w.c.storage.ConsumeUndeliveredMFAStepUpGrants(ctx, 1, models.MFAStepUpPurposeReauth, 0, started, now)
		require.NoError(t, err)
		assert.Equal(t, []uint{ours}, got, "no ID: only the grant created since the write started")
		assert.Equal(t, []uint{earlier}, w.liveReauthGrants(t))

		got, err = w.c.storage.ConsumeUndeliveredMFAStepUpGrants(ctx, 1, models.MFAStepUpPurposeReauth, ours, started, now)
		require.NoError(t, err)
		assert.Empty(t, got, "already consumed: nothing matched")

		got, err = w.c.storage.ConsumeUndeliveredMFAStepUpGrants(ctx, 1, models.MFAStepUpPurposeReauth, read, started, now)
		require.NoError(t, err)
		assert.Empty(t, got, "an ID of another purpose is not consumed")
		got, err = w.c.storage.ConsumeUndeliveredMFAStepUpGrants(ctx, 1, models.MFAStepUpPurposeReauth, bobs, started, now)
		require.NoError(t, err)
		assert.Empty(t, got, "an ID of another user is not consumed")

		got, err = w.c.storage.ConsumeUndeliveredMFAStepUpGrants(ctx, 1, models.MFAStepUpPurposeReauth, earlier, started, now)
		require.NoError(t, err)
		assert.Equal(t, []uint{earlier}, got, "a known ID is consumed whatever its created_at")

		for _, id := range []uint{read, bobs} {
			var g models.MFAStepUpGrant
			require.NoError(t, w.db.First(&g, id).Error)
			assert.Nil(t, g.ConsumedAt, "grant %d is not the refused write's", id)
		}
	})
}
