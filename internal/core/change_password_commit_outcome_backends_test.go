// change_password_commit_outcome_backends_test.go — INFOSEC-PWCHANGE-503-1 (#6084
// review, DEEP-1 L3): a ChangePassword whose transaction asked to commit and then
// failed is the retryable 503 of commitOutcomeUnknown, never the 400 "storage
// failed" of a refusal, and the user can retry. Two outcomes behind the same lost
// acknowledgement, on SQLite and on PostgreSQL (skipped without
// KEYORIX_TEST_PG_DSN):
//
//   - rolled back: the commit did not land. 503, nothing changed, nothing
//     forwarded; the retry changes the password once.
//   - landed, read-back failed: 503; the retry is refused (the old password no
//     longer matches) and changes nothing more.
//
// Either way the new password is in force after the retry with exactly one
// auth.password_changed row. The SQLite-only landed and confirmed cases are in
// change_password_commit_outcome_test.go.
package core

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// pwChangeCommitRolledBack runs the change's transaction (WithTransaction#2: #1
// is the fail-closed lock recheck the fixtures' lockout policy turns on) to its
// end, then rolls it back and reports a failure: the shape of a COMMIT that the
// database refused after the change and its audit row had asked to commit.
func pwChangeCommitRolledBack(inner storage.Storage) (storage.Storage, func() bool) {
	var calls atomic.Int32
	var fired atomic.Bool
	s := hooked(inner, &storeHooks{WithTransaction: func(next storage.Storage, ctx context.Context, fn func(storage.Storage) error) error {
		if calls.Add(1) != 2 {
			return next.WithTransaction(ctx, fn)
		}
		return next.WithTransaction(ctx, func(tx storage.Storage) error {
			if err := fn(tx); err != nil {
				return err
			}
			fired.Store(true)
			return errors.New("injected: commit failed after the change asked to commit")
		})
	}})
	return s, fired.Load
}

// pwChangeCommitLandedReadBackFails commits the change and reports a failure
// (WithTransaction#2), and fails the read-back (GetUser#2: #1 is ChangePassword's
// own read of the user).
func pwChangeCommitLandedReadBackFails(inner storage.Storage) (storage.Storage, func() bool) {
	readBack := faultstorage.NewFaultyStorage(inner, &faultstorage.FaultSpec{
		Method: "GetUser", NthCall: 2, Kind: faultstorage.KindError, Err: errors.New("injected: read-back failed"),
	})
	tx := faultstorage.NewFaultyStorage(readBack, &faultstorage.FaultSpec{
		Method: "WithTransaction", NthCall: 2, Kind: faultstorage.KindEffectThenError, Err: errors.New("injected: commit acknowledgement lost"),
	})
	return tx, func() bool { return tx.Fired() && readBack.Fired() }
}

func TestChangePassword_CommitOutcomeUnknown_503ThenRetry_BothBackends(t *testing.T) {
	for _, tc := range []struct {
		name   string
		arm    func(storage.Storage) (storage.Storage, func() bool)
		landed bool
	}{
		{"rolled-back", pwChangeCommitRolledBack, false},
		{"landed-read-back-failed", pwChangeCommitLandedReadBackFails, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			currentPasswordBackends(t, func(t *testing.T, c *KeyorixCore, db *gorm.DB) {
				ctx := context.Background()
				exp := time.Now().Add(time.Hour)
				require.NoError(t, db.Create(&models.Session{UserID: 1, SessionToken: "pw-outcome-backends-other", ExpiresAt: &exp}).Error)
				healthy := c.storage
				faulty, fired := tc.arm(healthy)
				c.storage = faulty
				fwd := &eventTypeForwarder{}
				c.auditForwarder = fwd

				err := c.ChangePassword(ctx, 1, curPwOld, curPwNew, "")
				require.True(t, fired(), "premise: the change's transaction (and read-back) were faulted")
				require.ErrorIs(t, err, ErrStorageReadUnavailable, "an unknown commit outcome is the retryable 503, not a 400 refusal")
				assert.Equal(t, StorageReadUnavailableMessage, err.Error(), "the fixed text, which does not claim nothing changed")
				assert.Empty(t, filterTypes(fwd.types, "auth.password_changed"), "nothing is forwarded for a change not known to have committed")
				if tc.landed {
					require.True(t, passwordIs(t, db, curPwNew), "premise: the commit landed")
					assert.EqualValues(t, 1, pwChangedRows(t, db))
					assert.EqualValues(t, 0, otherSessions(t, db))
				} else {
					require.True(t, passwordIs(t, db, curPwOld), "premise: the commit did not land")
					assert.EqualValues(t, 0, pwChangedRows(t, db), "the audit row rolled back with the change")
					assert.EqualValues(t, 1, otherSessions(t, db), "the session purge rolled back with the change")
				}

				// The client retries the same request once storage is healthy.
				c.storage = healthy
				err = c.ChangePassword(ctx, 1, curPwOld, curPwNew, "")
				if tc.landed {
					require.ErrorIs(t, err, ErrIncorrectCurrentPassword, "the first request changed it: the retry is refused cleanly")
					assert.Empty(t, filterTypes(fwd.types, "auth.password_changed"))
				} else {
					require.NoError(t, err, "the retry changes the password")
					assert.Equal(t, []string{"auth.password_changed"}, filterTypes(fwd.types, "auth.password_changed"),
						"the retry's row is forwarded exactly once")
				}
				assert.True(t, passwordIs(t, db, curPwNew), "the new password is in force after the retry")
				assert.EqualValues(t, 1, pwChangedRows(t, db), "the password changed exactly once")
				assert.EqualValues(t, 0, otherSessions(t, db), "the other session is gone")
			})
		})
	}
}
