// change_password_commit_outcome_test.go — CHANGEPW-OUTCOME-1 item 1: a
// ChangePassword whose transaction asked to commit and then failed (the commit
// acknowledgement was lost) answered 400 "storage failed", which claims nothing
// changed although the new password had landed, and dropped the held audit rows
// unforwarded. Now the hash is read back: a landed change is delivered (its
// auth.password_changed row forwarded once, the other sessions gone); when the
// read-back cannot confirm it, the answer is the retryable 503 of
// commitOutcomeUnknown, never a success the caller cannot rely on.
//
// The fault double is the generated faultstorage wrapper (it implements every
// method explicitly; it does not embed storage.Storage).
package core

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// pwChangeCommitLost arms the lost acknowledgement on the change's transaction
// (WithTransaction#2: #1 is the fail-closed lock recheck after the current
// password verified, which the fixture's lockout policy turns on)
// and, when readBack is not KindNone, the same kind on the read-back
// (GetUser#2: #1 is ChangePassword's own read of the user).
func pwChangeCommitLost(t *testing.T, readBack faultstorage.FaultKind) (c *KeyorixCore, db *gorm.DB, fwd *eventTypeForwarder, fired func() (tx, read bool), heal func()) {
	t.Helper()
	c, db = newCurrentPasswordCore(t)
	exp := time.Now().Add(time.Hour)
	require.NoError(t, db.Create(&models.Session{UserID: 1, SessionToken: "pw-outcome-other", ExpiresAt: &exp}).Error)
	healthy := c.storage
	base := healthy
	if readBack != faultstorage.KindNone {
		base = faultstorage.NewFaultyStorage(base, &faultstorage.FaultSpec{
			Method: "GetUser", NthCall: 2, Kind: readBack, Err: errors.New("injected: read-back failed"),
		})
	}
	txFault := faultstorage.NewFaultyStorage(base, &faultstorage.FaultSpec{
		Method: "WithTransaction", NthCall: 2, Kind: faultstorage.KindEffectThenError, Err: errors.New("injected: commit acknowledgement lost"),
	})
	c.storage = txFault
	fwd = &eventTypeForwarder{}
	c.auditForwarder = fwd
	fired = func() (bool, bool) {
		read := true
		if fs, ok := base.(*faultstorage.FaultyStorage); ok {
			read = fs.Fired()
		}
		return txFault.Fired(), read
	}
	return c, db, fwd, fired, func() { c.storage = healthy }
}

func pwChangedRows(t *testing.T, db *gorm.DB) int64 {
	t.Helper()
	var n int64
	require.NoError(t, db.Model(&models.AuditEvent{}).Where("event_type = ?", "auth.password_changed").Count(&n).Error)
	return n
}

func otherSessions(t *testing.T, db *gorm.DB) int64 {
	t.Helper()
	var n int64
	require.NoError(t, db.Model(&models.Session{}).Where("user_id = ?", 1).Count(&n).Error)
	return n
}

// The read-back cannot confirm the change (error or panic): 503, not a refusal
// and not a success. The database holds the new password together with its
// audit row (the commit landed), and nothing was forwarded off box for a
// change not known to have committed. A retry with the same request is
// refused cleanly (the old current password no longer matches) and changes
// nothing more; the new password is the one in force.
func TestChangePassword_CommitAckLost_UnconfirmedIs503(t *testing.T) {
	for _, kind := range []faultstorage.FaultKind{faultstorage.KindError, faultstorage.KindPanic} {
		t.Run(kind.String(), func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			c, db, fwd, fired, heal := pwChangeCommitLost(t, kind)

			err := c.ChangePassword(ctx, 1, curPwOld, curPwNew, "")
			txFired, readFired := fired()
			require.True(t, txFired, "premise: the change's transaction was faulted")
			require.ErrorIs(t, err, ErrStorageReadUnavailable, "an unknown commit outcome is the retryable 503")
			require.True(t, readFired, "premise: the read-back was faulted")
			assert.Equal(t, StorageReadUnavailableMessage, err.Error(), "the fixed text, which does not claim nothing changed")
			assert.NotErrorIs(t, err, ErrIncorrectCurrentPassword)
			assert.NotErrorIs(t, err, ErrPasswordPolicy)

			assert.True(t, passwordIs(t, db, curPwNew), "premise: the commit landed")
			assert.EqualValues(t, 1, pwChangedRows(t, db), "the landed password has its audit row")
			assert.EqualValues(t, 0, otherSessions(t, db), "the session purge committed with it")
			assert.Equal(t, []string{EventUserCredentialsRevoked}, fwd.types,
				"nothing is forwarded for a change not known to have committed; only the fail-closed PAT revocation, a committed change of its own (CHANGEPW-UNKNOWN-REVOKE-1)")

			// Retry, same request, storage healthy again.
			heal()
			err = c.ChangePassword(ctx, 1, curPwOld, curPwNew, "")
			require.ErrorIs(t, err, ErrIncorrectCurrentPassword, "the retry is refused cleanly")
			assert.True(t, passwordIs(t, db, curPwNew))
			assert.EqualValues(t, 1, pwChangedRows(t, db), "the refused retry wrote no second change row")
		})
	}
}

// The read-back confirms the change: it is delivered. No error, the held
// auth.password_changed row is forwarded exactly once, the other sessions are
// gone, and the new password is in force with one audit row.
func TestChangePassword_CommitAckLost_ConfirmedIsDelivered(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, db, fwd, fired, _ := pwChangeCommitLost(t, faultstorage.KindNone)

	require.NoError(t, c.ChangePassword(ctx, 1, curPwOld, curPwNew, ""), "a change confirmed by its read-back is delivered")
	txFired, _ := fired()
	require.True(t, txFired, "premise: the change's transaction was faulted")
	assert.True(t, passwordIs(t, db, curPwNew))
	assert.EqualValues(t, 1, pwChangedRows(t, db))
	assert.EqualValues(t, 0, otherSessions(t, db))
	assert.Equal(t, []string{"auth.password_changed"}, filterTypes(fwd.types, "auth.password_changed"),
		"the committed row is forwarded exactly once")
}

func filterTypes(types []string, want string) []string {
	var out []string
	for _, ty := range types {
		if ty == want {
			out = append(out, ty)
		}
	}
	return out
}
