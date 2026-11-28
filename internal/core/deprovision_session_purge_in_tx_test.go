// deprovision_session_purge_in_tx_test.go — PURGE-TX-NOV-1 item 3 (R1.16 class)
// red/green proof.
//
// A deactivation leaves a surviving session or step-up grant inert only while the
// account stays inactive: an IdP active=true, ReactivateUser and RestoreUser revoke
// nothing, so a row the deactivation failed to delete authenticates again on
// re-enable.
//
//   - SCIM active=false (UpdateSCIMUser) deleted the sessions and grants after its
//     commit and only logged a failure. Both now end in the deactivation's
//     transaction next to the PATs (#3419): a failed purge fails the deactivation
//     with the retryable storage fault and the IdP's retry redoes it.
//   - SCIM DELETE (DeprovisionSCIMUser) already ended the sessions in its
//     transaction; its grants were deleted after the commit. They now end in it too.
//   - UpdateUser(IsActive=false) keeps "a narrowing decision is never blocked": its
//     cleanups stay savepoints whose persistent failure is audited
//     (INV-CORE-account-state-revocation-errors-reported), but each is now retried
//     once, as setAccountStateInTx's are, and the grants are purged there too
//     instead of after the commit. A one-off fault used to leave the row behind.
package core

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func newDeprovisionPurgeFixture(t *testing.T) (*KeyorixCore, *gorm.DB) {
	t.Helper()
	c, db := newSCIMUpdatePATFixture(t)
	// PendingAuditEvent: without it the owed-audit wrapper of a deactivation runs its
	// callback a second time (the pending-record fallback), which would hide a one-off
	// fault behind the rerun.
	require.NoError(t, db.AutoMigrate(&models.MFAStepUpGrant{}, &models.PendingAuditEvent{}))
	require.NoError(t, db.Create(&models.User{ID: 1, Username: "carol", Email: "carol@example.test", IsActive: true,
		AccountState: AccountActive, ExternalID: "okta|carol"}).Error)
	return c, db
}

// failSessionPurgeOnce fails the first DeleteSessionsForUserExcept, wherever it runs.
func failSessionPurgeOnce(inner storage.Storage) storage.Storage {
	failed := false
	return hooked(inner, &storeHooks{
		WrapTx: true,
		DeleteSessionsForUserExcept: func(next storage.Storage, ctx context.Context, userID, keepID uint) error {
			if !failed {
				failed = true
				return errors.New("fault-injected: session purge failed once")
			}
			return next.DeleteSessionsForUserExcept(ctx, userID, keepID)
		},
	})
}

// failGrantPurge makes the next n deletes of step-up grant rows on db fail.
func failGrantPurge(t *testing.T, db *gorm.DB, n int) {
	t.Helper()
	require.NoError(t, db.Callback().Delete().Before("gorm:delete").Register("purge_tx_fail_grant_delete", func(tx *gorm.DB) {
		if _, ok := tx.Statement.Model.(*models.MFAStepUpGrant); ok && n > 0 {
			n--
			_ = tx.AddError(errors.New("fault-injected: step-up grant purge failed"))
		}
	}))
}

func userActive(t *testing.T, db *gorm.DB) bool {
	t.Helper()
	var u models.User
	require.NoError(t, db.Unscoped().First(&u, 1).Error)
	return u.IsActive && !u.DeletedAt.Valid
}

func TestUpdateSCIMUser_Deactivate_SessionPurgeFails_RefusedSessionCannotComeBack(t *testing.T) {
	t.Parallel()
	c, db := newDeprovisionPurgeFixture(t)
	ctx := context.Background()
	plantSession(t, c, "raw-stolen-session")
	off, on := false, true

	base := c.storage
	c.storage = failSessionPurge(base)
	_, err := c.UpdateSCIMUser(ctx, 2, 1, nil, nil, &off)
	c.storage = base

	if err == nil {
		assert.False(t, sessionLive(t, c, "raw-stolen-session"),
			"R1.16: a SCIM deactivation reported as successful must not leave a session an IdP re-enable brings back")
	}
	require.Error(t, err, "a deactivation whose session purge failed must be reported as failed")
	assert.ErrorIs(t, err, ErrStorageReadUnavailable, "the refusal is the retryable storage fault (503 + Retry-After)")
	assert.True(t, userActive(t, db), "rolled back: the IdP's retry redoes the whole deactivation")

	_, err = c.UpdateSCIMUser(ctx, 2, 1, nil, nil, &off)
	require.NoError(t, err)
	assert.False(t, userActive(t, db))
	assert.False(t, sessionLive(t, c, "raw-stolen-session"))
	_, err = c.UpdateSCIMUser(ctx, 2, 1, nil, nil, &on)
	require.NoError(t, err)
	assert.False(t, sessionLive(t, c, "raw-stolen-session"), "the re-enable hands no session back")
}

func TestUpdateSCIMUser_Deactivate_GrantPurgeFails_RefusedGrantCannotComeBack(t *testing.T) {
	t.Parallel()
	c, db := newDeprovisionPurgeFixture(t)
	ctx := context.Background()
	plantStepUpGrant(t, c, time.Now().Add(time.Hour))
	failGrantPurge(t, db, 1)
	off := false

	_, err := c.UpdateSCIMUser(ctx, 2, 1, nil, nil, &off)
	if err == nil {
		assert.Zero(t, stepUpGrantCount(t, db),
			"R1.16: a SCIM deactivation reported as successful must not leave a step-up grant behind")
	}
	require.Error(t, err, "a deactivation whose grant purge failed must be reported as failed")
	assert.ErrorIs(t, err, ErrStorageReadUnavailable)
	assert.True(t, userActive(t, db), "rolled back")

	_, err = c.UpdateSCIMUser(ctx, 2, 1, nil, nil, &off)
	require.NoError(t, err)
	assert.Zero(t, stepUpGrantCount(t, db))
}

func TestDeprovisionSCIMUser_GrantPurgeFails_DeprovisionRefused(t *testing.T) {
	t.Parallel()
	c, db := newDeprovisionPurgeFixture(t)
	ctx := context.Background()
	plantSession(t, c, "raw-stolen-session")
	plantStepUpGrant(t, c, time.Now().Add(time.Hour))
	failGrantPurge(t, db, 1)

	err := c.DeprovisionSCIMUser(ctx, 2, 1)
	if err == nil {
		assert.Zero(t, stepUpGrantCount(t, db),
			"R1.16: a SCIM deprovision reported as successful must not leave a step-up grant behind")
	}
	require.Error(t, err, "a deprovision whose grant purge failed must be reported as failed")
	assert.ErrorIs(t, err, ErrStorageReadUnavailable)
	assert.True(t, userActive(t, db), "rolled back: nothing half-deprovisioned")
	assert.True(t, sessionLive(t, c, "raw-stolen-session"), "rolled back with the rest")

	require.NoError(t, c.DeprovisionSCIMUser(ctx, 2, 1))
	assert.Zero(t, stepUpGrantCount(t, db))
	assert.False(t, sessionLive(t, c, "raw-stolen-session"))
}

func TestUpdateUser_Deactivate_OneOffSessionPurgeFault_Retried(t *testing.T) {
	t.Parallel()
	c, _ := newDeprovisionPurgeFixture(t)
	ctx := context.Background()
	plantSession(t, c, "raw-stolen-session")

	off := false

	base := c.storage
	c.storage = failSessionPurgeOnce(base)
	updated, err := c.UpdateUser(ctx, &UpdateUserRequest{ID: 1, IsActive: &off})
	c.storage = base

	require.NoError(t, err, "a deactivation is never blocked by its cleanup")
	assert.False(t, updated.IsActive)
	assert.False(t, sessionLive(t, c, "raw-stolen-session"),
		"a one-off purge fault is retried in the deactivation's transaction, not left for a reactivation to bring back")
}

func TestUpdateUser_Deactivate_OneOffGrantPurgeFault_Retried(t *testing.T) {
	t.Parallel()
	c, db := newDeprovisionPurgeFixture(t)
	ctx := context.Background()
	plantStepUpGrant(t, c, time.Now().Add(time.Hour))
	failGrantPurge(t, db, 1)
	off := false

	updated, err := c.UpdateUser(ctx, &UpdateUserRequest{ID: 1, IsActive: &off})
	require.NoError(t, err)
	assert.False(t, updated.IsActive)
	assert.Zero(t, stepUpGrantCount(t, db),
		"the step-up grants end in the deactivation's transaction, a one-off fault retried")
}
