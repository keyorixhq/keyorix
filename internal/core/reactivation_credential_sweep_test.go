// reactivation_credential_sweep_test.go — PURGE-TX-NOV-1 item 5 red/green proof
// (Andrei 2026-11-28, ask purge-tx-deactivation-leftover-on-reactivate, option a).
//
// A deactivation never blocks on its own credential cleanup (suspend, admin
// deactivation), so a cleanup that keeps failing commits with a session, PAT or
// step-up grant left behind. That row is refused only while the account stays
// blocked: ReactivateUser, UpdateUser(IsActive=true), an IdP active=true and
// RestoreUser revoked nothing, so it authenticated again on re-enable. Every
// re-enable now ends whatever the blocked account still holds in its own
// transaction, and fails closed (the account stays blocked) when it cannot.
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

// failSessionDeleteAlways makes every DeleteSessionsForUserExcept fail, in
// transactions too: a deactivation cleanup that keeps failing.
func failSessionDeleteAlways(inner storage.Storage) storage.Storage {
	return hooked(inner, &storeHooks{
		WrapTx: true,
		DeleteSessionsForUserExcept: func(storage.Storage, context.Context, uint, uint) error {
			return errors.New("fault-injected: session delete unavailable")
		},
	})
}

// plantLeftovers stores, for the blocked user 1, a PAT and a step-up grant as a
// failed cleanup would have left them. Written to the table directly: storage
// refuses to mint either for a blocked account, which is why whatever such an
// account holds at its re-enable predates the block.
func plantLeftovers(t *testing.T, db *gorm.DB) {
	t.Helper()
	require.NoError(t, db.Create(&models.PersonalAccessToken{UserID: 1, Name: "left", TokenHash: "left-pat-hash"}).Error)
	require.NoError(t, db.Create(&models.MFAStepUpGrant{UserID: 1, Purpose: models.MFAStepUpPurposeRestrictedSecretRead,
		ExpiresAt: time.Now().Add(time.Hour)}).Error)
}

// plantLeftoverSession is plantSession for an account that is already blocked.
func plantLeftoverSession(t *testing.T, db *gorm.DB) {
	t.Helper()
	exp := time.Now().Add(time.Hour)
	require.NoError(t, db.Create(&models.Session{UserID: 1, SessionToken: sha256Hex("raw-stolen-session"), ExpiresAt: &exp}).Error)
}

func leftoverPATLive(t *testing.T, db *gorm.DB) bool {
	t.Helper()
	var p models.PersonalAccessToken
	require.NoError(t, db.Where("token_hash = ?", "left-pat-hash").First(&p).Error)
	return !p.Revoked
}

// assertSwept: nothing from before the re-enable authenticates after it.
func assertSwept(t *testing.T, c *KeyorixCore, db *gorm.DB, path string) {
	t.Helper()
	assert.False(t, sessionLive(t, c, "raw-stolen-session"), "%s must end the session left by the failed cleanup", path)
	assert.False(t, leftoverPATLive(t, db), "%s must revoke the PAT left by the failed cleanup", path)
	assert.Zero(t, stepUpGrantCount(t, db), "%s must remove the step-up grant left by the failed cleanup", path)
}

func TestReactivateUser_SweepsCredentialsLeftByAFailedSuspendCleanup(t *testing.T) {
	t.Parallel()
	c, db := newDeprovisionPurgeFixture(t)
	ctx := context.Background()
	plantSession(t, c, "raw-stolen-session")

	base := c.storage
	c.storage = failSessionDeleteAlways(base)
	require.NoError(t, c.SuspendUser(ctx, 0, 1), "a failed cleanup never blocks the suspension")
	c.storage = base
	require.True(t, sessionLive(t, c, "raw-stolen-session"), "premise: the failed cleanup left the session")
	plantLeftovers(t, db)

	require.NoError(t, c.ReactivateUser(ctx, 0, 1))
	assertSwept(t, c, db, "ReactivateUser")
}

func TestUpdateUser_Reactivate_SweepsCredentialsLeftByAFailedDeactivationCleanup(t *testing.T) {
	t.Parallel()
	c, db := newDeprovisionPurgeFixture(t)
	ctx := context.Background()
	plantSession(t, c, "raw-stolen-session")
	off, on := false, true

	base := c.storage
	c.storage = failSessionDeleteAlways(base)
	_, err := c.UpdateUser(ctx, &UpdateUserRequest{ID: 1, IsActive: &off})
	c.storage = base
	require.NoError(t, err, "a failed cleanup never blocks the deactivation")
	require.True(t, sessionLive(t, c, "raw-stolen-session"), "premise: the failed cleanup left the session")
	plantLeftovers(t, db)

	_, err = c.UpdateUser(ctx, &UpdateUserRequest{ID: 1, IsActive: &on})
	require.NoError(t, err)
	assertSwept(t, c, db, "UpdateUser(IsActive=true)")
}

func TestUpdateSCIMUser_Reactivate_SweepsLeftoverCredentials(t *testing.T) {
	t.Parallel()
	c, db := newDeprovisionPurgeFixture(t)
	ctx := context.Background()
	off, on := false, true
	_, err := c.UpdateSCIMUser(ctx, 2, 1, nil, nil, &off)
	require.NoError(t, err)
	// Left while inactive, as an admin deactivation's failed cleanup leaves them.
	plantLeftoverSession(t, db)
	plantLeftovers(t, db)

	_, err = c.UpdateSCIMUser(ctx, 2, 1, nil, nil, &on)
	require.NoError(t, err)
	assertSwept(t, c, db, "an IdP active=true")
}

func TestRestoreUser_SweepsLeftoverCredentials(t *testing.T) {
	t.Parallel()
	c, db := newDeprovisionPurgeFixture(t)
	ctx := context.Background()
	plantSession(t, c, "raw-stolen-session")
	plantLeftovers(t, db)
	require.NoError(t, db.Delete(&models.User{}, 1).Error) // soft-deleted with the rows left

	require.NoError(t, c.RestoreUser(ctx, 1, 1))
	assertSwept(t, c, db, "RestoreUser")
}

func TestReactivateUser_SweepFails_ReactivationRefused(t *testing.T) {
	t.Parallel()
	c, db := newDeprovisionPurgeFixture(t)
	ctx := context.Background()
	plantSession(t, c, "raw-stolen-session")
	base := c.storage
	c.storage = failSessionDeleteAlways(base)
	require.NoError(t, c.SuspendUser(ctx, 0, 1))

	err := c.ReactivateUser(ctx, 0, 1)
	c.storage = base
	require.Error(t, err, "a re-enable that cannot end the leftover session must be refused")
	assert.ErrorIs(t, err, ErrStorageReadUnavailable, "the refusal is the retryable storage fault")
	var u models.User
	require.NoError(t, db.First(&u, 1).Error)
	assert.Equal(t, AccountSuspended, u.AccountState, "the account stays suspended")

	require.NoError(t, c.ReactivateUser(ctx, 0, 1), "the retry goes through once the delete does")
	assert.False(t, sessionLive(t, c, "raw-stolen-session"))
}
