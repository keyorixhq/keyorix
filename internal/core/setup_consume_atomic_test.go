// setup_consume_atomic_test.go — AUTH-2 item 1 (#3298), split by #4718 (ask
// 4718-setup-consume-split (a)): a setup-token consume that fails at any write
// leaves the token active, the old password, no session and no MFA challenge, so
// the same link works on a retry. The only thing a failure can leave is the
// credential revocation of commit 1 (every PAT revoked, every session ended),
// which narrows access and is idempotent. One that succeeds leaves the full
// effect. Driven over real SQLite through faultstorage, every write of both
// commits × every fault kind.
package core

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const (
	setupAtomicOldPassword = "Old!Password#Before-2026"
	setupAtomicNewPassword = "Brand!New#Setup-Passw0rd"
	setupAtomicRawToken    = setupPrefix + "atomic-consume"
)

// newSetupAtomicCore is newCurrentPasswordCore plus a setup token for alice
// (pending_first_login), one live PAT and one live session. mfa enrols TOTP (flag only: the
// consume reads nothing else).
func newSetupAtomicCore(t *testing.T, mfa bool) (*KeyorixCore, *gorm.DB) {
	t.Helper()
	c, db := newCurrentPasswordCore(t)
	hash, err := bcrypt.GenerateFromPassword([]byte(setupAtomicOldPassword), bcrypt.MinCost)
	require.NoError(t, err)
	require.NoError(t, db.Model(&models.User{}).Where("id = ?", 1).Updates(map[string]any{
		"password_hash": string(hash), "account_state": AccountPendingFirstLogin, "mfa_enabled": mfa,
	}).Error)
	uid := uint(1)
	require.NoError(t, db.Create(&models.SetupToken{
		TokenHash: sha256Hex(setupAtomicRawToken), Purpose: SetupPurposeAccountSetup,
		SubjectUserID: &uid, SubjectEmail: "alice@old.example", State: SetupTokenActive,
		ExpiresAt: time.Now().Add(time.Hour),
	}).Error)
	require.NoError(t, db.Create(&models.PersonalAccessToken{UserID: 1, Name: "ci", TokenHash: "pat-hash-1"}).Error)
	// One live session from before the reset: commit 1 (and commit 2's re-sweep) end it.
	exp := time.Now().Add(time.Hour)
	require.NoError(t, db.Create(&models.Session{UserID: 1, SessionToken: "old-session-hash", ExpiresAt: &exp}).Error)
	return c, db
}

type setupState struct {
	tokenState    string
	oldPassword   bool
	accountState  string
	patRevoked    bool
	sessions      int64
	mfaChallenges int64
}

func readSetupState(t *testing.T, db *gorm.DB) setupState {
	t.Helper()
	var st setupState
	var tok models.SetupToken
	require.NoError(t, db.Where("token_hash = ?", sha256Hex(setupAtomicRawToken)).First(&tok).Error)
	st.tokenState = tok.State
	var u models.User
	require.NoError(t, db.First(&u, 1).Error)
	st.oldPassword = bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(setupAtomicOldPassword)) == nil
	st.accountState = u.AccountState
	var pat models.PersonalAccessToken
	require.NoError(t, db.Where("token_hash = ?", "pat-hash-1").First(&pat).Error)
	st.patRevoked = pat.Revoked
	require.NoError(t, db.Model(&models.Session{}).Where("user_id = ?", 1).Count(&st.sessions).Error)
	require.NoError(t, db.Model(&models.MFAChallenge{}).Where("user_id = ?", 1).Count(&st.mfaChallenges).Error)
	return st
}

// completeSetupRecovering calls CompleteSetup and turns a panic into an error,
// as the HTTP layer's Recovery does with a 500.
func completeSetupRecovering(c *KeyorixCore) (res *SetupConsumeResult, err error) {
	defer func() {
		if r := recover(); r != nil {
			res, err = nil, fmt.Errorf("panicked: %v", r)
		}
	}()
	return c.CompleteSetup(context.Background(), setupAtomicRawToken, setupAtomicNewPassword, "ua", "198.51.100.7")
}

// setupConsumeFault is one faulted storage call of the consume and what it must
// leave: commit 1 (the credential revocation) or commit 2 (the grant).
type setupConsumeFault struct {
	method string
	nth    int
	// inGrant: the fault is in commit 2, so commit 1's revocation stays (the PAT
	// revoked) and nothing else changes.
	inGrant bool
}

// setupConsumeFaults lists every write of both commits (#4718 split, ask
// 4718-setup-consume-split (a)). The call order is pinned: commit 1 is
// WithTransaction#1 (its savepoint listing is #2, its owed row's append #3), commit 2
// is WithTransaction#4. A refused or failed audit row of commit 2 (LogAuditEvent#2/#3)
// rolls the grant back like any other write.
func setupConsumeFaults(mfa bool) []setupConsumeFault {
	faults := []setupConsumeFault{
		{"WithTransaction", 1, false}, {"GetSetupTokenByID", 1, false},
		{"RevokeAllPersonalAccessTokensForUser", 1, false}, {"DeleteSessionsForUserExcept", 1, false},
		{"WithTransaction", 4, true}, {"MarkSetupTokenConsumed", 1, true}, {"SetPasswordHash", 1, true},
		{"SetAccountStateIfMatches", 1, true}, {"RevokeAllPersonalAccessTokensForUser", 2, true},
		{"DeleteSessionsForUserExcept", 2, true}, {"LogAuditEvent", 2, true}, {"LogAuditEvent", 3, true},
	}
	if mfa {
		return append(faults, setupConsumeFault{"CreateMFAChallenge", 1, true})
	}
	return append(faults, setupConsumeFault{"CreateSession", 1, true},
		setupConsumeFault{"GetUserRoles", 1, false}, setupConsumeFault{"GetUserPermissions", 1, false})
}

func TestCompleteSetup_FaultAtAnyWriteLeavesNothingAndTheLinkStillWorks(t *testing.T) {
	t.Parallel()
	for _, mfa := range []bool{false, true} {
		for _, f := range setupConsumeFaults(mfa) {
			for _, kind := range []faultstorage.FaultKind{faultstorage.KindError, faultstorage.KindPanic, faultstorage.KindEffectThenError} {
				t.Run(fmt.Sprintf("mfa=%v/%s#%d/%s", mfa, f.method, f.nth, kind), func(t *testing.T) {
					t.Parallel()
					c, db := newSetupAtomicCore(t, mfa)
					before := readSetupState(t, db)
					require.Equal(t, SetupTokenActive, before.tokenState)
					require.False(t, before.patRevoked)

					base := c.storage
					fs := faultstorage.NewFaultyStorage(base, &faultstorage.FaultSpec{
						Method: f.method, NthCall: f.nth, Kind: kind, Err: errors.New("injected: " + f.method),
					})
					c.storage = fs
					res, err := completeSetupRecovering(c)
					c.storage = base
					require.True(t, fs.Fired(), "the %s#%d fault must have been reached", f.method, f.nth)
					if f.method == "WithTransaction" && f.nth == 4 && kind == faultstorage.KindEffectThenError {
						// The grant committed and reported an error: read back and
						// delivered, never reported as failed over a spent link.
						if mfa {
							require.ErrorIs(t, err, ErrMFARequired)
							assert.NotEmpty(t, res.MFAChallenge)
						} else {
							require.NoError(t, err)
							require.NotNil(t, res.Session)
						}
						got := readSetupState(t, db)
						assert.Equal(t, SetupTokenConsumed, got.tokenState)
						assert.False(t, got.oldPassword)
						assert.True(t, got.patRevoked)
						return
					}
					require.Error(t, err, "a faulted consume must be reported as failed")
					require.ErrorIs(t, err, ErrSetupPostVerdict, "answered like a dead link, never Recovery's 500")
					want := before
					// Commit 1 that committed although it reported an error is in force too.
					if f.inGrant || (f.method == "WithTransaction" && kind == faultstorage.KindEffectThenError) {
						want.patRevoked, want.sessions = true, 0
					}
					assert.Equal(t, want, readSetupState(t, db),
						"a failed consume leaves at most the credential revocation: the link, the old password, no session")

					// The same link still works.
					res, err = c.CompleteSetup(context.Background(), setupAtomicRawToken, setupAtomicNewPassword, "ua", "198.51.100.7")
					if mfa {
						require.ErrorIs(t, err, ErrMFARequired)
						assert.NotEmpty(t, res.MFAChallenge)
					} else {
						require.NoError(t, err)
						require.NotNil(t, res.Session)
					}
					after := readSetupState(t, db)
					assert.Equal(t, SetupTokenConsumed, after.tokenState)
					assert.False(t, after.oldPassword)
					assert.True(t, after.patRevoked)
				})
			}
		}
	}
}

// The full effect on success, in one step: consumed, new password, active,
// PATs revoked, exactly one session (or challenge), identity returned.
func TestCompleteSetup_SuccessIsTheFullEffect(t *testing.T) {
	t.Parallel()
	c, db := newSetupAtomicCore(t, false)
	res, err := c.CompleteSetup(context.Background(), setupAtomicRawToken, setupAtomicNewPassword, "ua", "198.51.100.7")
	require.NoError(t, err)
	require.NotNil(t, res.Session)
	assert.NotNil(t, res.Identity.Roles)
	assert.Equal(t, setupState{tokenState: SetupTokenConsumed, accountState: AccountActive, patRevoked: true, sessions: 1},
		readSetupState(t, db))

	_, err = c.CompleteSetup(context.Background(), setupAtomicRawToken, setupAtomicNewPassword, "ua", "198.51.100.7")
	require.Error(t, err, "single use: a spent link is refused")
}

// The second-factor shape: the challenge is created in the transaction and
// holds the transport's login slot, so the second factor hands it back.
func TestCompleteSetup_SecondFactorChallengeHoldsTheSlot(t *testing.T) {
	t.Parallel()
	c, db := newSetupAtomicCore(t, true)
	slot := uint(42)
	res, err := c.CompleteSetupHoldingLoginSlot(context.Background(), setupAtomicRawToken, setupAtomicNewPassword, "ua", "198.51.100.7", &slot)
	require.ErrorIs(t, err, ErrMFARequired)
	require.NotEmpty(t, res.MFAChallenge)
	assert.Nil(t, res.Session)
	var ch models.MFAChallenge
	require.NoError(t, db.Where("token_hash = ?", sha256Hex(res.MFAChallenge)).First(&ch).Error)
	require.NotNil(t, ch.LoginAttemptID)
	assert.EqualValues(t, 42, *ch.LoginAttemptID)
	assert.Equal(t, setupState{tokenState: SetupTokenConsumed, accountState: AccountActive, patRevoked: true, mfaChallenges: 1},
		readSetupState(t, db))
}
