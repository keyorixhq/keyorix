package core

// C12 (FABLE-INFOSEC-RACE-1 4.1, decision D-1): a committed suspension is not
// undone by the suspended user's own in-flight request. Three writers decide the
// account's next state from a user row read BEFORE their transaction: the
// setup-link consume, ChangePassword and the password-expiry gate at login. Each
// test forces the interleaving read -> SuspendUser commits on replica B -> the
// writer's transaction on replica A, over two independent connection pools into
// one database (SQLite shared file with the production pragmas, and PostgreSQL
// when KEYORIX_TEST_PG_DSN is set). The suspension must stand, with nothing of
// the write landing. Before the fix each ended with the account usable again and
// no account.reactivated row.

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	localstore "github.com/keyorixhq/keyorix/internal/storage/store"
)

var c12Backends = []struct {
	name string
	open func(t *testing.T) *ctaReview
}{
	{"sqlite", newCTAReviewSQLite},
	{"postgres", newCTAReview},
}

const (
	c12OldPassword = "UserPass123!xyz-long-enough" // ctaReview.user's password
	c12NewPassword = "Brandnew#Passw0rd!c12-race"
)

// c12CoreA is replica A's core with a forced interleaving: once armed, the first
// WithTransaction after A read the target's user row is preceded by concurrent
// (replica B's operation, on B's own connection) run to completion. The hook runs
// before A opens that transaction, so A holds no lock while B runs.
func c12CoreA(t *testing.T, f *ctaReview, targetID uint, concurrent func() error) (c *KeyorixCore, arm func(), result func() (fired bool, err error)) {
	t.Helper()
	var (
		mu              sync.Mutex
		armed, userRead bool
		once            sync.Once
		fired           bool
		bErr            error
	)
	st := hooked(localstore.NewLocalStorage(f.dbA), &storeHooks{
		GetUser: func(next storage.Storage, ctx context.Context, id uint) (*models.User, error) {
			u, err := next.GetUser(ctx, id)
			mu.Lock()
			if armed && id == targetID && err == nil {
				userRead = true
			}
			mu.Unlock()
			return u, err
		},
		WithTransaction: func(next storage.Storage, ctx context.Context, fn func(storage.Storage) error) error {
			mu.Lock()
			run := armed && userRead
			mu.Unlock()
			if run {
				once.Do(func() { fired = true; bErr = concurrent() })
			}
			return next.WithTransaction(ctx, fn)
		},
	})
	c = NewKeyorixCore(st)
	c.SetAuthEncryptor(f.enc)
	arm = func() { mu.Lock(); armed = true; mu.Unlock() }
	result = func() (bool, error) { return fired, bErr }
	return c, arm, result
}

type c12Rows struct {
	state                  string
	newPassword            bool
	sessions               int64
	suspended, reactivated int64
	resetRequiredRows      int64
	resetRequiredOwedRows  int64
	setupTokenState        string
}

func c12Read(t *testing.T, f *ctaReview, uid uint, setupRaw string) c12Rows {
	t.Helper()
	db := f.setupDB
	var r c12Rows
	var u models.User
	require.NoError(t, db.First(&u, uid).Error)
	r.state = u.AccountState
	r.newPassword = bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(c12NewPassword)) == nil
	require.NoError(t, db.Model(&models.Session{}).Where("user_id = ?", uid).Count(&r.sessions).Error)
	count := func(model any, eventType string, n *int64) {
		require.NoError(t, db.Model(model).Where("event_type = ?", eventType).Count(n).Error)
	}
	count(&models.AuditEvent{}, "account.suspended", &r.suspended)
	count(&models.AuditEvent{}, "account.reactivated", &r.reactivated)
	count(&models.AuditEvent{}, "account.password_reset_required", &r.resetRequiredRows)
	count(&models.PendingAuditEvent{}, "account.password_reset_required", &r.resetRequiredOwedRows)
	if setupRaw != "" {
		var tok models.SetupToken
		require.NoError(t, db.Where("token_hash = ?", sha256Hex(setupRaw)).First(&tok).Error)
		r.setupTokenState = tok.State
	}
	return r
}

// TestC12_SetupConsume_vs_SuspendUser: the link consume read the account as
// pending_first_login, the suspension committed, then the consume's grant
// transaction ran. It is refused: the account stays suspended, no session, the
// password and the link are untouched.
func TestC12_SetupConsume_vs_SuspendUser(t *testing.T) {
	for _, be := range c12Backends {
		t.Run(be.name, func(t *testing.T) {
			f := be.open(t)
			target := f.user("c12-setup", "")
			require.NoError(t, f.setupDB.Model(&models.User{}).Where("id = ?", target.ID).
				Update("account_state", AccountPendingFirstLogin).Error)
			raw := setupPrefix + "c12-race-" + be.name
			uid := target.ID
			require.NoError(t, f.setupDB.Create(&models.SetupToken{
				TokenHash: sha256Hex(raw), Purpose: SetupPurposeAccountSetup,
				SubjectUserID: &uid, SubjectEmail: target.Email, State: SetupTokenActive,
				ExpiresAt: time.Now().Add(time.Hour),
			}).Error)
			coreA, arm, result := c12CoreA(t, f, uid, func() error { return f.coreB.SuspendUser(f.ctx, f.adminID, uid) })

			arm()
			res, err := coreA.CompleteSetup(f.ctx, raw, c12NewPassword, "ua", "198.51.100.7")
			fired, suspendErr := result()
			require.True(t, fired, "the interleaved SuspendUser must have run")
			require.NoError(t, suspendErr, "the interleaved SuspendUser must have committed")

			r := c12Read(t, f, uid, raw)
			t.Logf("consume err=%v; session returned=%v; %+v", err, res != nil && res.Session != nil, r)
			require.Error(t, err, "a consume whose account was suspended after its read must be refused")
			require.Equal(t, AccountSuspended, r.state, "the committed suspension must stand")
			require.Zero(t, r.sessions, "no session for an account suspended before the grant transaction")
			require.False(t, r.newPassword, "the refused consume must not set the new password")
			require.Equal(t, SetupTokenActive, r.setupTokenState, "the refused consume must not spend the link")
			require.EqualValues(t, 1, r.suspended)
			require.Zero(t, r.reactivated)
		})
	}
}

// TestC12_ChangePassword_vs_SuspendUser: ChangePassword read the account (active,
// or password_reset_required whose clear would write active), the suspension
// committed, then the password transaction ran. It is refused with
// ErrUserAccountStateConflict: the account stays suspended and the old password
// stays the password.
func TestC12_ChangePassword_vs_SuspendUser(t *testing.T) {
	for _, be := range c12Backends {
		for _, from := range []string{AccountActive, AccountPasswordResetRequired} {
			t.Run(be.name+"/"+from, func(t *testing.T) {
				f := be.open(t)
				target := f.user("c12-chpw", "")
				uid := target.ID
				require.NoError(t, f.setupDB.Model(&models.User{}).Where("id = ?", uid).Update("account_state", from).Error)
				coreA, arm, result := c12CoreA(t, f, uid, func() error { return f.coreB.SuspendUser(f.ctx, f.adminID, uid) })

				arm()
				err := coreA.ChangePassword(f.ctx, uid, c12OldPassword, c12NewPassword, "")
				fired, suspendErr := result()
				require.True(t, fired, "the interleaved SuspendUser must have run")
				require.NoError(t, suspendErr, "the interleaved SuspendUser must have committed")

				r := c12Read(t, f, uid, "")
				t.Logf("change err=%v; %+v", err, r)
				require.ErrorIs(t, err, ErrUserAccountStateConflict)
				require.Equal(t, AccountSuspended, r.state, "the committed suspension must stand")
				require.False(t, r.newPassword, "the refused change must not set the new password")
				require.Zero(t, r.sessions)
				require.EqualValues(t, 1, r.suspended)
				require.Zero(t, r.reactivated)
			})
		}
	}
}

// TestC12_ChangePassword_StateMovedButNotBlocked_ReDecides: the state moved
// between the read and the write, but not to a blocked state (an administrator
// required a password reset). The change re-decides on the state it finds:
// password_reset_required is cleared by a password change, so it succeeds and
// the account ends active.
func TestC12_ChangePassword_StateMovedButNotBlocked_ReDecides(t *testing.T) {
	for _, be := range c12Backends {
		t.Run(be.name, func(t *testing.T) {
			f := be.open(t)
			target := f.user("c12-chpw-redecide", "")
			uid := target.ID
			coreA, arm, result := c12CoreA(t, f, uid, func() error { return f.coreB.RequirePasswordReset(f.ctx, f.adminID, uid) })

			arm()
			err := coreA.ChangePassword(f.ctx, uid, c12OldPassword, c12NewPassword, "")
			fired, bErr := result()
			require.True(t, fired)
			require.NoError(t, bErr)
			require.NoError(t, err)

			r := c12Read(t, f, uid, "")
			require.Equal(t, AccountActive, r.state, "a password change clears password_reset_required, also when it was set mid-request")
			require.True(t, r.newPassword)
		})
	}
}

// TestC12_PasswordExpiryGate_vs_SuspendUser: the login's credential check
// returned an active snapshot with an expired password, the suspension
// committed, then the gate ran. The gate writes nothing, owes no
// account.password_reset_required row and denies the login; a later login with
// the same password is refused because the account is suspended.
func TestC12_PasswordExpiryGate_vs_SuspendUser(t *testing.T) {
	for _, be := range c12Backends {
		t.Run(be.name, func(t *testing.T) {
			f := be.open(t)
			target := f.user("c12-gate", "")
			uid := target.ID
			require.NoError(t, f.setupDB.Model(&models.User{}).Where("id = ?", uid).
				Update("password_changed_at", time.Now().UTC().AddDate(0, 0, -10)).Error)
			coreA := NewKeyorixCore(localstore.NewLocalStorage(f.dbA))
			coreA.SetAuthEncryptor(f.enc)
			coreA.passwordPolicy.MaxAgeDays = 1

			snap, err := coreA.storage.GetUser(f.ctx, uid) // what VerifyPasswordCredentials hands the gate
			require.NoError(t, err)
			require.Equal(t, AccountActive, NormalizeAccountState(snap.AccountState))
			require.True(t, coreA.PasswordExpired(snap))
			require.NoError(t, f.coreB.SuspendUser(f.ctx, f.adminID, uid))
			gateErr := coreA.enforcePasswordExpiryGate(f.ctx, snap)

			r := c12Read(t, f, uid, "")
			sess, _, loginErr := coreA.Login(f.ctx, &LoginRequest{Username: target.Username, Password: c12OldPassword})
			t.Logf("gate err=%v; later login err=%v session=%v; %+v", gateErr, loginErr, sess != nil, r)
			require.ErrorIs(t, gateErr, ErrUserAccountStateConflict, "the gate must deny a login whose account was suspended after the credential check")
			require.Equal(t, AccountSuspended, r.state, "the committed suspension must stand")
			require.Equal(t, AccountSuspended, snap.AccountState, "the caller's snapshot is refreshed to the state found")
			require.Zero(t, r.resetRequiredRows, "no account.password_reset_required row for a write that did not happen")
			require.Zero(t, r.resetRequiredOwedRows)
			require.Error(t, loginErr)
			require.Nil(t, sess)
		})
	}
}

// TestC12_PasswordExpiryGate_StateMovedButNotBlocked: an administrator set
// password_reset_required after the snapshot. The gate has nothing to do (it only
// acts on active): no write, no system row, the snapshot carries the new state.
func TestC12_PasswordExpiryGate_StateMovedButNotBlocked(t *testing.T) {
	for _, be := range c12Backends {
		t.Run(be.name, func(t *testing.T) {
			f := be.open(t)
			target := f.user("c12-gate-redecide", "")
			uid := target.ID
			require.NoError(t, f.setupDB.Model(&models.User{}).Where("id = ?", uid).
				Update("password_changed_at", time.Now().UTC().AddDate(0, 0, -10)).Error)
			coreA := NewKeyorixCore(localstore.NewLocalStorage(f.dbA))
			coreA.SetAuthEncryptor(f.enc)
			coreA.passwordPolicy.MaxAgeDays = 1

			snap, err := coreA.storage.GetUser(f.ctx, uid)
			require.NoError(t, err)
			require.NoError(t, f.coreB.RequirePasswordReset(f.ctx, f.adminID, uid))
			before := c12Read(t, f, uid, "")
			require.NoError(t, coreA.enforcePasswordExpiryGate(f.ctx, snap))

			r := c12Read(t, f, uid, "")
			require.Equal(t, AccountPasswordResetRequired, r.state)
			require.Equal(t, AccountPasswordResetRequired, snap.AccountState)
			require.Equal(t, before.resetRequiredRows, r.resetRequiredRows, "the gate wrote nothing, so it audits nothing")
			require.Equal(t, before.resetRequiredOwedRows, r.resetRequiredOwedRows)
		})
	}
}
