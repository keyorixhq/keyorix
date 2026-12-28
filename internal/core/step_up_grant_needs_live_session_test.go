// step_up_grant_needs_live_session_test.go — ADR-135 D3 carried to the two paths it
// did not name (FABLE-INFOSEC-RACE-1 D-4 (a), finding C5 and gap G-4): a step-up
// grant never outlives the logout or admin force-logout of the session that
// presented the factor.
//
//   - The grant's transaction requires the presenting session live
//     (bindStepUpGrantToSessionOn): a logout or force-logout that commits while the
//     code is being checked leaves no grant. Before, only the TOTP path did so, as a
//     side effect of its session stamp; a recovery code wrote the grant after the
//     logout and a PAT of the user read restricted secrets for the grant's window.
//   - RevokeUserSessions deletes the user's grants in its own transaction.
//
// Bug origin: Introduced-by unknown (the grant insert predates ADR-135 D3);
// Detected-by FABLE-INFOSEC-RACE-1 (TestRace1_C5_StepUp_vs_Logout); Class race.
package core

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	kxstorage "github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/testutil/pgdsn"
)

// stepUpSessionEnd is one way a session ends: alice's own logout, or an admin's
// force-logout of every session of alice.
type stepUpSessionEnd struct {
	name string
	run  func(c *KeyorixCore, adminID uint, sess *models.Session) error
}

var stepUpSessionEnds = []stepUpSessionEnd{
	{"logout", func(c *KeyorixCore, _ uint, sess *models.Session) error {
		return c.Logout(context.Background(), sess.SessionToken)
	}},
	{"admin-force-logout", func(c *KeyorixCore, adminID uint, _ *models.Session) error {
		_, err := c.RevokeUserSessions(context.Background(), adminID, 1)
		return err
	}},
}

// admin adds the user that force-logs alice out (no roles, like alice: the rank
// ceiling lets an equal rank through).
func (w *stepUpLogoutWorld) admin(t *testing.T) uint {
	t.Helper()
	// The rank ceiling resolves group roles and project grants; the MFA world's
	// minimum schema lacks them.
	require.NoError(t, w.db.AutoMigrate(&models.Group{}, &models.UserGroup{}, &models.GroupRole{}, &models.Project{}, &models.Environment{}))
	require.NoError(t, w.db.Create(&models.User{ID: 2, Username: "ops", UsernameFolded: "ops", Email: "ops@b.com",
		EmailFolded: "ops@b.com", AccountState: "active", IsActive: true}).Error)
	return 2
}

// TestStepUp_SessionEndedWhileFactorChecked_NoGrantLeft is the C5 interleaving, made
// permanent: the step-up request of session S has passed the transport's session
// check, and a logout (or admin force-logout) of S on another replica commits while
// the code is checked. The grant must not be written. Red on main for the recovery
// code (the grant is written, the PAT reads); the TOTP rows were already refused by
// the session stamp and stay as the control.
func TestStepUp_SessionEndedWhileFactorChecked_NoGrantLeft(t *testing.T) {
	codes := []struct {
		name string
		code func(w *stepUpLogoutWorld, t *testing.T) string
	}{
		{"recovery-code", func(w *stepUpLogoutWorld, _ *testing.T) string { return w.codes[0] }},
		{"totp", func(w *stepUpLogoutWorld, t *testing.T) string { return w.nextCode(t) }},
	}
	forMFAParityBackends(t, func(t *testing.T, mk mfaCoreFactory) {
		for _, end := range stepUpSessionEnds {
			for _, cd := range codes {
				t.Run(end.name+"/"+cd.name, func(t *testing.T) {
					w := newStepUpLogoutWorld(t, mk)
					adminID := w.admin(t)
					sess := w.login(t)
					pat := w.pat(t)
					code := cd.code(w, t)

					base := w.c.storage
					cB := NewKeyorixCore(base)
					var (
						armed  bool
						once   sync.Once
						endErr error
					)
					// Replica B ends the session right after replica A's step-up read
					// the account: after the transport's and core's session checks,
					// before the code check and the grant's transaction.
					w.c.storage = hooked(base, &storeHooks{
						GetUser: func(next storage.Storage, ctx context.Context, id uint) (*models.User, error) {
							u, err := next.GetUser(ctx, id)
							if armed {
								once.Do(func() { endErr = end.run(cB, adminID, sess) })
							}
							return u, err
						},
					})
					armed = true
					_, stepErr := w.c.VerifyMFAStepUpForSession(context.Background(), 1, &sess.ID, code)
					armed = false
					w.c.storage = base
					require.NoError(t, endErr, "premise: the interleaved session end committed")
					require.False(t, sessionLive(t, w.c, sess.SessionToken), "premise: the session is gone")

					grants := stepUpGrantCount(t, w.db)
					readErr := w.patRead(t, pat)
					t.Logf("%s: step-up err=%v; step-up grants left=%d; PAT read err=%v", end.name, stepErr, grants, readErr)
					require.Error(t, stepErr, "a step-up whose session ended before its grant was written must be denied")
					require.Zero(t, grants, "a step-up grant outlives the %s of the session that presented the factor", end.name)
					require.ErrorIs(t, readErr, ErrPermissionDenied, "the PAT must not read a restricted secret after the %s", end.name)
				})
			}
		}
	})
}

// TestStepUp_RecoveryCodeInLiveSession_GrantsWithoutStamp is the positive control of
// the session re-check: a recovery code in a live session still opens the restricted
// read, and stamps nothing (ADR-135 D2: only a TOTP code or a passkey stamps).
func TestStepUp_RecoveryCodeInLiveSession_GrantsWithoutStamp(t *testing.T) {
	forMFAParityBackends(t, func(t *testing.T, mk mfaCoreFactory) {
		w := newStepUpLogoutWorld(t, mk)
		sess := w.login(t)
		pat := w.pat(t)
		require.ErrorIs(t, w.patRead(t, pat), ErrPermissionDenied, "premise: no grant yet")

		stamped, err := w.c.VerifyMFAStepUpForSession(context.Background(), 1, &sess.ID, w.codes[0])
		require.NoError(t, err)
		assert.False(t, stamped, "a recovery code stamps nothing")
		assert.EqualValues(t, 1, stepUpGrantCount(t, w.db))
		assert.NoError(t, w.patRead(t, pat), "the grant opens the restricted read")
		assert.True(t, sessionLive(t, w.c, sess.SessionToken))
	})
}

// TestStepUp_SessionEndQueuesBehindGrantTransaction_CrossReplicaPostgres covers the
// ordering the hook test above cannot: the session end starts on replica B (its own
// *gorm.DB) AFTER replica A has written the grant and re-checked the session, while
// A's transaction is still open. A holds the session FOR SHARE, so B's session
// DELETE must queue behind A; once A commits, B's grant delete (a fresh READ
// COMMITTED snapshot) sees A's grant and removes it. Without the lock B deletes the
// session and the (to it invisible) grant, commits, and A's grant commits after it.
// Postgres only: SQLite has one writer, so B cannot start inside A's transaction.
func TestStepUp_SessionEndQueuesBehindGrantTransaction_CrossReplicaPostgres(t *testing.T) {
	base := pgTestDSN(t) // skips the whole test, not each leg, so a missing DSN never reads as a pass
	for _, end := range stepUpSessionEnds {
		t.Run(end.name, func(t *testing.T) {
			app := pgdsn.UniqueApplicationName("kx_stepup_end")
			dsn := pgdsn.WithApplicationName(pgIsolatedSchemaDSN(t, base), app)
			var dbA *gorm.DB
			w := newStepUpLogoutWorld(t, func(t *testing.T) (*KeyorixCore, *gorm.DB, time.Time) {
				dbA = pgOpen(t, dsn)
				require.NoError(t, dbA.AutoMigrate(kxstorage.AllModels()...))
				return newMFATestCoreOn(t, dbA)
			})
			cB := NewKeyorixCore(store.NewLocalStorage(pgOpen(t, dsn)))
			probe := pgOpen(t, base)
			adminID := w.admin(t)
			sess := w.login(t)
			pat := w.pat(t)

			grantTable := tableOf(t, dbA, &models.MFAStepUpGrant{})
			sessionTable := tableOf(t, dbA, &models.Session{})
			var (
				mu         sync.Mutex
				grantWrote bool
				once       sync.Once
				wait       func() (bool, error)
			)
			require.NoError(t, dbA.Callback().Create().After("gorm:create").Register("stepup-end:grant", func(tx *gorm.DB) {
				if tx.Statement.Table == grantTable && tx.Error == nil {
					mu.Lock()
					grantWrote = true
					mu.Unlock()
				}
			}))
			// A's first read of the sessions table after its grant insert is the
			// session re-check; B starts once it has run.
			require.NoError(t, dbA.Callback().Query().After("gorm:query").Register("stepup-end:session-recheck", func(tx *gorm.DB) {
				mu.Lock()
				ready := grantWrote
				mu.Unlock()
				if !ready || tx.Statement.Table != sessionTable || tx.Error != nil {
					return
				}
				once.Do(func() {
					wait = startUntilRowLockWait(t, probe, app, func() error { return end.run(cB, adminID, sess) })
				})
			}))

			_, stepErr := w.c.VerifyMFAStepUpForSession(context.Background(), 1, &sess.ID, w.codes[0])
			require.NotNil(t, wait, "premise: B started after A's grant insert and session re-check")
			blocked, endErr := wait()
			grants := stepUpGrantCount(t, w.db)
			readErr := w.patRead(t, pat)
			t.Logf("%s: step-up (A) err=%v; session end (B) err=%v, B queued behind A=%v; grants left=%d; PAT read err=%v",
				end.name, stepErr, endErr, blocked, grants, readErr)

			require.NoError(t, stepErr, "A re-checked a live session, so its step-up succeeds")
			require.NoError(t, endErr)
			require.True(t, blocked, "B's session delete must queue behind A's FOR SHARE on the session row")
			require.False(t, sessionLive(t, w.c, sess.SessionToken))
			require.Zero(t, grants, "a step-up grant outlives the %s that queued behind it", end.name)
			require.ErrorIs(t, readErr, ErrPermissionDenied)
		})
	}
}

// startUntilRowLockWait runs b on its own goroutine and returns once a backend
// tagged app waits on a row lock (a tuple or another transaction's id), b has
// finished, or 10s have passed; wait reports whether b was seen queued and b's error.
func startUntilRowLockWait(t *testing.T, probe *gorm.DB, app string, b func() error) (wait func() (bool, error)) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- b() }()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		select {
		case err := <-done:
			return func() (bool, error) { return false, err }
		default:
		}
		var n int64
		require.NoError(t, probe.Raw("SELECT count(*) FROM pg_stat_activity WHERE application_name = ? AND wait_event_type = 'Lock' AND wait_event IN ('transactionid', 'tuple')", app).Scan(&n).Error)
		if n > 0 {
			return func() (bool, error) { return true, <-done }
		}
	}
	return func() (bool, error) { return false, <-done }
}
