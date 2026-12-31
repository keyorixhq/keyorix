package core

// setup_consume_landing_test.go — FAULTOPS-CANCEL-1 item 2. The password-setup
// grant transaction (completePasswordSetup's commit 2) reports an error, and
// setupConsumeLanded reads back whether it committed. The returned error, and
// the setup_token.consume_error message built from it, must be true in each of
// the three outcomes:
//
//   - not landed: nothing of the grant committed (link live, old password),
//     PartialMutationError "new password and sign-in" not applied;
//   - landed, client gone: the grant committed (link spent, new password set)
//     and the session was deleted undelivered, ErrSetupAppliedSessionUndelivered;
//     it used to say "new password and sign-in" not applied;
//   - unknown: the read-back failed, ErrSetupOutcomeUnknown; it used to say
//     "not applied" of a grant that had committed.
//
// This file names only what main already has (PartialMutationError, the audit
// row), so it is the red proof; setup_consume_landing_sentinel_test.go pins
// the new sentinels. SQLite always; PostgreSQL with KEYORIX_TEST_PG_DSN
// (runSessionAuditRows).

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

var errInjectedSessionLookup = errors.New("injected: the session read-back failed")

// grantOutcome is what the faulted grant transaction does.
type grantOutcome int

const (
	grantRolledBack                  grantOutcome = iota // fails before committing
	grantCommitsLostAck                                  // commits, then reports an error
	grantCommitsLostAckClientGone                        // commits, the client leaves, then it reports an error
	grantCommitsLostAckReadBackFails                     // commits, reports an error, and the read-back fails
)

// consumeWithFaultedGrant runs CompleteSetup for a fresh password-reset link
// with the grant transaction (the one that inserts the session) faulted as
// outcome says. Every other transaction runs untouched.
func consumeWithFaultedGrant(t *testing.T, w *govWorld, tag string, outcome grantOutcome) (*models.User, string, *SetupConsumeResult, error) {
	t.Helper()
	u, raw := w.setupSplitAccount(tag)
	ctx, cancel := context.WithCancel(w.ctx)
	defer cancel()
	inner := w.c.storage
	grantCommitted, readBackFails := false, false
	w.c.storage = hooked(inner, &storeHooks{
		WithTransaction: func(next storage.Storage, ctx context.Context, fn func(storage.Storage) error) error {
			isGrant := false
			err := next.WithTransaction(ctx, func(tx storage.Storage) error {
				return fn(hooked(tx, &storeHooks{CreateSession: func(next storage.Storage, ctx context.Context, s *models.Session) (*models.Session, error) {
					isGrant = true
					if outcome == grantRolledBack {
						return nil, errInjectedLostAck
					}
					return next.CreateSession(ctx, s)
				}}))
			})
			if !isGrant || err != nil {
				return err
			}
			grantCommitted = true
			switch outcome {
			case grantCommitsLostAckClientGone:
				cancel()
			case grantCommitsLostAckReadBackFails:
				readBackFails = true
			}
			return errInjectedLostAck
		},
		GetSession: func(next storage.Storage, ctx context.Context, token string) (*models.Session, error) {
			if readBackFails {
				return nil, errInjectedSessionLookup
			}
			return next.GetSession(ctx, token)
		},
	})
	res, err := w.c.CompleteSetup(ctx, raw, splitSetupPassword, "ua", "198.51.100.30")
	w.c.storage = inner
	require.Equal(t, outcome != grantRolledBack, grantCommitted, "calibration: the grant transaction must have run as outcome says")
	return u, raw, res, err
}

func (w *govWorld) newPasswordWorks(userID uint) bool {
	w.t.Helper()
	var u models.User
	require.NoError(w.t, w.f.dbA.First(&u, userID).Error)
	return bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(splitSetupPassword)) == nil
}

// consumeErrorRow is the setup_token.consume_error message the handler would
// write for err (LogSetupConsumeError).
func (w *govWorld) consumeErrorRow(err error) string {
	w.t.Helper()
	w.c.LogSetupConsumeError(w.ctx, "198.51.100.30", err)
	var row models.AuditEvent
	require.NoError(w.t, w.f.dbA.Where("event_type = ?", "setup_token.consume_error").Order("id DESC").First(&row).Error)
	assert.NotContains(w.t, row.Description, errInjectedLostAck.Error(), "error text reaches the audit row")
	return row.Description
}

func TestSetupConsumeLanding_NotLanded_SaysNothingWasGranted(t *testing.T) {
	runSessionAuditRows(t, func(t *testing.T, w *govWorld) {
		u, raw, res, err := consumeWithFaultedGrant(t, w, "landing-not", grantRolledBack)

		require.ErrorIs(t, err, ErrSetupPostVerdict)
		assert.Nil(t, res)
		var pme *PartialMutationError
		require.ErrorAs(t, err, &pme)
		assert.Equal(t, "new password and sign-in", pme.NotApplied)
		assert.Contains(t, w.consumeErrorRow(err), "nothing granted, the link still works")

		// And that is the truth.
		assert.Equal(t, SetupTokenActive, w.tokenState(raw))
		assert.True(t, w.oldPasswordWorks(u.ID))
		assert.Zero(t, w.sessionsOf(u.ID))
	})
}

func TestSetupConsumeLanding_LandedClientGone_NeverSaysNotApplied(t *testing.T) {
	runSessionAuditRows(t, func(t *testing.T, w *govWorld) {
		revokedBefore := w.rows(EventUndeliveredSessionRevoked)
		u, raw, res, err := consumeWithFaultedGrant(t, w, "landing-gone", grantCommitsLostAckClientGone)

		// The grant stands, the session does not.
		require.Equal(t, SetupTokenConsumed, w.tokenState(raw))
		require.True(t, w.newPasswordWorks(u.ID))
		assert.Zero(t, w.sessionsOf(u.ID), "the undelivered session is deleted")
		assert.EqualValues(t, 1, w.rows(EventUndeliveredSessionRevoked)-revokedBefore)

		// So the error must not say the new password was not applied.
		require.ErrorIs(t, err, ErrSetupPostVerdict)
		assert.Nil(t, res)
		var pme *PartialMutationError
		assert.False(t, errors.As(err, &pme), "an applied grant is reported as a partial mutation that did not apply the new password: %v", err)
		msg := w.consumeErrorRow(err)
		assert.NotContains(t, msg, "nothing granted")
		assert.Contains(t, msg, "the new password is set")
	})
}

func TestSetupConsumeLanding_Unknown_NeverSaysNotApplied(t *testing.T) {
	runSessionAuditRows(t, func(t *testing.T, w *govWorld) {
		unresolvedBefore := w.rows(EventUndeliveredSessionUnresolved)
		u, raw, res, err := consumeWithFaultedGrant(t, w, "landing-unknown", grantCommitsLostAckReadBackFails)

		// Here the grant did commit, and the read-back could not tell.
		require.Equal(t, SetupTokenConsumed, w.tokenState(raw))
		require.True(t, w.newPasswordWorks(u.ID))
		assert.EqualValues(t, 1, w.rows(EventUndeliveredSessionUnresolved)-unresolvedBefore, "the doubt is audited")

		// So the error claims neither outcome.
		require.ErrorIs(t, err, ErrSetupPostVerdict)
		assert.Nil(t, res)
		var pme *PartialMutationError
		assert.False(t, errors.As(err, &pme), "a grant whose outcome is unknown is reported as not applied: %v", err)
		msg := w.consumeErrorRow(err)
		assert.NotContains(t, msg, "nothing granted")
		assert.Contains(t, msg, "is unknown")
	})
}

// Calibration: with the client still there a committed grant is a success, as
// before.
func TestSetupConsumeLanding_LandedClientPresent_IsDelivered(t *testing.T) {
	runSessionAuditRows(t, func(t *testing.T, w *govWorld) {
		u, raw, res, err := consumeWithFaultedGrant(t, w, "landing-delivered", grantCommitsLostAck)

		require.NoError(t, err)
		require.NotNil(t, res)
		require.NotNil(t, res.Session)
		assert.Equal(t, SetupTokenConsumed, w.tokenState(raw))
		assert.True(t, w.newPasswordWorks(u.ID))
		assert.EqualValues(t, 1, w.sessionsOf(u.ID))
	})
}

// authCacheRecorder is the auth cache as core sees it: the per-hash invalidator
// and the per-user evictor, recorded. The first time the PAT's hash is
// invalidated (commit 1's eviction, between the two commits) it starts a session
// of that user with the old password: the straggler commit 2's sweep ends.
type authCacheRecorder struct {
	w         *govWorld
	pat       string
	straggler string
	mu        sync.Mutex
	hashes    map[string]bool
	users     map[uint]bool
	started   bool
}

func (r *authCacheRecorder) wire(tag string) {
	r.pat, r.straggler = sha256Hex(tag+"-pat"), sha256Hex(tag+"-straggler")
	r.hashes, r.users = map[string]bool{}, map[uint]bool{}
	r.w.c.SetTokenCacheInvalidator(func(h string) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.hashes[h] = true
		if h == r.pat && !r.started {
			r.started = true
			var pat models.PersonalAccessToken
			require.NoError(r.w.t, r.w.f.dbA.Where("token_hash = ?", r.pat).First(&pat).Error)
			exp := time.Now().Add(time.Hour)
			require.NoError(r.w.t, r.w.f.dbA.Create(&models.Session{UserID: pat.UserID, SessionToken: r.straggler, ExpiresAt: &exp}).Error)
		}
	})
	r.w.c.SetUserTokenCacheEvictor(func(id uint) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.users[id] = true
	})
}

// A faulted password-setup grant leaves no stale auth-cache entry in any branch
// where the grant committed or may have (REVIEW-6361-DEEP-1 LOW). A session that
// started between the two commits is ended by commit 2's sweep: the landed
// branches (delivered, client gone) invalidate its hash after the commit
// (afterSetupGrant); the unknown branch cannot know which credentials commit 2's
// re-sweep ended, so it evicts every cache entry of the user. The not-landed
// branch is the control: the straggler session is still live and nothing is
// evicted for it.
func TestSetupConsumeLanding_EvictsTheAuthCache(t *testing.T) {
	cases := []struct {
		name          string
		outcome       grantOutcome
		wantStraggler bool // the straggler session's hash was invalidated
		wantUserSet   bool // the user's whole cache was evicted
	}{
		{"landed, delivered", grantCommitsLostAck, true, false},
		{"landed, client gone", grantCommitsLostAckClientGone, true, false},
		{"unknown", grantCommitsLostAckReadBackFails, false, true},
		{"not landed (control)", grantRolledBack, false, false},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runSessionAuditRows(t, func(t *testing.T, w *govWorld) {
				tag := "landing-evict-" + string(rune('a'+i))
				rec := authCacheRecorder{w: w}
				rec.wire(tag)
				u, _, _, _ := consumeWithFaultedGrant(t, w, tag, tc.outcome)

				rec.mu.Lock()
				defer rec.mu.Unlock()
				require.True(t, rec.started, "calibration: commit 1 never evicted the PAT, so no straggler session was started")
				assert.Equal(t, tc.wantStraggler, rec.hashes[rec.straggler], "the straggler session's hash invalidated")
				assert.Equal(t, tc.wantUserSet, rec.users[u.ID], "the user's whole auth-cache set evicted")
			})
		})
	}
}
