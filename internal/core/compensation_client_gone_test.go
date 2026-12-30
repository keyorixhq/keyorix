package core

// compensation_client_gone_test.go — PASSKEY-UNDO-TAILS-1 item 1. The client
// goes away after a write committed and before its compensation ran: the
// request context is cancelled. The compensation (the undelivered session's
// delete, the failed transition's revert, the invitation accept's undo) must
// still run; on the request context it fails at its first statement and leaves
// a live session, a membership that disagrees with its role grant, or an
// account with the invitation's grants behind. File-backed SQLite (a
// bootstrapped core) and Postgres (KEYORIX_TEST_PG_DSN).

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/coretests/kit"
	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// forCompensationBackends runs fn on a bootstrapped core over SQLite
// (newBootstrappedCore) and over a migrated Postgres database (skipped without
// KEYORIX_TEST_PG_DSN). User 1 is the bootstrap admin on both.
func forCompensationBackends(t *testing.T, fn func(t *testing.T, c *KeyorixCore, st *store.LocalStorage)) {
	t.Helper()
	t.Run("sqlite", func(t *testing.T) {
		c, st := newBootstrappedCore(t)
		fn(t, c, st)
	})
	t.Run("postgres", func(t *testing.T) {
		st := store.NewLocalStorage(pgOpen(t, pgMigratedDatabaseDSN(t, pgTestDSN(t))))
		c := NewKeyorixCore(st)
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			c.StopLastUsed(ctx)
		})
		c.SetBootstrapToken(kit.BootstrapToken)
		_, err := c.BootstrapSystem(context.Background(), &BootstrapRequest{
			Username: kit.BootstrapAdminUsername, Email: kit.BootstrapAdminEmail, Password: kit.BootstrapAdminPassword,
			DisplayName: kit.BootstrapAdminDisplayName, Token: kit.BootstrapToken,
		})
		require.NoError(t, err)
		fn(t, c, st)
	})
}

// A session write that commits and then panics, with the client already gone:
// createSession's revokeUndeliveredSession must still delete the row.
func TestCompensation_ClientGoneAfterSessionCommitStillRevokesTheSession(t *testing.T) {
	forCompensationBackends(t, func(t *testing.T, c *KeyorixCore, st *store.LocalStorage) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		committed := false
		c.storage = hooked(st, &storeHooks{
			CreateSession: func(next storage.Storage, ctx context.Context, s *models.Session) (*models.Session, error) {
				got, err := next.CreateSession(ctx, s)
				require.NoError(t, err)
				committed = got != nil
				cancel()
				panic("injected: the session committed, then the client went away")
			},
		})
		var session *models.Session
		require.Panics(t, func() { session, _ = c.mintSessionWith(ctx, 1, "ua", "1.2.3.4", false) })
		c.storage = st

		require.True(t, committed, "the session must have committed before the client went away")
		assert.Nil(t, session)
		var live int64
		require.NoError(t, st.DB().Model(&models.Session{}).Where("user_id = ?", 1).Count(&live).Error)
		assert.Zero(t, live, "the undelivered session of a client that went away is deleted")
		assert.EqualValues(t, 1, auditCount(t, st.DB(), EventUndeliveredSessionRevoked))
		assert.Zero(t, auditCount(t, st.DB(), EventUndeliveredSessionUnresolved))
	})
}

// A revocation whose membership row committed and whose grant removal then
// fails because the client went away: revertFailedActivation must put the row
// back to active, matching the role grant that still exists.
func TestCompensation_ClientGoneAfterMembershipCommitStillReverts(t *testing.T) {
	forCompensationBackends(t, func(t *testing.T, c *KeyorixCore, st *store.LocalStorage) {
		bg := context.Background()
		proj, err := c.CreateProject(bg, "client-gone-revert", "")
		require.NoError(t, err)
		member, err := c.CreateUser(bg, &CreateUserRequest{
			Username: "gone-member", Email: "gone-member@example.com", Password: "MemberPass123!xyz-long-enough",
		})
		require.NoError(t, err)
		dev, err := st.GetRoleByName(bg, "project_developer")
		require.NoError(t, err)
		require.NoError(t, st.AssignRole(bg, member.ID, dev.ID, Scope{ProjectID: proj.ID}))
		activated := c.now().Add(-time.Hour).UTC().Truncate(time.Second)
		m, err := st.CreateProjectMembership(bg, &models.ProjectMembership{
			ProjectID: proj.ID, UserID: member.ID, Role: "project_developer", State: MembershipActive,
			InvitedBy: 1, InvitedAt: activated, UpdatedAt: activated, ActivatedAt: &activated,
		})
		require.NoError(t, err)

		ctx, cancel := context.WithCancel(bg)
		defer cancel()
		fired := false
		c.storage = hooked(st, &storeHooks{
			WithTransaction: func(next storage.Storage, ctx context.Context, fn func(storage.Storage) error) error {
				err := next.WithTransaction(ctx, fn)
				if err != nil || fired {
					return err
				}
				if got, gerr := st.GetProjectMembership(bg, m.ID); gerr == nil && got.State == MembershipRevoked {
					fired = true
					cancel()
				}
				return err
			},
		})
		_, err = c.TransitionMembership(ctx, proj.ID, m.ID, MembershipRevoked, 1, false)
		c.storage = st

		require.True(t, fired, "the revoked row must have committed before the client went away")
		require.Error(t, err)
		require.Contains(t, err.Error(), "failed to remove role grant on revocation")
		roles, err := st.GetUserRoleIDsExact(bg, member.ID, storage.Scope{ProjectID: proj.ID})
		require.NoError(t, err)
		require.Contains(t, roles, dev.ID, "the grant removal failed, so the role grant still exists")
		after, err := st.GetProjectMembership(bg, m.ID)
		require.NoError(t, err)
		assert.Equal(t, MembershipActive, after.State, "the revert puts the row back in line with the live grant")
		assert.EqualValues(t, 1, auditCount(t, st.DB(), "membership.activation_reverted"))
		assert.Zero(t, auditCount(t, st.DB(), "membership.activation_race_revert_failed"))
	})
}

// newClientGoneAcceptWorld is newInviteAcceptStepWorld (a project invitation)
// over c and st.
func newClientGoneAcceptWorld(t *testing.T, c *KeyorixCore, st *store.LocalStorage) *inviteAcceptStepWorld {
	t.Helper()
	w := &inviteAcceptStepWorld{c: c, st: st, email: "invitee@example.com", rawTok: setupPrefix + "invite-client-gone"}
	var err error
	w.proj, err = st.CreateProject(context.Background(), &models.Project{Name: "invite-client-gone", Description: "d"})
	require.NoError(t, err)
	w.inv = inviteAcceptFixture(t, c, st, w.proj.ID, 1, w.email, w.rawTok)
	return w
}

// An invitation accept whose account and project grant committed, with the
// client gone before the accept itself: the accept write fails, and
// abandonInvitationAccept must still revert the grant and remove the account.
func TestCompensation_ClientGoneAfterInvitationGrantStillAbandonsTheAccept(t *testing.T) {
	forCompensationBackends(t, func(t *testing.T, c *KeyorixCore, st *store.LocalStorage) {
		w := newClientGoneAcceptWorld(t, c, st)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		fired := false
		c.storage = hooked(st, &storeHooks{
			WithTransaction: func(next storage.Storage, ctx context.Context, fn func(storage.Storage) error) error {
				created := false
				err := next.WithTransaction(ctx, func(tx storage.Storage) error {
					return fn(hooked(tx, &storeHooks{
						CreateProjectMembership: func(n storage.Storage, ctx context.Context, m *models.ProjectMembership) (*models.ProjectMembership, error) {
							got, err := n.CreateProjectMembership(ctx, m)
							created = created || err == nil
							return got, err
						},
					}))
				})
				if err == nil && created && !fired {
					fired = true
					cancel()
				}
				return err
			},
		})
		res, err := c.CompleteSetup(ctx, w.rawTok, strongPw, "ua", "1.2.3.4")
		c.storage = st

		require.True(t, fired, "the grant must have committed before the client went away")
		require.ErrorIs(t, err, ErrInvitationAcceptAbandoned)
		assert.Nil(t, res)
		w.requireNothingKept(t)
		assert.EqualValues(t, 1, auditCount(t, st.DB(), "invitation.accept_failed"))
		assert.Zero(t, auditCount(t, st.DB(), eventInvitationRaceRevokeFailed))
		assert.Zero(t, auditCount(t, st.DB(), "invitation.accept_orphaned_account_cleanup_failed"))
	})
}

// A concurrent revoke wins the accept's conditional write (raceRevoke) and the
// client is gone right after: the race path's revertInvitationAcceptGrants and
// account removal must still run.
func TestCompensation_ClientGoneOnAcceptRaceStillRevertsTheGrants(t *testing.T) {
	forCompensationBackends(t, func(t *testing.T, c *KeyorixCore, st *store.LocalStorage) {
		w := newClientGoneAcceptWorld(t, c, st)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		fired := false
		c.storage = hooked(w.raceRevoke(t), &storeHooks{
			WithTransaction: func(next storage.Storage, ctx context.Context, fn func(storage.Storage) error) error {
				err := next.WithTransaction(ctx, fn)
				if errors.Is(err, errInvitationAcceptRaceLost) && !fired {
					fired = true
					cancel()
				}
				return err
			},
		})
		res, err := c.CompleteSetup(ctx, w.rawTok, strongPw, "ua", "1.2.3.4")
		c.storage = st

		require.True(t, fired, "the accept's conditional write must have lost the race")
		require.Error(t, err)
		assert.Nil(t, res)
		assert.Contains(t, err.Error(), "this invitation was revoked")
		_, gerr := st.GetUserByEmail(context.Background(), w.email)
		require.Error(t, gerr, "the account created for the lost race is removed")
		rows := w.accountRows(t)
		require.Len(t, rows, 1)
		project, rerr := st.GetUserRoleIDsExact(context.Background(), rows[0].ID, storage.Scope{ProjectID: w.proj.ID})
		require.NoError(t, rerr)
		assert.Empty(t, project, "the grant just made is reverted")
		assert.EqualValues(t, 1, auditCount(t, st.DB(), "invitation.accept_race_reverted"))
		assert.Zero(t, auditCount(t, st.DB(), eventInvitationRaceRevokeFailed))
		assert.Zero(t, auditCount(t, st.DB(), "invitation.accept_orphaned_account_cleanup_failed"))
	})
}
