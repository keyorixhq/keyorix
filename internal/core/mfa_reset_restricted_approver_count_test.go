package core

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
)

// AUTHZ-TAILS-1 item 1: the approval refuses a restricted approver (#5819), so
// the up-front approver count must not count one either. Target T, requester A
// and one other admin R who is restricted but has a second factor: the request
// used to be accepted (count 1) and could then never be approved. It must be
// refused up front with the same "no second admin" answer as count 0, and
// nothing is created.
func TestMFAReset_RestrictedOnlyOtherAdmin_RequestRefusedNoSecondAdmin(t *testing.T) {
	for _, state := range []string{AccountPasswordResetRequired, AccountPendingFirstLogin} {
		t.Run(state, func(t *testing.T) {
			f := newMFAResetFixture(t)
			ctx := context.Background()
			roleIDs, err := f.st.GetUserRoleIDsAt(ctx, f.a.ID, storage.Scope{})
			require.NoError(t, err)
			require.NoError(t, f.st.RemoveRole(ctx, f.cAdmin.ID, roleIDs[0], storage.Scope{}))
			require.NoError(t, f.st.SetAccountState(ctx, f.b.ID, state, f.now))
			r := f.reload(t, f.b.ID)
			require.True(t, AccountRestricted(r.AccountState))
			require.True(t, userHasSecondFactor(r), "the only other admin keeps a second factor")

			_, err = f.c.RequestMFAReset(ctx, f.a.ID, false, MFAResetRequestInput{User: "target", Reason: "lost phone", VerifiedBy: "in_person", Code: f.code(t, f.a.ID)})
			require.ErrorIs(t, err, ErrMFAResetNoSecondAdmin)
			pending, err := f.st.ListMFAResetRequests(ctx, true)
			require.NoError(t, err)
			require.Empty(t, pending)
		})
	}
}

// A restricted requester is refused at request time: the approval would refuse
// them as requester (refuseMFAResetRequesterChanged), so the request could only
// sit pending until it expired.
func TestMFAReset_RestrictedRequester_RequestRefused(t *testing.T) {
	for _, state := range []string{AccountPasswordResetRequired, AccountPendingFirstLogin} {
		t.Run(state, func(t *testing.T) {
			f := newMFAResetFixture(t)
			ctx := context.Background()
			require.NoError(t, f.st.SetAccountState(ctx, f.a.ID, state, f.now))

			_, err := f.c.RequestMFAReset(ctx, f.a.ID, false, MFAResetRequestInput{User: "target", Reason: "lost phone", VerifiedBy: "in_person", Code: f.code(t, f.a.ID)})
			require.ErrorIs(t, err, ErrMFAResetAdminRequired)
			pending, err := f.st.ListMFAResetRequests(ctx, true)
			require.NoError(t, err)
			require.Empty(t, pending)
		})
	}
}

// Calibration: with the same setup but R active, the request is accepted, so
// the refusals above come from the account state and not the fixture.
func TestMFAReset_ActiveOnlyOtherAdmin_RequestAccepted(t *testing.T) {
	f := newMFAResetFixture(t)
	ctx := context.Background()
	roleIDs, err := f.st.GetUserRoleIDsAt(ctx, f.a.ID, storage.Scope{})
	require.NoError(t, err)
	require.NoError(t, f.st.RemoveRole(ctx, f.cAdmin.ID, roleIDs[0], storage.Scope{}))

	_, err = f.c.RequestMFAReset(ctx, f.a.ID, false, MFAResetRequestInput{User: "target", Reason: "lost phone", VerifiedBy: "in_person", Code: f.code(t, f.a.ID)})
	require.NoError(t, err)
}
