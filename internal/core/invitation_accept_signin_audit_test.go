package core

// invitation_accept_signin_audit_test.go — AUDIT-INVENTORY-REPRO-1 item 2.
//
// completeInvitationAccept signs the new account in after the accept committed. The
// session was minted by mintLoginSession, which writes no audit row, and the only row
// naming the sign-in was the transport's auth.login, written best effort after
// delivery: with that row refused the invitee held a live session no audit row
// recorded. The session now commits with its invitation.accept_signed_in row: a
// refused row leaves no session and the accept answers "log in with your new
// password" (ErrInvitationAcceptedSignInFailed), with the account, its grant and the
// accepted invitation kept.
//
// Red on main: the sign-in appended no row inside core, so the outage leg never fired
// and the success leg found no invitation.accept_signed_in row.

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// signInRowEvent is EventInvitationAcceptSignedIn, spelled out so the red run at
// the base compiles and fails on behaviour.
const signInRowEvent = "invitation.accept_signed_in"

func (w *inviteAcceptStepWorld) sessionsOf(t *testing.T, userID uint) int64 {
	t.Helper()
	var n int64
	require.NoError(t, w.st.DB().Model(&models.Session{}).Where("user_id = ?", userID).Count(&n).Error)
	return n
}

func TestCompleteInvitationAccept_SignInRowRefused_NoSessionAcceptKept(t *testing.T) {
	ctx := context.Background()
	w := newInviteAcceptStepWorld(t, false)
	o := &auditOutage{}
	w.c.storage = failAuditTxStorage(w.st, o)
	o.arm(signInRowEvent)
	res, err := w.c.CompleteSetup(ctx, w.rawTok, strongPw, "ua", "1.2.3.4")
	fired := o.fired()
	o.arm("")
	w.c.storage = w.st

	require.Positive(t, fired, "the automatic sign-in never appended invitation.accept_signed_in")
	require.Nil(t, res, "no session is handed out without its row")
	require.ErrorIs(t, err, ErrInvitationAcceptedSignInFailed, "the accept committed: the invitee is told to log in")
	require.ErrorIs(t, err, ErrMutationAuditUnavailable)
	u, uerr := w.st.GetUserByEmail(ctx, w.email)
	require.NoError(t, uerr, "the account created by the accept stays")
	require.Zero(t, w.sessionsOf(t, u.ID), "the session rolled back with its refused row")
	require.Empty(t, w.auditRows(t, signInRowEvent))
	inv, ierr := w.st.GetProjectInvitation(ctx, w.inv.ID)
	require.NoError(t, ierr)
	require.Equal(t, InvitationAccepted, inv.State, "the accept itself stands")
	require.Len(t, w.auditRows(t, "invitation.accepted"), 1)
}

func TestCompleteInvitationAccept_SignInRowCommitsWithSession(t *testing.T) {
	ctx := context.Background()
	w := newInviteAcceptStepWorld(t, false)
	res, err := w.c.CompleteSetup(ctx, w.rawTok, strongPw, "ua", "1.2.3.4")
	require.NoError(t, err)
	require.NotNil(t, res.Session)
	rows := w.auditRows(t, signInRowEvent)
	require.Len(t, rows, 1, "the sign-in is recorded in core, not only by the transport's best-effort auth.login")
	require.NotNil(t, rows[0].UserID)
	require.Equal(t, res.User.ID, *rows[0].UserID)
	require.NotNil(t, rows[0].ProjectID)
	require.Equal(t, w.proj.ID, *rows[0].ProjectID)
	require.Equal(t, "1.2.3.4", rows[0].IPAddress)
	require.EqualValues(t, 1, w.sessionsOf(t, res.User.ID))
}
