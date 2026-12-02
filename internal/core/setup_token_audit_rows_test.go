package core

// setup_token_audit_rows_test.go — AUDIT-FAILCLOSED-LOGIN-1 item 5 (#4718): setup and
// invitation links.
//
//   - expireSetupToken is a revocation: the token expires when its setup_token.expired
//     row is refused, and the row is owed.
//   - completePasswordSetup is NOT changed: its transaction also revokes every PAT and
//     session (a revocation the audit log must not block), so making it fail closed
//     needs the split decision recorded in its exemption row (NEEDS ADMIN).
//   - completeInvitationAccept creates the account with its user.created row
//     (createUser's audited path), spends the link with its setup_token.consumed row
//     (consumeInspectedToken) and marks the invitation accepted with its
//     invitation.accepted row: each refused row refuses (or undoes) the accept.
//
// Red on main: each wrote its row after the change through c.storage with the
// result discarded, so the outage legs found the change committed without its row.

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// setupLink creates an active setup token for userID with purpose, expiring at exp.
func (w *govWorld) setupLink(raw, purpose string, u *models.User, exp time.Time) {
	w.t.Helper()
	uid := u.ID
	_, err := w.c.Storage().CreateSetupToken(w.ctx, &models.SetupToken{
		TokenHash: sha256Hex(raw), Purpose: purpose, SubjectUserID: &uid, SubjectEmail: u.Email,
		State: SetupTokenActive, ExpiresAt: exp, CreatedBy: w.f.adminID,
	})
	require.NoError(w.t, err)
}

func (w *govWorld) tokenState(raw string) string {
	w.t.Helper()
	tok, err := w.c.Storage().GetSetupTokenByHash(w.ctx, sha256Hex(raw))
	require.NoError(w.t, err)
	return tok.State
}

func TestExpireSetupToken_ExpiresAndRowIsOwedWhenAuditRefuses(t *testing.T) {
	runSessionAuditRows(t, func(t *testing.T, w *govWorld) {
		u := w.f.user("setup-expire", "")
		raw := setupPrefix + "expire-owed"
		w.setupLink(raw, SetupPurposeAccountSetup, u, time.Now().Add(-time.Minute))
		pendingBefore := w.pending("setup_token.expired")
		w.outage.arm("setup_token.expired")
		_, err := w.c.DescribeSetupToken(w.ctx, raw)
		fired := w.outage.fired()
		w.outage.arm("")
		require.Error(t, err, "an overdue link is reported expired")
		require.Positive(t, fired, "the lazy expiry never appended setup_token.expired")
		require.Equal(t, SetupTokenExpired, w.tokenState(raw), "the expiry takes effect although its row was refused")
		require.Zero(t, w.rows("setup_token.expired"))
		require.EqualValues(t, 1, w.pending("setup_token.expired")-pendingBefore, "the refused row must be owed")
		w.verifyChain()
	})
}

func TestCompleteInvitationAccept_AccountRowRefused_NothingCreatedAndLinkLive(t *testing.T) {
	w := newInviteAcceptStepWorld(t, false)
	o := &auditOutage{}
	w.c.storage = failAuditTxStorage(w.st, o)
	o.arm(EventUserCreated)
	_, err := w.c.CompleteSetup(context.Background(), w.rawTok, strongPw, "ua", "1.2.3.4")
	require.Positive(t, o.fired(), "the accept never appended user.created")
	require.ErrorIs(t, err, ErrSetupPostVerdict, "the token was valid and nothing was written: answered like a dead link")
	require.ErrorIs(t, err, ErrMutationAuditUnavailable)
	require.Empty(t, w.accountRows(t), "the account rolls back with its refused user.created row")
	require.Equal(t, SetupTokenActive, w.tokenState(t, w.rawTok), "nothing was spent")
	w.requireAcceptSucceeds(t, w.rawTok)
}

func TestCompleteInvitationAccept_ConsumeRowRefused_UndoneAndLinkLive(t *testing.T) {
	w := newInviteAcceptStepWorld(t, false)
	o := &auditOutage{}
	w.c.storage = failAuditTxStorage(w.st, o)
	o.arm("setup_token.consumed")
	_, err := w.c.CompleteSetup(context.Background(), w.rawTok, strongPw, "ua", "1.2.3.4")
	require.Positive(t, o.fired(), "the accept never appended setup_token.consumed")
	require.ErrorIs(t, err, ErrInvitationAcceptAbandoned)
	w.requireNothingKept(t)
	require.Equal(t, SetupTokenActive, w.tokenState(t, w.rawTok), "the spend rolled back with its refused row: the same link works")
	w.requireAcceptSucceeds(t, w.rawTok)
}

func TestCompleteInvitationAccept_AcceptRowRefused_Undone(t *testing.T) {
	w := newInviteAcceptStepWorld(t, false)
	o := &auditOutage{}
	w.c.storage = failAuditTxStorage(w.st, o)
	o.arm("invitation.accepted")
	_, err := w.c.CompleteSetup(context.Background(), w.rawTok, strongPw, "ua", "1.2.3.4")
	require.Positive(t, o.fired(), "the accept never appended invitation.accepted")
	require.ErrorIs(t, err, ErrInvitationAcceptAbandoned)
	w.requireNothingKept(t)
	var accepted int64
	require.NoError(t, w.st.DB().Model(&models.AuditEvent{}).Where("event_type = ?", "invitation.accepted").Count(&accepted).Error)
	require.Zero(t, accepted)
	// The link was spent before the refused step (a consumed token never becomes live
	// again, #4410): the inviter resends.
	resent := setupPrefix + "invite-accept-resent"
	w.newLink(t, resent)
	w.requireAcceptSucceeds(t, resent)
}
