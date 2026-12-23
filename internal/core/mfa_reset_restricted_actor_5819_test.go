package core

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
)

// #5819: a pending MFA reset cannot be approved while its requester or its
// approver is in a restricted account state (AccountRestricted:
// pending_first_login, password_reset_required). AccountLoginBlocked is false
// for those states, so the requester and approver re-checks used to pass them,
// the way the impersonation re-check did before #5766. Each state is refused
// both when set before the approval (the pre-transaction requester read, and for
// the approver the check on its locked row) and when it commits inside the
// approval transaction just before the row lock. The request stays pending, the
// target keeps every factor and exactly one DENIED row is written.
func TestMFAReset_RestrictedActor_ApprovalRefused_5819(t *testing.T) {
	for _, state := range []string{AccountPasswordResetRequired, AccountPendingFirstLogin} {
		for _, role := range []struct {
			name string
			who  func(f *mfaResetFixture) uint
			want error
		}{
			{"requester", func(f *mfaResetFixture) uint { return f.a.ID }, ErrMFAResetRequesterChanged},
			{"approver", func(f *mfaResetFixture) uint { return f.b.ID }, ErrMFAResetAdminRequired},
		} {
			t.Run(role.name+" "+state+" before the approval", func(t *testing.T) {
				f := newMFAResetFixture(t)
				req := f.request(t)
				require.NoError(t, f.st.SetAccountState(context.Background(), role.who(f), state, f.now))
				require.True(t, AccountRestricted(f.reload(t, role.who(f)).AccountState))
				f.assertInTxRefusalAudited(t, req, role.want)
			})
			t.Run(role.name+" "+state+" inside the approval", func(t *testing.T) {
				f := newMFAResetFixture(t)
				req := f.request(t)
				id := role.who(f)
				ran := f.changeInsideApproval(t, id, func(tx storage.Storage) error {
					return tx.SetAccountState(context.Background(), id, state, f.now)
				})
				f.assertInTxRefusalAudited(t, req, role.want)
				assert.True(t, *ran, "the change never ran inside the approval transaction")
			})
		}
	}
}

// Calibration: with every actor active the same approval succeeds, so the
// refusals above are the account state's and not the fixture's.
func TestMFAReset_RestrictedActor_ActiveControlApproves_5819(t *testing.T) {
	f := newMFAResetFixture(t)
	req := f.request(t)
	require.False(t, AccountRestricted(f.reload(t, f.a.ID).AccountState))
	require.False(t, AccountRestricted(f.reload(t, f.b.ID).AccountState))
	_, err := f.c.ApproveMFAReset(context.Background(), f.b.ID, false, req.ID, f.code(t, f.b.ID))
	require.NoError(t, err)
}
