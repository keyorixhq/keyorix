package core

// credential_display_invitation_fail_closed_test.go — #4963 for the two invitation
// routes (KFZ-2026-209). InviteToProjectWithLink and InviteGlobalWithLink commit the
// invitation and its setup token in one transaction, then deliverSetupLink writes the
// credential.displayed_out_of_band record. When the audit log refuses that record the
// link is withheld: the caller gets the audit outage, the invitation and its token
// stay committed (pending / active), nobody holds the token's plaintext, and the next
// link for the address supersedes it. These are the proving tests the faultops
// oracle (a) by-design rows for POST /projects/{id}/invitations and POST /invitations
// cite. The red proof is the withheld half (error returned, no link): it fails at
// 9dc227371^, where deliverSetupLink dropped the record's result and handed the link
// out. The superseding half backs the rows' reasoning and passes there too. Written
// against the sentinel ErrMutationAuditUnavailable and spelled-out strings only, so the
// file compiles at 9dc227371^ together with credential_display_fail_closed_test.go
// (which defines withDisplayOutage and displayEvent).

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// withheldInviteHarness is a bootstrapped core in out-of-band delivery mode with a
// display-record outage in front of its storage and a hook that records every
// setup token minted.
func withheldInviteHarness(t *testing.T) (c *KeyorixCore, st *store.LocalStorage, admin *models.User, o *auditOutage, minted *[]uint, now *time.Time) {
	t.Helper()
	c, st = newBootstrappedCore(t)
	ctx := context.Background()
	admin, err := st.GetUserByUsername(ctx, "admin")
	require.NoError(t, err)
	clock := time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC)
	now = &clock
	c.now = func() time.Time { return *now }
	c.SetCredentialDelivery(nil, testBaseURL) // out of band: the link is shown to the admin
	o = withDisplayOutage(c)
	var ids []uint
	minted = &ids
	c.storage = hooked(c.storage, &storeHooks{
		WrapTx: true,
		CreateSetupToken: func(next storage.Storage, ctx context.Context, tok *models.SetupToken) (*models.SetupToken, error) {
			out, err := next.CreateSetupToken(ctx, tok)
			if err == nil {
				*minted = append(*minted, out.ID)
			}
			return out, err
		},
	})
	return c, st, admin, o, minted, now
}

// requireWithheldInvite asserts the withheld outcome of one invite call: the audit
// outage is returned, no link is handed out, and the invitation (pending) and its
// setup token (active, hash only) both committed.
func requireWithheldInvite(t *testing.T, st *store.LocalStorage, fired int, inv *models.ProjectInvitation, prov *ProvisionSetupResult, err error, minted []uint) uint {
	t.Helper()
	ctx := context.Background()
	require.Positive(t, fired, "the invite never wrote its display record")
	require.ErrorIs(t, err, ErrMutationAuditUnavailable, "the caller must be told the link was withheld")
	require.Nil(t, prov, "no setup link may be handed out without its display record")
	require.NotNil(t, inv, "the invitation committed and is returned with the error")
	stored, gerr := st.GetProjectInvitation(ctx, inv.ID)
	require.NoError(t, gerr)
	assert.Equal(t, InvitationPending, stored.State)
	require.Len(t, minted, 1, "exactly one setup token committed")
	tok, terr := st.GetSetupTokenByID(ctx, minted[0])
	require.NoError(t, terr)
	assert.Equal(t, SetupTokenActive, tok.State, "the withheld token committed")
	assert.NotEmpty(t, tok.TokenHash, "only the token's hash is stored; its plaintext was never returned")
	return minted[0]
}

func TestCredentialDisplay_ProjectInvitation_AuditOutageWithholdsLinkAndResendSupersedesIt(t *testing.T) {
	c, st, admin, o, minted, now := withheldInviteHarness(t)
	ctx := context.Background()
	proj, err := st.CreateProject(ctx, &models.Project{Name: "display-withheld-proj"})
	require.NoError(t, err)

	o.arm(displayEvent)
	inv, prov, err := c.InviteToProjectWithLink(ctx, proj.ID, "withheld-invitee@example.com", "project_viewer", admin.ID, 0)
	fired := o.fired()
	o.arm("")
	withheld := requireWithheldInvite(t, st, fired, inv, prov, err, *minted)

	// The resend (after the throttle's minimum interval) supersedes the withheld
	// token, so the link nobody saw can never be consumed.
	*now = now.Add(resendMinInterval + time.Second)
	res, err := c.ResendInvitationLink(ctx, proj.ID, inv.ID, admin.ID)
	require.NoError(t, err)
	require.NotEmpty(t, res.LinkForAdmin)
	tok, err := st.GetSetupTokenByID(ctx, withheld)
	require.NoError(t, err)
	assert.Equal(t, SetupTokenSuperseded, tok.State, "the withheld link must be dead once a new one is issued")
}

func TestCredentialDisplay_GlobalInvitation_AuditOutageWithholdsLinkAndReinviteSupersedesIt(t *testing.T) {
	c, st, admin, o, minted, now := withheldInviteHarness(t)
	ctx := context.Background()

	o.arm(displayEvent)
	inv, prov, err := c.InviteGlobalWithLink(ctx, "withheld-global@example.com", "", nil, admin.ID, 0)
	fired := o.fired()
	o.arm("")
	withheld := requireWithheldInvite(t, st, fired, inv, prov, err, *minted)

	// A global invitation has no resend route (ResendInvitationLink is project-scoped);
	// a new global invite to the address supersedes every active invitation_accept
	// token for it (InviteGlobalWithLink: no SupersedeProjectID), the withheld one
	// included.
	*now = now.Add(resendMinInterval + time.Second)
	_, res, err := c.InviteGlobalWithLink(ctx, "withheld-global@example.com", "", nil, admin.ID, 0)
	require.NoError(t, err)
	require.NotEmpty(t, res.LinkForAdmin)
	tok, err := st.GetSetupTokenByID(ctx, withheld)
	require.NoError(t, err)
	assert.Equal(t, SetupTokenSuperseded, tok.State, "the withheld link must be dead once a new one is issued")
}
