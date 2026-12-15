package core

// credential_display_resend_fail_closed_test.go — #4963 for the two resend routes
// (GUARD-ENFORCE-TAILS-2 item 4, #5335). ResendInvitationLink and ResendAccountSetupLink
// commit the superseding setup token, then deliverSetupLink writes the
// credential.displayed_out_of_band record. When the audit log refuses that record the
// link is withheld: the caller gets the audit outage, no link is handed out, the new
// token stays committed (active, hash only) and the next resend supersedes it. These are
// the proving tests the faultops oracle (a) by-design rows for POST
// /projects/{id}/invitations/{invitationId}/resend and POST /users/{id}/resend-setup-link
// cite.

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestCredentialDisplay_ResendInvitation_AuditOutageWithholdsLinkAndNextResendSupersedesIt(t *testing.T) {
	c, st, admin, o, minted, now := withheldInviteHarness(t)
	ctx := context.Background()
	proj, err := st.CreateProject(ctx, &models.Project{Name: "display-resend-proj"})
	require.NoError(t, err)
	inv, prov, err := c.InviteToProjectWithLink(ctx, proj.ID, "withheld-resend@example.com", "project_viewer", admin.ID, 0)
	require.NoError(t, err)
	require.NotEmpty(t, prov.LinkForAdmin)
	*now = now.Add(resendMinInterval + time.Second)
	before := len(*minted)

	o.arm(displayEvent)
	res, err := c.ResendInvitationLink(ctx, proj.ID, inv.ID, admin.ID)
	fired := o.fired()
	o.arm("")
	require.Positive(t, fired, "the resend never wrote its display record")
	require.ErrorIs(t, err, ErrMutationAuditUnavailable, "the caller must be told the link was withheld")
	require.Nil(t, res, "no setup link may be handed out without its display record")
	require.Len(t, *minted, before+1, "the superseding token committed")
	withheld := (*minted)[before]
	tok, err := st.GetSetupTokenByID(ctx, withheld)
	require.NoError(t, err)
	assert.Equal(t, SetupTokenActive, tok.State)

	*now = now.Add(resendMinInterval + time.Second)
	res, err = c.ResendInvitationLink(ctx, proj.ID, inv.ID, admin.ID)
	require.NoError(t, err)
	require.NotEmpty(t, res.LinkForAdmin)
	tok, err = st.GetSetupTokenByID(ctx, withheld)
	require.NoError(t, err)
	assert.Equal(t, SetupTokenSuperseded, tok.State, "the withheld link must be dead once a new one is issued")
}

func TestCredentialDisplay_ResendAccountSetupLink_AuditOutageWithholdsLinkAndNextResendSupersedesIt(t *testing.T) {
	c, st, admin, o, minted, now := withheldInviteHarness(t)
	ctx := context.Background()
	user, _, err := c.CreateUserWithSetupLink(ctx, &CreateUserRequest{
		Username: "withheld-resend-user", Email: "withheld-resend-user@example.com", DisplayName: "Withheld Resend",
	}, admin.ID, false)
	require.NoError(t, err)
	*now = now.Add(resendMinInterval + time.Second)
	before := len(*minted)

	o.arm(displayEvent)
	res, err := c.ResendAccountSetupLink(ctx, user.ID, admin.ID)
	fired := o.fired()
	o.arm("")
	require.Positive(t, fired, "the resend never wrote its display record")
	require.ErrorIs(t, err, ErrMutationAuditUnavailable, "the caller must be told the link was withheld")
	require.Nil(t, res, "no setup link may be handed out without its display record")
	require.Len(t, *minted, before+1, "the superseding token committed")
	withheld := (*minted)[before]

	*now = now.Add(resendMinInterval + time.Second)
	res, err = c.ResendAccountSetupLink(ctx, user.ID, admin.ID)
	require.NoError(t, err)
	require.NotEmpty(t, res.LinkForAdmin)
	tok, err := st.GetSetupTokenByID(ctx, withheld)
	require.NoError(t, err)
	assert.Equal(t, SetupTokenSuperseded, tok.State, "the withheld link must be dead once a new one is issued")
}
