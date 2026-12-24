package core

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// A pending global invitation snapshots its project assignments as JSON, which
// no foreign key protects. Once a project is purged, accepting the invitation
// must not create a membership or role at the vanished project (the id could be
// reused after a restore), and must not fail: the other assignments still apply.
func TestGlobalInvitation_AssignmentToPurgedProjectIsDropped(t *testing.T) {
	t.Parallel()
	c, st := newBootstrappedCore(t)
	ctx := context.Background()
	const email = "global-invitee@example.com"
	const rawToken = setupPrefix + "global-invite-purged-project"

	gone, err := st.CreateProject(ctx, &models.Project{Name: "gone-proj", Description: "d"})
	require.NoError(t, err)
	kept, err := st.CreateProject(ctx, &models.Project{Name: "kept-proj", Description: "d"})
	require.NoError(t, err)

	assignments, err := json.Marshal([]ProjectAssignment{
		{ProjectID: gone.ID, Role: "project_developer"},
		{ProjectID: kept.ID, Role: "project_viewer"},
	})
	require.NoError(t, err)
	future := c.now().Add(24 * time.Hour)
	inv, err := st.CreateProjectInvitation(ctx, &models.ProjectInvitation{
		ProjectID: 0, Email: email, State: InvitationPending, InvitedBy: 1,
		SystemRole: "system_auditor", AssignmentsJSON: string(assignments),
		ValidationModeAtInvite: ValidationModeOpen, ExpiresAt: &future, CreatedAt: c.now(),
	})
	require.NoError(t, err)
	_, err = st.CreateSetupToken(ctx, &models.SetupToken{
		TokenHash: sha256Hex(rawToken), Purpose: SetupPurposeInvitationAccept, SubjectEmail: email,
		InvitationID: &inv.ID, State: SetupTokenActive, ExpiresAt: future, CreatedBy: 1,
	})
	require.NoError(t, err)

	require.NoError(t, st.DeleteProject(ctx, gone.ID))
	past := c.now().Add(24 * time.Hour)
	n, err := st.PurgeDeletedProjectsBefore(ctx, past)
	require.NoError(t, err)
	require.EqualValues(t, 1, n)

	res, err := c.CompleteSetup(ctx, rawToken, strongPw, "ua", "1.2.3.4")
	require.NoError(t, err, "a purged project in the snapshot must not fail the accept")
	require.NotNil(t, res.Session)

	u, err := st.GetUserByEmail(ctx, email)
	require.NoError(t, err)
	_, err = st.GetActiveProjectMembership(ctx, gone.ID, u.ID)
	assert.Error(t, err, "no membership may be created at the purged project")
	roles, err := st.GetUserRoleIDsExact(ctx, u.ID, storage.Scope{ProjectID: gone.ID})
	require.NoError(t, err)
	assert.Empty(t, roles, "no role may be granted at the purged project")

	_, err = st.GetActiveProjectMembership(ctx, kept.ID, u.ID)
	assert.NoError(t, err, "the assignment to the surviving project still applies")
}
