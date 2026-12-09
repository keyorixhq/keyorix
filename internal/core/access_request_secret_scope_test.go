package core

import (
	"context"
	"testing"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRolePathRefusesSecretScopedAccessRequest pins #5307: the project/role
// decision path (ApproveAccessRequestWithExpiry, RejectAccessRequest — and the
// bulk approve/reject, which delegate to them) must not decide a secret-scoped
// request. That path is gated by roles.assign at the route; a secret-scoped
// request needs admin authority at its project (ApproveSecretAccessRequest /
// RejectSecretAccessRequest). The approver here holds project_viewer at the
// project, enough for the role path's grant ceiling, and no admin role.
//
// Asserts the effect, not only the return: the request stays pending with no
// approval recorded.
func TestRolePathRefusesSecretScopedAccessRequest(t *testing.T) {
	t.Parallel()
	cases := map[string]func(c *KeyorixCore, projectID, requestID, approverID uint) error{
		"approve": func(c *KeyorixCore, projectID, requestID, approverID uint) error {
			_, err := c.ApproveAccessRequestWithExpiry(context.Background(), projectID, requestID, approverID, 0, "project_viewer", 0)
			return err
		},
		"reject": func(c *KeyorixCore, projectID, requestID, approverID uint) error {
			_, err := c.RejectAccessRequest(context.Background(), projectID, requestID, approverID, 0, "no")
			return err
		},
	}
	for name, decide := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c, st := newBootstrappedCore(t)
			ctx := context.Background()
			secretID, requesterID, _, projectID := seedClassificationGateFixture(t, st, ClassificationRestricted)
			req, err := c.RequestSecretAccess(ctx, secretID, requesterID, "")
			require.NoError(t, err)
			require.NotNil(t, req.SecretID)

			approver, err := st.CreateUser(ctx, foldedTestUser(t, "role-path-approver", "role-path-approver@example.com"))
			require.NoError(t, err)
			viewer, err := st.GetRoleByName(ctx, "project_viewer")
			require.NoError(t, err)
			require.NoError(t, st.AssignRole(ctx, approver.ID, viewer.ID, storage.Scope{ProjectID: projectID}))
			require.ErrorIs(t, c.requireAdminAuthorityAt(ctx, approver.ID, projectID), errAdminAuthorityRequired,
				"premise: the approver has no admin authority at the request's project")

			err = decide(c, projectID, req.ID, approver.ID)
			require.Error(t, err, "the role path must not decide a secret-scoped request")
			assert.ErrorIs(t, err, ErrPermissionDenied)
			assert.Contains(t, err.Error(), "secret access-request path")

			got, err := st.GetAccessRequest(ctx, req.ID)
			require.NoError(t, err)
			assert.Equal(t, AccessRequestPending, got.State, "the request was not decided")
			approvals, err := st.ListAccessRequestApprovals(ctx, req.ID)
			require.NoError(t, err)
			assert.Empty(t, approvals, "no sign-off was recorded")
		})
	}
}
