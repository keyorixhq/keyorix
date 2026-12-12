package services

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/server/grpc/interceptors"
)

// F-037-1 over gRPC: enforceProjectMFA reads the session's own second factor,
// not the account's enrolment, so an enrolled account's SSO or impersonation
// session is refused on a project that requires MFA (project 1 in the rig).
func TestEnforceProjectMFA_EnrolledAccountWithoutSessionSecondFactor(t *testing.T) {
	r := newMFAAggregateTestRig(t)
	cs := core.NewKeyorixCore(store.NewLocalStorage(r.db))
	admin := uint(9)
	for name, actor := range map[string]*interceptors.UserContext{
		"SSO session":           {UserID: 1, SessionAuth: true, MFAEnabled: true},
		"impersonation session": {UserID: 1, SessionAuth: true, MFAEnabled: true, ImpersonatedBy: &admin},
	} {
		t.Run(name, func(t *testing.T) {
			err := enforceProjectMFA(context.Background(), cs, actor, 1)
			require.Error(t, err)
			assert.Equal(t, codes.PermissionDenied, status.Code(err))
			require.Error(t, enforceProjectMFAForProjects(context.Background(), cs, actor, []uint{1, 2}))
			require.NoError(t, enforceProjectMFA(context.Background(), cs, actor, 2), "a project without the policy is unaffected")
		})
	}
}
