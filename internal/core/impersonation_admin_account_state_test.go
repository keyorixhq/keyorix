package core

import (
	"context"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/require"
)

// TestReauthorizeImpersonation_AdminAccountState pins the admin-side account
// state rule of ReauthorizeImpersonation: an impersonating admin who is
// inactive, login-blocked, or in a restricted state (pending_first_login,
// password_reset_required, or an unrecognised value, which AccountRestricted
// treats as restricted) is refused before the ceiling is consulted; an active
// admin who still meets the ceiling is accepted.
func TestReauthorizeImpersonation_AdminAccountState(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		isActive bool
		state    string
		wantErr  string // "" = accepted
	}{
		{"password_reset_required", true, AccountPasswordResetRequired, "must complete account setup"},
		{"pending_first_login", true, AccountPendingFirstLogin, "must complete account setup"},
		{"suspended", true, AccountSuspended, "not active"},
		{"deprovisioned", true, AccountDeprovisioned, "not active"},
		{"inactive", false, AccountActive, "not active"},
		{"unrecognised_state", true, "not-a-state", "not active"},
		{"active", true, AccountActive, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			store := new(MockStorage)
			c := newImpersonationCore(store)
			ctx := context.Background()
			store.On("GetUser", ctx, uint(1)).Return(&models.User{ID: 1, Username: "admin", IsActive: tc.isActive, AccountState: tc.state}, nil)
			// The admin meets the ceiling in every row, so only the account state
			// decides; a refused row never reaches these reads.
			store.On("GetUserRoleIDsAt", ctx, uint(1), Scope{}).Return([]uint{5}, nil).Maybe()
			store.On("GetUserGroupRoleIDsAt", ctx, uint(1), Scope{}).Return([]uint{}, nil).Maybe()
			store.On("RoleSetBypassesPermissionChecks", ctx, []uint{5}).Return(false, nil).Maybe()
			store.On("RoleSetHasPermission", ctx, []uint{5}, "users.impersonate").Return(true, nil).Maybe()
			store.On("GetUserRoleScopes", ctx, uint(2)).Return([]Scope{}, nil).Maybe()
			store.On("ListUserRoleGrants", ctx, uint(2)).Return(nil, nil).Maybe()
			err := c.ReauthorizeImpersonation(ctx, 1, 2)
			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("admin state %q (active=%v): expected refusal containing %q, got %v", tc.state, tc.isActive, tc.wantErr, err)
			}
			// A verdict on the account, not a storage fault: callers answer 401 /
			// PermissionDenied, never 503 / Unavailable.
			require.False(t, IsAuthTransient(err), "an account-state refusal must not be classed as transient")
			require.False(t, IsStorageReadUnavailable(err))
		})
	}
}
