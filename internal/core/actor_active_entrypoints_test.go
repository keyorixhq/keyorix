package core

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// TestSuspendedActorRefusedAtEntryPoints: the entry points REVIEW-4336-DEEP-1 F1
// found unchecked refuse a suspended human actor with ErrPermissionDenied before
// they read or write anything else (#4159). The mock answers only GetUser, so any
// other storage call (the share or role write among them) fails the test:
// the assertion is on the absence of the effect, not only on the error.
func TestSuspendedActorRefusedAtEntryPoints(t *testing.T) {
	const actor uint = 42
	role := &models.Role{ID: 7, Name: "release-manager"}
	cases := map[string]func(c *KeyorixCore) error{
		"ShareSecret": func(c *KeyorixCore) error {
			_, err := c.ShareSecret(context.Background(), &ShareSecretRequest{SecretID: 1, RecipientID: 2, Permission: "read", SharedBy: actor})
			return err
		},
		"UpdateSharePermission": func(c *KeyorixCore) error {
			_, err := c.UpdateSharePermission(context.Background(), &UpdateShareRequest{ShareID: 1, Permission: "write", UpdatedBy: actor})
			return err
		},
		"SetUserRoles": func(c *KeyorixCore) error {
			return c.SetUserRoles(context.Background(), actor, 2, []uint{7}, Scope{}, false)
		},
		// Refused before the grant-target lookup (ERRMAP-TAILS-NOV-4), so a suspended
		// actor learns nothing about which user ids exist.
		"AssignUserRole": func(c *KeyorixCore) error {
			return c.AssignUserRole(context.Background(), actor, 2, 7, Scope{}, false)
		},
		// #5293: the time-bound siblings of AssignUserRole and AssignRoleToGroup.
		"AssignUserRoleWithExpiry": func(c *KeyorixCore) error {
			return c.AssignUserRoleWithExpiry(context.Background(), actor, 2, 7, Scope{}, time.Now().Add(time.Hour), false)
		},
		"AssignGroupRoleWithExpiry": func(c *KeyorixCore) error {
			return c.AssignGroupRoleWithExpiry(context.Background(), actor, 5, 7, Scope{}, time.Now().Add(time.Hour), false)
		},
		"AssignPermissionToRole": func(c *KeyorixCore) error {
			return c.AssignPermissionToRole(context.Background(), actor, 7, 3, false)
		},
		"AssignRoleToGroup": func(c *KeyorixCore) error {
			return c.AssignRoleToGroup(context.Background(), actor, 5, 7, Scope{}, false)
		},
		"UpdateRole": func(c *KeyorixCore) error {
			_, _, err := c.UpdateRole(context.Background(), actor, role, nil)
			return err
		},
		"DeleteRole": func(c *KeyorixCore) error {
			return c.DeleteRole(context.Background(), actor, 7)
		},
		"AddUserToGroup": func(c *KeyorixCore) error {
			return c.AddUserToGroup(context.Background(), actor, false, 2, 5, 0)
		},
		"CreateUserAudited": func(c *KeyorixCore) error {
			_, err := c.CreateUserAudited(context.Background(), &CreateUserRequest{Username: "u-new", Email: "u-new@example.invalid"}, actor, false)
			return err
		},
		"CreateUserWithAssignments": func(c *KeyorixCore) error {
			_, err := c.CreateUserWithAssignments(context.Background(), &CreateUserRequest{Username: "u-new", Email: "u-new@example.invalid"}, "", nil, actor, false)
			return err
		},
		"InviteGlobalWithLink": func(c *KeyorixCore) error {
			_, _, err := c.InviteGlobalWithLink(context.Background(), "u-new@example.invalid", "", nil, actor, 0)
			return err
		},
		"CreateOIDCBinding": func(c *KeyorixCore) error {
			_, err := c.CreateOIDCBinding(context.Background(), 1, 2, "https://issuer.example.invalid", "sub", actor)
			return err
		},
		"RestoreProject": func(c *KeyorixCore) error {
			return c.RestoreProject(context.Background(), actor, 1)
		},
		"RestoreEnvironment": func(c *KeyorixCore) error {
			return c.RestoreEnvironment(context.Background(), actor, 1, 2)
		},
		"RestoreGroup": func(c *KeyorixCore) error {
			_, err := c.RestoreGroup(context.Background(), actor, 5)
			return err
		},
		"DecideAccessReviewItem": func(c *KeyorixCore) error {
			return c.DecideAccessReviewItem(context.Background(), actor, 1, 2, 3, "revoke", "r")
		},
		"RevokeAccessReviewGrant": func(c *KeyorixCore) error {
			return c.RevokeAccessReviewGrant(context.Background(), actor, 1, AccessReviewDecision{})
		},
		"AttestAccessReviewGrant": func(c *KeyorixCore) error {
			return c.AttestAccessReviewGrant(context.Background(), actor, 1, AccessReviewDecision{})
		},
		"ReviewBreakGlass": func(c *KeyorixCore) error {
			return c.ReviewBreakGlass(context.Background(), actor, 1, 2, "note")
		},
		"RevokeRiskException": func(c *KeyorixCore) error {
			return c.RevokeRiskException(context.Background(), actor, 1)
		},
		"BulkRenameSecrets": func(c *KeyorixCore) error {
			_, err := c.BulkRenameSecrets(context.Background(), 1, nil, false, "u", actor, "", "")
			return err
		},
		"SuspendProjectSecretsWithOptions": func(c *KeyorixCore) error {
			_, err := c.SuspendProjectSecretsWithOptions(context.Background(), 1, actor, "r", SuspendOptions{})
			return err
		},
		"ResumeProjectSecrets": func(c *KeyorixCore) error {
			_, err := c.ResumeProjectSecrets(context.Background(), 1, actor)
			return err
		},
		"RequestProjectAccess": func(c *KeyorixCore) error {
			_, err := c.RequestProjectAccess(context.Background(), 1, actor, "", "r")
			return err
		},
		"GrantSecretACL": func(c *KeyorixCore) error {
			return c.GrantSecretACL(context.Background(), actor, 1, 2, []string{"secrets.read"})
		},
		"BulkRotateSecrets": func(c *KeyorixCore) error {
			_, err := c.BulkRotateSecrets(context.Background(), actor, BulkRotateRequest{ProjectID: 1, SecretIDs: []uint{1}})
			return err
		},
		// The three MFA mutation ops refuse a suspended actor via requireActorActive,
		// re-wrapped to the generic "invalid code or password" refusal
		// (mfaActiveGuardRefusal) which still satisfies errors.Is(err, ErrPermissionDenied).
		// The mock answers only GetUser, so the guard must fire before any MFA
		// storage read.
		"ActivateMFA": func(c *KeyorixCore) error {
			_, err := c.ActivateMFA(context.Background(), actor, "123456", "pw", "")
			return err
		},
		"DisableMFA": func(c *KeyorixCore) error {
			return c.DisableMFA(context.Background(), actor, "", "pw", "")
		},
		"RegenerateMFARecoveryCodes": func(c *KeyorixCore) error {
			_, err := c.RegenerateMFARecoveryCodes(context.Background(), actor, "", "pw")
			return err
		},
	}
	for name, call := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := setupTestCore(t)
			m := c.storage.(*MockStorage)
			m.On("GetUser", mock.Anything, actor).Return(&models.User{ID: actor, IsActive: false, AccountState: AccountSuspended}, nil)
			err := func() (err error) {
				// An unexpected storage call panics in the mock: report it as this
				// entry point acting past the check, not as a crash of the binary.
				defer func() {
					if r := recover(); r != nil {
						err = fmt.Errorf("acted past the account check: %v", r)
					}
				}()
				return call(c)
			}()
			require.ErrorIs(t, err, ErrPermissionDenied)
			m.AssertExpectations(t)
		})
	}
}
