package core

// CORE-REFUSAL-TAILS-2 item 2: the SCIM group-sync refusals built from the i18n
// "ErrorNotAuthorized" text match ErrPermissionDenied (errors.Is) next to their own
// sentinel, with the text unchanged. Fixtures: scim_group_error_typing_test.go.

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestSCIMGroupRefusals_MatchErrPermissionDenied(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		setup func(t *testing.T, db *gorm.DB)
		do    func(c *KeyorixCore) error
		kind  error
		other error
		text  string
	}{
		"patch add: member that is not SCIM-managed": {
			setup: func(t *testing.T, db *gorm.DB) {
				require.NoError(t, db.Create(&models.User{ID: 1, Username: "native", IsActive: true, AccountState: AccountActive}).Error)
				require.NoError(t, db.Create(&models.Group{ID: 5, Name: "Engineering", SCIMManaged: true}).Error)
			},
			do:    func(c *KeyorixCore) error { _, err := c.PatchSCIMGroup(ctx, 9, 5, nil, []uint{1}, nil); return err },
			kind:  ErrSCIMMemberNotManaged,
			other: ErrSCIMGroupConfersAdmin,
			text:  "%s: " + ErrSCIMMemberNotManaged.Error() + " (rejected member id(s): [1])",
		},
		"patch add: group that grants admin": {
			setup: func(t *testing.T, db *gorm.DB) {
				seedSCIMAdminGroup(t, db)
				require.NoError(t, db.Create(&models.User{ID: 2, Username: "newbie", IsActive: true, AccountState: AccountActive, ExternalID: "okta|newbie"}).Error)
			},
			do:    func(c *KeyorixCore) error { _, err := c.PatchSCIMGroup(ctx, 9, 5, nil, []uint{2}, nil); return err },
			kind:  ErrSCIMGroupConfersAdmin,
			other: ErrSCIMMemberNotManaged,
			text:  "%s: " + ErrSCIMGroupConfersAdmin.Error(),
		},
	} {
		t.Run(name, func(t *testing.T) {
			c, _, db := newSCIMTypingCore(t)
			tc.setup(t, db)
			err := tc.do(c)
			require.Error(t, err)
			require.ErrorIs(t, err, ErrPermissionDenied)
			require.ErrorIs(t, err, tc.kind)
			require.NotErrorIs(t, err, tc.other)
			require.Equal(t, fmt.Sprintf(tc.text, i18n.T("ErrorNotAuthorized", nil)), err.Error())
		})
	}

	// The creation path refuses the same way.
	t.Run("provision: member that is not SCIM-managed", func(t *testing.T) {
		c, _, db := newSCIMTypingCore(t)
		require.NoError(t, db.Create(&models.User{ID: 1, Username: "native", IsActive: true, AccountState: AccountActive}).Error)
		_, err := c.ProvisionSCIMGroup(ctx, 9, "Engineering", []uint{1})
		require.ErrorIs(t, err, ErrPermissionDenied)
		require.ErrorIs(t, err, ErrSCIMMemberNotManaged)
	})
}

// A failed admin-group lookup is a server error the IdP retries: not a refusal.
func TestSCIMGroupRefusals_LookupFailureIsNotPermissionDenied(t *testing.T) {
	c, fs, db := newSCIMTypingCore(t)
	seedSCIMAdminGroup(t, db)
	require.NoError(t, db.Create(&models.User{ID: 2, Username: "newbie", IsActive: true, AccountState: AccountActive, ExternalID: "okta|newbie"}).Error)
	fs.Arm(&faultstorage.FaultSpec{Method: "GetGroupRoles", NthCall: 1, Kind: faultstorage.KindError, Err: errScimTypingInjected})
	_, err := c.PatchSCIMGroup(context.Background(), 9, 5, nil, []uint{2}, nil)
	require.True(t, fs.Fired())
	require.ErrorIs(t, err, errScimTypingInjected)
	require.NotErrorIs(t, err, ErrPermissionDenied)
	require.NotErrorIs(t, err, ErrSCIMGroupConfersAdmin)
}
