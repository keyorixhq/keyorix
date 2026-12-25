package core

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// The refusal keeps ErrSSOEmailLinkAdminRefused in its Unwrap chain, so a caller
// can tell it from an unknown identity although the text is the same. Separate
// from sso_email_link_admin_refused_test.go so that file still compiles against
// the tree before the fix (its red run is behavioural).
func TestSSOEmailLink_RefusalWrapsSentinel(t *testing.T) {
	ssoRowsBackends(t, func(t *testing.T, w *ssoRowsWorld) {
		w.adminRoles()
		admin := w.localAccount(jitMintEmail, "")
		require.NoError(t, w.db.Create(&models.UserRole{UserID: admin.ID, RoleID: ssoAdminRoleID}).Error)

		_, err := w.login()
		require.ErrorIs(t, err, ErrSSOEmailLinkAdminRefused)
		require.Equal(t, SSOMsgNoAccountMatches, err.Error())
	})
}
