// sso_first_login_client_ip_test.go — #5294: the scim.first_login_completed row a
// SCIM-provisioned account's first IdP login writes names the client address the
// login came from, like the auth.sso_login row of the same login
// (INV-CORE-sso-login-audit-names-session-client).
//
// RED on main: completeIdPFirstLogin took no ip and wrote the row with an empty
// one, so the access-granting pending_first_login -> active transition had no
// client attribution.
package core

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
)

func TestCompleteSSO_SCIMFirstLoginEventNamesTheClientIP(t *testing.T) {
	c := newPreFixOrderingCore(t)
	seedDefaultCatalog(t, c)
	ctx := context.Background()
	h := newSCIMSSOHarness(t, c)

	u, err := c.ProvisionSCIMUser(ctx, 0, "ada", "Ada", "ada@x.io", "ext-ada", true)
	require.NoError(t, err)
	require.Equal(t, AccountPendingFirstLogin, accountStateOf(t, c, u.ID), "premise: SCIM provisions pending_first_login")

	_, _, err = h.login("okta|ada", "ada@x.io")
	require.NoError(t, err)
	require.Equal(t, AccountActive, accountStateOf(t, c, u.ID), "premise: the login completed the first login")

	for _, ev := range []string{EventSCIMFirstLoginCompleted, EventSSOLogin} {
		rows, _, err := c.storage.GetAuditLogs(ctx, &storage.AuditFilter{Action: &ev, Page: 1, PageSize: 10})
		require.NoError(t, err)
		require.Len(t, rows, 1, "%s: one row per login", ev)
		require.Equal(t, "1.2.3.4", rows[0].IPAddress, "%s must name the client the login came from", ev)
	}
}
