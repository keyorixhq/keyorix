package core

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestSCIM_SCIMCreatedThenSSOLinkedStaysManaged: the legitimate integration behind
// INV-CORE-scim-ownership-excludes-sso-namespace. A SCIM-created account carries the
// IdP's bare externalId; an SSO login by verified email resolves to it through the
// real resolveSSOUser without rewriting that id into the sso: scheme, so the account
// stays scimOwned and SCIM can still read and deactivate it (#3418).
func TestSCIM_SCIMCreatedThenSSOLinkedStaysManaged(t *testing.T) {
	t.Parallel()
	c, db := newSCIMGuardCore(t)
	ctx := context.Background()
	require.NoError(t, db.Create(&models.Role{Name: "system_viewer"}).Error)
	created, err := c.ProvisionSCIMUser(ctx, 0, "dana@x.io", "Dana", "dana@x.io", "00u-dana", true)
	require.NoError(t, err)

	linked, err := c.resolveSSOUser(ctx, "okta", "sub-dana", "dana@x.io", true, "")
	require.NoError(t, err)
	require.NotNil(t, linked)
	require.Equal(t, created.ID, linked.ID)
	require.Equal(t, "00u-dana", linked.ExternalID, "an SSO link must not rewrite a SCIM externalId")

	_, err = c.GetSCIMUser(ctx, created.ID)
	require.NoError(t, err)
	no := false
	_, err = c.UpdateSCIMUser(ctx, 9, created.ID, nil, nil, &no)
	require.NoError(t, err)
}
