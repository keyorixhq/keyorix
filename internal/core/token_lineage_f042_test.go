package core

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// F-042-1: a PAT minted by a request a PAT authenticated is that PAT's child.
// It never outlives the parent and revoking the parent revokes it (and its own
// children). A session-minted PAT has no parent and is untouched.
func TestCreateOwnPAT_ChildOfCallingPAT_CappedAndRevokedWithParent(t *testing.T) {
	c, st := newBootstrappedCore(t)
	ctx := context.Background()
	const admin = uint(1)

	parentExp := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	parent, err := c.CreateOwnPAT(ctx, admin, "parent", &parentExp, nil, 0, 0, nil)
	require.NoError(t, err)
	sibling, err := c.CreateOwnPAT(ctx, admin, "session-minted", nil, nil, 0, 0, nil)
	require.NoError(t, err)

	asParent := WithCallingPAT(ctx, parent.Token.ID)
	child, err := c.CreateOwnPAT(asParent, admin, "child", nil, nil, 0, 0, nil)
	require.NoError(t, err)
	require.NotNil(t, child.Token.ExpiresAt, "a non-expiring child of an expiring parent is capped")
	assert.True(t, child.Token.ExpiresAt.Equal(parentExp), "child expiry %v, parent %v", child.Token.ExpiresAt, parentExp)

	later := parentExp.Add(24 * time.Hour)
	grandchild, err := c.CreateOwnPAT(WithCallingPAT(ctx, child.Token.ID), admin, "grandchild", &later, nil, 0, 0, nil)
	require.NoError(t, err)
	assert.True(t, grandchild.Token.ExpiresAt.Equal(parentExp), "a later expiry is capped to the chain")

	_, err = c.RevokeOwnPAT(ctx, admin, parent.Token.ID)
	require.NoError(t, err)

	for name, id := range map[string]uint{"child": child.Token.ID, "grandchild": grandchild.Token.ID} {
		got, err := st.GetPersonalAccessTokenByID(ctx, id)
		require.NoError(t, err)
		assert.True(t, got.Revoked, "%s must be revoked with its parent", name)
	}
	got, err := st.GetPersonalAccessTokenByID(ctx, sibling.Token.ID)
	require.NoError(t, err)
	assert.False(t, got.Revoked, "a PAT the parent did not mint stays live")

	// A revoked parent cannot mint (fails closed).
	_, err = c.CreateOwnPAT(asParent, admin, "after-revoke", nil, nil, 0, 0, nil)
	require.ErrorIs(t, err, ErrPATParentNotLive)
}
