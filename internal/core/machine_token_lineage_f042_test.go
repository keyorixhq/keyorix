package core

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// F-042-1, machine sibling: a token a machine credential issues for a peer is
// capped at that credential's expiry and revoked when it is revoked; an
// expired issuing credential cannot issue.
func TestIssueMachineToken_ChildOfCallerCredential_CappedAndRevokedWithIt(t *testing.T) {
	c, st, caller, peer := machineCallerFixture(t, "lineage")
	ctx := context.Background()

	issuerExp := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	raw := machineTokenPrefix + "caller-lineage"
	issuer, err := st.CreateMachineIdentityCredential(ctx, &models.MachineIdentityCredential{
		MachineIdentityID: caller.ID, Name: "issuer", TokenHash: sha256Hex(raw),
		TokenPrefix: raw[:len(machineTokenPrefix)+6], ExpiresAt: &issuerExp,
	})
	require.NoError(t, err)

	res, err := c.IssueMachineToken(machineCallerCtx(caller.ID, raw), 1, peer.ID, 0, IssueMachineTokenParams{Name: "for-peer"})
	require.NoError(t, err)
	require.NotNil(t, res.Credential.ExpiresAt, "a non-expiring child of an expiring issuer is capped")
	assert.True(t, res.Credential.ExpiresAt.Equal(issuerExp), "child expiry %v, issuer %v", res.Credential.ExpiresAt, issuerExp)

	_, err = c.RevokeMachineToken(ctx, 1, caller.ID, issuer.ID, 1)
	require.NoError(t, err)
	got, err := st.GetMachineIdentityCredentialByID(ctx, res.Credential.ID)
	require.NoError(t, err)
	assert.True(t, got.Revoked, "the issued token must be revoked with its issuer")
}

func TestIssueMachineToken_ExpiredCallerCredentialCannotIssue(t *testing.T) {
	c, st, caller, peer := machineCallerFixture(t, "expired")
	past := time.Now().Add(-time.Minute)
	raw := machineTokenPrefix + "caller-expired"
	_, err := st.CreateMachineIdentityCredential(context.Background(), &models.MachineIdentityCredential{
		MachineIdentityID: caller.ID, Name: "expired", TokenHash: sha256Hex(raw),
		TokenPrefix: raw[:len(machineTokenPrefix)+6], ExpiresAt: &past,
	})
	require.NoError(t, err)

	_, err = c.IssueMachineToken(machineCallerCtx(caller.ID, raw), 1, peer.ID, 0, IssueMachineTokenParams{Name: "for-peer"})
	require.ErrorIs(t, err, ErrMachinePrivilegeCeilingDenied)
}
