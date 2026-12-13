package core

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/core/storage/storagetest"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// REVIEW-5444 MEDIUM-1: the parent of a PAT mint is read before the mint
// transaction. A RevokeOwnPAT that commits after that read and before the
// child insert sweeps the parent's children without seeing the new one. The
// mint must re-check the parent inside its own transaction and refuse.
// The hook revokes the parent right after the pre-transaction read returns
// it live, which is the interleaving a stolen PAT racing its owner hits.
func TestCreateOwnPAT_ParentRevokedMidMint(t *testing.T) {
	c, st := newBootstrappedCore(t)
	ctx := context.Background()
	const admin = uint(1)

	parent, err := c.CreateOwnPAT(ctx, admin, "parent", nil, nil, 0, 0, nil)
	require.NoError(t, err)
	pid := parent.Token.ID

	fired := false
	racing := NewKeyorixCore(storagetest.Hooked(st, &storagetest.StoreHooks{
		GetPersonalAccessTokenByID: func(next storage.Storage, ctx context.Context, id uint) (*models.PersonalAccessToken, error) {
			row, err := next.GetPersonalAccessTokenByID(ctx, id)
			if err == nil && id == pid && !fired {
				fired = true
				_, rerr := c.RevokeOwnPAT(ctx, admin, pid)
				require.NoError(t, rerr)
			}
			return row, err
		},
	}))

	_, err = racing.CreateOwnPAT(WithCallingPAT(ctx, pid), admin, "child", nil, nil, 0, 0, nil)
	require.True(t, fired, "the hook must have revoked the parent mid-mint")
	require.ErrorIs(t, err, ErrPATParentNotLive)

	all, err := st.ListPersonalAccessTokensByUser(ctx, admin)
	require.NoError(t, err)
	for _, p := range all {
		if p.ParentPATID != nil && *p.ParentPATID == pid {
			assert.True(t, p.Revoked, "PAT %d is a live child of revoked parent %d", p.ID, pid)
		}
	}
}

// REVIEW-5444 MEDIUM-1, machine twin: the issuing credential is revoked after
// requireMachineCallerMayIssue read it live and before the peer token commits.
func TestIssueMachineToken_IssuerRevokedMidMint(t *testing.T) {
	c, st, caller, peer := machineCallerFixture(t, "midmint")
	ctx := context.Background()
	raw := machineTokenPrefix + "caller-midmint"
	issuer, err := st.CreateMachineIdentityCredential(ctx, &models.MachineIdentityCredential{
		MachineIdentityID: caller.ID, Name: "issuer", TokenHash: sha256Hex(raw),
		TokenPrefix: raw[:len(machineTokenPrefix)+6],
	})
	require.NoError(t, err)

	fired := false
	racing := NewKeyorixCore(storagetest.Hooked(st, &storagetest.StoreHooks{
		GetMachineIdentityCredentialByHash: func(next storage.Storage, ctx context.Context, hash string) (*models.MachineIdentityCredential, error) {
			row, err := next.GetMachineIdentityCredentialByHash(ctx, hash)
			if err == nil && row.ID == issuer.ID && !fired {
				fired = true
				_, rerr := c.RevokeMachineToken(context.Background(), 1, caller.ID, issuer.ID, 1)
				require.NoError(t, rerr)
			}
			return row, err
		},
	}))

	_, err = racing.IssueMachineToken(machineCallerCtx(caller.ID, raw), 1, peer.ID, 0, IssueMachineTokenParams{Name: "for-peer"})
	require.True(t, fired, "the hook must have revoked the issuer mid-mint")
	require.ErrorIs(t, err, ErrMachinePrivilegeCeilingDenied)

	creds, err := st.ListMachineIdentityCredentials(ctx, peer.ID)
	require.NoError(t, err)
	for _, cr := range creds {
		if cr.IssuedByCredentialID != nil && *cr.IssuedByCredentialID == issuer.ID {
			assert.True(t, cr.Revoked, "credential %d is a live token of revoked issuer %d", cr.ID, issuer.ID)
		}
	}
}

// REVIEW-5444 MEDIUM-2: revoking the issuing machine IDENTITY revokes the
// tokens its credentials issued for peers (and their own issued tokens), as
// revoking the credential does. Suspension is reversible and does not cascade.
func TestTransitionMachineIdentity_RevokeCascadesIssuedPeerTokens(t *testing.T) {
	c, st, caller, peer := machineCallerFixture(t, "identity-revoke")
	ctx := context.Background()
	raw := machineTokenPrefix + "caller-identity-revoke"
	exp := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	_, err := st.CreateMachineIdentityCredential(ctx, &models.MachineIdentityCredential{
		MachineIdentityID: caller.ID, Name: "issuer", TokenHash: sha256Hex(raw),
		TokenPrefix: raw[:len(machineTokenPrefix)+6], ExpiresAt: &exp,
	})
	require.NoError(t, err)

	res, err := c.IssueMachineToken(machineCallerCtx(caller.ID, raw), 1, peer.ID, 0, IssueMachineTokenParams{Name: "for-peer"})
	require.NoError(t, err)
	peerTokenID := res.Credential.ID

	_, err = c.TransitionMachineIdentity(ctx, 1, caller.ID, MachineSuspended, 1)
	require.NoError(t, err)
	got, err := st.GetMachineIdentityCredentialByID(ctx, peerTokenID)
	require.NoError(t, err)
	assert.False(t, got.Revoked, "suspending the issuer is reversible and leaves its issued tokens live")

	_, err = c.TransitionMachineIdentity(ctx, 1, caller.ID, MachineRevoked, 1)
	require.NoError(t, err)
	got, err = st.GetMachineIdentityCredentialByID(ctx, peerTokenID)
	require.NoError(t, err)
	assert.True(t, got.Revoked, "revoking the issuing identity must revoke the peer token its credential issued")
}
