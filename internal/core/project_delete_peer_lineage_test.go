package core

// project_delete_peer_lineage_test.go — AUTHN-LINEAGE-TAILS-2 item 1.
//
// A project soft-delete suspends the machine identities whose only live roles were
// in that project (#3433). Suspending an identity through TransitionMachineIdentity
// also revokes the peer tokens its credentials issued (AUTHN-LINEAGE-TAILS-1); the
// cascade's suspension must do the same, or a token the suspended issuer handed a
// peer keeps authenticating with the peer's roles. Two reachable shapes:
//
//	crossProject  issuer home A with roles.assign at A and B mints a token for a
//	              peer of B (POST /projects/B/machine-identities/{peer}/tokens);
//	              its B role is later removed; A is deleted. The issuer is
//	              suspended (its only live role was in A), the peer is untouched.
//	peerElsewhere issuer and peer both home A; the issuer mints the peer token in
//	              A, then the peer is granted a role in a live project C; A is
//	              deleted. The peer keeps an active identity (live role in C).
//
// The privilege ceiling (the issuer must hold every permission the peer holds)
// is why both shapes move a grant after the mint: at mint time the issuer holds
// roles.assign wherever it mints, and a role elsewhere keeps an identity active.
//
// In both, the peer token must stop authenticating, be evicted from the auth cache
// and carry a token_revoked audit row naming the project soft-delete. The peer's
// own admin-issued token and its identity are untouched. Restoring A re-activates
// the issuer but never revives the peer token.

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestDeleteProject_RevokesPeerTokensIssuedBySuspendedIdentities(t *testing.T) {
	for _, backend := range c4Backends(t) {
		t.Run(backend, func(t *testing.T) {
			for _, shape := range []string{"crossProject", "peerElsewhere"} {
				t.Run(shape, func(t *testing.T) { plDeleteRestore(t, newC4World(t, backend), shape) })
			}
		})
	}
}

func plDeleteRestore(t *testing.T, w *c4World, shape string) {
	c, db, ctx := w.core, w.db, context.Background()
	// The acting admin of psRestoringAdmin; the issuer's role is the same
	// ordinary roles.assign role (the permission name is unique).
	admin := w.user()
	assign := w.role(false, w.permission(permRolesAssign))
	require.NoError(t, db.Create(&models.UserRole{UserID: admin.ID, RoleID: assign.ID}).Error)
	doomed, other := w.project(), w.project()

	issuer := psMint(t, w, doomed.ID, "pl-issuer")
	require.NoError(t, c.storage.AssignMachineRole(ctx, issuer.m.ID, assign.ID, storage.Scope{ProjectID: doomed.ID}))
	issueIn := doomed.ID
	var peer psMachine
	switch shape {
	case "crossProject":
		peer = psMint(t, w, other.ID, "pl-peer")
		require.NoError(t, c.storage.AssignMachineRole(ctx, issuer.m.ID, assign.ID, storage.Scope{ProjectID: other.ID}))
		issueIn = other.ID
	case "peerElsewhere":
		peer = psMint(t, w, doomed.ID, "pl-peer")
	}

	res, err := c.IssueMachineToken(machineCallerCtx(issuer.m.ID, issuer.raw), issueIn, peer.m.ID, 0, IssueMachineTokenParams{Name: "from-issuer"})
	require.NoError(t, err, "the issuer holds roles.assign in project %d and may mint for the peer there", issueIn)
	adminTok, err := c.IssueMachineToken(ctx, peer.m.ProjectID, peer.m.ID, admin.ID, IssueMachineTokenParams{Name: "from-admin"})
	require.NoError(t, err)
	_, _, _, _, err = c.ValidateMachineToken(ctx, res.PlainToken)
	require.NoError(t, err, "the peer token authenticates before the delete")

	switch shape {
	case "crossProject": // the issuer loses its grant in B after minting
		require.NoError(t, c.storage.RemoveMachineRole(ctx, issuer.m.ID, assign.ID, storage.Scope{ProjectID: other.ID}))
	case "peerElsewhere": // the peer is granted a role in C after the token was minted
		require.NoError(t, c.storage.AssignMachineRole(ctx, peer.m.ID, assign.ID, storage.Scope{ProjectID: other.ID}))
	}

	var cleared []string
	c.SetTokenCacheClearer(func(h string) { cleared = append(cleared, h) })
	require.NoError(t, c.DeleteProject(ctx, admin.ID, doomed.ID, true))

	assert.Equal(t, MachineSuspended, psState(t, db, issuer.m.ID), "the issuer held live roles only in the deleted project")
	assert.Equal(t, MachineActive, psState(t, db, peer.m.ID), "the peer holds a live role elsewhere and stays active")
	_, _, _, _, err = c.ValidateMachineToken(ctx, res.PlainToken)
	require.ErrorIs(t, err, ErrMachineTokenRevoked, "a token the cascade-suspended issuer minted for a peer must stop authenticating")
	assert.Contains(t, cleared, res.Credential.TokenHash, "the peer token must be evicted from the auth cache")
	_, _, _, _, err = c.ValidateMachineToken(ctx, adminTok.PlainToken)
	require.NoError(t, err, "the peer's admin-issued token is not in the issuer's lineage")
	assert.Equal(t, 1, plRevokedRows(t, w, res.Credential.ID, fmt.Sprintf("project soft-delete (project %d)", doomed.ID)),
		"one token_revoked audit row names the peer token and the project soft-delete")

	require.NoError(t, c.RestoreProject(ctx, admin.ID, doomed.ID))
	assert.Equal(t, MachineActive, psState(t, db, issuer.m.ID), "restore re-activates the issuer the delete suspended")
	_, _, _, _, err = c.ValidateMachineToken(ctx, issuer.raw)
	require.NoError(t, err, "the issuer's own token works again after the restore")
	_, _, _, _, err = c.ValidateMachineToken(ctx, res.PlainToken)
	require.ErrorIs(t, err, ErrMachineTokenRevoked, "restoring the project does not revive the peer token")
}

// A failure of the lineage sweep rolls the whole delete back, as a failure of the
// suspension step does (TestDeleteProject_MachineSuspendStepIsAtomicWithTheCascade):
// the project stays live, the issuer active, the peer token authenticating, and no
// token_revoked row claims a revocation that did not happen.
func TestDeleteProject_PeerTokenSweepIsAtomicWithTheCascade(t *testing.T) {
	for _, backend := range c4Backends(t) {
		t.Run(backend, func(t *testing.T) {
			w := newC4World(t, backend)
			db, ctx := w.db, context.Background()
			admin := w.user()
			assign := w.role(false, w.permission(permRolesAssign))
			require.NoError(t, db.Create(&models.UserRole{UserID: admin.ID, RoleID: assign.ID}).Error)
			faulty := faultstorage.NewFaultyStorage(w.core.storage, nil)
			c := NewKeyorixCore(faulty)

			p := w.project()
			issuer := psMint(t, w, p.ID, "pl-atomic-issuer")
			require.NoError(t, w.core.storage.AssignMachineRole(ctx, issuer.m.ID, assign.ID, storage.Scope{ProjectID: p.ID}))
			peer := psMint(t, w, p.ID, "pl-atomic-peer")
			res, err := w.core.IssueMachineToken(machineCallerCtx(issuer.m.ID, issuer.raw), p.ID, peer.m.ID, 0, IssueMachineTokenParams{Name: "from-issuer"})
			require.NoError(t, err)

			faulty.Arm(&faultstorage.FaultSpec{Method: "RevokeMachineIdentityCredentialsIssuedBy", NthCall: 1, Kind: faultstorage.KindError, Err: assert.AnError})
			require.ErrorIs(t, c.DeleteProject(ctx, admin.ID, p.ID, true), assert.AnError)
			require.True(t, faulty.Fired(), "the fault must be reached")
			_, err = w.core.storage.GetProject(ctx, p.ID)
			require.NoError(t, err, "a failed lineage sweep must roll the project delete back")
			assert.Equal(t, MachineActive, psState(t, db, issuer.m.ID))
			_, _, _, _, err = w.core.ValidateMachineToken(ctx, res.PlainToken)
			require.NoError(t, err, "nothing was revoked")
			assert.Zero(t, plRevokedRows(t, w, res.Credential.ID, "project soft-delete"))

			faulty.Arm(nil)
			require.NoError(t, c.DeleteProject(ctx, admin.ID, p.ID, true))
			_, _, _, _, err = w.core.ValidateMachineToken(ctx, res.PlainToken)
			require.ErrorIs(t, err, ErrMachineTokenRevoked, "the retried delete revokes the peer token")
		})
	}
}

// plRevokedRows counts machine_identity.token_revoked rows that name credential id
// and the given cause.
func plRevokedRows(t *testing.T, w *c4World, id uint, cause string) int {
	t.Helper()
	var rows []models.AuditEvent
	require.NoError(t, w.db.Where("event_type = ?", "machine_identity.token_revoked").Find(&rows).Error)
	want, n := fmt.Sprintf("[%d]", id), 0
	for _, r := range rows {
		if strings.Contains(r.Description, cause) && strings.Contains(r.Description, want) {
			n++
		}
	}
	return n
}
