package core

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// AUTHN-LINEAGE-TAILS-1 item 1: suspending a machine identity revokes the
// tokens its credentials issued for peers, in the suspend transaction, with a
// token_revoked audit row and a cache eviction for each, as revoking the
// identity or the issuing credential does. Without it a suspended (for
// example compromised) machine's own tokens stop working but the token it
// handed a peer keeps authenticating. An unrelated identity's token is
// untouched, and re-activating the issuer does not bring the peer token back.
func TestTransitionMachineIdentity_SuspendRevokesIssuedPeerTokens(t *testing.T) {
	c, st, caller, peer := machineCallerFixture(t, "suspend-lineage")
	ctx := context.Background()
	callerRaw := addCallerCredential(t, st, caller.ID, "suspend-lineage-issuer", "")
	other, err := c.CreateMachineIdentity(ctx, 1, "unrelated-suspend-lineage", MachineTypeService, "", "", 0, 0)
	require.NoError(t, err)
	otherRaw := addCallerCredential(t, st, other.ID, "suspend-lineage-unrelated", "")

	res, err := c.IssueMachineToken(machineCallerCtx(caller.ID, callerRaw), 1, peer.ID, 0, IssueMachineTokenParams{Name: "for-peer"})
	require.NoError(t, err)
	_, _, _, _, err = c.ValidateMachineToken(ctx, res.PlainToken)
	require.NoError(t, err, "the peer token authenticates before the issuer is suspended")

	var cleared []string
	c.SetTokenCacheClearer(func(h string) { cleared = append(cleared, h) })
	_, err = c.TransitionMachineIdentity(ctx, 1, caller.ID, MachineSuspended, 1)
	require.NoError(t, err)

	_, _, _, _, err = c.ValidateMachineToken(ctx, res.PlainToken)
	require.ErrorIs(t, err, ErrMachineTokenRevoked, "a token the suspended identity issued for a peer must be refused")
	assert.Contains(t, cleared, res.Credential.TokenHash, "the peer token must be evicted from the auth cache")
	_, _, _, _, err = c.ValidateMachineToken(ctx, otherRaw)
	require.NoError(t, err, "an unrelated identity's token keeps working")

	var rows []models.AuditEvent
	require.NoError(t, st.DB().Where("event_type = ?", "machine_identity.token_revoked").Find(&rows).Error)
	want := fmt.Sprintf("[%d]", res.Credential.ID)
	found := false
	for _, r := range rows {
		if strings.Contains(r.Description, "suspending machine identity") && strings.Contains(r.Description, want) {
			found = true
		}
	}
	assert.True(t, found, "a token_revoked audit row must name the peer token %d the suspension revoked; rows: %+v", res.Credential.ID, rows)

	_, err = c.TransitionMachineIdentity(ctx, 1, caller.ID, MachineActive, 1)
	require.NoError(t, err)
	_, _, _, _, err = c.ValidateMachineToken(ctx, callerRaw)
	require.NoError(t, err, "re-activation restores the issuer's own token")
	_, _, _, _, err = c.ValidateMachineToken(ctx, res.PlainToken)
	require.ErrorIs(t, err, ErrMachineTokenRevoked, "re-activating the issuer does not revive the peer token")
}
