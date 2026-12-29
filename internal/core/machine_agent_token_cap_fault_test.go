package core

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// AGENT-TOKEN-CLAMP-1: a storage error part-way through the start-up step commits
// nothing (no token lowered, no audit row) and returns the error, so the next
// start retries the whole step and then lowers every token once.
func TestAgentTokenLifetimeCap_ErrorCommitsNothingAndRetries(t *testing.T) {
	t.Parallel()
	c, st := newBootstrappedCore(t)
	ctx := context.Background()
	agent, err := c.CreateMachineIdentity(ctx, 1, "fault-agent", MachineTypeAgent, "", "", 0, 0)
	require.NoError(t, err)
	old := time.Now().UTC().Add(-100 * 24 * time.Hour)
	_, first := storeLegacyMachineToken(t, c, agent.ID, "fault-a", old, nil, false)
	_, second := storeLegacyMachineToken(t, c, agent.ID, "fault-b", old, nil, false)

	base := c.storage
	c.storage = faultstorage.NewFaultyStorage(base, &faultstorage.FaultSpec{
		Method: "CapMachineIdentityCredentialExpiry", NthCall: 2, Kind: faultstorage.KindError, Err: errors.New("injected"),
	})
	n, err := c.CapAgentTokenLifetimes(ctx)
	require.ErrorContains(t, err, "injected")
	assert.Equal(t, 0, n)
	c.storage = base
	assert.Nil(t, storedMachineTokenExpiry(t, c, first.ID), "the token lowered before the error is rolled back")
	assert.Nil(t, storedMachineTokenExpiry(t, c, second.ID))
	assert.Empty(t, cappedEventRows(t, st))

	n, err = c.CapAgentTokenLifetimes(ctx)
	require.NoError(t, err)
	assert.Equal(t, 2, n, "the next start lowers both")
	assert.Len(t, cappedEventRows(t, st), 2)
}
